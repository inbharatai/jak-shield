/**
 * P0-3 enforcement-chain test: signed approval grants bind a human APPROVED
 * verdict to the later tool *execution*.
 *
 * No mocks of the unit under test: the real policy engine (`decide`), the real
 * approval queue (`InMemoryApprovalQueue` injected via `setApprovalQueue`), the
 * real HMAC grant signer/verifier (`createApprovalGrantFromHash` /
 * `verifyApprovalGrant` over `JAK_SHIELD_DECISION_HMAC`), the real audit logger
 * (console sink), and a real sentinel connector that records whether it ran.
 *
 * Covers the four guarantees a signed grant must enforce:
 *  1. No grant on a REQUIRES_APPROVAL call → enqueues (argsHash stored), does NOT execute.
 *  2. Valid grant (same tenant + same args + APPROVED + unconsumed) → executes + consumes (single-use).
 *  3. Replay: same grant presented again → BLOCK (grant_already_consumed), does NOT re-execute.
 *  4. Cross-tenant grant → BLOCK (tenant_mismatch).
 *  5. Args-mismatch (grant for args A, call with args B) → BLOCK (args_mismatch — replay-for-different-args).
 *  6. Tampered grant signature → BLOCK (invalid_signature).
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { ApprovalStatus, DecisionAction, ToolRiskClass, UserRole } from '@jak-shield/shared';
import type { ToolCallContext, ToolExecutionResult } from '@jak-shield/shared';
import { evaluateAndMaybeExecute } from '@jak-shield/mcp-server';
import { setApprovalQueue, getApprovalQueue, InMemoryApprovalQueue } from '@jak-shield/approval-gateway';
import { createApprovalGrantFromHash, hashArgs, type ApprovalGrant } from '@jak-shield/core';
import { registerConnectorTool, clearConnectorRegistry, defineTool, type ConnectorTool } from '@jak-shield/connectors-registry';

let execCount = 0;

function sentinel(name: string): ConnectorTool {
  return {
    metadata: defineTool(name, 'test sentinel connector', ToolRiskClass.EXTERNAL_SIDE_EFFECT, { type: 'object' }),
    execute: async (): Promise<ToolExecutionResult> => {
      execCount += 1;
      return { success: true, data: 'sentinel-ok' };
    },
  };
}

function ctx(tenantId: string): ToolCallContext {
  return {
    tenantId,
    userId: 'u1',
    role: UserRole.TENANT_ADMIN,
    requestId: `req_${tenantId}-${execCount}`,
    timestamp: new Date().toISOString(),
  };
}

// github.create_issue is EXTERNAL_SIDE_EFFECT → HIGH → reliably REQUIRES_APPROVAL
// for TENANT_ADMIN (rbac permits it, then the risk-threshold rule fires).
const TOOL = 'github.create_issue';
const APPROVED_ARGS = { repo: 'octocat/Hello-World', title: 'ship v1', body: 'release notes here' };
const TAMPERED_ARGS = { repo: 'octocat/Hello-World', title: 'ship v1', body: 'DIFFERENT body' };

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'grant-test-secret-aaa';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  delete process.env.DATABASE_URL;
  delete process.env.JAK_SHIELD_DATA_DIR;
  process.env.NODE_ENV = 'test';
  setApprovalQueue(new InMemoryApprovalQueue());
  clearConnectorRegistry();
  execCount = 0;
});

afterEach(() => {
  clearConnectorRegistry();
  // Release the singleton so later suites re-resolve from env.
  setApprovalQueue(new InMemoryApprovalQueue());
});

async function enqueueApproval(tenantId: string): Promise<{ id: string; argsHash: string }> {
  const { decision } = await evaluateAndMaybeExecute(
    { toolName: TOOL, args: APPROVED_ARGS, context: ctx(tenantId) },
    { enableExecution: true },
  );
  expect(decision.action).toBe(DecisionAction.REQUIRES_APPROVAL);
  expect(decision.approvalId).toBeTruthy();
  const queue = getApprovalQueue();
  const rec = await queue.get(decision.approvalId!);
  expect(rec).not.toBeNull();
  expect(rec!.argsHash).toBeTruthy();
  return { id: rec!.id, argsHash: rec!.argsHash! };
}

describe('P0-3 signed approval grants', () => {
  test('no grant on REQUIRES_APPROVAL → enqueues with argsHash, does NOT execute', async () => {
    registerConnectorTool(sentinel(TOOL));
    const { id, argsHash } = await enqueueApproval('tenant-a');
    expect(id).toBeTruthy();
    expect(argsHash).toBe(hashArgs(APPROVED_ARGS));
    expect(execCount).toBe(0); // never ran — only enqueued
  });

  test('valid grant → executes + consumes the approval (single-use)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const { id, argsHash } = await enqueueApproval('tenant-a');

    // Human APPROVES.
    const queue = getApprovalQueue();
    await queue.decide({ id, decidedBy: 'admin-a', status: ApprovalStatus.APPROVED });
    const grant = createApprovalGrantFromHash({
      approvalId: id,
      toolName: TOOL,
      argsHash,
      tenantId: 'tenant-a',
    });

    // Caller resubmits the exact approved call with the grant → executes.
    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: APPROVED_ARGS, context: ctx('tenant-a') },
      { enableExecution: true, approvalGrant: grant },
    );
    expect(decision.action).toBe(DecisionAction.ALLOW);
    expect(result?.success).toBe(true);
    expect(execCount).toBe(1);

    // The grant was consumed — single-use.
    const after = await queue.get(id);
    expect(after!.status).toBe(ApprovalStatus.APPROVED);
    expect(after!.consumedAt).toBeTruthy();
  });

  test('replay: same grant presented twice → second attempt BLOCKS, does NOT re-execute', async () => {
    registerConnectorTool(sentinel(TOOL));
    const { id, argsHash } = await enqueueApproval('tenant-a');
    const queue = getApprovalQueue();
    await queue.decide({ id, decidedBy: 'admin-a', status: ApprovalStatus.APPROVED });
    const grant = createApprovalGrantFromHash({
      approvalId: id, toolName: TOOL, argsHash, tenantId: 'tenant-a',
    });

    // First use executes.
    const first = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: APPROVED_ARGS, context: ctx('tenant-a') },
      { enableExecution: true, approvalGrant: grant },
    );
    expect(first.decision.action).toBe(DecisionAction.ALLOW);
    expect(execCount).toBe(1);

    // Replay the SAME grant → blocked, not re-executed.
    const second = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: APPROVED_ARGS, context: ctx('tenant-a') },
      { enableExecution: true, approvalGrant: grant },
    );
    expect(second.decision.action).toBe(DecisionAction.BLOCK);
    expect(second.decision.rule).toBe('approval-grant');
    expect(String(second.decision.reason)).toContain('grant_already_consumed');
    expect(second.result).toBeUndefined();
    expect(execCount).toBe(1); // sentinel ran exactly once
  });

  test('cross-tenant grant → BLOCK (tenant_mismatch)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const { id, argsHash } = await enqueueApproval('tenant-a');
    const queue = getApprovalQueue();
    await queue.decide({ id, decidedBy: 'admin-a', status: ApprovalStatus.APPROVED });
    // Grant honestly minted for tenant-a, but presented from tenant-b's context.
    const grant = createApprovalGrantFromHash({
      approvalId: id, toolName: TOOL, argsHash, tenantId: 'tenant-a',
    });
    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: APPROVED_ARGS, context: ctx('tenant-b') },
      { enableExecution: true, approvalGrant: grant },
    );
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(String(decision.reason)).toContain('tenant_mismatch');
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
    // Grant was NOT consumed by the rejected attempt.
    const after = await queue.get(id);
    expect(after!.consumedAt).toBeFalsy();
  });

  test('args-mismatch (grant for args A, call with args B) → BLOCK (replay-for-different-args)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const { id, argsHash } = await enqueueApproval('tenant-a');
    const queue = getApprovalQueue();
    await queue.decide({ id, decidedBy: 'admin-a', status: ApprovalStatus.APPROVED });
    const grant = createApprovalGrantFromHash({
      approvalId: id, toolName: TOOL, argsHash, tenantId: 'tenant-a',
    });
    // Submit DIFFERENT args than the grant binds to.
    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: TAMPERED_ARGS, context: ctx('tenant-a') },
      { enableExecution: true, approvalGrant: grant },
    );
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(String(decision.reason)).toContain('args_mismatch');
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('tampered grant signature → BLOCK (invalid_signature)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const { id, argsHash } = await enqueueApproval('tenant-a');
    const queue = getApprovalQueue();
    await queue.decide({ id, decidedBy: 'admin-a', status: ApprovalStatus.APPROVED });
    const grant = createApprovalGrantFromHash({
      approvalId: id, toolName: TOOL, argsHash, tenantId: 'tenant-a',
    });
    // Flip one hex char of the signature — signature no longer matches canonical.
    const tampered: ApprovalGrant = {
      ...grant,
      signature: grant.signature.slice(0, -1) + (grant.signature.endsWith('0') ? '1' : '0'),
    };
    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: APPROVED_ARGS, context: ctx('tenant-a') },
      { enableExecution: true, approvalGrant: tampered },
    );
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(String(decision.reason)).toContain('invalid_signature');
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('grant for a REJECTED approval → BLOCK (not APPROVED)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const { id, argsHash } = await enqueueApproval('tenant-a');
    const queue = getApprovalQueue();
    await queue.decide({ id, decidedBy: 'admin-a', status: ApprovalStatus.REJECTED });
    // A malicious caller forges a grant (signature valid because they reuse the
    // service secret only in this test) but the approval is REJECTED.
    const grant = createApprovalGrantFromHash({
      approvalId: id, toolName: TOOL, argsHash, tenantId: 'tenant-a',
    });
    const { decision } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: APPROVED_ARGS, context: ctx('tenant-a') },
      { enableExecution: true, approvalGrant: grant },
    );
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(String(decision.reason)).toContain('REJECTED');
  });
});