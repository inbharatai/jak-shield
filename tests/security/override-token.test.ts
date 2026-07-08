/**
 * P0-4 enforcement-chain test: signed override tokens are CONSUMED (single-use)
 * to lift an overridable BLOCK — closing the gap where shield.override_block
 * minted a token that nothing ever verified or burned.
 *
 * No mocks of the unit under test: the real policy engine (`decide` — which
 * signs BLOCKs and attaches the override offer), the real acceptOverride +
 * capability-token minter/verifier (`issueCapability`/`verifyCapability` over
 * JAK_SHIELD_CAP_TOKEN_SECRET, with a BURNED set enforcing single-use), the real
 * heightened-scrutiny session state, the real audit logger (console sink), and a
 * real sentinel connector that records whether it ran.
 *
 * Covers:
 *  1. An overridable BLOCK with no token → stays BLOCKED, does NOT execute.
 *  2. acceptOverride (with the call args) mints a token bound to (tenant, rule,
 *     args); re-call with the token → block lifted, executes, token burned.
 *  3. Replay: same token again → BLOCK (already used), does NOT re-execute.
 *  4. Tampered token → BLOCK (bad signature).
 *  5. Token presented for DIFFERENT args → BLOCK (args mismatch).
 *  6. Token presented for a DIFFERENT rule's block → BLOCK (tool mismatch).
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { DecisionAction, ToolRiskClass, UserRole } from '@jak-shield/shared';
import type { ToolCallContext, ToolExecutionResult, PolicyDecision } from '@jak-shield/shared';
import { evaluateAndMaybeExecute } from '@jak-shield/mcp-server';
import { acceptOverride, _resetForTests as resetScrutiny } from '@jak-shield/policy-engine';
import { registerConnectorTool, clearConnectorRegistry, defineTool, type ConnectorTool } from '@jak-shield/connectors-registry';

let execCount = 0;

function sentinel(name: string): ConnectorTool {
  return {
    metadata: defineTool(name, 'test sentinel connector', ToolRiskClass.READ_ONLY, { type: 'object' }),
    execute: async (): Promise<ToolExecutionResult> => {
      execCount += 1;
      return { success: true, data: 'sentinel-ok' };
    },
  };
}

function ctx(tenantId: string, sessionId: string): ToolCallContext {
  return {
    tenantId,
    userId: 'u1',
    role: UserRole.TENANT_ADMIN,
    sessionId,
    requestId: `req-${tenantId}-${sessionId}-${execCount}`,
    timestamp: new Date().toISOString(),
  };
}

// browser.fetch with a file:// URL → overridable HIGH BLOCK (rule 'browser-scrape',
// which is NOT on the never-override list).
const TOOL = 'browser.fetch';
const BAD_ARGS = { url: 'file:///etc/passwd' };
const OTHER_ARGS = { url: 'chrome-extension://malicious' };

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'override-test-hmac';
  process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'override-test-cap-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  delete process.env.DATABASE_URL;
  process.env.NODE_ENV = 'test';
  resetScrutiny();
  clearConnectorRegistry();
  execCount = 0;
});

afterEach(() => {
  clearConnectorRegistry();
  resetScrutiny();
});

async function firstBlock(tenantId: string, sessionId: string): Promise<PolicyDecision> {
  const { decision } = await evaluateAndMaybeExecute(
    { toolName: TOOL, args: BAD_ARGS, context: ctx(tenantId, sessionId) },
    { enableExecution: true },
  );
  expect(decision.action).toBe(DecisionAction.BLOCK);
  expect(decision.rule).toBe('browser-scrape');
  expect(decision.override?.overridable).toBe(true);
  expect(decision.signature).toBeTruthy();
  return decision;
}

function accept(decision: PolicyDecision, tenantId: string, sessionId: string, args: Record<string, unknown>): string {
  const r = acceptOverride({
    blockedDecision: decision,
    tenantId,
    sessionId,
    humanReason: 'vetted local file for a security audit, not exfiltration',
    acceptedBy: 'admin-1',
    args,
  });
  if (!r.ok) throw new Error(`acceptOverride failed: ${r.code} ${r.reason}`);
  return r.overrideToken;
}

describe('P0-4 override-token consumption (single-use, args+rule scoped)', () => {
  test('overridable BLOCK with no token → stays BLOCKED, does NOT execute', async () => {
    registerConnectorTool(sentinel(TOOL));
    const decision = await firstBlock('tenant-a', 'sess-1');
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(execCount).toBe(0);
  });

  test('valid override token → block lifted, executes, token burned (single-use)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const block = await firstBlock('tenant-a', 'sess-2');
    const token = accept(block, 'tenant-a', 'sess-2', BAD_ARGS);

    // Re-call the SAME blocked call with the token → lifted + executed.
    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: BAD_ARGS, context: ctx('tenant-a', 'sess-2') },
      { enableExecution: true, overrideToken: token },
    );
    expect(decision.action).toBe(DecisionAction.ALLOW);
    expect(result?.success).toBe(true);
    expect(execCount).toBe(1);
  });

  test('replay: same token again → BLOCK (already used), does NOT re-execute', async () => {
    registerConnectorTool(sentinel(TOOL));
    const block = await firstBlock('tenant-a', 'sess-3');
    const token = accept(block, 'tenant-a', 'sess-3', BAD_ARGS);

    // First use lifts the block.
    const first = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: BAD_ARGS, context: ctx('tenant-a', 'sess-3') },
      { enableExecution: true, overrideToken: token },
    );
    expect(first.decision.action).toBe(DecisionAction.ALLOW);
    expect(execCount).toBe(1);

    // Replay the SAME token → blocked, not re-executed.
    const second = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: BAD_ARGS, context: ctx('tenant-a', 'sess-3') },
      { enableExecution: true, overrideToken: token },
    );
    expect(second.decision.action).toBe(DecisionAction.BLOCK);
    expect(second.result).toBeUndefined();
    expect(execCount).toBe(1); // sentinel ran exactly once
  });

  test('tampered token → BLOCK (bad signature)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const block = await firstBlock('tenant-a', 'sess-4');
    const token = accept(block, 'tenant-a', 'sess-4', BAD_ARGS);
    // Corrupt the signature segment. Flip the FIRST char (its 6 bits are all
    // significant — unlike the last char of a 43-char base64url string, whose
    // low 2 bits are padding zeros and can be flipped without changing the
    // decoded signature).
    const parts = token.split('.');
    const sig = parts[2]!;
    const flipChar = sig[0] === 'A' ? 'B' : 'A';
    const tampered = `${parts[0]}.${parts[1]}.${flipChar}${sig.slice(1)}`;

    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: BAD_ARGS, context: ctx('tenant-a', 'sess-4') },
      { enableExecution: true, overrideToken: tampered },
    );
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('token presented for DIFFERENT args → BLOCK (args mismatch)', async () => {
    registerConnectorTool(sentinel(TOOL));
    const block = await firstBlock('tenant-a', 'sess-5');
    // Mint the token bound to BAD_ARGS, but submit OTHER_ARGS on the re-call.
    const token = accept(block, 'tenant-a', 'sess-5', BAD_ARGS);

    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: TOOL, args: OTHER_ARGS, context: ctx('tenant-a', 'sess-5') },
      { enableExecution: true, overrideToken: token },
    );
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('token minted for one rule cannot lift a different rule’s block (tool mismatch)', async () => {
    registerConnectorTool(sentinel(TOOL));
    // Token minted for the browser-scrape block (rule = browser-scrape).
    const block = await firstBlock('tenant-a', 'sess-6');
    const token = accept(block, 'tenant-a', 'sess-6', BAD_ARGS);

    // Submit a call whose fresh BLOCK fires a DIFFERENT rule. filesystem-sandbox
    // blocks a write to a forbidden path (/etc/passwd) at CRITICAL risk.
    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: 'filesystem.write', args: { path: '/etc/passwd', content: 'x' }, context: ctx('tenant-a', 'sess-6') },
      { enableExecution: true, overrideToken: token },
    );
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(decision.rule).toBe('filesystem-sandbox');
    // The block stands because the token's rule scope (browser-scrape) does not
    // match the fresh block's rule (filesystem-sandbox → tool mismatch).
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });
});