/**
 * Phase 7 — P1-18: capability tokens as enforcement primitives for high-risk
 * connectors.
 *
 * Capability tokens existed (issue / verify+burn, scoped to tenant+tool+args)
 * but were never REQUIRED by the execute path — they were advisory. P1-18 makes
 * the execute path demand+burn a valid capability token for DESTRUCTIVE /
 * EXTERNAL_SIDE_EFFECT connectors when enforcement is opted in (per-call
 * `enforceCapabilityTokens` or `JAK_SHIELD_ENFORCE_CAP_TOKENS=1`). A
 * missing/invalid/replayed/args-mismatched token BLOCKS before execution.
 * READ_ONLY / WRITE tools are unaffected; the override + approval-grant paths
 * carry their own stronger authorization and skip the gate.
 *
 * No mocks of the unit under test: the real evaluateAndMaybeExecute →
 * executeConnector → verifyCapability path. Two stub connectors (one DESTRUCTIVE,
 * one READ_ONLY) are registered with the real connector registry so the gate's
 * `tool.metadata.riskClass` inspection is exercised against the real metadata.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { registerConnectorTool, defineTool, clearConnectorRegistry } from '@jak-shield/connectors-registry';
import { issueCapability } from '@jak-shield/policy-engine';
import { evaluateAndMaybeExecute } from '@jak-shield/mcp-server';
import { DecisionAction, ToolRiskClass } from '@jak-shield/shared';
import { req } from './helpers.js';

const BANG = 'phase7.bang'; // DESTRUCTIVE stub
const READ = 'phase7.read'; // READ_ONLY stub

beforeEach(() => {
  clearConnectorRegistry();
  registerConnectorTool({
    metadata: defineTool(BANG, 'destructive test stub', ToolRiskClass.DESTRUCTIVE, {}),
    async execute() { return { success: true, data: 'bang' }; },
  });
  registerConnectorTool({
    metadata: defineTool(READ, 'read-only test stub', ToolRiskClass.READ_ONLY, {}),
    async execute() { return { success: true, data: 'read' }; },
  });
});
afterEach(() => {
  clearConnectorRegistry();
  delete process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS;
});

describe('P1-18 capability-token enforcement for high-risk connectors', () => {
  it('default (enforcement OFF): a high-risk connector executes WITHOUT a token (back-compat)', async () => {
    const r = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), { enableExecution: true });
    expect(r.decision.action).toBe(DecisionAction.ALLOW);
    expect(r.result?.success).toBe(true);
  });

  it('enforcement ON + valid scoped token: executes (token burned on success)', async () => {
    const token = issueCapability({ tenantId: 'test-tenant', toolName: BANG, args: { x: 1 } });
    const r = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), {
      enableExecution: true,
      enforceCapabilityTokens: true,
      capabilityToken: token,
    });
    expect(r.decision.action).toBe(DecisionAction.ALLOW);
    expect(r.result?.success).toBe(true);
  });

  it('enforcement ON + NO token: the high-risk connector is BLOCKED, not executed', async () => {
    const r = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), {
      enableExecution: true,
      enforceCapabilityTokens: true,
    });
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.decision.rule).toBe('capability-token');
    expect(r.result).toBeUndefined();
  });

  it('enforcement ON + token bound to DIFFERENT args: BLOCKED (args scope enforced)', async () => {
    const token = issueCapability({ tenantId: 'test-tenant', toolName: BANG, args: { x: 1 } });
    const r = await evaluateAndMaybeExecute(req(BANG, { x: 999 }), {
      enableExecution: true,
      enforceCapabilityTokens: true,
      capabilityToken: token,
    });
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.result).toBeUndefined();
  });

  it('enforcement ON + token bound to a DIFFERENT tool: BLOCKED (tool scope enforced)', async () => {
    const token = issueCapability({ tenantId: 'test-tenant', toolName: 'some.other.tool', args: { x: 1 } });
    const r = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), {
      enableExecution: true,
      enforceCapabilityTokens: true,
      capabilityToken: token,
    });
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
  });

  it('enforcement ON + REUSED token: the second call is BLOCKED (single-use burn)', async () => {
    const token = issueCapability({ tenantId: 'test-tenant', toolName: BANG, args: { x: 1 } });
    const r1 = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), {
      enableExecution: true, enforceCapabilityTokens: true, capabilityToken: token,
    });
    expect(r1.decision.action).toBe(DecisionAction.ALLOW);
    const r2 = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), {
      enableExecution: true, enforceCapabilityTokens: true, capabilityToken: token,
    });
    expect(r2.decision.action).toBe(DecisionAction.BLOCK);
  });

  it('enforcement ON + a LOW-risk (READ_ONLY) connector: executes WITHOUT a token', async () => {
    const r = await evaluateAndMaybeExecute(req(READ, { x: 1 }), {
      enableExecution: true,
      enforceCapabilityTokens: true,
    });
    expect(r.decision.action).toBe(DecisionAction.ALLOW);
    expect(r.result?.success).toBe(true);
  });

  it('enforcement via env JAK_SHIELD_ENFORCE_CAP_TOKENS=1: high-risk + no token is BLOCKED', async () => {
    process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS = '1';
    const r = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), { enableExecution: true });
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.decision.rule).toBe('capability-token');
  });

  it('decision-only mode (enableExecution=false): the gate is not reached; no execution, no block', async () => {
    process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS = '1';
    const r = await evaluateAndMaybeExecute(req(BANG, { x: 1 }), { enableExecution: false });
    expect(r.result).toBeUndefined();
    // The verdict itself is ALLOW (decide() permits the unknown tool); the
    // cap-token gate only fires on the execute path, which was disabled.
    expect(r.decision.action).toBe(DecisionAction.ALLOW);
  });
});