/**
 * Phase 7 / P1-18 hostile re-verification — capability-token enforcement as the
 * default for high-risk execution.
 *
 * The original P1-18 defect: enforcement was OPT-IN only
 * (`JAK_SHIELD_ENFORCE_CAP_TOKENS === '1'`), defaulting OFF — so in the default
 * configuration a DESTRUCTIVE / EXTERNAL_SIDE_EFFECT connector reached via a
 * plain ALLOW executed WITHOUT any capability token. The token machinery was
 * correct when opted in, but the default posture was open.
 *
 * The fix:
 *   - `decideCapTokenEnforcement()` makes enforcement DEFAULT-ON in production
 *     (`NODE_ENV === 'production'`), opt-in elsewhere, with an explicit `=0`
 *     opt-out escape hatch and a per-call override.
 *   - `assertCapabilityPolicyReady()` fails the boot CLOSED in production when
 *     enforcement is ON but the cap-token secret is the dev default.
 *   - REST `/api/evaluate` + `shield.proxy_tool_call` forward `capability_token`.
 *
 * Real-path tests (no mocks of the unit under test): the real
 * `evaluateAndMaybeExecute`, the real sentinel EXTERNAL_SIDE_EFFECT connector
 * (counts its own executions), the real `issueCapability`/`verifyCapability` HMAC
 * + the real in-memory single-use `BURNED` set.
 *
 * What IS proven: enforcement default-on in production; boot fail-closed on a
 * dev cap-token secret; a high-risk connector with no token BLOCKS when
 * enforcement is on; a valid token executes exactly once; 50 SIMULTANEOUS
 * presentations of the SAME token yield EXACTLY ONE execution and 49 denials
 * (single-process event-loop atomicity — see the local/hosted note below).
 *
 * What is NOT claimed (stated honestly): the in-memory `BURNED` set is
 * single-process only. A process restart un-burns tokens; a multi-instance
 * deployment does not share the burned set (a replay against a different instance
 * re-executes). Durable / cross-process burn is a deferred hosted-hardening item
 * documented in SECURITY_ENFORCEMENT_VERIFICATION.md §3, not built here.
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { DecisionAction, ToolRiskClass } from '@jak-shield/shared';
import type { ToolExecutionResult } from '@jak-shield/shared';
import { evaluateAndMaybeExecute } from '@jak-shield/mcp-server';
import { issueCapability, decideCapTokenEnforcement, assertCapabilityPolicyReady } from '@jak-shield/policy-engine';
import { registerConnectorTool, clearConnectorRegistry, defineTool } from '@jak-shield/connectors-registry';
import { req } from './helpers.js';

let execCount = 0;

// A custom DESTRUCTIVE stub with a name the risk classifier does NOT map to
// HIGH → decide() returns ALLOW on the execute path, so the cap-token gate
// (which fires only on an ALLOW/REDACT execute of a high-risk connector) is
// actually reached. (github.create_issue is classified HIGH → REQUIRES_APPROVAL,
// which enqueues and never reaches the gate.)
const BANG = 'p18-cap-test.bang';
const ARGS = { x: 1 };
const TENANT = 'test-tenant';

function bangConnector(): { metadata: ReturnType<typeof defineTool>; execute: () => Promise<ToolExecutionResult> } {
  return {
    metadata: defineTool(BANG, 'destructive test stub', ToolRiskClass.DESTRUCTIVE, {}),
    async execute(): Promise<ToolExecutionResult> {
      execCount += 1;
      return { success: true, data: 'bang' };
    },
  };
}

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'cap-enforce-test-secret';
  process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'cap-enforce-test-cap-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  delete process.env.DATABASE_URL;
  delete process.env.JAK_SHIELD_DATA_DIR;
  delete process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS;
  process.env.NODE_ENV = 'test';
  clearConnectorRegistry();
  registerConnectorTool(bangConnector());
  execCount = 0;
});

afterEach(() => {
  clearConnectorRegistry();
  delete process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
});

describe('P1-18 decideCapTokenEnforcement — default posture', () => {
  test('production defaults ON (no flag set)', () => {
    process.env.NODE_ENV = 'production';
    delete process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS;
    expect(decideCapTokenEnforcement()).toBe(true);
  });

  test('production honors explicit =0 opt-out', () => {
    process.env.NODE_ENV = 'production';
    process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS = '0';
    expect(decideCapTokenEnforcement()).toBe(false);
  });

  test('non-production (test/local) defaults OFF — opt-in via =1', () => {
    process.env.NODE_ENV = 'test';
    delete process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS;
    expect(decideCapTokenEnforcement()).toBe(false);
    process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS = '1';
    expect(decideCapTokenEnforcement()).toBe(true);
  });

  test('a per-call override wins over env + NODE_ENV', () => {
    process.env.NODE_ENV = 'production';
    process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS = '0';
    expect(decideCapTokenEnforcement(true)).toBe(true); // caller forces on even in opt-out prod
    process.env.NODE_ENV = 'test';
    delete process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS;
    expect(decideCapTokenEnforcement(false)).toBe(false); // caller forces off even in opt-in dev
  });
});

describe('P1-18 assertCapabilityPolicyReady — boot fail-closed', () => {
  test('production + enforcement ON + dev cap-token secret → throws (fail closed)', () => {
    process.env.NODE_ENV = 'production';
    delete process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS; // default ON
    delete process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
    delete process.env.JAK_SHIELD_JWT_SECRET;
    expect(() => assertCapabilityPolicyReady()).toThrow(/JAK_SHIELD_CAP_TOKEN_SECRET/);
  });

  test('production + enforcement ON + a real cap-token secret → does not throw', () => {
    process.env.NODE_ENV = 'production';
    delete process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS;
    process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'real-high-entropy-secret';
    expect(() => assertCapabilityPolicyReady()).not.toThrow();
  });

  test('production + explicit opt-out (=0) → does not throw even with a dev secret (operator owns that choice)', () => {
    process.env.NODE_ENV = 'production';
    process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS = '0';
    delete process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
    expect(() => assertCapabilityPolicyReady()).not.toThrow();
  });

  test('non-production → never throws (boot guard is a production safety net)', () => {
    process.env.NODE_ENV = 'test';
    delete process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
    expect(() => assertCapabilityPolicyReady()).not.toThrow();
  });
});

describe('P1-18 enforcement gate — real execute path', () => {
  test('enforcement ON + high-risk connector + NO token → BLOCKS (does not execute)', async () => {
    const { decision, result } = await evaluateAndMaybeExecute(req(BANG, ARGS), {
      enableExecution: true,
      enforceCapabilityTokens: true,
    });
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(decision.rule).toBe('capability-token');
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('enforcement ON + a valid scoped token → executes exactly once', async () => {
    const token = issueCapability({ tenantId: TENANT, toolName: BANG, args: ARGS });
    const { decision, result } = await evaluateAndMaybeExecute(req(BANG, ARGS), {
      enableExecution: true,
      enforceCapabilityTokens: true,
      capabilityToken: token,
    });
    expect(decision.action).toBe(DecisionAction.ALLOW);
    expect(result?.success).toBe(true);
    expect(execCount).toBe(1);
  });

  test('enforcement ON + a token for DIFFERENT args → BLOCKS (args mismatch, no execution)', async () => {
    const token = issueCapability({ tenantId: TENANT, toolName: BANG, args: ARGS });
    const { decision, result } = await evaluateAndMaybeExecute(req(BANG, { x: 999 }), {
      enableExecution: true,
      enforceCapabilityTokens: true,
      capabilityToken: token,
    });
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('enforcement ON + a token for a DIFFERENT tenant → BLOCKS (tenant mismatch)', async () => {
    const token = issueCapability({ tenantId: 'tenant-a', toolName: BANG, args: ARGS });
    // req() defaults tenant to 'test-tenant'; present tenant-a's token → mismatch.
    const { decision, result } = await evaluateAndMaybeExecute(req(BANG, ARGS), {
      enableExecution: true,
      enforceCapabilityTokens: true,
      capabilityToken: token,
    });
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });
});

describe('P1-18 single-use burn — 50 SIMULTANEOUS presentations of the SAME token', () => {
  test('exactly ONE execution, 49 denials (single-process event-loop atomicity)', async () => {
    const token = issueCapability({ tenantId: TENANT, toolName: BANG, args: ARGS });
    // 50 concurrent calls all present the SAME token + same args + same tenant.
    // Each call uses a DISTINCT agentId so the anomaly detector (keyed by
    // tenant+agent+tool) sees one call per agent and does NOT spike — isolating
    // the cap-token gate as the only gate that distinguishes the 50 calls. The
    // token is tenant-scoped (not agent-scoped), so distinct agentIds do not
    // affect verifyCapability. verifyCapability burns the token synchronously on
    // the first success; the remaining 49 see 'already used' → BLOCK.
    const results = await Promise.all(
      Array.from({ length: 50 }, (_, i) =>
        evaluateAndMaybeExecute(
          { toolName: BANG, args: ARGS, context: { ...req(BANG, ARGS).context, agentId: `agent-${i}` } },
          { enableExecution: true, enforceCapabilityTokens: true, capabilityToken: token },
        ),
      ),
    );
    const executed = results.filter((r) => r.decision.action === DecisionAction.ALLOW && r.result?.success);
    const denied = results.filter((r) => r.decision.action === DecisionAction.BLOCK);
    expect(executed.length).toBe(1);
    expect(denied.length).toBe(49);
    expect(execCount).toBe(1);
  });
});