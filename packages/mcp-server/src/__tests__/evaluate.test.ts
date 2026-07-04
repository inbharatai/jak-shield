/**
 * Real integration test for evaluateAndMaybeExecute's `enableExecution` guard.
 *
 * No mocks of the unit under test: the real policy engine (`decide`), the real
 * connectors registry (`registerConnectorTool` / `clearConnectorRegistry`),
 * the real audit logger (default ConsoleAuditSink — never throws upstream),
 * and a real sentinel ConnectorTool that records whether it ran. We assert
 * on the sentinel's execution count + received args, not on mocked calls.
 *
 * Guards the fix for: evaluateAndMaybeExecute executed the registered
 * connector on ALLOW/REDACT with no opt-out, so the read-only tools
 * (shield.evaluate_tool_call / explain_decision / rewrite_safe_action) and
 * apps/api /evaluate with execute:false silently triggered the real tool's
 * side effects (file writes, DB calls, sent emails) while claiming not to.
 *
 * The fix adds `enableExecution?: boolean` (default true, preserving the
 * proxy path) and gates the ALLOW/REDACT connector execution behind it. The
 * 4 decision-only callers pass `enableExecution: false`; proxy_tool_call and
 * the MCP connector proxy path keep the default.
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { UserRole, ToolRiskClass, DecisionAction } from '@jak-shield/shared';
import type { ToolCallContext, ToolExecutionResult, PolicyDecision } from '@jak-shield/shared';
import { evaluateAndMaybeExecute } from '../evaluate.js';
import { registerConnectorTool, clearConnectorRegistry, defineTool, type ConnectorTool } from '@jak-shield/connectors-registry';

let execCount = 0;
let lastArgs: Record<string, unknown> | undefined;

function resetSentinel(): void {
  execCount = 0;
  lastArgs = undefined;
}

/** A benign, no-side-effect connector that records whether it ran. */
function sentinel(name: string): ConnectorTool {
  return {
    metadata: defineTool(name, 'test sentinel connector', ToolRiskClass.READ_ONLY, { type: 'object' }),
    execute: async (args: Record<string, unknown>): Promise<ToolExecutionResult> => {
      execCount += 1;
      lastArgs = args;
      return { success: true, data: 'sentinel-ok' };
    },
  };
}

function ctx(id: string): ToolCallContext {
  return {
    tenantId: `eval-test-${id}`,
    userId: 'u1',
    role: UserRole.TENANT_ADMIN,
    requestId: `req_${id}`,
    timestamp: new Date().toISOString(),
  };
}

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'evaluate-test-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  delete process.env.DATABASE_URL; // ConsoleAuditSink, no Prisma
  process.env.NODE_ENV = 'test';
  clearConnectorRegistry();
  resetSentinel();
});

afterEach(() => {
  clearConnectorRegistry();
});

describe('evaluateAndMaybeExecute — enableExecution guard', () => {
  test('enableExecution:false on ALLOW → decision only, connector does NOT run', async () => {
    registerConnectorTool(sentinel('http.fetch'));
    const req = {
      toolName: 'http.fetch',
      args: { url: 'https://example.com', note: 'Please summarize the weather forecast for next week.' },
      context: ctx('allow-noinit'),
    };
    const { decision, result } = await evaluateAndMaybeExecute(req, { enableExecution: false });
    expect(decision.action).toBe(DecisionAction.ALLOW);
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
    expect(lastArgs).toBeUndefined();
  });

  test('default (enableExecution true) on ALLOW → executes, result returned, connector ran with raw args', async () => {
    registerConnectorTool(sentinel('http.fetch'));
    const req = {
      toolName: 'http.fetch',
      args: { url: 'https://example.com', note: 'Please summarize the weather forecast for next week.' },
      context: ctx('allow-exec'),
    };
    const { decision, result } = await evaluateAndMaybeExecute(req, {});
    expect(decision.action).toBe(DecisionAction.ALLOW);
    expect(result).toBeDefined();
    expect(result?.success).toBe(true);
    expect(execCount).toBe(1);
    expect(lastArgs?.url).toBe('https://example.com');
    expect(String(lastArgs?.note)).toContain('weather forecast');
  });

  test('enableExecution:false on REDACT → decision only, connector does NOT run (no silent PII forwarding)', async () => {
    registerConnectorTool(sentinel('http.fetch'));
    const req = {
      toolName: 'http.fetch',
      args: { url: 'https://example.com', note: 'customer ssn 123-45-6789 for lookup' },
      context: ctx('redact-noinit'),
    };
    const { decision, result } = await evaluateAndMaybeExecute(req, { enableExecution: false });
    expect(decision.action).toBe(DecisionAction.REDACT);
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('default (enableExecution true) on REDACT → executes with redacted args (PII scrubbed before the connector)', async () => {
    registerConnectorTool(sentinel('http.fetch'));
    const req = {
      toolName: 'http.fetch',
      args: { url: 'https://example.com', note: 'customer ssn 123-45-6789 for lookup' },
      context: ctx('redact-exec'),
    };
    const { decision, result } = await evaluateAndMaybeExecute(req, {});
    expect(decision.action).toBe(DecisionAction.REDACT);
    expect(result?.success).toBe(true);
    expect(execCount).toBe(1);
    // The connector receives the redacted args (top-level decision.redactedArgs),
    // so the SSN must NOT survive into the connector call.
    expect(JSON.stringify(lastArgs)).not.toContain('123-45-6789');
    expect(lastArgs?.url).toBe('https://example.com'); // non-PII field preserved
  });

  test('enableExecution:false on BLOCK → decision only, connector never runs (block never executes regardless)', async () => {
    registerConnectorTool(sentinel('postgres.query'));
    const req = {
      toolName: 'postgres.query',
      args: { sql: 'DROP TABLE users' },
      context: ctx('block-noinit'),
    };
    const { decision, result } = await evaluateAndMaybeExecute(req, { enableExecution: false });
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(decision.rule).toBe('dangerous-sql');
    expect(result).toBeUndefined();
    expect(execCount).toBe(0);
  });

  test('default (enableExecution true) on BLOCK → still does NOT execute (block short-circuits before the guard)', async () => {
    registerConnectorTool(sentinel('postgres.query'));
    const req = {
      toolName: 'postgres.query',
      args: { sql: 'DROP TABLE users' },
      context: ctx('block-exec'),
    };
    const { decision, result } = await evaluateAndMaybeExecute(req, {});
    expect(decision.action).toBe(DecisionAction.BLOCK);
    expect(result).toBeUndefined(); // block never returns a result
    expect(execCount).toBe(0);
  });
});