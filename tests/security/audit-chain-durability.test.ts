/**
 * Review item 12 — per-tenant, durable, fail-closed audit hash chain.
 *
 * The OLD AuditLogger kept a SINGLE `lastHash` shared across all tenants, so
 * tenant A's entry hash became tenant B's entry prevHash: the chains were
 * entangled (a tenant could only verify its chain by holding ANOTHER tenant's
 * entries, and deleting a tenant-A entry broke tenant-B's chain). The chain
 * also reset to genesis on every restart (the module comment self-disclosed
 * "a durable cross-restart chain would require hydrating prevHash from the
 * last persisted entry on boot, which is left as a follow-up" — this IS that
 * follow-up). And the hosted Prisma sink DROPPED `prevHash`/`hash` on write
 * (the logger computed them but the sink never persisted them), so the hosted
 * chain could never have survived a restart even if the logger had hydrated.
 *
 * The fix:
 *  (a) per-tenant `lastHashByTenant` map → independent chains per tenant.
 *  (b) `lastEntryForTenant(tenantId)` on the sink + lazy boot-hydration on the
 *      first log for a tenant → the chain CONTINUES across a restart.
 *  (c) the Prisma sink now persists + returns `prevHash`/`hash`.
 *  (d) a per-call `failClosed` option, used by `executeConnector` to require a
 *      durable audit ack BEFORE executing a high-risk (DESTRUCTIVE /
 *      EXTERNAL_SIDE_EFFECT) connector — no durable ack → no execution.
 *
 * No DB is available in the unit environment, so the durable sink is the real
 * `JsonFileAuditSink` (NDJSON) for the restart case, and the in-memory
 * `ConsoleAuditSink` for the isolation case. The execute-level fail-closed
 * gate is driven through the real `evaluateAndMaybeExecute → executeConnector`
 * path with a stub DESTRUCTIVE connector (same harness as
 * phase7-cap-token-enforcement.test.ts).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuditAction, DecisionAction, ToolRiskClass } from '@jak-shield/shared';
import {
  AuditLogger,
  ConsoleAuditSink,
  JsonFileAuditSink,
  getAuditLogger,
  setAuditLogger,
  type AuditSink,
} from '@jak-shield/audit-log';
import { AUDIT_CHAIN_GENESIS } from '@jak-shield/core';
import { evaluateAndMaybeExecute } from '@jak-shield/mcp-server';
import { registerConnectorTool, defineTool, clearConnectorRegistry } from '@jak-shield/connectors-registry';
import { req } from './helpers.js';

const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;

beforeEach(() => {
  // Deterministic audit HMAC so chain hashes are reproducible across the
  // restart-simulation (logger1 and logger2 share the secret).
  process.env.JAK_SHIELD_DECISION_HMAC = 'item12-audit-chain-test-secret';
});

afterEach(() => {
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
});

describe('review item 12(a) — per-tenant chain isolation (cross-tenant entries do not link)', () => {
  it('each tenant has its own chain head; tenant B does not link to tenant A', async () => {
    const logger = new AuditLogger(new ConsoleAuditSink());

    const eA1 = await logger.log({ tenantId: 'tenantA', action: AuditAction.POLICY_DECISION });
    const eB1 = await logger.log({ tenantId: 'tenantB', action: AuditAction.POLICY_DECISION });
    const eA2 = await logger.log({ tenantId: 'tenantA', action: AuditAction.POLICY_DECISION });

    // Both first entries start at genesis (independent chains).
    expect(eA1.prevHash).toBe(AUDIT_CHAIN_GENESIS);
    expect(eB1.prevHash).toBe(AUDIT_CHAIN_GENESIS);
    // tenantA's 2nd entry links to tenantA's 1st — NOT tenantB's.
    expect(eA2.prevHash).toBe(eA1.hash);
    expect(eA2.prevHash).not.toBe(eB1.hash);

    // Each tenant's chain verifies independently.
    expect(AuditLogger.verifyChain([eA1, eA2]).valid).toBe(true);
    expect(AuditLogger.verifyChain([eB1]).valid).toBe(true);
    // A cross-tenant sequence does NOT verify — tenant B's prevHash (genesis)
    // does not equal tenant A's hash. This is the isolation guarantee.
    const cross = AuditLogger.verifyChain([eA1, eB1]);
    expect(cross.valid).toBe(false);
    expect(cross.brokenAtIndex).toBe(1);
  });
});

describe('review item 12(b) — the chain continues across a restart (durable hydration)', () => {
  it('a new logger over the SAME durable sink continues the chain from the last entry, not genesis', async () => {
    const path = join(tmpdir(), `jak-audit-${Date.now()}-${Math.floor(Math.random() * 1e9)}.ndjson`);
    const logger1 = new AuditLogger(new JsonFileAuditSink(path));
    const e1 = await logger1.log({ tenantId: 'tenantA', action: AuditAction.POLICY_DECISION });
    expect(e1.prevHash).toBe(AUDIT_CHAIN_GENESIS);

    // Simulate a restart: a brand-new AuditLogger over the SAME durable file.
    // Without hydration, e2.prevHash would reset to genesis → the chain would
    // be broken across the restart (the bug this item closes).
    const logger2 = new AuditLogger(new JsonFileAuditSink(path));
    const e2 = await logger2.log({ tenantId: 'tenantA', action: AuditAction.POLICY_DECISION });

    expect(e2.prevHash).toBe(e1.hash); // chain continues across restart
    expect(e2.prevHash).not.toBe(AUDIT_CHAIN_GENESIS);
    // The full tenantA chain verifies across the restart boundary.
    expect(AuditLogger.verifyChain([e1, e2]).valid).toBe(true);

    await fs.unlink(path).catch(() => undefined);
  });

  it('lastEntryForTenant on the file sink returns the newest entry for the tenant (null if none)', async () => {
    const path = join(tmpdir(), `jak-audit-le-${Date.now()}.ndjson`);
    const sink = new JsonFileAuditSink(path);
    const logger = new AuditLogger(sink);
    await logger.log({ tenantId: 'tenantA', action: AuditAction.POLICY_DECISION });
    await logger.log({ tenantId: 'tenantB', action: AuditAction.POLICY_DECISION });
    await logger.log({ tenantId: 'tenantA', action: AuditAction.TOOL_CALL_BLOCKED });

    const lastA = await sink.lastEntryForTenant('tenantA');
    expect(lastA).not.toBeNull();
    expect(lastA!.action).toBe(AuditAction.TOOL_CALL_BLOCKED);
    expect(lastA!.hash).toBeTruthy();
    const lastB = await sink.lastEntryForTenant('tenantB');
    expect(lastB).not.toBeNull();
    expect(lastB!.action).toBe(AuditAction.POLICY_DECISION);
    // A tenant with no entries returns null (hydrates from genesis).
    expect(await sink.lastEntryForTenant('tenantC')).toBeNull();

    await fs.unlink(path).catch(() => undefined);
  });
});

describe('review item 12(d) — per-call fail-closed + execute-level abort', () => {
  it('logger.log fail-open by default; fail-closed when opts.failClosed=true', async () => {
    const throwingSink: AuditSink = {
      async write() { throw new Error('sink down'); },
      async query() { return []; },
      async lastEntryForTenant() { return null; },
    };
    const logger = new AuditLogger(throwingSink); // default fail-open
    // Fail-open: the entry is returned, no throw (audit must not break the caller).
    const spy = consoleErrorSpy();
    await expect(logger.log({ tenantId: 't', action: AuditAction.POLICY_DECISION })).resolves.toBeDefined();
    expect(spy.touched()).toBe(true);
    spy.restore();

    // Per-call failClosed: the sink error is REJECTED so a caller cannot
    // proceed unaudited.
    await expect(
      logger.log({ tenantId: 't', action: AuditAction.POLICY_DECISION }, { failClosed: true }),
    ).rejects.toThrow('sink down');
  });

  it('a high-risk connector is NOT executed when the durable audit ack fails (no ack = no execution)', async () => {
    // A DESTRUCTIVE stub that records whether it actually ran. decide() ALLOWs
    // this unknown tool (the policy engine permits it), so the call reaches
    // executeConnector — where the review-item-12 fail-closed pre-execute audit
    // gate fires. With a failing audit sink, the gate aborts BEFORE execution.
    let executed = false;
    clearConnectorRegistry();
    registerConnectorTool({
      metadata: defineTool('item12.bang', 'destructive test stub', ToolRiskClass.DESTRUCTIVE, {
        type: 'object',
        properties: { x: { type: 'number' } },
      }),
      async execute() { executed = true; return { success: true, data: 'bang' }; },
    });

    // Swap the global audit logger for one whose sink throws on write.
    const orig = getAuditLogger();
    setAuditLogger(
      new AuditLogger({
        async write() { throw new Error('audit store unavailable'); },
        async query() { return []; },
        async lastEntryForTenant() { return null; },
      }),
    );
    try {
      const r = await evaluateAndMaybeExecute(req('item12.bang', { x: 1 }), { enableExecution: true });
      expect(r.decision.action).toBe(DecisionAction.BLOCK);
      expect(r.decision.rule).toBe('audit-fail-closed');
      expect(r.decision.reason).toMatch(/audit chain unavailable/);
      expect(r.result).toBeUndefined(); // connector never ran
      expect(executed).toBe(false);
    } finally {
      setAuditLogger(orig);
      clearConnectorRegistry();
    }
  });

  it('a high-risk connector DOES execute when the audit ack succeeds (default console sink)', async () => {
    // Positive control: with the default (non-throwing) audit sink, the
    // fail-closed ack lands and the connector runs. Guards against the gate
    // accidentally firing unconditionally.
    let executed = false;
    clearConnectorRegistry();
    registerConnectorTool({
      metadata: defineTool('item12.bang-ok', 'destructive test stub', ToolRiskClass.DESTRUCTIVE, {
        type: 'object',
        properties: { x: { type: 'number' } },
      }),
      async execute() { executed = true; return { success: true, data: 'bang' }; },
    });
    const orig = getAuditLogger();
    setAuditLogger(new AuditLogger(new ConsoleAuditSink()));
    try {
      const r = await evaluateAndMaybeExecute(req('item12.bang-ok', { x: 1 }), { enableExecution: true });
      expect(r.decision.action).toBe(DecisionAction.ALLOW);
      expect(r.result?.success).toBe(true);
      expect(executed).toBe(true);
    } finally {
      setAuditLogger(orig);
      clearConnectorRegistry();
    }
  });
});

/** Minimal console.error spy that doesn't disturb vitest's own output machinery. */
function consoleErrorSpy() {
  const original = console.error;
  let touched = false;
  console.error = (...args: unknown[]) => { touched = true; void args; };
  return {
    touched: () => touched,
    restore: () => { console.error = original; },
  };
}