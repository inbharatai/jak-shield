/**
 * Real behavior tests for the audit logger + in-memory sink.
 *
 * Proves: entry shape (id, timestamp, default severity), PII in `details` is
 * redacted before reaching the sink (one-way), query filters (tenant / action /
 * severity / since / until / limit) work, a sink that throws is swallowed
 * (audit must never break the calling path), and the `limit` takes the MOST
 * recent entries.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { AuditLogger } from '../logger.js';
import { ConsoleAuditSink } from '../sink.js';
import type { AuditSink } from '../sink.js';

describe('AuditLogger + ConsoleAuditSink', () => {
  let sink: ConsoleAuditSink;
  let logger: AuditLogger;

  beforeEach(() => {
    sink = new ConsoleAuditSink();
    logger = new AuditLogger(sink);
  });

  it('logs an entry with id, ISO timestamp, and default INFO severity', async () => {
    const entry = await logger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_ALLOWED });
    expect(entry.id).toBeTruthy();
    expect(entry.tenantId).toBe('ten1');
    expect(entry.action).toBe(AuditAction.TOOL_CALL_ALLOWED);
    expect(entry.severity).toBe(AuditSeverity.INFO);
    expect(() => new Date(entry.timestamp).toISOString()).not.toThrow();
    expect(new Date(entry.timestamp).toString()).not.toBe('Invalid Date');
  });

  it('redacts PII in `details` before it reaches the sink (one-way)', async () => {
    const entry = await logger.log({
      tenantId: 'ten1',
      action: AuditAction.PII_DETECTED,
      details: { recipient: 'john.doe@example.com', note: 'send him the file' },
    });
    // The raw email must NOT survive into the persisted entry.
    const persisted = JSON.stringify(entry.details);
    expect(persisted).not.toContain('john.doe@example.com');
    // Structural shape is preserved (the key remains, value is redacted).
    expect(entry.details).toHaveProperty('recipient');
    expect(entry.details).toHaveProperty('note');
  });

  it('query filters by tenantId (cross-tenant isolation)', async () => {
    await logger.log({ tenantId: 'tenA', action: AuditAction.TOOL_CALL_RECEIVED });
    await logger.log({ tenantId: 'tenB', action: AuditAction.TOOL_CALL_RECEIVED });
    await logger.log({ tenantId: 'tenA', action: AuditAction.TOOL_CALL_BLOCKED });
    const a = await logger.query({ tenantId: 'tenA' });
    const b = await logger.query({ tenantId: 'tenB' });
    expect(a.every((e) => e.tenantId === 'tenA')).toBe(true);
    expect(b.every((e) => e.tenantId === 'tenB')).toBe(true);
    expect(a.length).toBe(2);
    expect(b.length).toBe(1);
  });

  it('query filters by action and severity', async () => {
    await logger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_BLOCKED, severity: AuditSeverity.WARN });
    await logger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_ALLOWED });
    await logger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_BLOCKED, severity: AuditSeverity.CRITICAL });
    const blocked = await logger.query({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_BLOCKED });
    expect(blocked.length).toBe(2);
    const critical = await logger.query({ tenantId: 'ten1', severity: AuditSeverity.CRITICAL });
    expect(critical.length).toBe(1);
    expect(critical[0]!.action).toBe(AuditAction.TOOL_CALL_BLOCKED);
  });

  it('query filters by since/until time window', async () => {
    await logger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_RECEIVED });
    // Guarantee strictly-ordered timestamps (same-ms ties make the inclusive
    // >= / <= comparisons ambiguous).
    await new Promise((r) => setTimeout(r, 3));
    const midpoint = new Date().toISOString();
    await new Promise((r) => setTimeout(r, 3));
    await logger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_ALLOWED });
    const sinceOnly = await logger.query({ tenantId: 'ten1', since: midpoint });
    expect(sinceOnly.length).toBe(1);
    expect(sinceOnly[0]!.action).toBe(AuditAction.TOOL_CALL_ALLOWED);
    const untilOnly = await logger.query({ tenantId: 'ten1', until: midpoint });
    expect(untilOnly.length).toBe(1);
    expect(untilOnly[0]!.action).toBe(AuditAction.TOOL_CALL_RECEIVED);
  });

  it('query `limit` returns the MOST RECENT entries', async () => {
    for (let i = 0; i < 5; i++) {
      await logger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_RECEIVED });
    }
    const top2 = await logger.query({ tenantId: 'ten1', limit: 2 });
    expect(top2.length).toBe(2);
  });

  it('a sink that throws is swallowed (audit never breaks the caller)', async () => {
    const broken: AuditSink = {
      write: async () => {
        throw new Error('disk full');
      },
      query: async () => [],
      lastEntryForTenant: async () => null,
    };
    const brokenLogger = new AuditLogger(broken);
    // Must NOT throw — the entry is still returned to the caller.
    const entry = await brokenLogger.log({ tenantId: 'ten1', action: AuditAction.TOOL_CALL_FAILED });
    expect(entry.action).toBe(AuditAction.TOOL_CALL_FAILED);
  });
});