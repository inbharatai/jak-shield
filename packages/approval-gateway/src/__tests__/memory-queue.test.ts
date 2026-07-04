/**
 * Real behavior tests for the in-memory approval queue.
 *
 * Proves the full human-in-the-loop lifecycle: create → PENDING with expiry;
 * get returns the record (and null for unknown ids); list filters by tenant +
 * status and is sorted newest-first with a limit; decide mutates status +
 * records who/when and throws on an unknown id; expireStale flips past-due
 * PENDING records to EXPIRED (and leaves non-pending / future ones alone).
 *
 * The Prisma-backed queue is the same interface against a real Postgres —
 * covered by integration, not mocked here.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { ApprovalStatus, RiskLevel } from '@jak-shield/shared';
import { InMemoryApprovalQueue } from '../memory-queue.js';

describe('InMemoryApprovalQueue', () => {
  let q: InMemoryApprovalQueue;

  beforeEach(() => {
    q = new InMemoryApprovalQueue();
  });

  it('create() returns a PENDING record with an id and a future expiry', async () => {
    const r = await q.create({
      tenantId: 'ten1',
      toolName: 'gmail.send_email',
      argsRedacted: { to: '[EMAIL]' },
      reason: 'external recipient',
      risk: RiskLevel.HIGH,
    });
    expect(r.id).toBeTruthy();
    expect(r.status).toBe(ApprovalStatus.PENDING);
    expect(r.tenantId).toBe('ten1');
    expect(r.toolName).toBe('gmail.send_email');
    expect(new Date(r.expiresAt!).getTime()).toBeGreaterThan(Date.now() - 1000);
  });

  it('get() returns the record and null for an unknown id', async () => {
    const r = await q.create({
      tenantId: 'ten1',
      toolName: 'shell.exec',
      argsRedacted: {},
      reason: 'x',
      risk: RiskLevel.MEDIUM,
    });
    expect((await q.get(r.id))?.id).toBe(r.id);
    expect(await q.get('does-not-exist')).toBeNull();
  });

  it('list() filters by tenant and status, sorted newest-first, with a limit', async () => {
    const a = await q.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    // Guarantee b has a strictly later `requestedAt` than a (same-ms ties make
    // the descending sort non-deterministic on insertion order).
    await new Promise((r) => setTimeout(r, 3));
    const b = await q.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    await q.create({ tenantId: 'ten2', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    await q.decide({ id: a.id, decidedBy: 'u1', status: ApprovalStatus.APPROVED });

    const allTen1 = await q.list('ten1');
    expect(allTen1.length).toBe(2);
    expect(allTen1[0]!.id).toBe(b.id); // newest first (b.requestedAt > a.requestedAt)

    const pendingOnly = await q.list('ten1', ApprovalStatus.PENDING);
    expect(pendingOnly.map((r) => r.id)).toEqual([b.id]);

    const limited = await q.list('ten1', undefined, 1);
    expect(limited.length).toBe(1);

    const ten2 = await q.list('ten2');
    expect(ten2.length).toBe(1);
  });

  it('decide() mutates status + records decidedBy/decidedAt', async () => {
    const r = await q.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.HIGH });
    const decided = await q.decide({ id: r.id, decidedBy: 'reviewer-1', status: ApprovalStatus.REJECTED });
    expect(decided.status).toBe(ApprovalStatus.REJECTED);
    expect(decided.decidedBy).toBe('reviewer-1');
    expect(decided.decidedAt).toBeTruthy();
    // Persisted in the store.
    expect((await q.get(r.id))?.status).toBe(ApprovalStatus.REJECTED);
  });

  it('decide() throws on an unknown approval id', async () => {
    await expect(q.decide({ id: 'nope', decidedBy: 'u', status: ApprovalStatus.APPROVED })).rejects.toThrow(
      /Approval not found/,
    );
  });

  it('expireStale() flips past-due PENDING records to EXPIRED and leaves others alone', async () => {
    // A record already past its expiry.
    const stale = await q.create({
      tenantId: 'ten1',
      toolName: 't',
      argsRedacted: {},
      reason: 'x',
      risk: RiskLevel.LOW,
      expiresInSeconds: -1,
    });
    // A fresh record still within its window.
    const fresh = await q.create({
      tenantId: 'ten1',
      toolName: 't',
      argsRedacted: {},
      reason: 'x',
      risk: RiskLevel.LOW,
      expiresInSeconds: 3600,
    });
    // A past-due record that was already decided (should NOT be re-expired).
    const decided = await q.create({
      tenantId: 'ten1',
      toolName: 't',
      argsRedacted: {},
      reason: 'x',
      risk: RiskLevel.LOW,
      expiresInSeconds: -1,
    });
    await q.decide({ id: decided.id, decidedBy: 'u', status: ApprovalStatus.APPROVED });

    const expiredCount = await q.expireStale();
    expect(expiredCount).toBe(1);
    expect((await q.get(stale.id))?.status).toBe(ApprovalStatus.EXPIRED);
    expect((await q.get(fresh.id))?.status).toBe(ApprovalStatus.PENDING);
    expect((await q.get(decided.id))?.status).toBe(ApprovalStatus.APPROVED);
  });
});