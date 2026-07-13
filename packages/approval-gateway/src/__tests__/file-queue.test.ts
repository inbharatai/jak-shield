/**
 * Real behavior tests for the JSON-file approval queue.
 *
 * The whole point of this implementation is durability across a process
 * restart, so the tests construct the queue against a real temp file, drive
 * the same lifecycle as the in-memory tests, then construct a FRESH instance
 * pointed at the same file and prove the records survived (no Postgres, no
 * external state — just the file on disk).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ApprovalStatus, RiskLevel } from '@jak-shield/shared';
import { JsonFileApprovalQueue } from '../file-queue.js';

describe('JsonFileApprovalQueue', () => {
  let dir: string;
  let file: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'jak-file-queue-'));
    file = join(dir, 'approvals.json');
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('persists a PENDING record to disk and survives a restart via a new instance', async () => {
    const q1 = new JsonFileApprovalQueue(file);
    const r = await q1.create({
      tenantId: 'ten1',
      toolName: 'gmail.send_email',
      argsRedacted: { to: '[EMAIL]' },
      reason: 'external recipient',
      risk: RiskLevel.HIGH,
    });
    expect(r.status).toBe(ApprovalStatus.PENDING);
    expect(existsSync(file)).toBe(true);

    // Simulate a restart: brand-new instance, same file, no in-memory state.
    const q2 = new JsonFileApprovalQueue(file);
    const got = await q2.get(r.id);
    expect(got?.id).toBe(r.id);
    expect(got?.status).toBe(ApprovalStatus.PENDING);
    expect(got?.toolName).toBe('gmail.send_email');
  });

  it('decide() on a restarted instance mutates the persisted record', async () => {
    const q1 = new JsonFileApprovalQueue(file);
    const r = await q1.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.MEDIUM });

    const q2 = new JsonFileApprovalQueue(file);
    const decided = await q2.decide({ id: r.id, decidedBy: 'reviewer-1', status: ApprovalStatus.REJECTED });
    expect(decided.status).toBe(ApprovalStatus.REJECTED);
    expect(decided.decidedBy).toBe('reviewer-1');

    // A third instance sees the decided state.
    const q3 = new JsonFileApprovalQueue(file);
    expect((await q3.get(r.id))?.status).toBe(ApprovalStatus.REJECTED);
  });

  it('list() filters by tenant + status, sorted newest-first, after restart', async () => {
    const q1 = new JsonFileApprovalQueue(file);
    const a = await q1.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    await new Promise((res) => setTimeout(res, 5));
    const b = await q1.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    await q1.create({ tenantId: 'ten2', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    await q1.decide({ id: a.id, decidedBy: 'u', status: ApprovalStatus.APPROVED });

    const q2 = new JsonFileApprovalQueue(file);
    const allTen1 = await q2.list('ten1');
    expect(allTen1.length).toBe(2);
    expect(allTen1[0]!.id).toBe(b.id); // newest first

    const pending = await q2.list('ten1', ApprovalStatus.PENDING);
    expect(pending.map((r) => r.id)).toEqual([b.id]);

    const ten2 = await q2.list('ten2');
    expect(ten2.length).toBe(1);
  });

  it('expireStale() flips past-due PENDING records to EXPIRED and persists it', async () => {
    const q1 = new JsonFileApprovalQueue(file);
    const stale = await q1.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW, expiresInSeconds: -1 });
    const fresh = await q1.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW, expiresInSeconds: 3600 });

    const q2 = new JsonFileApprovalQueue(file);
    const expired = await q2.expireStale('ten1');
    expect(expired).toBe(1);

    const q3 = new JsonFileApprovalQueue(file);
    expect((await q3.get(stale.id))?.status).toBe(ApprovalStatus.EXPIRED);
    expect((await q3.get(fresh.id))?.status).toBe(ApprovalStatus.PENDING);
  });

  it('expireStale(tenantId) is tenant-scoped — cannot expire another tenant’s stale pendings', async () => {
    const q1 = new JsonFileApprovalQueue(file);
    const staleA = await q1.create({ tenantId: 'tenA', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW, expiresInSeconds: -1 });
    const staleB = await q1.create({ tenantId: 'tenB', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW, expiresInSeconds: -1 });

    // A fresh instance (restart) sweeps tenant A only.
    const q2 = new JsonFileApprovalQueue(file);
    const expired = await q2.expireStale('tenA');
    expect(expired).toBe(1);

    const q3 = new JsonFileApprovalQueue(file);
    expect((await q3.get(staleA.id))?.status).toBe(ApprovalStatus.EXPIRED);
    // tenant B's stale record survives A's sweep — no cross-tenant write.
    expect((await q3.get(staleB.id))?.status).toBe(ApprovalStatus.PENDING);

    // B's own sweep then expires B's record, persisted across a restart.
    const q4 = new JsonFileApprovalQueue(file);
    await q4.expireStale('tenB');
    const q5 = new JsonFileApprovalQueue(file);
    expect((await q5.get(staleB.id))?.status).toBe(ApprovalStatus.EXPIRED);
  });

  it('decide() throws on an unknown approval id', async () => {
    const q = new JsonFileApprovalQueue(file);
    await expect(q.decide({ id: 'nope', decidedBy: 'u', status: ApprovalStatus.APPROVED })).rejects.toThrow(/Approval not found/);
  });

  it('boots cleanly on a missing file (fresh install) without throwing', async () => {
    const q = new JsonFileApprovalQueue(file);
    const list = await q.list('ten1');
    expect(list).toEqual([]);
    // Creating the first record writes the file.
    await q.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    expect(existsSync(file)).toBe(true);
  });

  it('boots cleanly on a corrupt file by resetting to empty', async () => {
    const { writeFileSync } = await import('node:fs');
    writeFileSync(file, '{ not valid json', 'utf8');
    const q = new JsonFileApprovalQueue(file);
    expect(await q.list('ten1')).toEqual([]);
    // A fresh write must still succeed (file gets rewritten atomically).
    await q.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    expect(JSON.parse(readFileSync(file, 'utf8')).records.length).toBe(1);
  });

  it('writes valid JSON the whole way through (human-inspectable)', async () => {
    const q = new JsonFileApprovalQueue(file);
    await q.create({ tenantId: 'ten1', toolName: 't', argsRedacted: {}, reason: 'x', risk: RiskLevel.LOW });
    const parsed = JSON.parse(readFileSync(file, 'utf8'));
    expect(Array.isArray(parsed.records)).toBe(true);
    expect(parsed.records[0].status).toBe('PENDING');
  });
});