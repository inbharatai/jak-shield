/**
 * Review item 7 — approval consume is atomic + single-use + tenant-scoped.
 *
 * The TOCTOU gap was: evaluate.ts pre-checks `approval.consumedAt` (read), then
 * calls `consume()` (write). Two concurrent requests that both observed an
 * unconsumed APPROVED grant could both consume it → a single-use approval grant
 * honored twice (double-execute a destructive / external-side-effect tool).
 *
 * Fix: `consume(id, tenantId)` is now a single atomic conditional update. This
 * test fires 100 concurrent consume() calls on one APPROVED grant and asserts
 * EXACTLY ONE wins (no throw) and 99 fail closed with ApprovalAlreadyConsumedError.
 *
 * Variants:
 *  - InMemoryApprovalQueue: real 100-way concurrency (single-process JS; the
 *    no-await-between-check-and-set makes it atomic within the event loop).
 *  - JsonFileApprovalQueue: real 100-way concurrency exercising the in-process
 *    RMW mutex (promise-chain serialization).
 *  - PrismaApprovalQueue: `getPrisma()` has no injection setter, so a real DB
 *    race is not unit-testable here. Instead the instance's `prisma` field is
 *    replaced with a fake whose `updateMany` is itself atomic (synchronous
 *    check-and-set), verifying the queue issues the correct conditional WHERE
 *    ({ id, tenantId, status: APPROVED, consumedAt: null }), honors count===1,
 *    and maps count===0 to the right ApprovalAlreadyConsumedError variant +
 *    tenant-scope rejection. The real cross-process atomicity is provided by
 *    the database's row-level updateMany; this test covers the queue logic that
 *    drives it.
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { rm, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ApprovalStatus, type ApprovalRecord } from '@jak-shield/shared';
import {
  InMemoryApprovalQueue,
  JsonFileApprovalQueue,
  PrismaApprovalQueue,
  ApprovalAlreadyConsumedError,
  type ApprovalQueue,
} from '@jak-shield/approval-gateway';

const N = 100;

async function approve(queue: ApprovalQueue, tenantId: string): Promise<string> {
  const rec = await queue.create({
    tenantId,
    toolName: 'github.create_issue',
    argsRedacted: { repo: 'octocat/Hello-World' },
    reason: 'race test',
    risk: 'HIGH',
    argsHash: 'deadbeef',
  });
  await queue.decide({ id: rec.id, decidedBy: 'reviewer-1', status: ApprovalStatus.APPROVED });
  return rec.id;
}

/**
 * Fire N concurrent consume() calls on the same APPROVED grant. Exactly one
 * must resolve (the winner); the rest must reject with ApprovalAlreadyConsumedError.
 * No caller may receive a non-error record alongside another winner.
 */
async function raceConsume(queue: ApprovalQueue, id: string, tenantId: string): Promise<void> {
  const results = await Promise.allSettled(
    Array.from({ length: N }, () => queue.consume(id, tenantId)),
  );
  const winners = results.filter((r) => r.status === 'fulfilled');
  const losers = results.filter((r) => r.status === 'rejected');
  expect(winners.length).toBe(1);
  expect(losers.length).toBe(N - 1);
  for (const r of losers) {
    expect((r as PromiseRejectedResult).reason).toBeInstanceOf(ApprovalAlreadyConsumedError);
  }
  // The winner's record carries consumedAt; a follow-up consume fails closed.
  const winner = (winners[0] as PromiseFulfilledResult<ApprovalRecord>).value;
  expect(winner.consumedAt).toBeDefined();
  await expect(queue.consume(id, tenantId)).rejects.toBeInstanceOf(ApprovalAlreadyConsumedError);
}

describe('review item 7 — atomic single-use consume (InMemory)', () => {
  let queue: InMemoryApprovalQueue;
  beforeEach(() => {
    queue = new InMemoryApprovalQueue();
  });
  test(`${N} concurrent consume → exactly one wins, ${N - 1} fail closed`, async () => {
    const id = await approve(queue, 'tenant-a');
    await raceConsume(queue, id, 'tenant-a');
  });
  test('consume for tenant B on tenant A’s grant → fail closed (no cross-tenant consume)', async () => {
    const id = await approve(queue, 'tenant-a');
    await expect(queue.consume(id, 'tenant-b')).rejects.toBeInstanceOf(ApprovalAlreadyConsumedError);
    // tenant-a's grant is still unconsumed — tenant B did not steal it.
    const rec = await queue.get(id);
    expect(rec?.consumedAt).toBeUndefined();
  });
});

describe('review item 7 — atomic single-use consume (JsonFile)', () => {
  let queue: JsonFileApprovalQueue;
  let dir: string;
  beforeEach(async () => {
    dir = join(tmpdir(), `jak-shield-consume-${Math.random().toString(36).slice(2)}`);
    await mkdir(dir, { recursive: true });
    queue = new JsonFileApprovalQueue(join(dir, 'approvals.json'));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });
  test(`${N} concurrent consume → exactly one wins (in-process mutex)`, async () => {
    const id = await approve(queue, 'tenant-a');
    await raceConsume(queue, id, 'tenant-a');
  });
  test('consume for tenant B on tenant A’s grant → fail closed', async () => {
    const id = await approve(queue, 'tenant-a');
    await expect(queue.consume(id, 'tenant-b')).rejects.toBeInstanceOf(ApprovalAlreadyConsumedError);
    const rec = await queue.get(id);
    expect(rec?.consumedAt).toBeUndefined();
  });
});

/**
 * Fake prisma client backing a single approvalRequest row. Its `updateMany`
 * is atomic within the JS event loop (synchronous check-and-set, no await
 * between the guard and the mutation), so it models the DB's row-level
 * atomicity closely enough to test the queue's conditional-WHERE + count
 * handling without a real Postgres.
 */
type Row = {
  id: string;
  tenantId: string;
  status: string;
  consumedAt: Date | null;
  risk: string;
  toolName: string;
  argsRedacted: unknown;
  reason: string;
  requestedAt: Date;
  decidedAt: Date | null;
  decidedBy: string | null;
  expiresAt: Date | null;
  argsHash: string | null;
  requestedByApiKeyId: string | null;
  userId: string | null;
};

function fakePrisma(row: Row | null) {
  let table: Map<string, Row> = new Map(row ? [[row.id, { ...row }]] : []);
  const approvalRequest = {
    updateMany: async (args: { where: Record<string, unknown>; data: Record<string, unknown> }) => {
      // Atomic conditional update: match all WHERE fields, then set.
      const id = args.where.id as string;
      const tenantId = args.where.tenantId as string;
      const status = args.where.status as string;
      const consumedAtNull = args.where.consumedAt === null;
      const r = table.get(id);
      const matches =
        !!r &&
        r.tenantId === tenantId &&
        r.status === status &&
        (consumedAtNull ? r.consumedAt === null : true);
      if (matches) {
        Object.assign(r!, args.data);
        return { count: 1 };
      }
      return { count: 0 };
    },
    findUnique: async (args: { where: { id: string } }) => table.get(args.where.id) ?? null,
  };
  return { approvalRequest };
}

describe('review item 7 — PrismaApprovalQueue consume logic (fake prisma)', () => {
  test('consume issues the atomic conditional update and honors the winner', async () => {
    const queue = new PrismaApprovalQueue();
    const base: Row = {
      id: 'appr-1',
      tenantId: 'tenant-a',
      status: ApprovalStatus.APPROVED,
      consumedAt: null,
      risk: 'HIGH',
      toolName: 'github.create_issue',
      argsRedacted: { repo: 'octocat/Hello-World' },
      reason: 'race test',
      requestedAt: new Date(),
      decidedAt: new Date(),
      decidedBy: 'reviewer-1',
      expiresAt: null,
      argsHash: 'deadbeef',
      requestedByApiKeyId: null,
      userId: null,
    };
    const prisma = fakePrisma(base);
    (queue as unknown as { prisma: unknown }).prisma = prisma;
    const rec = await queue.consume('appr-1', 'tenant-a');
    expect(rec.consumedAt).toBeDefined();
  });

  test('count===0 (already consumed / wrong tenant / wrong status) → ApprovalAlreadyConsumedError', async () => {
    const queue = new PrismaApprovalQueue();
    const base: Row = {
      id: 'appr-2', tenantId: 'tenant-a', status: ApprovalStatus.APPROVED, consumedAt: new Date(),
      risk: 'HIGH', toolName: 'github.create_issue', argsRedacted: {}, reason: 'x', requestedAt: new Date(),
      decidedAt: new Date(), decidedBy: 'r', expiresAt: null, argsHash: null, requestedByApiKeyId: null, userId: null,
    };
    (queue as unknown as { prisma: unknown }).prisma = fakePrisma(base);
    // already consumed → count 0 → re-read shows consumedAt → already-consumed error
    await expect(queue.consume('appr-2', 'tenant-a')).rejects.toBeInstanceOf(ApprovalAlreadyConsumedError);
  });

  test('wrong-tenant consume → count 0 → ApprovalAlreadyConsumedError (not found for tenant)', async () => {
    const queue = new PrismaApprovalQueue();
    const base: Row = {
      id: 'appr-3', tenantId: 'tenant-a', status: ApprovalStatus.APPROVED, consumedAt: null,
      risk: 'HIGH', toolName: 'github.create_issue', argsRedacted: {}, reason: 'x', requestedAt: new Date(),
      decidedAt: new Date(), decidedBy: 'r', expiresAt: null, argsHash: null, requestedByApiKeyId: null, userId: null,
    };
    (queue as unknown as { prisma: unknown }).prisma = fakePrisma(base);
    await expect(queue.consume('appr-3', 'tenant-b')).rejects.toBeInstanceOf(ApprovalAlreadyConsumedError);
  });
});