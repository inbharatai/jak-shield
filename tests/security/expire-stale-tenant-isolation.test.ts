/**
 * Regression coverage for tenant-scoped `expireStale()`.
 *
 * The `/api/approvals/expire-stale` route is authenticated + TENANT_ADMIN-gated
 * (review item 5), but `expireStale()` historically took no tenant parameter —
 * so a TENANT_ADMIN of tenant A expired EVERY tenant's stale pending approvals
 * (a cross-tenant write). `expireStale(tenantId)` now scopes the sweep to the
 * caller's own tenant, so an admin can only expire their own tenant's stale
 * pendings.
 *
 * Guarantees:
 *  1. A TENANT_ADMIN of tenant A sweeping expires ONLY tenant A's stale
 *     PENDING records — tenant B's stale PENDING record is untouched.
 *  2. The route returns the count of records it actually expired (1, not 2).
 *  3. tenant B's own subsequent sweep expires its own record.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { ApprovalStatus, RiskLevel, UserRole } from '@jak-shield/shared';
import { signSession } from '@jak-shield/auth';
import { approvalsRoutes } from '@jak-shield/api/dist/routes/approvals.js';
import {
  setApprovalQueue,
  getApprovalQueue,
  InMemoryApprovalQueue,
} from '@jak-shield/approval-gateway';

const prevJwt = process.env.JAK_SHIELD_JWT_SECRET;
const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;
const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevDb = process.env.DATABASE_URL;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const a = Fastify();
  await a.register(approvalsRoutes, { prefix: '/api/approvals' });
  await a.ready();
  return a;
}

function session(tenantId: string): string {
  return signSession({
    sub: `admin-${tenantId}`,
    email: `${tenantId}@example.com`,
    tenantId,
    role: UserRole.TENANT_ADMIN,
  });
}

beforeEach(async () => {
  process.env.JAK_SHIELD_JWT_SECRET = 'expire-stale-tenant-isolation-test-secret';
  process.env.JAK_SHIELD_DECISION_HMAC = 'expire-stale-tenant-isolation-hmac';
  delete process.env.SHIELD_AUTH_OPTIONAL; // hosted: auth REQUIRED
  delete process.env.DATABASE_URL; // local mode → InMemoryApprovalQueue
  delete process.env.JAK_SHIELD_DATA_DIR;
  setApprovalQueue(new InMemoryApprovalQueue());
  app = await buildApp();
});

afterEach(async () => {
  await app.close();
  setApprovalQueue(new InMemoryApprovalQueue());
});

afterAll(() => {
  if (prevJwt === undefined) delete process.env.JAK_SHIELD_JWT_SECRET;
  else process.env.JAK_SHIELD_JWT_SECRET = prevJwt;
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
  if (prevAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = prevAuthOptional;
  if (prevDb === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = prevDb;
});

describe('expire-stale is tenant-scoped (no cross-tenant write)', () => {
  test('tenant A admin sweep expires only tenant A — tenant B untouched', async () => {
    const queue = getApprovalQueue();
    // Two past-due PENDING records, one per tenant.
    const staleA = await queue.create({
      tenantId: 'tenant-a',
      toolName: 't',
      argsRedacted: {},
      reason: 'x',
      risk: RiskLevel.LOW,
      expiresInSeconds: -1,
    });
    const staleB = await queue.create({
      tenantId: 'tenant-b',
      toolName: 't',
      argsRedacted: {},
      reason: 'x',
      risk: RiskLevel.LOW,
      expiresInSeconds: -1,
    });

    // tenant A's admin sweeps.
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals/expire-stale',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ expired: 1 });

    // Only tenant A's stale record was expired.
    expect((await queue.get(staleA.id))?.status).toBe(ApprovalStatus.EXPIRED);
    // tenant B's stale PENDING record is untouched — no cross-tenant write.
    expect((await queue.get(staleB.id))?.status).toBe(ApprovalStatus.PENDING);
  });

  test('tenant B’s own subsequent sweep expires its own record', async () => {
    const queue = getApprovalQueue();
    const staleB = await queue.create({
      tenantId: 'tenant-b',
      toolName: 't',
      argsRedacted: {},
      reason: 'x',
      risk: RiskLevel.LOW,
      expiresInSeconds: -1,
    });

    // A tenant-a sweep must NOT have expired tenant-b's record.
    await app.inject({
      method: 'POST',
      url: '/api/approvals/expire-stale',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
    });
    expect((await queue.get(staleB.id))?.status).toBe(ApprovalStatus.PENDING);

    // tenant-b's own sweep does.
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals/expire-stale',
      headers: { authorization: `Bearer ${session('tenant-b')}` },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ expired: 1 });
    expect((await queue.get(staleB.id))?.status).toBe(ApprovalStatus.EXPIRED);
  });
});