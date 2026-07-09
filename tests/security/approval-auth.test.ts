/**
 * Review item 5 — approval read + maintenance routes are authenticated +
 * scope/role-gated + tenant-scoped.
 *
 * Real Fastify app (inject(), no port) with the REAL `approvalsRoutes` plugin
 * (built dist), the REAL `resolveAuth` + `requireScope` + `requireRoleAtLeast`
 * middleware, the REAL session signer/verifier, and the REAL approval queue
 * (InMemoryApprovalQueue injected via setApprovalQueue).
 *
 * Guarantees:
 *  1. Unauthenticated GET / (list) → 401.
 *  2. Unauthenticated GET /:id → 401.
 *  3. Authenticated cross-tenant GET /:id → 404 (never leak another tenant's
 *     approval; no unauthenticated query/env/default-tenant fallback).
 *  4. Unauthenticated POST /expire-stale → 401.
 *  5. Authenticated non-admin (REVIEWER) POST /expire-stale → 403 (TENANT_ADMIN only).
 *  6. Authenticated list is scoped to the caller's own tenant only.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { UserRole } from '@jak-shield/shared';
import { approvalsRoutes } from '@jak-shield/api/dist/routes/approvals.js';
import { signSession } from '@jak-shield/auth';
import { setApprovalQueue, InMemoryApprovalQueue } from '@jak-shield/approval-gateway';
import { hashArgs } from '@jak-shield/core';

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

function session(tenantId: string, userId = `user-${tenantId}`, role: UserRole = UserRole.TENANT_ADMIN): string {
  return signSession({ sub: userId, email: `${userId}@example.com`, tenantId, role });
}

async function create(tenantId: string, userId = `user-${tenantId}`): Promise<string> {
  const res = await app.inject({
    method: 'POST',
    url: '/api/approvals',
    headers: { authorization: `Bearer ${session(tenantId, userId)}` },
    payload: { toolName: 'github.create_issue', argsRedacted: { repo: 'octocat/Hello-World' }, reason: 'need approval', argsHash: hashArgs({ a: 1 }) },
  });
  expect(res.statusCode).toBe(200);
  return res.json().id as string;
}

beforeEach(async () => {
  process.env.JAK_SHIELD_JWT_SECRET = 'approval-auth-jwt-secret';
  process.env.JAK_SHIELD_DECISION_HMAC = 'approval-auth-hmac-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL; // auth REQUIRED on these routes
  delete process.env.DATABASE_URL; // local mode → SoD exempt (not under test here)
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

describe('review item 5 — approval reads are authenticated + scope-gated', () => {
  test('unauthenticated GET / (list) → 401', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/approvals' });
    expect(res.statusCode).toBe(401);
  });

  test('unauthenticated GET /:id → 401', async () => {
    const id = await create('tenant-a');
    const res = await app.inject({ method: 'GET', url: `/api/approvals/${id}` });
    expect(res.statusCode).toBe(401);
  });

  test('cross-tenant GET /:id → 404 (no query/env/default-tenant fallback)', async () => {
    const id = await create('tenant-a', 'user-a');
    // tenant-b is authenticated but must not see tenant-a's approval.
    const res = await app.inject({
      method: 'GET',
      url: `/api/approvals/${id}`,
      headers: { authorization: `Bearer ${session('tenant-b', 'user-b')}` },
    });
    expect(res.statusCode).toBe(404);
  });

  test('authenticated list is scoped to the caller’s own tenant only', async () => {
    await create('tenant-a', 'user-a');
    await create('tenant-a', 'user-a');
    await create('tenant-b', 'user-b');
    const res = await app.inject({
      method: 'GET',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a', 'user-a')}` },
    });
    expect(res.statusCode).toBe(200);
    const rows = res.json() as { tenantId: string }[];
    expect(rows.length).toBe(2);
    expect(rows.every((r) => r.tenantId === 'tenant-a')).toBe(true);
  });
});

describe('review item 5 — expire-stale is authenticated + TENANT_ADMIN-only', () => {
  test('unauthenticated POST /expire-stale → 401', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/approvals/expire-stale' });
    expect(res.statusCode).toBe(401);
  });

  test('authenticated REVIEWER POST /expire-stale → 403 (TENANT_ADMIN only)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals/expire-stale',
      headers: { authorization: `Bearer ${session('tenant-a', 'user-a', UserRole.REVIEWER)}` },
    });
    expect(res.statusCode).toBe(403);
  });

  test('authenticated TENANT_ADMIN POST /expire-stale → 200', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals/expire-stale',
      headers: { authorization: `Bearer ${session('tenant-a', 'user-a', UserRole.TENANT_ADMIN)}` },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().expired).toBe(0);
  });
});