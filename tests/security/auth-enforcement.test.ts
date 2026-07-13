/**
 * P0-1 / P0-2 / P0-3 HTTP enforcement-chain test.
 *
 * Real Fastify app (inject(), no port) with the REAL `evaluateRoutes` +
 * `approvalsRoutes` plugins (built dist), the REAL `resolveAuth` middleware,
 * the REAL `signSession`/`verifySession` (jsonwebtoken over
 * JAK_SHIELD_JWT_SECRET), the REAL approval queue (InMemoryApprovalQueue
 * injected via setApprovalQueue), and the REAL HMAC grant minter
 * (`createApprovalGrantFromHash` over JAK_SHIELD_DECISION_HMAC).
 *
 * Asserts the three P0 guarantees at the HTTP boundary:
 *  P0-1 — /api/evaluate is authenticated; identity (tenantId/role) comes from
 *         the session, NOT the body; unauthenticated → 401.
 *  P0-2 — /api/approvals create + decide are authenticated; decidedBy comes
 *         from the session; a caller cannot lodge/decide another tenant's
 *         approval (cross-tenant → 404); unauthenticated → 401.
 *  P0-3 — decide APPROVED mints a signed, single-use approval_grant bound to
 *         the server-derived argsHash; create requires `args` (the server
 *         computes the digest + redacted summary itself, never trusting the
 *         client — closes the manual-lodging review-deception P0).
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { UserRole } from '@jak-shield/shared';
import { evaluateRoutes } from '@jak-shield/api/dist/routes/evaluate.js';
import { approvalsRoutes } from '@jak-shield/api/dist/routes/approvals.js';
import { signSession } from '@jak-shield/auth';
import { setApprovalQueue, getApprovalQueue, InMemoryApprovalQueue } from '@jak-shield/approval-gateway';
import { hashArgs } from '@jak-shield/core';

const prevJwt = process.env.JAK_SHIELD_JWT_SECRET;
const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;
const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevDb = process.env.DATABASE_URL;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const a = Fastify();
  await a.register(evaluateRoutes, { prefix: '/api/evaluate' });
  await a.register(approvalsRoutes, { prefix: '/api/approvals' });
  await a.ready();
  return a;
}

function session(tenantId: string, role: UserRole = UserRole.TENANT_ADMIN): string {
  return signSession({ sub: `user-${tenantId}`, email: `${tenantId}@example.com`, tenantId, role });
}

beforeEach(async () => {
  process.env.JAK_SHIELD_JWT_SECRET = 'auth-test-jwt-secret';
  process.env.JAK_SHIELD_DECISION_HMAC = 'auth-test-hmac-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL; // auth is REQUIRED on these routes
  delete process.env.DATABASE_URL;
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

describe('P0-1 /api/evaluate authenticated execution', () => {
  test('unauthenticated → 401', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/evaluate',
      payload: { tool_name: 'github.create_issue', args: { repo: 'octocat/Hello-World', title: 'x', body: 'y' } },
    });
    expect(res.statusCode).toBe(401);
  });

  test('authenticated → 200 with a decision; identity from session, not body', async () => {
    // Body tries to assert a different tenantId + END_USER role; both must be ignored.
    const res = await app.inject({
      method: 'POST',
      url: '/api/evaluate',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: {
        tool_name: 'github.create_issue',
        args: { repo: 'octocat/Hello-World', title: 'ship v1', body: 'release notes' },
        context: { tenantId: 'tenant-evil', role: 'END_USER' },
        execute: false,
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.decision).toBeDefined();
    // The REQUIRES_APPROVAL decision proves the END_USER role from the body was
    // ignored (END_USER would have been BLOCKED by rbac-tool-execute).
    expect(body.decision.action).toBe('requires_approval');
  });
});

describe('P0-2 /api/approvals authenticated + tenant-scoped', () => {
  test('create unauthenticated → 401', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      payload: { toolName: 'github.create_issue', argsRedacted: {}, reason: 'need approval', risk: 'HIGH' },
    });
    expect(res.statusCode).toBe(401);
  });

  test('create ignores body tenantId — approval is lodged under the session tenant', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: {
        toolName: 'github.create_issue',
        args: { repo: 'octocat/Hello-World', title: 't', body: 'b' },
        reason: 'need approval',
        risk: 'HIGH',
        tenantId: 'tenant-evil', // must be ignored
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.tenantId).toBe('tenant-a');
    expect(body.tenantId).not.toBe('tenant-evil');
    expect(body.argsHash).toBeTruthy();
  });

  test('decide unauthenticated → 401', async () => {
    // Create as tenant-a first.
    const create = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { toolName: 'github.create_issue', args: { a: 1 }, reason: 'x', risk: 'HIGH' },
    });
    const id = create.json().id;
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(401);
  });

  test('cross-tenant decide → 404 (cannot decide another tenant’s approval)', async () => {
    const create = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { toolName: 'github.create_issue', args: { a: 1 }, reason: 'x', risk: 'HIGH' },
    });
    const id = create.json().id;
    // tenant-b tries to approve tenant-a's request.
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${session('tenant-b')}` },
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(404);
    // Approval is still PENDING — the cross-tenant call did NOT decide it.
    const rec = await getApprovalQueue().get(id);
    expect(rec!.status).toBe('PENDING');
    expect(rec!.decidedBy).toBeFalsy();
  });

  test('decide records decidedBy from the session, not the body', async () => {
    const create = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { toolName: 'github.create_issue', args: { a: 1 }, reason: 'x', risk: 'HIGH' },
    });
    const id = create.json().id;
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { status: 'REJECTED', decidedBy: 'body-attacker' }, // decidedBy in body must be ignored
    });
    expect(res.statusCode).toBe(200);
    const rec = await getApprovalQueue().get(id);
    expect(rec!.decidedBy).toBe('user-tenant-a');
    expect(rec!.decidedBy).not.toBe('body-attacker');
  });
});

describe('P0-3 decide APPROVED mints a signed approval_grant', () => {
  test('APPROVED with argsHash → response includes a valid approval_grant', async () => {
    const argsHash = hashArgs({ repo: 'octocat/Hello-World', title: 't', body: 'b' });
    const create = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { toolName: 'github.create_issue', args: { repo: 'octocat/Hello-World', title: 't', body: 'b' }, reason: 'x', risk: 'HIGH' },
    });
    const id = create.json().id;
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.status).toBe('APPROVED');
    expect(body.approval_grant).toBeDefined();
    const g = body.approval_grant;
    expect(g.approvalId).toBe(id);
    expect(g.toolName).toBe('github.create_issue');
    expect(g.argsHash).toBe(argsHash);
    expect(g.tenantId).toBe('tenant-a');
    expect(g.signature).toBeTruthy();
    expect(g.expiresAt).toBeTruthy();
    expect(g.nonce).toBeTruthy();
  });

  test('create with missing args → 400 (server cannot bind an approval to no action)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { toolName: 'github.create_issue', reason: 'x', risk: 'HIGH' },
    });
    expect(res.statusCode).toBe(400);
  });

  test('create with non-object args (array) → 400', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
      payload: { toolName: 'github.create_issue', args: ['not', 'an', 'object'], reason: 'x', risk: 'HIGH' },
    });
    expect(res.statusCode).toBe(400);
  });
});