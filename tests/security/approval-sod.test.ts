/**
 * Review item 4 — separation of duties on approval decide.
 *
 * Real Fastify app (inject(), no port) with the REAL `approvalsRoutes` plugin
 * (built dist), the REAL `resolveAuth` + `requireScope` + `requireRoleAtLeast`
 * middleware, the REAL session signer/verifier (jsonwebtoken over
 * JAK_SHIELD_JWT_SECRET), and the REAL approval queue (InMemoryApprovalQueue
 * injected via setApprovalQueue — so no database is needed; `DATABASE_URL` is
 * only the hosted-mode signal the SoD gate reads).
 *
 * Guarantees:
 *  1. Hosted mode (DATABASE_URL set): a principal cannot APPROVE its OWN
 *     request → 403 self_approval_forbidden; the approval stays PENDING.
 *  2. Hosted mode: a DIFFERENT principal (same tenant, REVIEWER) CAN approve
 *     another user's request → 200.
 *  3. Local single-operator mode (no DATABASE_URL): self-approval is permitted
 *     (the one human both requests and approves) → 200.
 *
 * The API-key SoD axis (`requestedByApiKeyId` vs `req.auth.apiKeyId`) is
 * implemented symmetrically in the route but is not exercised here — modelling
 * an API-key principal needs a DB-backed `validateApiKey` (getPrisma), which
 * these no-DB inject tests avoid. The userId axis (sessions) is the proxy.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { UserRole } from '@jak-shield/shared';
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
  await a.register(approvalsRoutes, { prefix: '/api/approvals' });
  await a.ready();
  return a;
}

/** Session for an explicit user id (the default helper in auth-enforcement pins
 *  sub to `user-<tenantId>`, so it cannot model two users in one tenant). */
function sessionAs(tenantId: string, userId: string, role: UserRole = UserRole.REVIEWER): string {
  return signSession({ sub: userId, email: `${userId}@example.com`, tenantId, role });
}

async function create(tenantId: string, userId: string, role: UserRole = UserRole.OPERATOR): Promise<string> {
  const res = await app.inject({
    method: 'POST',
    url: '/api/approvals',
    headers: { authorization: `Bearer ${sessionAs(tenantId, userId, role)}` },
    payload: { toolName: 'github.create_issue', argsRedacted: { repo: 'octocat/Hello-World' }, reason: 'need approval', argsHash: hashArgs({ a: 1 }) },
  });
  expect(res.statusCode).toBe(200);
  return res.json().id as string;
}

beforeEach(async () => {
  process.env.JAK_SHIELD_JWT_SECRET = 'sod-test-jwt-secret';
  process.env.JAK_SHIELD_DECISION_HMAC = 'sod-test-hmac-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL; // auth REQUIRED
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

describe('review item 4 — separation of duties (hosted mode, DATABASE_URL set)', () => {
  beforeEach(() => {
    process.env.DATABASE_URL = 'postgres://hosted-sod-test'; // hosted-mode signal
  });

  test('a user cannot approve their OWN request → 403, stays PENDING', async () => {
    const id = await create('tenant-a', 'user-1');
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${sessionAs('tenant-a', 'user-1')}` },
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().error).toBe('self_approval_forbidden');
    const rec = await getApprovalQueue().get(id);
    expect(rec!.status).toBe('PENDING');
    expect(rec!.decidedBy).toBeFalsy();
  });

  test('a DIFFERENT user in the same tenant can approve → 200', async () => {
    const id = await create('tenant-a', 'user-1');
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${sessionAs('tenant-a', 'user-2')}` },
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(200);
    const rec = await getApprovalQueue().get(id);
    expect(rec!.status).toBe('APPROVED');
    expect(rec!.decidedBy).toBe('user-2');
  });

  test('REVIEWER role is the floor — END_USER cannot decide even another user’s request → 403', async () => {
    const id = await create('tenant-a', 'user-1');
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${sessionAs('tenant-a', 'user-2', UserRole.END_USER)}` },
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().error).toBe('forbidden');
    const rec = await getApprovalQueue().get(id);
    expect(rec!.status).toBe('PENDING');
  });

  test('risk is derived server-side — caller cannot lower it (body risk ignored)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${sessionAs('tenant-a', 'user-1')}` },
      // Caller tries to lodge a destructive-looking tool as LOW risk; the server
      // must derive the real risk from the tool risk class, ignoring the body.
      payload: { toolName: 'github.create_issue', argsRedacted: {}, reason: 'x', risk: 'LOW' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().risk).toBe('HIGH'); // EXTERNAL_SIDE_EFFECT → HIGH, not the body's 'LOW'
  });
});

describe('review item 4 — local single-operator mode (no DATABASE_URL) is exempt', () => {
  beforeEach(() => {
    delete process.env.DATABASE_URL; // local / desktop single-operator
  });

  test('self-approval is permitted — the one human both requests and approves', async () => {
    const id = await create('tenant-a', 'solo-operator', UserRole.TENANT_ADMIN);
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${sessionAs('tenant-a', 'solo-operator', UserRole.TENANT_ADMIN)}` },
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().status).toBe('APPROVED');
  });
});