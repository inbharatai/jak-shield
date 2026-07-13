/**
 * /api/audit query-route tenant scoping + fail-closed auth.
 *
 * The route historically honored a `?tenantId=` query param as a fallback when
 * the caller was unauthenticated. With fail-closed `resolveAuth` there are no
 * unauthenticated callers, so the param was dead — but a query-param override
 * of the authenticated tenant is a cross-tenant audit-read vector that must
 * not exist even latently. This regression pins:
 *   - the route fails CLOSED (401) without credentials,
 *   - an authenticated caller CANNOT override their tenant via ?tenantId=
 *     (the query is scoped to the auth-bound tenant, not the param), and
 *   - desktop-local keeps working through the explicit local identity.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { UserRole } from '@jak-shield/shared';
import { signSession } from '@jak-shield/auth';
import { AuditLogger, setAuditLogger, type AuditEntry, type AuditSink, type AuditQueryFilter } from '@jak-shield/audit-log';
import { auditRoutes } from '@jak-shield/api/dist/routes/audit.js';

const prevJwt = process.env.JAK_SHIELD_JWT_SECRET;
const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevTenant = process.env.SHIELD_DEFAULT_TENANT_ID;

let app: FastifyInstance;
let lastQuery: AuditQueryFilter | null = null;

/** A capturing sink: records the filter passed to query() and returns []. */
const capturingSink: AuditSink = {
  async write(): Promise<void> {},
  async query(filter: AuditQueryFilter): Promise<AuditEntry[]> {
    lastQuery = filter;
    return [];
  },
  async lastEntryForTenant(): Promise<AuditEntry | null> {
    return null;
  },
};

async function buildApp(): Promise<FastifyInstance> {
  const instance = Fastify();
  await instance.register(auditRoutes, { prefix: '/api/audit' });
  await instance.ready();
  return instance;
}

function session(tenantId: string): string {
  return signSession({
    sub: `user-${tenantId}`,
    email: `${tenantId}@example.com`,
    tenantId,
    role: UserRole.TENANT_ADMIN,
  });
}

beforeEach(async () => {
  process.env.JAK_SHIELD_JWT_SECRET = 'audit-route-scoping-test-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL;
  delete process.env.SHIELD_DEFAULT_TENANT_ID;
  lastQuery = null;
  setAuditLogger(new AuditLogger(capturingSink));
  app = await buildApp();
});

afterEach(async () => {
  await app.close();
});

afterAll(() => {
  if (prevJwt === undefined) delete process.env.JAK_SHIELD_JWT_SECRET;
  else process.env.JAK_SHIELD_JWT_SECRET = prevJwt;
  if (prevAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = prevAuthOptional;
  if (prevTenant === undefined) delete process.env.SHIELD_DEFAULT_TENANT_ID;
  else process.env.SHIELD_DEFAULT_TENANT_ID = prevTenant;
});

describe('/api/audit route tenant scoping', () => {
  test('fails closed (401) without credentials', async () => {
    const response = await app.inject({ method: 'GET', url: '/api/audit/' });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'unauthorized' });
    expect(lastQuery).toBeNull();
  });

  test('an authenticated caller cannot override their tenant via ?tenantId=', async () => {
    // tenant-A is authenticated. It asks for tenant-B's audit log via the
    // query param. The route must scope the query to tenant-A (the auth-bound
    // tenant), NOT tenant-B.
    const response = await app.inject({
      method: 'GET',
      url: '/api/audit/?tenantId=tenant-b',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
    });

    expect(response.statusCode).toBe(200);
    expect(lastQuery).not.toBeNull();
    expect(lastQuery!.tenantId).toBe('tenant-a');
  });

  test('desktop-local explicit identity keeps its own tenant (no param override)', async () => {
    process.env.SHIELD_AUTH_OPTIONAL = '1';
    process.env.SHIELD_DEFAULT_TENANT_ID = 'desktop-tenant';

    const response = await app.inject({ method: 'GET', url: '/api/audit/?tenantId=attacker-tenant' });

    expect(response.statusCode).toBe(200);
    expect(lastQuery).not.toBeNull();
    expect(lastQuery!.tenantId).toBe('desktop-tenant');
  });
});