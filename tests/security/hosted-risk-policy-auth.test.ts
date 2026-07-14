/**
 * Regression coverage for hosted authentication of the five previously-open
 * risk + policy routes. Before this fix these endpoints used no preHandler at
 * all, so an unauthenticated hosted caller could drive server-side detector +
 * RDAP lookups (`POST /api/risk/scan`), enumerate the policy-mode catalog
 * (`GET /api/risk/policy-modes`), verify signatures (`POST /api/risk/verify`),
 * and enumerate the policy-rule catalog (`GET /api/policies`,
 * `GET /api/policies/:name`).
 *
 * Each route now wires `resolveAuth` as a preHandler, which 401s an
 * unauthenticated caller in hosted mode. In desktop-local mode
 * (`SHIELD_AUTH_OPTIONAL=1`) the same middleware yields the local identity, so
 * the dashboard + browser extension keep working.
 *
 * Guarantees per route:
 *   1. Unauthenticated request → 401 (auth gate enforced, no open endpoint).
 *   2. Authenticated request → 200 (valid session passes the gate; handler
 *      still runs and returns its real payload).
 *   3. Desktop-local optional-auth fallback → 200 (local identity still works).
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { UserRole } from '@jak-shield/shared';
import { signSession } from '@jak-shield/auth';
import { riskRoutes } from '@jak-shield/api/dist/routes/risk.js';
import { policyRoutes } from '@jak-shield/api/dist/routes/policies.js';

const prevJwt = process.env.JAK_SHIELD_JWT_SECRET;
const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevRdap = process.env.SHIELD_RDAP_ENABLE;
const prevDefaultTenant = process.env.SHIELD_DEFAULT_TENANT_ID;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const a = Fastify();
  await a.register(policyRoutes, { prefix: '/api/policies' });
  await a.register(riskRoutes, { prefix: '/api/risk' });
  await a.ready();
  return a;
}

function session(tenantId: string, role: UserRole = UserRole.TENANT_ADMIN): string {
  return signSession({
    sub: `user-${tenantId}`,
    email: `${tenantId}@example.com`,
    tenantId,
    role,
  });
}

const authHeaders = { authorization: `Bearer ${session('tenant-a')}` };

beforeEach(async () => {
  process.env.JAK_SHIELD_JWT_SECRET = 'hosted-risk-policy-auth-test-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL; // hosted: auth REQUIRED
  process.env.SHIELD_RDAP_ENABLE = '0'; // offline + deterministic scans
  delete process.env.SHIELD_DEFAULT_TENANT_ID;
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
  if (prevRdap === undefined) delete process.env.SHIELD_RDAP_ENABLE;
  else process.env.SHIELD_RDAP_ENABLE = prevRdap;
  if (prevDefaultTenant === undefined) delete process.env.SHIELD_DEFAULT_TENANT_ID;
  else process.env.SHIELD_DEFAULT_TENANT_ID = prevDefaultTenant;
});

describe('hosted risk routes — authenticated', () => {
  test('POST /api/risk/scan unauthenticated → 401', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/risk/scan',
      payload: { artifact: { kind: 'email', content: 'test@example.com' } },
    });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: 'unauthorized' });
  });

  test('POST /api/risk/scan authenticated → 200 (signed RiskCase)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/risk/scan',
      headers: authHeaders,
      payload: { artifact: { kind: 'email', content: 'test@example.com' } },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { caseId?: string; signature?: string };
    expect(typeof body.caseId).toBe('string');
    expect(typeof body.signature).toBe('string');
  });

  test('GET /api/risk/policy-modes unauthenticated → 401', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/risk/policy-modes' });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: 'unauthorized' });
  });

  test('GET /api/risk/policy-modes authenticated → 200 (mode catalog)', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/api/risk/policy-modes',
      headers: authHeaders,
    });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { modes: unknown[]; defaultMode: string };
    expect(Array.isArray(body.modes)).toBe(true);
    expect(body.defaultMode).toBe('general');
  });

  test('POST /api/risk/verify unauthenticated → 401', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/risk/verify',
      payload: {},
    });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: 'unauthorized' });
  });

  test('POST /api/risk/verify authenticated → 200 (signature check runs)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/risk/verify',
      headers: authHeaders,
      payload: {},
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ valid: false });
  });
});

describe('hosted policy routes — authenticated', () => {
  test('GET /api/policies unauthenticated → 401', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/policies' });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: 'unauthorized' });
  });

  test('GET /api/policies authenticated → 200 (rule catalog)', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/api/policies',
      headers: authHeaders,
    });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { name: string; description: string; enabled: boolean }[];
    expect(Array.isArray(body)).toBe(true);
    expect(body.length).toBeGreaterThan(0);
    expect(body.every((r) => r.enabled === true)).toBe(true);
  });

  test('GET /api/policies/:name unauthenticated → 401', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/policies/block-high-risk' });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: 'unauthorized' });
  });

  test('GET /api/policies/:name authenticated → 200 for a known rule', async () => {
    // First list to discover a real rule name, then fetch it.
    const list = await app.inject({
      method: 'GET',
      url: '/api/policies',
      headers: authHeaders,
    });
    const rules = list.json() as { name: string }[];
    const target = rules[0].name;

    const res = await app.inject({
      method: 'GET',
      url: `/api/policies/${encodeURIComponent(target)}`,
      headers: authHeaders,
    });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { name: string; enabled: boolean };
    expect(body.name).toBe(target);
    expect(body.enabled).toBe(true);
  });

  test('GET /api/policies/:name authenticated → 404 for an unknown rule', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/api/policies/__no_such_rule__',
      headers: authHeaders,
    });
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({ error: 'not_found' });
  });
});

describe('desktop-local optional-auth fallback still works', () => {
  test('unauthenticated scan resolves to the local identity → 200', async () => {
    process.env.SHIELD_AUTH_OPTIONAL = '1';
    process.env.SHIELD_DEFAULT_TENANT_ID = 'desktop-tenant';

    const res = await app.inject({
      method: 'GET',
      url: '/api/risk/policy-modes',
    });
    expect(res.statusCode).toBe(200);
  });
});

/**
 * P4-2 regression — the control-plane MUTATION routes (POST /policy-mode,
 * POST /watchlists, PUT /watchlists) must be gated to OPERATOR+ (TENANT_ADMIN).
 * Before this fix they were authenticated but not role-gated, so any
 * authenticated tenant member (END_USER/REVIEWER) could change the policy mode
 * or rewrite the watchlists for the whole tenant. Reads stay open to any
 * authenticated caller; only operators/admins may mutate.
 */
describe('risk control-plane mutations — role-gated (P4-2)', () => {
  const mutationCases = [
    {
      label: 'POST /api/risk/policy-mode',
      method: 'POST' as const,
      url: '/api/risk/policy-mode',
      payload: { mode: 'general' },
    },
    {
      label: 'POST /api/risk/watchlists (add)',
      method: 'POST' as const,
      url: '/api/risk/watchlists',
      payload: { list: 'trustedVendors', values: ['vendor.example'] },
    },
    {
      label: 'PUT /api/risk/watchlists (replace)',
      method: 'PUT' as const,
      url: '/api/risk/watchlists',
      payload: { list: 'trustedVendors', values: ['vendor.example'] },
    },
  ];

  for (const c of mutationCases) {
    test(`${c.label} unauthenticated → 401`, async () => {
      const res = await app.inject({ method: c.method, url: c.url, payload: c.payload });
      expect(res.statusCode).toBe(401);
    });

    test(`${c.label} END_USER → 403 (forbidden, not just unauthenticated)`, async () => {
      const res = await app.inject({
        method: c.method,
        url: c.url,
        headers: { authorization: `Bearer ${session('tenant-a', UserRole.END_USER)}` },
        payload: c.payload,
      });
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual({ error: 'forbidden', requiredRole: UserRole.OPERATOR });
    });

    test(`${c.label} REVIEWER → 403`, async () => {
      const res = await app.inject({
        method: c.method,
        url: c.url,
        headers: { authorization: `Bearer ${session('tenant-a', UserRole.REVIEWER)}` },
        payload: c.payload,
      });
      expect(res.statusCode).toBe(403);
    });

    test(`${c.label} OPERATOR → 200 (mutation succeeds)`, async () => {
      const res = await app.inject({
        method: c.method,
        url: c.url,
        headers: { authorization: `Bearer ${session('tenant-a', UserRole.OPERATOR)}` },
        payload: c.payload,
      });
      expect(res.statusCode).toBe(200);
    });

    test(`${c.label} TENANT_ADMIN → 200`, async () => {
      const res = await app.inject({
        method: c.method,
        url: c.url,
        headers: { authorization: `Bearer ${session('tenant-a', UserRole.TENANT_ADMIN)}` },
        payload: c.payload,
      });
      expect(res.statusCode).toBe(200);
    });
  }

  test('control-plane READS stay open to END_USER (role gate is on mutations only)', async () => {
    const h = { authorization: `Bearer ${session('tenant-a', UserRole.END_USER)}` };
    const mode = await app.inject({ method: 'GET', url: '/api/risk/policy-mode', headers: h });
    const wl = await app.inject({ method: 'GET', url: '/api/risk/watchlists', headers: h });
    expect(mode.statusCode).toBe(200);
    expect(wl.statusCode).toBe(200);
  });
});