/**
 * Regression coverage for hosted control-route authentication.
 *
 * Control routes historically used `optionalAuth`, which allowed an
 * unauthenticated hosted caller to fall back to default tenant state. The
 * compatibility middleware must now fail closed unless desktop-local startup
 * has explicitly enabled SHIELD_AUTH_OPTIONAL=1.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { UserRole } from '@jak-shield/shared';
import { signSession } from '@jak-shield/auth';
import { optionalAuth } from '@jak-shield/api/dist/middleware/auth.js';

const prevJwt = process.env.JAK_SHIELD_JWT_SECRET;
const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevTenant = process.env.SHIELD_DEFAULT_TENANT_ID;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const instance = Fastify();
  instance.get('/control', { preHandler: optionalAuth }, async (req) => ({
    tenantId: req.auth?.tenantId,
    userId: req.auth?.userId,
    role: req.auth?.role,
  }));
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
  process.env.JAK_SHIELD_JWT_SECRET = 'hosted-control-auth-test-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL;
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
  if (prevTenant === undefined) delete process.env.SHIELD_DEFAULT_TENANT_ID;
  else process.env.SHIELD_DEFAULT_TENANT_ID = prevTenant;
});

describe('hosted control-route authentication', () => {
  test('missing credentials fail closed with 401', async () => {
    const response = await app.inject({ method: 'GET', url: '/control' });

    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'unauthorized' });
  });

  test('invalid credentials fail closed with 401', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/control',
      headers: { authorization: 'Bearer invalid-session' },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'unauthorized' });
  });

  test('valid session binds tenant identity from signed claims', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/control',
      headers: { authorization: `Bearer ${session('tenant-a')}` },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      tenantId: 'tenant-a',
      userId: 'user-tenant-a',
      role: UserRole.TENANT_ADMIN,
    });
  });

  test('desktop-local explicit optional auth retains its local tenant fallback', async () => {
    process.env.SHIELD_AUTH_OPTIONAL = '1';
    process.env.SHIELD_DEFAULT_TENANT_ID = 'desktop-tenant';

    const response = await app.inject({ method: 'GET', url: '/control' });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      tenantId: 'desktop-tenant',
      userId: 'local-user',
      role: UserRole.TENANT_ADMIN,
    });
  });
});
