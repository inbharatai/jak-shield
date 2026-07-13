import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { floodgateRoutes } from '@jak-shield/api/dist/routes/floodgate.js';
import { __resetSecurityLevelForTests, __resetSettingsForTests } from '@jak-shield/risk-detectors';

const previousAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const previousTenant = process.env.SHIELD_DEFAULT_TENANT_ID;
const previousRole = process.env.SHIELD_DEFAULT_USER_ROLE;
const previousHmac = process.env.JAK_SHIELD_DECISION_HMAC;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const instance = Fastify();
  await instance.register(floodgateRoutes, { prefix: '/api/floodgate' });
  await instance.ready();
  return instance;
}

beforeEach(async () => {
  delete process.env.SHIELD_AUTH_OPTIONAL;
  process.env.SHIELD_DEFAULT_TENANT_ID = 'desktop-tenant';
  process.env.SHIELD_DEFAULT_USER_ROLE = 'TENANT_ADMIN';
  process.env.JAK_SHIELD_DECISION_HMAC = 'floodgate-read-auth-test-secret';
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
  app = await buildApp();
});

afterEach(async () => {
  await app.close();
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
});

afterAll(() => {
  if (previousAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = previousAuthOptional;
  if (previousTenant === undefined) delete process.env.SHIELD_DEFAULT_TENANT_ID;
  else process.env.SHIELD_DEFAULT_TENANT_ID = previousTenant;
  if (previousRole === undefined) delete process.env.SHIELD_DEFAULT_USER_ROLE;
  else process.env.SHIELD_DEFAULT_USER_ROLE = previousRole;
  if (previousHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = previousHmac;
});

describe('floodgate read-route authentication', () => {
  test.each(['/api/floodgate/status', '/api/floodgate/blocked', '/api/floodgate/audit'])(
    'fails closed without credentials for %s',
    async (url) => {
      const response = await app.inject({ method: 'GET', url });
      expect(response.statusCode).toBe(401);
      expect(response.json()).toEqual({ error: 'unauthorized' });
    },
  );

  test('preserves the explicit desktop-local identity and tenant binding', async () => {
    process.env.SHIELD_AUTH_OPTIONAL = '1';

    const response = await app.inject({ method: 'GET', url: '/api/floodgate/status' });

    expect(response.statusCode).toBe(200);
    expect(response.json().tenant_id).toBe('desktop-tenant');
  });
});
