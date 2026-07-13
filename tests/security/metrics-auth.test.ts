/**
 * /metrics endpoint authentication gate.
 *
 * The Prometheus scrape endpoint exposes operational counters (HTTP request
 * volume by route/status, etc.). It must not be publicly readable on a hosted
 * deployment: an unauthenticated caller has no business observing traffic
 * shape or decision volumes. This regression pins that the route:
 *   - fails CLOSED (401) without credentials (hosted posture),
 *   - still serves the explicit desktop-local identity (SHIELD_AUTH_OPTIONAL=1
 *     with an OPERATOR+ role), and
 *   - rejects a sub-OPERATOR local role with 403 (role gate, not just auth).
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { metricsRoute } from '@jak-shield/api/dist/routes/metrics.js';

const previousAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const previousRole = process.env.SHIELD_DEFAULT_USER_ROLE;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const instance = Fastify();
  await instance.register(metricsRoute);
  await instance.ready();
  return instance;
}

beforeEach(async () => {
  delete process.env.SHIELD_AUTH_OPTIONAL;
  delete process.env.SHIELD_DEFAULT_USER_ROLE;
  app = await buildApp();
});

afterEach(async () => {
  await app.close();
});

afterAll(() => {
  if (previousAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = previousAuthOptional;
  if (previousRole === undefined) delete process.env.SHIELD_DEFAULT_USER_ROLE;
  else process.env.SHIELD_DEFAULT_USER_ROLE = previousRole;
});

describe('/metrics authentication gate', () => {
  test('fails closed (401) without credentials', async () => {
    const response = await app.inject({ method: 'GET', url: '/metrics' });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'unauthorized' });
  });

  test('serves the explicit desktop-local OPERATOR identity', async () => {
    process.env.SHIELD_AUTH_OPTIONAL = '1';
    process.env.SHIELD_DEFAULT_USER_ROLE = 'OPERATOR';

    const response = await app.inject({ method: 'GET', url: '/metrics' });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('text/plain');
    // renderPrometheus emits text; an empty/zeroed registry is still a 200 with
    // a text/plain body — the gate is what we are pinning, not the counter set.
    expect(typeof response.body).toBe('string');
  });

  test('rejects a sub-OPERATOR local role with 403', async () => {
    process.env.SHIELD_AUTH_OPTIONAL = '1';
    process.env.SHIELD_DEFAULT_USER_ROLE = 'END_USER';

    const response = await app.inject({ method: 'GET', url: '/metrics' });

    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual({ error: 'forbidden', requiredRole: 'OPERATOR' });
  });
});