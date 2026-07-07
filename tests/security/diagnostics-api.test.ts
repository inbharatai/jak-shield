/**
 * Real HTTP integration test for GET /api/diagnostics.
 *
 * Regression guard: the desktop diagnostics page + the early-tester "copy
 * report" button consume the floodgate block of this endpoint. A prior version
 * of the route omitted `available_levels` and `recent_blocked_calls`, which
 * made the desktop diagnostics page render "—" for both — the page looked
 * "up" while silently missing the security-level context. This test pins the
 * contract: both fields are present, correctly typed, and the levels match the
 * canonical SECURITY_LEVELS ordering.
 *
 * No mocks: real Fastify app + the real diagnosticsRoutes plugin + the real
 * risk-detectors security-level module, driven via inject() (full lifecycle,
 * no port).
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { diagnosticsRoutes } from '@jak-shield/api/dist/routes/diagnostics.js';
import { __resetSecurityLevelForTests, __resetSettingsForTests } from '@jak-shield/risk-detectors';

let app: FastifyInstance;

beforeEach(async () => {
  // Local auth mode so the (admin-only) route is reachable without a session.
  process.env.SHIELD_AUTH_OPTIONAL = '1';
  process.env.SHIELD_DEFAULT_USER_ROLE = 'TENANT_ADMIN';
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
  app = Fastify();
  await app.register(diagnosticsRoutes, { prefix: '/api' });
  await app.ready();
});

afterEach(async () => {
  await app.close();
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
});

afterAll(() => {
  delete process.env.SHIELD_AUTH_OPTIONAL;
  delete process.env.SHIELD_DEFAULT_USER_ROLE;
});

describe('GET /api/diagnostics', () => {
  test('reports the floodgate block with available_levels + recent_blocked_calls', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/diagnostics' });
    expect(res.statusCode).toBe(200);
    const body = res.json();

    // Engine secrets are configured in this process's env by the broader test
    // harness; we only assert the structural contract here, not specific values.
    expect(body.app).toBeDefined();
    expect(body.app.version).toEqual(expect.any(String));
    expect(typeof body.uptime_ms).toBe('number');

    // The floodgate block — the regression surface.
    expect(body.floodgate).toBeDefined();
    expect(body.floodgate.level).toBe('normal');
    expect(body.floodgate.locked).toBe(false);
    expect(body.floodgate.blocked_call_count).toBe(0);
    expect(Array.isArray(body.floodgate.recent_blocked_calls)).toBe(true);
    expect(body.floodgate.available_levels).toEqual([
      'normal',
      'strict',
      'paranoid',
      'floodgate',
    ]);
  });
});