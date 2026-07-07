/**
 * Real HTTP integration test for the /api/floodgate control plane.
 *
 * No mocks: a real Fastify app is built with the real `floodgateRoutes`
 * plugin (imported from the built @jak-shield/api dist), the real
 * `resolveAuth` / `requireRoleAtLeast` middleware, the real risk-detectors
 * security-level module, and the real audit logger (console sink). Requests
 * are driven through Fastify's `inject()` — the full route lifecycle
 * (preHandler auth + role gating + validation + handler) runs exactly as it
 * does in production, just without binding a port.
 *
 * Auth is exercised via the SHIELD_AUTH_OPTIONAL local-mode fallback so no
 * session/api-key machinery is needed; the role is varied with
 * SHIELD_DEFAULT_USER_ROLE to prove the admin-only reopen gate.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { floodgateRoutes } from '@jak-shield/api/dist/routes/floodgate.js';
import {
  getFloodgateStatus,
  __resetSecurityLevelForTests,
} from '@jak-shield/risk-detectors';
import { __resetSettingsForTests } from '@jak-shield/risk-detectors';

const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevRole = process.env.SHIELD_DEFAULT_USER_ROLE;
const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const a = Fastify();
  await a.register(floodgateRoutes, { prefix: '/api/floodgate' });
  await a.ready();
  return a;
}

beforeEach(async () => {
  process.env.SHIELD_AUTH_OPTIONAL = '1';
  process.env.SHIELD_DEFAULT_USER_ROLE = 'TENANT_ADMIN';
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-secret-aaa';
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
  if (prevAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = prevAuthOptional;
  if (prevRole === undefined) delete process.env.SHIELD_DEFAULT_USER_ROLE;
  else process.env.SHIELD_DEFAULT_USER_ROLE = prevRole;
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
});

describe('GET /api/floodgate/status', () => {
  test('returns the default normal unlocked state with valid audit signatures', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/floodgate/status' });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.level).toBe('normal');
    expect(body.locked).toBe(false);
    expect(body.blocked_call_count).toBe(0);
    expect(body.audit_signature_valid).toBe(true);
  });

  // Regression: the diagnostics page + desktop client depend on these two
  // fields being present on /status. A prior version of the route omitted them,
  // which made the desktop diagnostics page silently render "—" for available
  // levels and recent blocked calls.
  test('surfaces available_levels + recent_blocked_calls for diagnostics', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/floodgate/status' });
    const body = res.json();
    expect(Array.isArray(body.recent_blocked_calls)).toBe(true);
    expect(body.recent_blocked_calls.length).toBe(0);
    expect(body.available_levels).toEqual(['normal', 'strict', 'paranoid', 'floodgate']);
  });
});

describe('POST /api/floodgate/close', () => {
  test('closes the floodgate with a valid reason', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/close',
      payload: { reason: 'exfiltration in progress from prod DB' },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.ok).toBe(true);
    expect(getFloodgateStatus().locked).toBe(true);
  });
  test('rejects a short reason with 400', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/close',
      payload: { reason: 'x' },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json().error).toBe('reason_required');
    expect(getFloodgateStatus().locked).toBe(false);
  });
  test('rejects an unauthenticated caller with 401 when auth is required', async () => {
    delete process.env.SHIELD_AUTH_OPTIONAL;
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/close',
      payload: { reason: 'a real incident reason here' },
    });
    expect(res.statusCode).toBe(401);
  });
});

describe('POST /api/floodgate/reopen', () => {
  test('admin reopens the floodgate to paranoid', async () => {
    await app.inject({
      method: 'POST',
      url: '/api/floodgate/close',
      payload: { reason: 'incident: credential export attempt detected' },
    });
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/reopen',
      payload: { reason: 'threat contained, no data left the perimeter', target: 'paranoid' },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.ok).toBe(true);
    expect(body.from).toBe('floodgate');
    expect(body.to).toBe('paranoid');
    expect(getFloodgateStatus().locked).toBe(false);
  });
  test('non-admin (OPERATOR) is forbidden from reopening (403)', async () => {
    process.env.SHIELD_DEFAULT_USER_ROLE = 'OPERATOR';
    await app.inject({
      method: 'POST',
      url: '/api/floodgate/close',
      payload: { reason: 'incident: credential export attempt detected' },
    });
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/reopen',
      payload: { reason: 'threat contained, no data left the perimeter' },
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().error).toBe('forbidden');
    // floodgate still locked — the non-admin call did NOT lift it
    expect(getFloodgateStatus().locked).toBe(true);
  });
  test('reopen when not locked returns 409', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/reopen',
      payload: { reason: 'nothing to reopen here' },
    });
    expect(res.statusCode).toBe(409);
    expect(res.json().error).toBe('not_locked');
  });
});

describe('POST /api/floodgate/level', () => {
  test('sets strict with a reason', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/level',
      payload: { level: 'strict', reason: 'tightening for incident response' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().to).toBe('strict');
  });
  test('rejects an invalid level with 400', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/level',
      payload: { level: 'yolo', reason: 'whatever reason here' },
    });
    expect(res.statusCode).toBe(400);
  });
  test('rejects floodgate without a reason with 400', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/floodgate/level',
      payload: { level: 'floodgate' },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json().error).toBe('reason_required');
  });
});

describe('GET /api/floodgate/audit + /blocked', () => {
  test('audit endpoint reports signature validity + trail', async () => {
    await app.inject({
      method: 'POST',
      url: '/api/floodgate/close',
      payload: { reason: 'incident: exfiltration signal on prod' },
    });
    const res = await app.inject({ method: 'GET', url: '/api/floodgate/audit' });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.signature_valid).toBe(true);
    expect(body.total).toBeGreaterThanOrEqual(1);
  });
  test('blocked endpoint returns the ring buffer', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/floodgate/blocked' });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(Array.isArray(body.blocked_calls)).toBe(true);
    expect(body.count).toBe(0);
  });
});