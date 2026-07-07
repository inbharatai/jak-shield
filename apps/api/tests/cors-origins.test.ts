/**
 * Verifies the JAK Shield API CORS allowlist (apps/api/src/cors-origins.ts).
 *
 * Security property: NO arbitrary origin is ever reflected back with
 * credentials. With `origin: true` + credentials, any website a user visits
 * could drive credentialed requests at the local API (and in auth-optional
 * local mode act as admin — e.g. close the floodgate). Instead a fixed, narrow
 * allowlist is used:
 *   - Local/desktop install: the three loopback hostnames on the dashboard port
 *     (127.0.0.1, localhost, [::1]) so dev `next dev`, the packaged Electron
 *     dashboard, and IPv6 loopback all work; non-loopback is rejected.
 *   - Cloud deploy (non-loopback SHIELD_DASHBOARD_URL): ONLY that origin;
 *     loopback is dropped.
 *
 * No mocks: the pure resolver is exercised, then the REAL @fastify/cors plugin
 * is registered with the resolved allowlist on a real Fastify app and driven
 * via inject() to prove reflection (allowed) vs omission (rejected).
 */
import { describe, expect, test } from 'vitest';
import Fastify, { type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import { resolveCorsOrigins } from '../dist/cors-origins.js';

async function build(allowed: string[]) {
  const app = Fastify();
  await app.register(cors, { origin: allowed, credentials: true });
  app.get('/health', async (_req, reply) => reply.send({ ok: true }));
  return app;
}

async function preflight(app: FastifyInstance, origin: string) {
  const res = await app.inject({
    method: 'OPTIONS',
    url: '/health',
    headers: { Origin: origin, 'Access-Control-Request-Method': 'GET' },
  });
  return {
    status: res.statusCode,
    acao: res.headers['access-control-allow-origin'],
    acac: res.headers['access-control-allow-credentials'],
  };
}

describe('resolveCorsOrigins (pure)', () => {
  test('defaults to the three loopback hostnames on the dashboard port', () => {
    expect(resolveCorsOrigins({ JAK_SHIELD_DASH_PORT: '3000' })).toEqual([
      'http://127.0.0.1:3000',
      'http://localhost:3000',
      'http://[::1]:3000',
    ]);
  });

  test('honours a custom dashboard port across all three loopback hostnames', () => {
    expect(resolveCorsOrigins({ JAK_SHIELD_DASH_PORT: '3999' })).toEqual([
      'http://127.0.0.1:3999',
      'http://localhost:3999',
      'http://[::1]:3999',
    ]);
  });

  test('allows ONLY the configured cloud dashboard origin when non-loopback', () => {
    expect(resolveCorsOrigins({ SHIELD_DASHBOARD_URL: 'https://app.example.com' })).toEqual(['https://app.example.com']);
  });

  test('treats an explicit loopback SHIELD_DASHBOARD_URL as the loopback set', () => {
    expect(resolveCorsOrigins({ SHIELD_DASHBOARD_URL: 'http://localhost:3000' })).toEqual([
      'http://127.0.0.1:3000',
      'http://localhost:3000',
      'http://[::1]:3000',
    ]);
  });
});

describe('cors allowlist reflection (real @fastify/cors)', () => {
  test('reflects each loopback origin and never an arbitrary one', async () => {
    const app = await build(resolveCorsOrigins({ JAK_SHIELD_DASH_PORT: '3000' }));
    try {
      for (const o of ['http://127.0.0.1:3000', 'http://localhost:3000', 'http://[::1]:3000']) {
        const r = await preflight(app, o);
        expect(r.acao, `origin ${o} should be allowed`).toBe(o);
        expect(r.acac, `credentials header for ${o}`).toBe('true');
      }
      const evil = await preflight(app, 'https://evil.example.com');
      expect(evil.acao, 'arbitrary origin must NOT be reflected').toBeUndefined();
    } finally {
      await app.close();
    }
  });

  test('cloud config allows the dashboard origin and rejects loopback + arbitrary', async () => {
    const app = await build(resolveCorsOrigins({ SHIELD_DASHBOARD_URL: 'https://app.example.com' }));
    try {
      const good = await preflight(app, 'https://app.example.com');
      expect(good.acao).toBe('https://app.example.com');
      const local = await preflight(app, 'http://localhost:3000');
      expect(local.acao, 'loopback must not bypass the cloud allowlist').toBeUndefined();
      const evil = await preflight(app, 'https://evil.example.com');
      expect(evil.acao).toBeUndefined();
    } finally {
      await app.close();
    }
  });
});