/**
 * G1 / G3 / G8 — MCP HTTP gateway hardening (round-2 review).
 *
 *  G3 — per-transport session IDs are UUIDv4 from node:crypto's CSPRNG, not the
 *       old Date.now() + Math.random() concat (predictable + non-crypto).
 *  G8 — validateBootConfig refuses to boot an UNAUTHENTICATED gateway on an IPv6
 *       all-interfaces wildcard ('::' / '::0'), not just the IPv4 0.0.0.0. The old
 *       guard let SHIELD_MCP_HTTP_HOST=:: + auth-off boot an open policy endpoint.
 *  G1 — the boot-once latch is only set on SUCCESS. A failed boot (production
 *       fail-closed assert) leaves `booted=false` so a retry re-runs boot instead
 *       of silently serving with un-booted (dev-default) settings forever.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import {
  createMcpHttpServer,
  generateSessionId,
  resolveMcpHttpConfig,
  validateBootConfig,
  __resetHttpBootForTests,
  __isHttpBootedForTests,
} from '@jak-shield/mcp-server';

const prevNodeEnv = process.env.NODE_ENV;
const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;
const prevJwt = process.env.JAK_SHIELD_JWT_SECRET;
const prevCookie = process.env.JAK_SHIELD_COOKIE_SECRET;
const prevAllowOpen = process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH;
const prevDb = process.env.DATABASE_URL;

afterAll(() => {
  if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = prevNodeEnv;
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
  if (prevJwt === undefined) delete process.env.JAK_SHIELD_JWT_SECRET;
  else process.env.JAK_SHIELD_JWT_SECRET = prevJwt;
  if (prevCookie === undefined) delete process.env.JAK_SHIELD_COOKIE_SECRET;
  else process.env.JAK_SHIELD_COOKIE_SECRET = prevCookie;
  if (prevAllowOpen === undefined) delete process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH;
  else process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH = prevAllowOpen;
  if (prevDb === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = prevDb;
  __resetHttpBootForTests();
});

describe('G3 — session IDs are UUIDv4 from the CSPRNG', () => {
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

  test('every generated id matches UUIDv4 format', () => {
    for (let i = 0; i < 256; i++) {
      expect(generateSessionId()).toMatch(UUID_RE);
    }
  });

  test('ids are unique across many generations (no time-window collisions)', () => {
    const ids = new Set<string>();
    for (let i = 0; i < 1000; i++) ids.add(generateSessionId());
    expect(ids.size).toBe(1000);
  });
});

describe('G8 — validateBootConfig refuses IPv6 wildcard + auth-off', () => {
  beforeEach(() => {
    delete process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH;
  });

  test('IPv6 "::" + auth-off → throws (was silently allowed)', () => {
    const cfg = resolveMcpHttpConfig({ host: '::', requireAuth: false });
    expect(() => validateBootConfig(cfg)).toThrow();
  });

  test('IPv6 "::0" + auth-off → throws (canonical all-interfaces)', () => {
    const cfg = resolveMcpHttpConfig({ host: '::0', requireAuth: false });
    expect(() => validateBootConfig(cfg)).toThrow();
  });

  test('IPv4 0.0.0.0 + auth-off still throws (regression guard)', () => {
    const cfg = resolveMcpHttpConfig({ host: '0.0.0.0', requireAuth: false });
    expect(() => validateBootConfig(cfg)).toThrow();
  });

  test('IPv6 loopback "::1" + auth-off → allowed (loopback is safe)', () => {
    const cfg = resolveMcpHttpConfig({ host: '::1', requireAuth: false });
    expect(() => validateBootConfig(cfg)).not.toThrow();
  });

  test('IPv4 loopback 127.0.0.1 + auth-off → allowed', () => {
    const cfg = resolveMcpHttpConfig({ host: '127.0.0.1', requireAuth: false });
    expect(() => validateBootConfig(cfg)).not.toThrow();
  });

  test('all-interfaces + auth-on → allowed (auth gates the open endpoint)', () => {
    const cfg = resolveMcpHttpConfig({ host: '::', requireAuth: true });
    expect(() => validateBootConfig(cfg)).not.toThrow();
  });

  test('all-interfaces + auth-off + explicit allow escape hatch → allowed', () => {
    process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH = '1';
    const cfg = resolveMcpHttpConfig({ host: '::', requireAuth: false });
    expect(() => validateBootConfig(cfg)).not.toThrow();
  });
});

describe('G1 — a failed boot does not latch booted=true', () => {
  beforeEach(() => {
    // Production + no signing secrets → assertSigningSecretReady throws inside
    // bootOnce, before bootSettings. No module mocking required.
    process.env.NODE_ENV = 'production';
    delete process.env.JAK_SHIELD_DECISION_HMAC;
    delete process.env.JAK_SHIELD_JWT_SECRET;
    delete process.env.JAK_SHIELD_COOKIE_SECRET;
    delete process.env.DATABASE_URL;
    __resetHttpBootForTests();
  });

  afterEach(() => {
    __resetHttpBootForTests();
  });

  test('a boot that throws leaves the latch false (retry can re-boot)', async () => {
    const cfg = resolveMcpHttpConfig();
    await expect(createMcpHttpServer(cfg)).rejects.toThrow();
    // The crux: the OLD code set booted=true BEFORE the asserts, so a failed boot
    // permanently latched and every later request skipped boot. Now it stays false.
    expect(__isHttpBootedForTests()).toBe(false);
  });
});