/**
 * Review items 13 + 14 — MCP HTTP gateway hardening + live A/B tenant isolation.
 *
 * Boots the REAL `createMcpHttpServer` handler on an ephemeral port and exercises
 * every HTTP-layer gate over real HTTP:
 *  - 401 no key / invalid key
 *  - 403 wrong_tenant (key bound to tenantA, POST /mcp/tenantB)
 *  - 403 missing_scope (key without mcp:invoke)
 *  - 200 valid initialize (key_A → /mcp/tenantA reaches the transport)
 *  - 413 body > maxBodyBytes (socket destroyed, no exhaustion)
 *  - 405 non-POST method on /mcp
 *  - 415 non-JSON content-type with a body
 *  - 404 unknown path
 *  - GET /health 200
 *  - validateBootConfig refuses 0.0.0.0 + auth-off (the open-endpoint guard)
 *  - tenant isolation: two tenants, two keys — a key for tenantA cannot reach
 *    tenantB's endpoint (403) and tenantB's key cannot reach tenantA's.
 *
 * `validateApiKey` is the ONLY mocked dependency: it needs Postgres (env-blocked
 * in the unit env), and its own behavior is unit-tested in
 * packages/auth/src/__tests__/api-keys.test.ts. Everything else is real — the
 * HTTP handler, the body cap, the method/content-type gates, the transport
 * cache, and the withTenantContext propagation. The key-derived RBAC role
 * propagation into the tool layer is covered by the RBAC unit suite
 * (phase7-rbac-role-source.test.ts); this test focuses on the HTTP transport
 * boundary.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { UserRole } from '@jak-shield/shared';
import {
  createMcpHttpServer,
  resolveMcpHttpConfig,
  validateBootConfig,
  type McpHttpConfig,
} from '@jak-shield/mcp-server';
import type { ApiKeyValidation, ApiKeyScope } from '@jak-shield/auth';

// Hoist the mock fn so the module mock (hoisted above imports) can reference it.
const { validateApiKeyMock } = vi.hoisted(() => ({ validateApiKeyMock: vi.fn() }));

vi.mock('@jak-shield/auth', async (importActual) => {
  const actual = await importActual<typeof import('@jak-shield/auth')>();
  return { ...actual, validateApiKey: validateApiKeyMock };
});

// Canned keys. validateApiKey's real behavior is unit-tested elsewhere; here we
// stand in for the Postgres lookup so the HTTP layer can be exercised without a DB.
const KEY_A_ADMIN = 'jks_tenantA_admin'; // tenantA, admin → TENANT_ADMIN, has mcp:invoke
const KEY_B_OPERATOR = 'jks_tenantB_operator'; // tenantB, mcp:invoke only → OPERATOR
const KEY_A_NOSCOPE = 'jks_tenantA_noscope'; // tenantA, approvals:read only → no mcp:invoke
const KEY_BAD = 'jks_invalid';

function cannedValidate(rawKey: string): ApiKeyValidation {
  switch (rawKey) {
    case KEY_A_ADMIN:
      return { valid: true, tenantId: 'tenantA', scopes: ['mcp:invoke', 'admin'] as ApiKeyScope[], apiKeyId: 'key_a', role: UserRole.TENANT_ADMIN };
    case KEY_B_OPERATOR:
      return { valid: true, tenantId: 'tenantB', scopes: ['mcp:invoke'] as ApiKeyScope[], apiKeyId: 'key_b', role: UserRole.OPERATOR };
    case KEY_A_NOSCOPE:
      return { valid: true, tenantId: 'tenantA', scopes: ['approvals:read'] as ApiKeyScope[], apiKeyId: 'key_n', role: UserRole.END_USER };
    default:
      return { valid: false };
  }
}

const INIT_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
});

let base: string;
let server: import('node:http').Server;
let cfg: McpHttpConfig;

async function boot(overrides: Partial<McpHttpConfig> = {}): Promise<void> {
  cfg = resolveMcpHttpConfig({
    host: '127.0.0.1',
    port: 0,
    requireAuth: true,
    maxBodyBytes: 200, // tiny so the 413 path is easy to hit
    ...overrides,
  });
  server = await createMcpHttpServer(cfg);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('failed to bind');
  base = `http://127.0.0.1:${addr.port}`;
}

async function mcp(path: string, init: RequestInit = {}): Promise<Response> {
  const { headers: callerHeaders, ...rest } = init;
  return fetch(`${base}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...((callerHeaders as Record<string, string> | undefined) ?? {}),
    },
    ...rest,
  });
}

beforeEach(async () => {
  // Keep the boot asserts as no-ops and the stores in-memory.
  process.env.NODE_ENV = 'test';
  process.env.JAK_SHIELD_DECISION_HMAC = 'mcp-http-test-secret';
  delete process.env.DATABASE_URL;
  delete process.env.JAK_SHIELD_DATA_DIR;
  validateApiKeyMock.mockImplementation(cannedValidate);
  await boot();
});

afterEach(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('review item 13 — loopback boot guard (validateBootConfig)', () => {
  it('refuses to boot an unauthenticated gateway on 0.0.0.0', () => {
    const openUnauth = resolveMcpHttpConfig({ host: '0.0.0.0', requireAuth: false });
    expect(() => validateBootConfig(openUnauth)).toThrow(/open policy endpoint/);
  });

  it('allows 0.0.0.0 when auth is on', () => {
    expect(() => validateBootConfig(resolveMcpHttpConfig({ host: '0.0.0.0', requireAuth: true }))).not.toThrow();
  });

  it('allows loopback regardless of auth (the safe default)', () => {
    expect(() => validateBootConfig(resolveMcpHttpConfig({ host: '127.0.0.1', requireAuth: false }))).not.toThrow();
  });

  it('permits the 0.0.0.0+auth-off combination only with the explicit escape hatch', () => {
    process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH = '1';
    try {
      expect(() => validateBootConfig(resolveMcpHttpConfig({ host: '0.0.0.0', requireAuth: false }))).not.toThrow();
    } finally {
      delete process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH;
    }
  });
});

describe('review item 13 — HTTP request gates', () => {
  it('GET /health is 200 (no auth)', async () => {
    const r = await fetch(`${base}/health`);
    expect(r.status).toBe(200);
    const body = await r.json();
    expect(body.ok).toBe(true);
    expect(body.service).toBe('jak-shield-mcp');
  });

  it('non-POST on /health is 405', async () => {
    const r = await fetch(`${base}/health`, { method: 'POST' });
    expect(r.status).toBe(405);
  });

  it('unknown path is 404', async () => {
    const r = await fetch(`${base}/nope`);
    expect(r.status).toBe(404);
  });

  it('non-POST on /mcp is 405 (rejects PUT/DELETE/PATCH up front)', async () => {
    const r = await fetch(`${base}/mcp/tenantA`, { method: 'PUT', headers: { authorization: `Bearer ${KEY_A_ADMIN}` } });
    expect(r.status).toBe(405);
  });

  it('non-JSON content-type with a body is 415', async () => {
    const r = await fetch(`${base}/mcp/tenantA`, {
      method: 'POST',
      headers: { authorization: `Bearer ${KEY_A_ADMIN}`, 'content-type': 'text/plain' },
      body: 'hello',
    });
    expect(r.status).toBe(415);
  });

  it('body exceeding maxBodyBytes is 413 (no memory exhaustion)', async () => {
    const r = await mcp('/mcp/tenantA', {
      headers: { authorization: `Bearer ${KEY_A_ADMIN}` },
      body: 'x'.repeat(cfg.maxBodyBytes + 10),
    });
    expect(r.status).toBe(413);
    const body = await r.json();
    expect(body.error).toBe('payload_too_large');
    expect(body.limit).toBe(cfg.maxBodyBytes);
  });

  it('malformed JSON is 400 (invalid_json)', async () => {
    const r = await mcp('/mcp/tenantA', {
      headers: { authorization: `Bearer ${KEY_A_ADMIN}` },
      body: '{not json',
    });
    expect(r.status).toBe(400);
  });
});

describe('review item 14 — auth, scope, tenant gates over real HTTP', () => {
  it('no Authorization header → 401', async () => {
    const r = await mcp('/mcp/tenantA', { body: INIT_BODY });
    expect(r.status).toBe(401);
    expect((await r.json()).error).toBe('unauthorized');
  });

  it('invalid API key → 401', async () => {
    const r = await mcp('/mcp/tenantA', { headers: { authorization: `Bearer ${KEY_BAD}` }, body: INIT_BODY });
    expect(r.status).toBe(401);
    expect((await r.json()).error).toBe('invalid_api_key');
  });

  it('a key without mcp:invoke → 403 missing_scope', async () => {
    const r = await mcp('/mcp/tenantA', { headers: { authorization: `Bearer ${KEY_A_NOSCOPE}` }, body: INIT_BODY });
    expect(r.status).toBe(403);
    expect((await r.json()).error).toBe('missing_scope');
  });

  it('a valid initialize for the key-tenant reaches the transport (status 2xx)', async () => {
    const r = await mcp('/mcp/tenantA', { headers: { authorization: `Bearer ${KEY_A_ADMIN}` }, body: INIT_BODY });
    expect(r.status).toBeLessThan(400); // passed auth + tenant + scope + body gates
  });

  it('accepts the key via x-api-key header too', async () => {
    const r = await fetch(`${base}/mcp/tenantB`, {
      method: 'POST',
      headers: { 'x-api-key': KEY_B_OPERATOR, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: INIT_BODY,
    });
    expect(r.status).toBeLessThan(400);
  });
});

describe('review item 14 — A/B tenant isolation (a key for one tenant cannot reach the other)', () => {
  it('tenantA key → /mcp/tenantB is 403 wrong_tenant', async () => {
    const r = await mcp('/mcp/tenantB', { headers: { authorization: `Bearer ${KEY_A_ADMIN}` }, body: INIT_BODY });
    expect(r.status).toBe(403);
    expect((await r.json()).error).toBe('wrong_tenant');
  });

  it('tenantB key → /mcp/tenantA is 403 wrong_tenant (isolation is symmetric)', async () => {
    const r = await mcp('/mcp/tenantA', { headers: { authorization: `Bearer ${KEY_B_OPERATOR}` }, body: INIT_BODY });
    expect(r.status).toBe(403);
    expect((await r.json()).error).toBe('wrong_tenant');
  });

  it('tenantA key → /mcp/tenantA passes; tenantB key → /mcp/tenantB passes (own tenant ok)', async () => {
    const a = await mcp('/mcp/tenantA', { headers: { authorization: `Bearer ${KEY_A_ADMIN}` }, body: INIT_BODY });
    expect(a.status).toBeLessThan(400);
    const b = await mcp('/mcp/tenantB', { headers: { authorization: `Bearer ${KEY_B_OPERATOR}` }, body: INIT_BODY });
    expect(b.status).toBeLessThan(400);
  });
});