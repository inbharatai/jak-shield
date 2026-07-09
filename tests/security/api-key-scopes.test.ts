/**
 * Review item 6 — API-key scopes are enforced on /api/evaluate, and the RBAC
 * role is derived from the key (not hardcoded OPERATOR).
 *
 * Real Fastify app (inject(), no port) with the REAL `evaluateRoutes` plugin
 * (built dist) + the REAL `resolveAuth` / `requireScope` middleware. The only
 * mock is `validateApiKey` (via vi.mock with importOriginal) — it returns
 * controlled scope sets keyed off the raw key, deriving the role with the REAL
 * `roleFromScopes`. This avoids needing a DB-backed ApiKey table while
 * exercising the full HTTP auth → scope-gate → engine path. `signSession` /
 * `verifySession` / `hasScope` / `roleFromScopes` stay real.
 *
 * Guarantees:
 *  1. Unauthenticated → 401.
 *  2. An audit:read-only key (no mcp:invoke) → 403 on /api/evaluate (scope gate).
 *  3. An mcp:invoke key can EVALUATE (execute:false) → 200.
 *  4. An mcp:invoke key WITHOUT tools:execute cannot EXECUTE (execute:true) → 403.
 *  5. An mcp:invoke + tools:execute key CAN execute → 200.
 *  6. An admin key (wildcard scope) can execute → 200.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { type ApiKeyScope } from '@jak-shield/shared';

// vi.hoisted runs before the vi.mock factory (which executes at module load,
// before normal consts initialize), so the key table is available to the mock.
const { KEYS } = vi.hoisted(() => ({
  KEYS: {
    'jks_audit_only': { id: 'k-audit', scopes: ['audit:read'] as ApiKeyScope[] },
    'jks_invoke_only': { id: 'k-invoke', scopes: ['mcp:invoke'] as ApiKeyScope[] },
    'jks_full': { id: 'k-full', scopes: ['mcp:invoke', 'tools:execute'] as ApiKeyScope[] },
    'jks_admin': { id: 'k-admin', scopes: ['admin'] as ApiKeyScope[] },
  } as Record<string, { id: string; scopes: ApiKeyScope[] }>,
}));

vi.mock('@jak-shield/auth', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@jak-shield/auth')>();
  return {
    ...actual,
    validateApiKey: vi.fn(async (raw: string) => {
      const entry = KEYS[raw];
      if (!entry) return { valid: false };
      return {
        valid: true,
        tenantId: 'tenant-a',
        scopes: entry.scopes,
        apiKeyId: entry.id,
        role: actual.roleFromScopes(entry.scopes),
      };
    }),
  };
});

// Imported AFTER vi.mock so the built dist resolves validateApiKey to the mock.
import { evaluateRoutes } from '@jak-shield/api/dist/routes/evaluate.js';
import { setApprovalQueue, InMemoryApprovalQueue } from '@jak-shield/approval-gateway';

const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;
const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevDb = process.env.DATABASE_URL;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const a = Fastify();
  await a.register(evaluateRoutes, { prefix: '/api/evaluate' });
  await a.ready();
  return a;
}

function evalPayload(execute: boolean) {
  return {
    tool_name: 'github.create_issue',
    args: { repo: 'octocat/Hello-World', title: 'ship v1', body: 'release notes' },
    execute,
  };
}

beforeEach(async () => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'apikey-scopes-hmac-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL; // auth REQUIRED
  delete process.env.DATABASE_URL;
  delete process.env.JAK_SHIELD_DATA_DIR;
  delete process.env.OPENAI_API_KEY; // force the heuristic classifier path (no network)
  setApprovalQueue(new InMemoryApprovalQueue());
  app = await buildApp();
});
afterEach(async () => {
  await app.close();
  setApprovalQueue(new InMemoryApprovalQueue());
});
afterAll(() => {
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
  if (prevAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = prevAuthOptional;
  if (prevDb === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = prevDb;
});

describe('review item 6 — /api/evaluate API-key scope enforcement', () => {
  test('unauthenticated → 401', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/evaluate', payload: evalPayload(false) });
    expect(res.statusCode).toBe(401);
  });

  test('audit:read-only key (no mcp:invoke) → 403 at the scope gate', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/evaluate',
      headers: { authorization: 'Bearer jks_audit_only' },
      payload: evalPayload(false),
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().requiredScope).toBe('mcp:invoke');
  });

  test('mcp:invoke key can EVALUATE (execute:false) → 200', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/evaluate',
      headers: { authorization: 'Bearer jks_invoke_only' },
      payload: evalPayload(false),
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().decision).toBeDefined();
  });

  test('mcp:invoke key WITHOUT tools:execute cannot EXECUTE (execute:true) → 403', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/evaluate',
      headers: { authorization: 'Bearer jks_invoke_only' },
      payload: evalPayload(true),
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().requiredScope).toBe('tools:execute');
  });

  test('mcp:invoke + tools:execute key CAN execute → 200', async () => {
    // github.create_issue with no grant → REQUIRES_APPROVAL (enqueued, not run),
    // so the connector never fires; the route still returns 200 with a decision.
    const res = await app.inject({
      method: 'POST',
      url: '/api/evaluate',
      headers: { authorization: 'Bearer jks_full' },
      payload: evalPayload(true),
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().decision).toBeDefined();
  });

  test('admin key (wildcard scope) can execute → 200', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/evaluate',
      headers: { authorization: 'Bearer jks_admin' },
      payload: evalPayload(true),
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().decision).toBeDefined();
  });
});