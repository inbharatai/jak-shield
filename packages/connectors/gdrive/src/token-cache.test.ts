/**
 * Google Drive OAuth access-token cache — tenant isolation (review item 1).
 *
 * The old module-global `token` was keyed on nothing tenant-specific, so
 * tenant B could receive tenant A's cached access token. The cache is now
 * keyed by `tenantId + hash(clientId+refreshToken)`.
 *
 * No mocks of the unit under test: the real registered `gdrive.list` connector
 * runs end-to-end against a stubbed `fetch` that mints a tenant-distinct access
 * token from the refresh token in the exchange request; the bearer actually
 * sent on the Drive API call is captured and compared across tenants.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { withCredentialScope, withTenantId } from '@jak-shield/core';
import { getConnectorTool, clearConnectorRegistry, type ConnectorTool } from '@jak-shield/connectors-registry';
import { DecisionAction, RiskLevel, UserRole } from '@jak-shield/shared';
import type { PolicyDecision, ToolCallContext, ToolExecutionResult } from '@jak-shield/shared';
import { registerGDriveConnector } from './index.js';

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const FILES_URL = 'https://www.googleapis.com/drive/v3/files';

function gdriveCreds(refreshToken: string): Map<string, string> {
  return new Map<string, string>([
    ['GMAIL_CLIENT_ID', 'cid-x'],
    ['GMAIL_CLIENT_SECRET', 'secret-x'],
    ['GDRIVE_REFRESH_TOKEN', refreshToken],
  ]);
}

/** Minimal per-tenant call context for an allowed decision. */
function ctx(tenantId: string): ToolCallContext {
  return {
    tenantId,
    userId: 'u-test',
    role: UserRole.OPERATOR,
    requestId: 'r-test',
    timestamp: new Date(0).toISOString(),
  };
}

const ALLOWED: PolicyDecision = {
  action: DecisionAction.ALLOW,
  risk: RiskLevel.LOW,
  reason: 'test',
};

/** Drive `execute` needs (args, context, decision); the cache test only cares
 *  that the connector runs end-to-end, so we wrap the 3-arg call. */
async function run(tool: ConnectorTool, tenantId: string, args: Record<string, unknown>): Promise<ToolExecutionResult> {
  return tool.execute(args, ctx(tenantId), ALLOWED);
}

beforeEach(() => {
  clearConnectorRegistry();
  registerGDriveConnector();
});

afterEach(() => {
  clearConnectorRegistry();
  vi.unstubAllGlobals();
});

describe('gdrive token cache — tenant isolation (review item 1)', () => {
  it('tenant B never receives tenant A cached access token', async () => {
    const tool = getConnectorTool('gdrive.list');
    expect(tool).not.toBeNull();
    const sent: Record<string, string> = {};

    vi.stubGlobal(
      'fetch',
      (async (input: any, init?: any) => {
        const url = typeof input === 'string' ? input : input?.url ?? '';
        if (url.startsWith(TOKEN_URL)) {
          const body = new URLSearchParams(String(init?.body ?? ''));
          const refresh = body.get('refresh_token') ?? '';
          return { ok: true, json: async () => ({ access_token: `tok-${refresh}`, expires_in: 3600 }) } as unknown as Response;
        }
        if (url.startsWith(FILES_URL)) {
          const auth = String(init?.headers?.['Authorization'] ?? '').replace(/^Bearer\s+/i, '');
          sent[auth] = auth;
          return { ok: true, json: async () => ({ files: [] }) } as unknown as Response;
        }
        return { ok: true, json: async () => ({}) } as unknown as Response;
      }) as typeof globalThis.fetch,
    );

    await withTenantId('tenantA', () =>
      withCredentialScope(gdriveCreds('ref-A'), async () => {
        const r = await run(tool!, 'tenantA', { pageSize: 10 });
        expect(r.success).toBe(true);
      }),
    );
    await withTenantId('tenantB', () =>
      withCredentialScope(gdriveCreds('ref-B'), async () => {
        const r = await run(tool!, 'tenantB', { pageSize: 10 });
        expect(r.success).toBe(true);
      }),
    );

    expect(sent['tok-ref-A']).toBe('tok-ref-A');
    expect(sent['tok-ref-B']).toBe('tok-ref-B');
    expect(Object.keys(sent).sort()).toEqual(['tok-ref-A', 'tok-ref-B']);
  });

  it('rotating the refresh token invalidates the prior cache entry', async () => {
    const tool = getConnectorTool('gdrive.list');
    expect(tool).not.toBeNull();
    const seen: string[] = [];

    vi.stubGlobal(
      'fetch',
      (async (input: any, init?: any) => {
        const url = typeof input === 'string' ? input : input?.url ?? '';
        if (url.startsWith(TOKEN_URL)) {
          const body = new URLSearchParams(String(init?.body ?? ''));
          const refresh = body.get('refresh_token') ?? '';
          return { ok: true, json: async () => ({ access_token: `tok-${refresh}`, expires_in: 3600 }) } as unknown as Response;
        }
        if (url.startsWith(FILES_URL)) {
          const auth = String(init?.headers?.['Authorization'] ?? '').replace(/^Bearer\s+/i, '');
          seen.push(auth);
          return { ok: true, json: async () => ({ files: [] }) } as unknown as Response;
        }
        return { ok: true, json: async () => ({}) } as unknown as Response;
      }) as typeof globalThis.fetch,
    );

    await withTenantId('tenantA', () => withCredentialScope(gdriveCreds('ref-old'), () => run(tool!, 'tenantA', { pageSize: 10 })));
    await withTenantId('tenantA', () => withCredentialScope(gdriveCreds('ref-new'), () => run(tool!, 'tenantA', { pageSize: 10 })));

    expect(seen).toEqual(['tok-ref-old', 'tok-ref-new']);
  });

  it('two simultaneous tenants receive distinct access tokens under concurrency', async () => {
    const tool = getConnectorTool('gdrive.list');
    expect(tool).not.toBeNull();
    const sent: Record<string, string> = {};

    vi.stubGlobal(
      'fetch',
      (async (input: any, init?: any) => {
        const url = typeof input === 'string' ? input : input?.url ?? '';
        if (url.startsWith(TOKEN_URL)) {
          const body = new URLSearchParams(String(init?.body ?? ''));
          const refresh = body.get('refresh_token') ?? '';
          return { ok: true, json: async () => ({ access_token: `tok-${refresh}`, expires_in: 3600 }) } as unknown as Response;
        }
        if (url.startsWith(FILES_URL)) {
          const auth = String(init?.headers?.['Authorization'] ?? '').replace(/^Bearer\s+/i, '');
          sent[auth] = auth;
          return { ok: true, json: async () => ({ files: [] }) } as unknown as Response;
        }
        return { ok: true, json: async () => ({}) } as unknown as Response;
      }) as typeof globalThis.fetch,
    );

    await Promise.all([
      withTenantId('tenantA', () => withCredentialScope(gdriveCreds('ref-A'), () => run(tool!, 'tenantA', { pageSize: 10 }))),
      withTenantId('tenantB', () => withCredentialScope(gdriveCreds('ref-B'), () => run(tool!, 'tenantB', { pageSize: 10 }))),
    ]);

    expect(sent['tok-ref-A']).toBe('tok-ref-A');
    expect(sent['tok-ref-B']).toBe('tok-ref-B');
    expect(Object.keys(sent).sort()).toEqual(['tok-ref-A', 'tok-ref-B']);
  });
});