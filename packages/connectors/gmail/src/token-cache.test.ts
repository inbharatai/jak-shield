/**
 * Gmail OAuth access-token cache — tenant isolation (review item 1).
 *
 * The old module-global `cachedAccessToken` was keyed on nothing
 * tenant-specific, so tenant B could receive tenant A's still-valid cached
 * access token. The cache is now keyed by `tenantId + hash(clientId+refreshToken)`.
 *
 * No mocks of the unit under test: the real registered `gmail.send_email`
 * connector runs end-to-end against a stubbed `fetch` that mints a tenant-
 * distinct access token from the refresh token in the exchange request. The
 * bearer actually sent on the Gmail API call is captured and compared across
 * tenants. `globalThis.fetch` is the external boundary, not the unit under test.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { withCredentialScope, withTenantId } from '@jak-shield/core';
import { getConnectorTool, clearConnectorRegistry, type ConnectorTool } from '@jak-shield/connectors-registry';
import { DecisionAction, RiskLevel, UserRole } from '@jak-shield/shared';
import type { PolicyDecision, ToolCallContext, ToolExecutionResult } from '@jak-shield/shared';
import { registerGmailConnector } from './index.js';

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SEND_URL = 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send';

function gmailCreds(refreshToken: string): Map<string, string> {
  return new Map<string, string>([
    ['GMAIL_CLIENT_ID', 'cid-x'],
    ['GMAIL_CLIENT_SECRET', 'secret-x'],
    ['GMAIL_REFRESH_TOKEN', refreshToken],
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

/** `execute` needs (args, context, decision); the cache test only cares that
 *  the connector runs end-to-end, so we wrap the 3-arg call. */
async function run(tool: ConnectorTool, tenantId: string, args: Record<string, unknown>): Promise<ToolExecutionResult> {
  return tool.execute(args, ctx(tenantId), ALLOWED);
}

beforeEach(() => {
  clearConnectorRegistry();
  registerGmailConnector();
});

afterEach(() => {
  clearConnectorRegistry();
  vi.unstubAllGlobals();
});

describe('gmail token cache — tenant isolation (review item 1)', () => {
  it('tenant B never receives tenant A cached access token', async () => {
    const tool = getConnectorTool('gmail.send_email');
    expect(tool).not.toBeNull();

    const sentBearers: Record<string, string> = {};

    vi.stubGlobal(
      'fetch',
      (async (input: any, init?: any) => {
        const url = typeof input === 'string' ? input : input?.url ?? '';
        if (url.startsWith(TOKEN_URL)) {
          // Mint an access token derived from the refresh_token in the body —
          // tenant A's refresh token yields tok-A, tenant B's yields tok-B.
          const body = new URLSearchParams(String(init?.body ?? ''));
          const refresh = body.get('refresh_token') ?? '';
          const token = `tok-${refresh}`;
          return { ok: true, json: async () => ({ access_token: token, expires_in: 3600 }) } as unknown as Response;
        }
        if (url.startsWith(SEND_URL)) {
          // Capture the bearer actually used on the Gmail API call. The caller
          // is identified by the bearer itself (tenant-distinct).
          const auth = String(init?.headers?.['Authorization'] ?? init?.headers?.authorization ?? '').replace(/^Bearer\s+/i, '');
          sentBearers[auth] = auth;
          return { ok: true, json: async () => ({ id: 'msg-1' }) } as unknown as Response;
        }
        return { ok: true, json: async () => ({}) } as unknown as Response;
      }) as typeof globalThis.fetch,
    );

    // Tenant A refreshes and caches its token first.
    await withTenantId('tenantA', () =>
      withCredentialScope(gmailCreds('ref-A'), async () => {
        const r = await run(tool!, 'tenantA', { to: 'a@x', subject: 's', body: 'b' });
        expect(r.success).toBe(true);
      }),
    );

    // Tenant B calls BEFORE tenant A's token expires. Under the old global cache
    // tenant B would have received tenant A's cached access token. It must not.
    await withTenantId('tenantB', () =>
      withCredentialScope(gmailCreds('ref-B'), async () => {
        const r = await run(tool!, 'tenantB', { to: 'b@x', subject: 's', body: 'b' });
        expect(r.success).toBe(true);
      }),
    );

    // Both tenants got distinct bearers — neither reused the other's token.
    expect(sentBearers['tok-ref-A']).toBe('tok-ref-A');
    expect(sentBearers['tok-ref-B']).toBe('tok-ref-B');
    expect(Object.keys(sentBearers).sort()).toEqual(['tok-ref-A', 'tok-ref-B']);
  });

  it('rotating the refresh token invalidates the prior cache entry (new token minted)', async () => {
    const tool = getConnectorTool('gmail.send_email');
    expect(tool).not.toBeNull();
    const seen: string[] = [];

    vi.stubGlobal(
      'fetch',
      (async (input: any, init?: any) => {
        const url = typeof input === 'string' ? input : input?.url ?? '';
        if (url.startsWith(TOKEN_URL)) {
          const body = new URLSearchParams(String(init?.body ?? ''));
          const refresh = body.get('refresh_token') ?? '';
          const token = `tok-${refresh}`;
          return { ok: true, json: async () => ({ access_token: token, expires_in: 3600 }) } as unknown as Response;
        }
        if (url.startsWith(SEND_URL)) {
          const auth = String(init?.headers?.['Authorization'] ?? '').replace(/^Bearer\s+/i, '');
          seen.push(auth);
          return { ok: true, json: async () => ({ id: 'msg-1' }) } as unknown as Response;
        }
        return { ok: true, json: async () => ({}) } as unknown as Response;
      }) as typeof globalThis.fetch,
    );

    // Same tenant, original refresh token.
    await withTenantId('tenantA', () =>
      withCredentialScope(gmailCreds('ref-old'), async () => {
        await run(tool!, 'tenantA', { to: 'a@x', subject: 's', body: 'b' });
      }),
    );
    // Same tenant, rotated refresh token — cache key changes (credHash differs),
    // so a fresh token is minted rather than the cached one returned.
    await withTenantId('tenantA', () =>
      withCredentialScope(gmailCreds('ref-new'), async () => {
        await run(tool!, 'tenantA', { to: 'a@x', subject: 's', body: 'b' });
      }),
    );

    expect(seen).toEqual(['tok-ref-old', 'tok-ref-new']);
  });

  it('two simultaneous tenants receive distinct access tokens under concurrency', async () => {
    const tool = getConnectorTool('gmail.send_email');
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
        if (url.startsWith(SEND_URL)) {
          const auth = String(init?.headers?.['Authorization'] ?? '').replace(/^Bearer\s+/i, '');
          sent[auth] = auth;
          return { ok: true, json: async () => ({ id: 'msg-1' }) } as unknown as Response;
        }
        return { ok: true, json: async () => ({}) } as unknown as Response;
      }) as typeof globalThis.fetch,
    );

    await Promise.all([
      withTenantId('tenantA', () =>
        withCredentialScope(gmailCreds('ref-A'), () => run(tool!, 'tenantA', { to: 'a@x', subject: 's', body: 'b' })),
      ),
      withTenantId('tenantB', () =>
        withCredentialScope(gmailCreds('ref-B'), () => run(tool!, 'tenantB', { to: 'b@x', subject: 's', body: 'b' })),
      ),
    ]);

    expect(sent['tok-ref-A']).toBe('tok-ref-A');
    expect(sent['tok-ref-B']).toBe('tok-ref-B');
    expect(Object.keys(sent).sort()).toEqual(['tok-ref-A', 'tok-ref-B']);
  });
});