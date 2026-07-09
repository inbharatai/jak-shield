/**
 * P0-8 tenant credential runtime — concurrent tenants do not cross-leak.
 *
 * Closes the gap where `withTenantCredentials` materialized a tenant's
 * connector secrets into the shared `process.env` for the duration of a
 * connector call and restored them afterwards. Under concurrency two tenants
 * share one `process.env`, so tenant B's token can overwrite tenant A's (or
 * A's `finally` restore can clobber B's value) — a cross-tenant credential
 * leak. The fix is an `AsyncLocalStorage` credential runtime in `@jak-shield/core`:
 * `withCredentialScope` holds a per-async-chain map; connectors read via
 * `getConnectorCredential(name)` (scope first, `process.env` fallback for
 * local / CLI). `withTenantCredentials` now feeds the scope instead of
 * mutating `process.env`.
 *
 * No mocks of the unit under test: the real `withCredentialScope` /
 * `getConnectorCredential` runtime, the real `withTenantCredentials` loader
 * shape, and the REAL slack connector (which now resolves its token via
 * `getConnectorCredential`). `globalThis.fetch` is stubbed only to capture the
 * `Authorization` header the connector sends and to avoid a real network call
 * — it is an external boundary, not the unit under test.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { withCredentialScope, getConnectorCredential, hasCredentialScope } from '@jak-shield/core';
import { registerAllConnectors } from '@jak-shield/connectors-bundle';
import { getConnectorTool, clearConnectorRegistry } from '@jak-shield/connectors-registry';

const prevSlackToken = process.env.SLACK_BOT_TOKEN;

beforeEach(() => {
  delete process.env.SLACK_BOT_TOKEN;
  delete process.env.DATABASE_URL;
  clearConnectorRegistry();
  registerAllConnectors();
});

afterEach(() => {
  clearConnectorRegistry();
  vi.unstubAllGlobals();
  if (prevSlackToken === undefined) delete process.env.SLACK_BOT_TOKEN;
  else process.env.SLACK_BOT_TOKEN = prevSlackToken;
});

describe('P0-8 credential runtime — scope resolution', () => {
  it('falls back to process.env when no scope is active (local / CLI mode)', () => {
    process.env.SLACK_BOT_TOKEN = 'env-token';
    expect(hasCredentialScope()).toBe(false);
    expect(getConnectorCredential('SLACK_BOT_TOKEN')).toBe('env-token');
  });

  it('the scoped value wins over process.env inside a withCredentialScope', async () => {
    process.env.SLACK_BOT_TOKEN = 'env-token';
    const seen = await withCredentialScope(new Map([['SLACK_BOT_TOKEN', 'scoped-token']]), async () => {
      expect(hasCredentialScope()).toBe(true);
      return getConnectorCredential('SLACK_BOT_TOKEN');
    });
    expect(seen).toBe('scoped-token');
    // process.env was NOT mutated — the scope is gone, env is intact.
    expect(process.env.SLACK_BOT_TOKEN).toBe('env-token');
    expect(hasCredentialScope()).toBe(false);
  });

  it('names absent from an ACTIVE scope do NOT fall back to process.env (review item 2 — hosted-tenant isolation)', async () => {
    // A hosted tenant has an active credential scope but has not stored
    // GITHUB_TOKEN. It must NOT silently reuse the platform operator's
    // process-wide GITHUB_TOKEN — that would be a cross-tenant authorization
    // leak. getConnectorCredential returns undefined so the connector reports
    // connector_not_configured instead. (This corrects the prior test, which
    // asserted the insecure fallback as a feature.)
    process.env.GITHUB_TOKEN = 'gh-env';
    const seen = await withCredentialScope(new Map([['SLACK_BOT_TOKEN', 'slack-scoped']]), async () => ({
      slack: getConnectorCredential('SLACK_BOT_TOKEN'),
      github: getConnectorCredential('GITHUB_TOKEN'),
    }));
    expect(seen.slack).toBe('slack-scoped');
    expect(seen.github).toBeUndefined();
  });

  it('the credential runtime does NOT mutate process.env (the leak vector withTenantCredentials replaced)', async () => {
    // withTenantCredentials loads creds from the encrypted store (Prisma) and
    // feeds them into withCredentialScope; the scope is the mechanism that
    // replaced the old process.env mutation. We prove the contract
    // withTenantCredentials relies on: a scoped value wins, and process.env is
    // never written — before, during, or after the scope.
    process.env.SLACK_BOT_TOKEN = 'env-token';
    await withCredentialScope(new Map([['SLACK_BOT_TOKEN', 'tenant-scoped']]), async () => {
      expect(getConnectorCredential('SLACK_BOT_TOKEN')).toBe('tenant-scoped');
      expect(process.env.SLACK_BOT_TOKEN).toBe('env-token'); // untouched
    });
    expect(process.env.SLACK_BOT_TOKEN).toBe('env-token'); // still untouched after
  });
});

describe('P0-8 concurrent tenants do not cross-leak credentials', () => {
  it('two concurrent scopes each resolve their own token after an await (interleaved)', async () => {
    // Force interleaving: each scope awaits a microtick before reading, so the
    // two async chains overlap. Under the old process.env mutation this would
    // race (one tenant's token clobbers the other's); under the ALS runtime
    // each chain sees its own map.
    const tick = () => new Promise<void>((r) => setImmediate(r));

    async function readAs(tenant: string, token: string): Promise<{ tenant: string; token: string }> {
      return withCredentialScope(new Map([['SLACK_BOT_TOKEN', token]]), async () => {
        await tick(); // yield so the two scopes overlap
        await tick();
        const resolved = getConnectorCredential('SLACK_BOT_TOKEN');
        return { tenant, token: resolved as string };
      });
    }

    const [a, b] = await Promise.all([
      readAs('tenantA', 'tok-A-secret'),
      readAs('tenantB', 'tok-B-secret'),
    ]);
    expect(a.token).toBe('tok-A-secret');
    expect(b.token).toBe('tok-B-secret');
    expect(a.token).not.toBe(b.token);
  });

  it('the REAL slack connector resolves the active tenant token via the runtime', async () => {
    const tool = getConnectorTool('slack.send_message');
    expect(tool).not.toBeNull();
    const calls: Record<string, string> = {};

    // Stub fetch to capture the Bearer token per call (by the channel arg, which
    // is tenant-distinct) and return a successful Slack response. No network.
    vi.stubGlobal('fetch', async (_url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body)) as { channel: string };
      const auth = String(init.headers?.['Authorization'] ?? init.headers?.['authorization'] ?? '');
      calls[body.channel] = auth.replace(/^Bearer\s+/i, '');
      return { ok: true, json: async () => ({ ok: true, ts: 'ts-x' }) } as unknown as Response;
    });

    async function postAs(channel: string, token: string): Promise<void> {
      return withCredentialScope(new Map([['SLACK_BOT_TOKEN', token]]), async () => {
        const res = await tool!.execute({ channel, text: 'hi' });
        expect((res as { success: boolean }).success).toBe(true);
      });
    }

    // Run both tenants concurrently — each connector call must use its own token.
    await Promise.all([
      postAs('#tenant-a', 'tok-A-secret'),
      postAs('#tenant-b', 'tok-B-secret'),
    ]);

    expect(calls['#tenant-a']).toBe('tok-A-secret');
    expect(calls['#tenant-b']).toBe('tok-B-secret');
    expect(calls['#tenant-a']).not.toBe(calls['#tenant-b']);
  });

  it('the real slack connector still works in local mode (no scope → process.env fallback)', async () => {
    process.env.SLACK_BOT_TOKEN = 'local-env-token';
    const tool = getConnectorTool('slack.send_message');
    let captured = '';
    vi.stubGlobal('fetch', async (_url: string, init: RequestInit) => {
      captured = String(init.headers?.['Authorization'] ?? '').replace(/^Bearer\s+/i, '');
      return { ok: true, json: async () => ({ ok: true, ts: 'ts-y' }) } as unknown as Response;
    });
    const res = await tool!.execute({ channel: '#local', text: 'hi' });
    expect((res as { success: boolean }).success).toBe(true);
    expect(captured).toBe('local-env-token');
  });
});