/**
 * Social publishers — exercised with a stub `fetch` that returns the REAL
 * network API response shapes (Twitter /2/tweets, LinkedIn /rest/posts with the
 * x-restli-id header, Facebook /feed). No network, no mock of the publisher
 * itself: the real publishToNetwork runs end-to-end against the documented
 * responses, and the honest not-configured path is asserted per network.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { withCredentialScope } from '@jak-shield/core';
import { publishToNetwork, toToolResult } from './publishers.js';

beforeEach(() => {
  // Clear every social credential env var between tests.
  for (const k of Object.keys(process.env)) {
    if (k.startsWith('SOCIAL_')) delete process.env[k];
  }
});
afterEach(() => {
  for (const k of Object.keys(process.env)) {
    if (k.startsWith('SOCIAL_')) delete process.env[k];
  }
});

function res(body: unknown, init: { status?: number; headers?: Record<string, string> } = {}): Response {
  return new Response(JSON.stringify(body), {
    status: init.status ?? 200,
    headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
  });
}

function stubFetch(handler: (url: string, init: RequestInit) => Response): typeof globalThis.fetch {
  return (async (input: any, init?: any) => {
    const url = typeof input === 'string' ? input : input?.url ?? '';
    return handler(url, init ?? {});
  }) as any;
}

describe('social publishers', () => {
  describe('twitter', () => {
    it('publishes via POST /2/tweets and returns the post url', async () => {
      process.env.SOCIAL_TWITTER_ACCESS_TOKEN = 'tok';
      const r = await publishToNetwork(
        { network: 'twitter', text: 'Hello from JAK Shield' },
        { fetchImpl: stubFetch(() => res({ data: { id: '123', text: 'Hello from JAK Shield' } }, { status: 201 })) },
      );
      expect(r.ok).toBe(true);
      expect(r.postId).toBe('123');
      expect(r.url).toBe('https://x.com/i/web/status/123');
    });
    it('honestly reports not configured when no token is set', async () => {
      let called = false;
      const r = await publishToNetwork(
        { network: 'twitter', text: 'hi' },
        { fetchImpl: (async () => { called = true; return res({}); }) as any },
      );
      expect(r.ok).toBe(false);
      expect(r.error).toMatch(/social_not_configured/);
      expect(r.error).toMatch(/SOCIAL_TWITTER_ACCESS_TOKEN/);
      expect(called).toBe(false);
    });
    it('surfaces a 403 as a failure (never fake success)', async () => {
      process.env.SOCIAL_TWITTER_ACCESS_TOKEN = 'tok';
      const r = await publishToNetwork(
        { network: 'twitter', text: 'hi' },
        { fetchImpl: stubFetch(() => res({ error: 'forbidden' }, { status: 403 })) },
      );
      expect(r.ok).toBe(false);
      expect(r.error).toMatch(/twitter: HTTP 403/);
    });
  });

  describe('linkedin', () => {
    it('publishes via POST /rest/posts and reads the post id from x-restli-id', async () => {
      process.env.SOCIAL_LINKEDIN_ACCESS_TOKEN = 'tok';
      process.env.SOCIAL_LINKEDIN_AUTHOR_URN = 'urn:li:person:abc';
      const r = await publishToNetwork(
        { network: 'linkedin', text: 'Hello' },
        { fetchImpl: stubFetch((url, init) => {
            expect(url).toBe('https://api.linkedin.com/rest/posts');
            const body = JSON.parse(String(init.body));
            expect(body.author).toBe('urn:li:person:abc');
            expect(body.lifecycleState).toBe('PUBLISHED');
            expect(body.visibility).toBe('PUBLIC');
            return res({}, { status: 201, headers: { 'x-restli-id': 'urn:li:share:42' } });
          }) },
      );
      expect(r.ok).toBe(true);
      expect(r.postId).toBe('urn:li:share:42');
      expect(r.url).toBe('https://www.linkedin.com/feed/update/urn:li:share:42');
    });
    it('honestly reports not configured when token or author urn missing', async () => {
      process.env.SOCIAL_LINKEDIN_ACCESS_TOKEN = 'tok'; // author urn missing
      const r = await publishToNetwork({ network: 'linkedin', text: 'hi' }, { fetchImpl: stubFetch(() => res({})) });
      expect(r.ok).toBe(false);
      expect(r.error).toMatch(/social_not_configured/);
      expect(r.error).toMatch(/SOCIAL_LINKEDIN_AUTHOR_URN/);
    });
  });

  describe('facebook', () => {
    it('publishes via POST /{page}/feed and builds the permalink from the split id', async () => {
      process.env.SOCIAL_FACEBOOK_PAGE_ID = 'page123';
      process.env.SOCIAL_FACEBOOK_PAGE_ACCESS_TOKEN = 'tok';
      const r = await publishToNetwork(
        { network: 'facebook', text: 'Hello' },
        { fetchImpl: stubFetch((url, init) => {
            expect(url).toContain('/page123/feed');
            const body = JSON.parse(String(init.body));
            expect(body.message).toBe('Hello');
            expect(body.access_token).toBe('tok');
            return res({ id: 'page123_889' }, { status: 200 });
          }) },
      );
      expect(r.ok).toBe(true);
      expect(r.postId).toBe('page123_889');
      expect(r.url).toBe('https://www.facebook.com/page123/posts/889');
    });
    it('honestly reports not configured when page id or token missing', async () => {
      const r = await publishToNetwork({ network: 'facebook', text: 'hi' }, { fetchImpl: stubFetch(() => res({})) });
      expect(r.ok).toBe(false);
      expect(r.error).toMatch(/social_not_configured/);
    });
  });

  describe('instagram', () => {
    it('honestly rejects text-only posts (no text API exists) — not a stub', async () => {
      process.env.SOCIAL_INSTAGRAM_ACCESS_TOKEN = 'tok';
      const r = await publishToNetwork({ network: 'instagram', text: 'hi' }, { fetchImpl: stubFetch(() => res({})) });
      expect(r.ok).toBe(false);
      expect(r.error).toMatch(/text-only posts are not supported/);
    });
  });

  it('rejects empty text on any network', async () => {
    process.env.SOCIAL_TWITTER_ACCESS_TOKEN = 'tok';
    const r = await publishToNetwork({ network: 'twitter', text: '   ' }, { fetchImpl: stubFetch(() => res({})) });
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/empty post text/);
  });

  it('toToolResult maps success/failure to the connector shape', () => {
    expect(toToolResult({ ok: true, postId: 'p', url: 'u' })).toEqual({ success: true, data: JSON.stringify({ postId: 'p', url: 'u' }) });
    expect(toToolResult({ ok: false, error: 'boom' })).toEqual({ success: false, error: 'boom' });
  });
});

describe('social publishers — tenant credential runtime (review item 3)', () => {
  beforeEach(() => {
    for (const k of Object.keys(process.env)) {
      if (k.startsWith('SOCIAL_')) delete process.env[k];
    }
  });
  afterEach(() => {
    for (const k of Object.keys(process.env)) {
      if (k.startsWith('SOCIAL_')) delete process.env[k];
    }
  });

  it('the scoped (per-tenant) credential wins over process.env — no cross-tenant leak', async () => {
    // A hosted tenant has stored its own SOCIAL_TWITTER_ACCESS_TOKEN in the
    // credential scope. Even though the platform operator's token sits in
    // process.env, the tenant MUST publish with its own scoped token.
    process.env.SOCIAL_TWITTER_ACCESS_TOKEN = 'platform-operator-tok';
    let captured = '';
    await withCredentialScope(new Map([['SOCIAL_TWITTER_ACCESS_TOKEN', 'tenant-A-tok']]), async () => {
      const r = await publishToNetwork(
        { network: 'twitter', text: 'hi' },
        { fetchImpl: stubFetch((_url, init) => {
            captured = String(init.headers?.authorization ?? '').replace(/^Bearer\s+/i, '');
            return res({ data: { id: '1', text: 'hi' } }, { status: 201 });
          }) },
      );
      expect(r.ok).toBe(true);
    });
    expect(captured).toBe('tenant-A-tok');
    expect(captured).not.toBe('platform-operator-tok');
  });

  it('a tenant scope that omits the secret does NOT fall back to the platform process.env secret', async () => {
    // The tenant scope is active but lacks SOCIAL_TWITTER_ACCESS_TOKEN. The
    // platform operator's token is in process.env. The publish MUST be
    // honestly rejected as social_not_configured — it must NOT silently use
    // the platform token. (Closes the cross-tenant credential leak.)
    process.env.SOCIAL_TWITTER_ACCESS_TOKEN = 'platform-operator-tok';
    let called = false;
    const r = await withCredentialScope(new Map([['SOCIAL_LINKEDIN_ACCESS_TOKEN', 'unrelated']]), async () =>
      publishToNetwork(
        { network: 'twitter', text: 'hi' },
        { fetchImpl: (async () => { called = true; return res({}); }) as any },
      ),
    );
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/social_not_configured/);
    expect(called).toBe(false);
  });
});