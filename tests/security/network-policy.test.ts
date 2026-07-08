/**
 * P0-6 SSRF network policy + P1-21 response limits.
 *
 * Closes the gap where `browser.fetch` / `http.fetch` / `http.post` /
 * `webhook.send` called bare `fetch()` on an arbitrary URL: an agent could
 * reach loopback, an RFC-1918 private address, a link-local cloud-metadata
 * endpoint, or follow a redirect from a public host to a private one —
 * exfiltrating internal services or reading cloud IAM credentials. `http` and
 * `webhook` also buffered the whole response with no cap.
 *
 * The fix is a shared chokepoint in `@jak-shield/core`:
 *   - `validateUrl(url)` / `classifyHost(host)` — scheme + loopback / private /
 *     link-local / metadata classification (IP literals + special hostnames
 *     synchronously; other hostnames via DNS, fail-closed).
 *   - `fetchWithNetworkPolicy(url, opts)` — validates each hop, follows
 *     redirects manually with per-hop re-validation, streams the body with a
 *     byte cap (truncating beyond it).
 *
 * No mocks of the unit under test: the real `classifyHost` / `validateUrl` /
 * `fetchWithNetworkPolicy`. `globalThis.fetch` is stubbed ONLY to serve
 * controlled redirect + oversize responses without a network round-trip — it
 * is an external boundary, not the unit under test. Validation cases use IP
 * literals and the special hostnames so no DNS lookup (and no network) is
 * needed.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { classifyHost, validateUrl, fetchWithNetworkPolicy } from '@jak-shield/core';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('P0-6 host classification (synchronous, no DNS)', () => {
  it('rejects loopback IPs and the localhost hostname', () => {
    expect(classifyHost('127.0.0.1')).toBe('loopback');
    expect(classifyHost('127.1.2.3')).toBe('loopback');
    expect(classifyHost('127.255.255.255')).toBe('loopback');
    expect(classifyHost('0.0.0.0')).toBe('loopback');
    expect(classifyHost('localhost')).toBe('loopback');
    expect(classifyHost('api.localhost')).toBe('loopback');
  });

  it('rejects RFC-1918 private ranges', () => {
    expect(classifyHost('10.0.0.1')).toBe('private');
    expect(classifyHost('10.255.255.255')).toBe('private');
    expect(classifyHost('172.16.0.1')).toBe('private');
    expect(classifyHost('172.31.255.255')).toBe('private');
    expect(classifyHost('192.168.1.1')).toBe('private');
    expect(classifyHost('192.168.0.1')).toBe('private');
  });

  it('rejects link-local and cloud-metadata hosts', () => {
    expect(classifyHost('169.254.169.254')).toBe('metadata'); // AWS / Azure / GCP IMDS
    expect(classifyHost('169.254.170.2')).toBe('linkLocal'); // ECS task metadata
    expect(classifyHost('169.254.0.1')).toBe('linkLocal');
    expect(classifyHost('metadata.google.internal')).toBe('metadata');
  });

  it('classifies IPv6 loopback / ULA / link-local', () => {
    expect(classifyHost('::1')).toBe('loopback');
    expect(classifyHost('::')).toBe('loopback');
    expect(classifyHost('fd12:3456::1')).toBe('private'); // ULA
    expect(classifyHost('fe80::1')).toBe('linkLocal');
    expect(classifyHost('::ffff:127.0.0.1')).toBe('loopback'); // v4-mapped
  });

  it('passes through public IPs and defers unknown hostnames to DNS', () => {
    expect(classifyHost('8.8.8.8')).toBe('public');
    expect(classifyHost('1.1.1.1')).toBe('public');
    // A non-IP, non-special hostname is not classified synchronously — DNS in
    // validateUrl decides it.
    expect(classifyHost('example.com')).toBe('public');
  });
});

describe('P0-6 validateUrl — loopback / metadata / private blocked before fetch', () => {
  it('blocks loopback URLs', async () => {
    const r = await validateUrl('http://127.0.0.1:4100/admin/keys');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('loopback');
  });

  it('blocks the localhost hostname', async () => {
    const r = await validateUrl('http://localhost:4100/admin/keys');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('loopback');
  });

  it('blocks the AWS/GCP cloud-metadata endpoint', async () => {
    const r = await validateUrl('http://169.254.169.254/latest/meta-data/iam/security-credentials/');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('metadata');
  });

  it('blocks metadata.google.internal', async () => {
    const r = await validateUrl('http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('metadata');
  });

  it('blocks private-network addresses', async () => {
    const r = await validateUrl('http://192.168.1.1/cgi-bin/admin');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('private');
  });

  it('blocks non-http(s) schemes (no file:/ftp:/data:)', async () => {
    const r = await validateUrl('file:///etc/passwd');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('non-http');
  });

  it('allows public IP-literal URLs (no DNS needed)', async () => {
    const r = await validateUrl('https://1.1.1.1/');
    expect(r.ok).toBe(true);
  });
});

describe('P0-6 fetchWithNetworkPolicy — SSRF enforcement at the hop', () => {
  let fetchCalls: string[] = [];

  beforeEach(() => {
    fetchCalls = [];
    vi.stubGlobal('fetch', async (url: string) => {
      fetchCalls.push(url);
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });
  });

  it('blocks a loopback URL WITHOUT calling fetch (egress blocked pre-flight)', async () => {
    const res = await fetchWithNetworkPolicy('http://127.0.0.1:4100/admin/keys', { maxBytes: 1000 });
    expect(res.success).toBe(false);
    expect(res.error).toContain('loopback');
    expect(fetchCalls).toHaveLength(0); // never reached the network
  });

  it('blocks a redirect from a public host to a loopback target at the hop', async () => {
    vi.stubGlobal('fetch', async (url: string) => {
      fetchCalls.push(url);
      if (url === 'http://8.8.8.8/redir') {
        return new Response(null, { status: 302, headers: { location: 'http://127.0.0.1:4100/admin/keys' } });
      }
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });

    const res = await fetchWithNetworkPolicy('http://8.8.8.8/redir', { maxBytes: 1000 });
    expect(res.success).toBe(false);
    expect(res.error).toContain('loopback');
    expect(res.redirects).toContain('http://127.0.0.1:4100/admin/keys');
    // The public host WAS fetched; the loopback redirect target was NOT.
    expect(fetchCalls).toEqual(['http://8.8.8.8/redir']);
  });

  it('blocks a redirect to the cloud-metadata endpoint', async () => {
    vi.stubGlobal('fetch', async (url: string) => {
      fetchCalls.push(url);
      if (url === 'http://8.8.8.8/r') {
        return new Response(null, { status: 301, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
      }
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });

    const res = await fetchWithNetworkPolicy('http://8.8.8.8/r', { maxBytes: 1000 });
    expect(res.success).toBe(false);
    expect(res.error).toContain('metadata');
    expect(fetchCalls).toEqual(['http://8.8.8.8/r']);
  });
});

describe('P1-21 fetchWithNetworkPolicy — response size cap', () => {
  it('truncates a response body beyond maxBytes', async () => {
    const big = 'x'.repeat(5000);
    vi.stubGlobal('fetch', async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(ctl) {
          ctl.enqueue(new TextEncoder().encode(big));
          ctl.close();
        },
      });
      return new Response(stream, { status: 200, statusText: 'OK' });
    });

    const res = await fetchWithNetworkPolicy('http://8.8.8.8/big', { maxBytes: 100 });
    expect(res.success).toBe(true);
    expect(res.truncated).toBe(true);
    expect(res.body.length).toBe(100);
    expect(res.body).toBe('x'.repeat(100));
  });

  it('does not mark a body under the cap as truncated', async () => {
    vi.stubGlobal('fetch', async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(ctl) {
          ctl.enqueue(new TextEncoder().encode('hello'));
          ctl.close();
        },
      });
      return new Response(stream, { status: 200, statusText: 'OK' });
    });

    const res = await fetchWithNetworkPolicy('http://8.8.8.8/small', { maxBytes: 1000 });
    expect(res.success).toBe(true);
    expect(res.truncated).toBe(false);
    expect(res.body).toBe('hello');
  });

  it('truncates correctly when the cap falls mid-chunk', async () => {
    vi.stubGlobal('fetch', async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(ctl) {
          ctl.enqueue(new TextEncoder().encode('aaaaa')); // 5
          ctl.enqueue(new TextEncoder().encode('bbbbb')); // 5  → cap at 8 → "aaaaabbb"
          ctl.close();
        },
      });
      return new Response(stream, { status: 200, statusText: 'OK' });
    });

    const res = await fetchWithNetworkPolicy('http://8.8.8.8/mid', { maxBytes: 8 });
    expect(res.truncated).toBe(true);
    expect(res.body).toBe('aaaaabbb');
    expect(res.body.length).toBe(8);
  });
});

describe('P0-6 the real connectors route through the network policy', () => {
  // Drive the actual browser.fetch / http.fetch / webhook.send connectors so a
  // regression that bypasses fetchWithNetworkPolicy is caught here, not only in
  // the policy unit tests.
  let fetchCalls: string[] = [];

  beforeEach(() => {
    fetchCalls = [];
    vi.stubGlobal('fetch', async (url: string) => {
      fetchCalls.push(url);
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });
  });

  it('browser.fetch blocks a loopback target and never reaches fetch', async () => {
    const { registerAllConnectors } = await import('@jak-shield/connectors-bundle');
    const { getConnectorTool, clearConnectorRegistry } = await import('@jak-shield/connectors-registry');
    try {
      clearConnectorRegistry();
      registerAllConnectors();
      const tool = getConnectorTool('browser.fetch');
      expect(tool).not.toBeNull();
      const res = await tool!.execute({ url: 'http://127.0.0.1:4100/admin/keys' });
      expect((res as { success: boolean }).success).toBe(false);
      expect(String((res as { error?: string }).error)).toContain('loopback');
      expect(fetchCalls).toHaveLength(0);
    } finally {
      clearConnectorRegistry();
    }
  });

  it('http.post blocks a metadata endpoint and never reaches fetch', async () => {
    const { registerAllConnectors } = await import('@jak-shield/connectors-bundle');
    const { getConnectorTool, clearConnectorRegistry } = await import('@jak-shield/connectors-registry');
    try {
      clearConnectorRegistry();
      registerAllConnectors();
      const tool = getConnectorTool('http.post');
      expect(tool).not.toBeNull();
      const res = await tool!.execute({ url: 'http://169.254.169.254/latest/meta-data/', body: { x: 1 } });
      expect((res as { success: boolean }).success).toBe(false);
      expect(String((res as { error?: string }).error)).toContain('metadata');
      expect(fetchCalls).toHaveLength(0);
    } finally {
      clearConnectorRegistry();
    }
  });

  it('webhook.send blocks a private-network target and never reaches fetch', async () => {
    const { registerAllConnectors } = await import('@jak-shield/connectors-bundle');
    const { getConnectorTool, clearConnectorRegistry } = await import('@jak-shield/connectors-registry');
    try {
      clearConnectorRegistry();
      registerAllConnectors();
      const tool = getConnectorTool('webhook.send');
      expect(tool).not.toBeNull();
      const res = await tool!.execute({ url: 'http://192.168.1.1/hook', payload: { e: 1 } });
      expect((res as { success: boolean }).success).toBe(false);
      expect(String((res as { error?: string }).error)).toContain('private');
      expect(fetchCalls).toHaveLength(0);
    } finally {
      clearConnectorRegistry();
    }
  });
});