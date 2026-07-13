/**
 * Review item 10 — SSRF hardening regression tests.
 *
 * The three concrete fixes this file locks in:
 *   (a) `classifyIPv6` now expands IPv4-mapped / IPv4-compatible IPv6 in ALL
 *       forms (dotted AND hex) — the OLD code only stripped a literal
 *       `::ffff:` prefix, so the hex shorthand `::ffff:7f00:1` (= 127.0.0.1)
 *       slipped through as `public`. Same for the deprecated IPv4-compatible
 *       `::7f00:1`. Both now classify as loopback.
 *   (b) `classifyIPv4` now blocks reserved / multicast / documentation /
 *       benchmark ranges (224.0.0.0/4, 240.0.0.0/4, TEST-NET 1-3, 198.18.0.0/15).
 *   (c) `readCappedBody` now CANCELS the stream once the byte cap is hit (the
 *       old code only released the reader lock, so the producer kept pushing
 *       bytes into a buffered socket).
 *   (d) `fetchWithNetworkPolicy` now resolves a hostname ONCE and PINS the
 *       validated public IP into the connection (with the original `Host`
 *       header), closing the DNS-rebinding TOCTOU for plaintext HTTP. HTTPS
 *       is now pinned the SAME way: the original hostname is kept for TLS SNI
 *       and certificate hostname verification, while a connection-time `lookup`
 *       forces the socket onto the already-validated address (no second DNS
 *       lookup that could rebind). This file asserts the HTTPS path routes
 *       through that pinned transport (NOT global `fetch`) and still FAILS
 *       CLOSED on a private or mixed public/private resolution.
 *
 * DNS is mocked (`vi.mock('node:dns/promises')`) so the rebinding scenarios are
 * deterministic and need no network. The unit under test is the real
 * `fetchWithNetworkPolicy` / `validateUrl` / `classifyHost`; `globalThis.fetch`
 * is stubbed only to record the pinned URL + Host header (external boundary).
 */
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { classifyHost, validateUrl, fetchWithNetworkPolicy, HTTPS_TOCTOU_NOTE } from '@jak-shield/core';

// Mock `node:dns/promises` so hostname resolution is deterministic. vi.hoisted
// keeps the mock fn reference stable across the hoisted vi.mock factory.
const { lookupMock, httpsRequestMock } = vi.hoisted(() => ({
  lookupMock: vi.fn(),
  httpsRequestMock: vi.fn(),
}));
vi.mock('node:dns/promises', () => ({ lookup: lookupMock }));
// HTTPS hostnames are pinned at connection time through `requestWithPinnedAddress`
// (node:https), not the global `fetch`. Mock node:https/node:http so the HTTPS
// integration path is deterministic and never opens a real socket. HTTP tests
// still stub `globalThis.fetch`, which this mock leaves untouched.
vi.mock('node:https', () => ({ request: httpsRequestMock }));
vi.mock('node:http', () => ({ request: httpsRequestMock }));

afterEach(() => {
  vi.unstubAllGlobals();
  lookupMock.mockReset();
  httpsRequestMock.mockReset();
});

describe('review item 10(a) — IPv4-mapped IPv6 in hex form is caught', () => {
  it('classifies ::ffff:7f00:1 (hex v4-mapped 127.0.0.1) as loopback, not public', () => {
    // The headline bug: the old classifyIPv6 only stripped a literal `::ffff:`
    // prefix, so the hex shorthand slipped through as 'public'.
    expect(classifyHost('::ffff:7f00:1')).toBe('loopback');
  });

  it('classifies the dotted v4-mapped form too', () => {
    expect(classifyHost('::ffff:127.0.0.1')).toBe('loopback');
    expect(classifyHost('::ffff:10.0.0.1')).toBe('private');
    expect(classifyHost('::ffff:169.254.169.254')).toBe('metadata');
  });

  it('classifies the deprecated IPv4-compatible form (::a.b.c.d / ::hex)', () => {
    expect(classifyHost('::127.0.0.1')).toBe('loopback');
    expect(classifyHost('::7f00:1')).toBe('loopback');
    expect(classifyHost('::10.0.0.1')).toBe('private');
  });

  it('still classifies native IPv6 loopback / ULA / link-local', () => {
    expect(classifyHost('::1')).toBe('loopback');
    expect(classifyHost('::')).toBe('loopback'); // unspecified → loopback (fail-closed)
    expect(classifyHost('fd12:3456::1')).toBe('private');
    expect(classifyHost('fe80::1')).toBe('linkLocal');
  });

  it('validateUrl blocks the hex v4-mapped loopback URL', async () => {
    const r = await validateUrl('http://[::ffff:7f00:1]/admin/keys');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('loopback');
  });
});

describe('review item 10(b) — reserved / multicast IPv4 ranges blocked', () => {
  it('blocks multicast 224.0.0.0/4', () => {
    expect(classifyHost('224.0.0.1')).toBe('reserved');
    expect(classifyHost('239.255.255.255')).toBe('reserved');
  });

  it('blocks reserved 240.0.0.0/4', () => {
    expect(classifyHost('240.0.0.1')).toBe('reserved');
    expect(classifyHost('255.255.255.255')).toBe('reserved');
  });

  it('blocks documentation TEST-NET ranges (no real service lives here)', () => {
    expect(classifyHost('192.0.2.1')).toBe('reserved'); // TEST-NET-1
    expect(classifyHost('198.51.100.1')).toBe('reserved'); // TEST-NET-2
    expect(classifyHost('203.0.113.1')).toBe('reserved'); // TEST-NET-3
  });

  it('blocks benchmark 198.18.0.0/15', () => {
    expect(classifyHost('198.18.0.1')).toBe('reserved');
    expect(classifyHost('198.19.255.255')).toBe('reserved');
  });

  it('validateUrl blocks a multicast target', async () => {
    const r = await validateUrl('http://224.0.0.1/stream');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('reserved');
  });

  it('still passes genuine public IPv4', () => {
    expect(classifyHost('8.8.8.8')).toBe('public');
    expect(classifyHost('1.1.1.1')).toBe('public');
    expect(classifyHost('104.16.0.1')).toBe('public');
  });
});

describe('review item 10(c) — readCappedBody cancels the stream on truncation', () => {
  it('cancels the producer once the byte cap is hit', async () => {
    let cancelled = false;
    vi.stubGlobal('fetch', async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(ctl) {
          // Push one big chunk and DO NOT close — the producer keeps the
          // stream open. The cap must CANCEL it (old code only released the
          // reader lock, leaving the producer pushing into a buffered socket).
          ctl.enqueue(new TextEncoder().encode('x'.repeat(5000)));
        },
        cancel() {
          cancelled = true;
        },
      });
      return new Response(stream, { status: 200, statusText: 'OK' });
    });

    const res = await fetchWithNetworkPolicy('http://8.8.8.8/big', { maxBytes: 100 });
    expect(res.truncated).toBe(true);
    expect(res.body.length).toBe(100);
    // The stream's cancel callback fired — the producer was told to stop.
    expect(cancelled).toBe(true);
  });

  it('does not cancel a stream that completes under the cap', async () => {
    let cancelled = false;
    vi.stubGlobal('fetch', async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(ctl) {
          ctl.enqueue(new TextEncoder().encode('hello'));
          ctl.close();
        },
        cancel() {
          cancelled = true;
        },
      });
      return new Response(stream, { status: 200, statusText: 'OK' });
    });

    const res = await fetchWithNetworkPolicy('http://8.8.8.8/small', { maxBytes: 1000 });
    expect(res.truncated).toBe(false);
    expect(res.body).toBe('hello');
    expect(cancelled).toBe(false);
  });
});

describe('review item 10(d) — resolve-once IP pin closes the HTTP TOCTOU', () => {
  let fetchCalls: Array<{ url: string; headers?: Record<string, string> }> = [];

  beforeEach(() => {
    fetchCalls = [];
  });

  it('pins the validated public IP into the fetch URL and preserves the Host header (HTTP)', async () => {
    // DNS resolves rebind.test → a public IP. fetchWithNetworkPolicy must hand
    // fetch the IP-LITERAL url (not the hostname) + Host: rebind.test, so the
    // connection lands on the IP WE validated — a second DNS lookup cannot
    // rebind it to a private address.
    lookupMock.mockResolvedValue([{ address: '8.8.8.8', family: 4 }]);
    vi.stubGlobal('fetch', async (url: string, opts?: { headers?: Record<string, string> }) => {
      fetchCalls.push({ url, headers: opts?.headers });
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });

    const res = await fetchWithNetworkPolicy('http://rebind.test/path', { maxBytes: 1000 });
    expect(res.success).toBe(true);
    expect(fetchCalls).toHaveLength(1);
    expect(fetchCalls[0]!.url).toBe('http://8.8.8.8/path');
    expect(fetchCalls[0]!.headers?.host).toBe('rebind.test');
    // DNS was resolved exactly once for the hop (no per-hop re-lookup).
    expect(lookupMock).toHaveBeenCalledTimes(1);
  });

  it('fails closed when DNS resolves a hostname to a loopback address (rebind to 127.0.0.1)', async () => {
    lookupMock.mockResolvedValue([{ address: '127.0.0.1', family: 4 }]);
    vi.stubGlobal('fetch', async (url: string) => {
      fetchCalls.push({ url });
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });

    const res = await fetchWithNetworkPolicy('http://rebind.test/path', { maxBytes: 1000 });
    expect(res.success).toBe(false);
    expect(res.error).toContain('loopback');
    expect(fetchCalls).toHaveLength(0); // never reached the network
  });

  it('fails closed when DNS returns mixed public + private A records (rebind setup)', async () => {
    // A host advertising BOTH public and private addresses is the classic
    // DNS-rebinding setup. The strict policy rejects the whole host.
    lookupMock.mockResolvedValue([
      { address: '8.8.8.8', family: 4 },
      { address: '10.0.0.1', family: 4 },
    ]);
    vi.stubGlobal('fetch', async (url: string) => {
      fetchCalls.push({ url });
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });

    const res = await fetchWithNetworkPolicy('http://rebind.test/path', { maxBytes: 1000 });
    expect(res.success).toBe(false);
    expect(res.error).toContain('private');
    expect(fetchCalls).toHaveLength(0);
  });

  it('fails closed on DNS resolution failure', async () => {
    lookupMock.mockRejectedValue(new Error('ENOTFOUND'));
    vi.stubGlobal('fetch', async (url: string) => {
      fetchCalls.push({ url });
      return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
    });

    const res = await fetchWithNetworkPolicy('http://rebind.test/path', { maxBytes: 1000 });
    expect(res.success).toBe(false);
    expect(res.error).toContain('dns resolution failed');
    expect(fetchCalls).toHaveLength(0);
  });
});

describe('review item 10(d) — HTTPS is pinned at connection time (DNS-rebinding TOCTOU closed)', () => {
  let fetchCalls: Array<{ url: string; headers?: Record<string, string> }>;
  let pinnedCalls: Array<Record<string, unknown>>;

  beforeEach(() => {
    fetchCalls = [];
    pinnedCalls = [];
  });

  // Make the mocked node:https request "succeed" with a 200 body, recording the
  // options the pinned transport passed (servername, hostname, Host header, and
  // the connection-time `lookup`). A real HTTPS response emits Buffer chunks,
  // so the mock emits a Buffer too (a string chunk would not be a Uint8Array).
  const installPinnedOk = () => {
    httpsRequestMock.mockImplementation(
      (options: Record<string, unknown>, onResponse: (res: Readable) => void) => {
        pinnedCalls.push(options);
        const req = new EventEmitter() as EventEmitter & {
          write: ReturnType<typeof vi.fn>;
          end: () => void;
          destroy: ReturnType<typeof vi.fn>;
        };
        req.write = vi.fn();
        req.destroy = vi.fn();
        req.end = () => {
          const res = Readable.from([Buffer.from('ok')]) as Readable & {
            statusCode?: number;
            statusMessage?: string;
            headers?: Record<string, string>;
          };
          res.statusCode = 200;
          res.statusMessage = 'OK';
          res.headers = { 'content-type': 'text/plain' };
          onResponse(res);
        };
        return req;
      },
    );
  };

  const fetchOk = async (url: string, opts?: { headers?: Record<string, string> }) => {
    fetchCalls.push({ url, headers: opts?.headers });
    return { ok: true, status: 200, statusText: 'OK', body: null } as unknown as Response;
  };

  it('documents that HTTPS is pinned while preserving TLS identity', () => {
    expect(HTTPS_TOCTOU_NOTE).toMatch(/pinned|validated address/i);
    expect(HTTPS_TOCTOU_NOTE).toMatch(/SNI|certificate/i);
  });

  it('routes HTTPS through the pinned transport (NOT global fetch), preserving SNI + Host', async () => {
    lookupMock.mockResolvedValue([{ address: '8.8.8.8', family: 4 }]);
    installPinnedOk();
    const fetchSpy = vi.fn(fetchOk);
    vi.stubGlobal('fetch', fetchSpy);

    const res = await fetchWithNetworkPolicy('https://rebind.test:8443/path?q=1', { maxBytes: 1000 });

    expect(res.success).toBe(true);
    expect(fetchSpy).not.toHaveBeenCalled(); // HTTPS does NOT use global fetch
    expect(pinnedCalls).toHaveLength(1); // it uses the pinned transport
    const opts = pinnedCalls[0]!;
    expect(opts.hostname).toBe('rebind.test'); // original hostname kept
    expect(opts.servername).toBe('rebind.test'); // SNI = original hostname → cert check intact
    expect(opts.port).toBe('8443');
    expect(opts.path).toBe('/path?q=1');
    expect(opts.headers).toMatchObject({ host: 'rebind.test:8443' }); // original Host preserved
    // The connection-time lookup must return ONLY the validated IP — never a
    // second DNS lookup that could rebind to a private address.
    const lookup = opts.lookup as (
      hostname: string,
      options: unknown,
      cb: (err: NodeJS.ErrnoException | null, address: string) => void,
    ) => void;
    const looked = await new Promise<string>((resolve, reject) =>
      lookup('rebind.test', {}, (err, address) => (err ? reject(err) : resolve(address as string))),
    );
    expect(looked).toBe('8.8.8.8');
  });

  it('FAILS CLOSED before transport when HTTPS resolves to a private address', async () => {
    lookupMock.mockResolvedValue([{ address: '127.0.0.1', family: 4 }]);
    const fetchSpy = vi.fn(fetchOk);
    vi.stubGlobal('fetch', fetchSpy);

    const res = await fetchWithNetworkPolicy('https://rebind.test/path', { maxBytes: 1000 });

    expect(res.success).toBe(false);
    expect(res.error).toContain('loopback');
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(httpsRequestMock).not.toHaveBeenCalled(); // rejected before any transport
  });

  it('FAILS CLOSED on a mixed public/private DNS answer', async () => {
    // One public + one loopback address: any forbidden address fails the whole
    // answer closed, so the pinned transport never opens.
    lookupMock.mockResolvedValue([
      { address: '8.8.8.8', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ]);
    const fetchSpy = vi.fn(fetchOk);
    vi.stubGlobal('fetch', fetchSpy);

    const res = await fetchWithNetworkPolicy('https://rebind.test/path', { maxBytes: 1000 });

    expect(res.success).toBe(false);
    expect(res.error).toContain('loopback');
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(httpsRequestMock).not.toHaveBeenCalled();
  });
});