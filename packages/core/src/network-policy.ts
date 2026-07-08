/**
 * SSRF network policy (P0-6) + response size limits (P1-21).
 *
 * The `browser.fetch` / `http.fetch` / `http.post` / `webhook.send` connectors
 * previously called `fetch()` on an arbitrary URL with no guard: an agent
 * could point them at loopback (`http://127.0.0.1:4100/...`), an RFC-1918
 * private address, a link-local cloud-metadata endpoint
 * (`169.254.169.254`, `metadata.google.internal`), or follow a redirect from
 * a public host to a private one — exfiltrating internal services or reading
 * the cloud metadata IAM credentials. `http`/`webhook` also buffered the
 * entire response body with no cap (memory-exhaustion vector).
 *
 * This module is the single shared chokepoint. `fetchWithNetworkPolicy`
 * resolves a URL the way a strict egress proxy would:
 *   1. Reject non-http(s) schemes (no `file:`, `ftp:`, `data:`).
 *   2. Classify the host — IP literals and special hostnames synchronously,
 *      other hostnames via DNS `lookup({all:true})` — and reject loopback,
 *      private (RFC 1918 + IPv6 ULA), link-local, and cloud-metadata targets.
 *      DNS resolution fails closed (an unresolvable host is rejected).
 *   3. Fetch with `redirect: 'manual'` and RE-VALIDATE every redirect target
 *      (so a public host that 302s to `127.0.0.1` is blocked at the hop).
 *   4. Stream the response body with a byte cap, truncating beyond it.
 *
 * Hostname DNS resolution closes the "public-looking hostname that resolves to
 * a private IP" bypass for the common case (a TOCTOU/DNS-rebinding gap between
 * our lookup and fetch's lookup remains — noted, not solved here).
 */
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { URL } from 'node:url';

export const DEFAULT_MAX_BYTES = 1_000_000;
export const DEFAULT_MAX_REDIRECTS = 5;
export const DEFAULT_TIMEOUT_MS = 8_000;

export type AddrClass = 'public' | 'loopback' | 'private' | 'linkLocal' | 'metadata';

/** Why a host was rejected. */
export function reasonForClass(c: AddrClass): string {
  switch (c) {
    case 'loopback': return 'loopback address';
    case 'private': return 'private-network address';
    case 'linkLocal': return 'link-local address';
    case 'metadata': return 'cloud metadata host';
    default: return 'blocked';
  }
}

function ipv4ToLong(ip: string): number {
  const p = ip.split('.').map((n) => Number(n) ?? 0);
  return ((((p[0] ?? 0) * 256) + (p[1] ?? 0)) * 256 + (p[2] ?? 0)) * 256 + (p[3] ?? 0);
}

function inRange(n: number, lo: string, hi: string): boolean {
  return n >= ipv4ToLong(lo) && n <= ipv4ToLong(hi);
}

function classifyIPv4(ip: string): AddrClass {
  const n = ipv4ToLong(ip);
  if (ip === '169.254.169.254') return 'metadata';
  if (inRange(n, '127.0.0.0', '127.255.255.255')) return 'loopback';
  if (inRange(n, '0.0.0.0', '0.255.255.255')) return 'loopback'; // 0.0.0.0/8 "this host"
  if (inRange(n, '10.0.0.0', '10.255.255.255')) return 'private';
  if (inRange(n, '172.16.0.0', '172.31.255.255')) return 'private';
  if (inRange(n, '192.168.0.0', '192.168.255.255')) return 'private';
  if (inRange(n, '169.254.0.0', '169.254.255.255')) return 'linkLocal';
  if (inRange(n, '100.64.0.0', '100.127.255.255')) return 'private'; // CGNAT
  return 'public';
}

function classifyIPv6(ip: string): AddrClass {
  const a = ip.toLowerCase().replace(/^::ffff:/, ''); // IPv4-mapped → strip
  if (a !== ip.toLowerCase() && isIP(a) === 4) return classifyIPv4(a);
  if (a === '::1') return 'loopback';
  if (a === '::') return 'loopback'; // unspecified
  if (a.startsWith('fc') || a.startsWith('fd')) return 'private'; // fc00::/7 ULA
  if (a.startsWith('fe8') || a.startsWith('fe9') || a.startsWith('fea') || a.startsWith('feb')) return 'linkLocal'; // fe80::/10
  return 'public';
}

function classifyAddr(addr: string): AddrClass {
  const v = isIP(addr);
  if (v === 4) return classifyIPv4(addr);
  if (v === 6) return classifyIPv6(addr);
  return 'public';
}

/**
 * Synchronously classify a host string (no DNS). IP literals and the special
 * hostnames `localhost` / `metadata.google.internal` are classified here; any
 * other hostname returns `'public'` and is deferred to DNS in `validateUrl`.
 * Exported for unit testing.
 */
export function classifyHost(host: string): AddrClass {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost')) return 'loopback';
  if (h === 'metadata.google.internal') return 'metadata';
  const v = isIP(h);
  if (v === 4 || v === 6) return classifyAddr(h);
  return 'public';
}

export type UrlValidation = { ok: true } | { ok: false; reason: string; host?: string };

/**
 * Validate that `raw` is an http(s) URL whose host is not a loopback / private
 * / link-local / metadata target. IP literals and special hostnames are
 * classified synchronously; other hostnames are resolved via DNS and EACH
 * resolved address is classified (fail closed on resolution failure).
 */
export async function validateUrl(raw: string): Promise<UrlValidation> {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, reason: 'invalid url' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, reason: `non-http(s) scheme: ${u.protocol}` };
  }
  const host = u.hostname.toLowerCase();
  const sync = classifyHost(host);
  if (sync !== 'public') return { ok: false, reason: reasonForClass(sync), host };

  // Hostname (not an IP literal) → resolve and classify every address.
  if (!isIP(host)) {
    try {
      const addrs = await lookup(host, { all: true });
      for (const a of addrs) {
        const c = classifyAddr(a.address);
        if (c !== 'public') return { ok: false, reason: `${reasonForClass(c)} (resolved from ${host})`, host };
      }
    } catch {
      return { ok: false, reason: `dns resolution failed for ${host}`, host };
    }
  }
  return { ok: true };
}

export interface NetworkPolicyOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  maxBytes?: number;
  maxRedirects?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface NetworkPolicyResult {
  success: boolean;
  status: number;
  statusText: string;
  body: string;
  truncated: boolean;
  finalUrl: string;
  redirects: string[];
  error?: string;
}

/** Read up to `maxBytes` from a web ReadableStream, truncating beyond it. */
async function readCappedBody(stream: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  if (!stream) return { text: '', truncated: false };
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total >= maxBytes) { truncated = true; break; }
      let v: Uint8Array = value;
      if (total + v.length > maxBytes) {
        v = v.slice(0, maxBytes - total);
        truncated = true;
      }
      chunks.push(v);
      total += v.length;
      if (truncated) break;
    }
  } finally {
    try { reader.releaseLock(); } catch { /* already released */ }
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { merged.set(c, off); off += c.length; }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(merged), truncated };
}

/**
 * Fetch `url` through the SSRF network policy: scheme + host validation (with
 * DNS), manual redirect following with per-hop re-validation, and a streamed
 * capped body. Returns a structured result; never throws (errors are surfaced
 * as `{ success: false, error }`).
 */
export async function fetchWithNetworkPolicy(url: string, opts: NetworkPolicyOptions = {}): Promise<NetworkPolicyResult> {
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = opts.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  if (opts.signal) opts.signal.addEventListener('abort', () => ctrl.abort(), { once: true });

  let current = url;
  const redirects: string[] = [];
  try {
    for (let hop = 0; hop <= maxRedirects; hop++) {
      const check = await validateUrl(current);
      if (!check.ok) {
        return { success: false, status: 0, statusText: '', body: '', truncated: false, finalUrl: current, redirects, error: `blocked: ${check.reason}` };
      }
      let res: Response;
      try {
        res = await fetch(current, {
          method: opts.method ?? 'GET',
          headers: opts.headers,
          body: opts.body,
          redirect: 'manual',
          signal: ctrl.signal,
        });
      } catch (err) {
        return { success: false, status: 0, statusText: '', body: '', truncated: false, finalUrl: current, redirects, error: (err as Error).message };
      }

      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) {
          return { success: res.ok, status: res.status, statusText: res.statusText, body: '', truncated: false, finalUrl: current, redirects, error: 'redirect without location' };
        }
        const next = new URL(loc, current).toString();
        redirects.push(next);
        current = next;
        if (hop === maxRedirects) {
          return { success: false, status: res.status, statusText: res.statusText, body: '', truncated: false, finalUrl: current, redirects, error: 'blocked: too many redirects' };
        }
        continue;
      }

      const body = await readCappedBody(res.body, maxBytes);
      return {
        success: res.ok,
        status: res.status,
        statusText: res.statusText,
        body: body.text,
        truncated: body.truncated,
        finalUrl: current,
        redirects,
        error: res.ok ? undefined : `${res.status} ${res.statusText}`,
      };
    }
    return { success: false, status: 0, statusText: '', body: '', truncated: false, finalUrl: current, redirects, error: 'blocked: too many redirects' };
  } finally {
    clearTimeout(timer);
  }
}