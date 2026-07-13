/**
 * SSRF network policy (P0-6) + response size limits (P1-21) + review item 10
 * (IPv4-mapped-IPv6 hex normalization, reserved/multicast ranges, stream cancel
 * on truncation, and a resolve-once IP pin that closes the DNS-rebinding TOCTOU
 * for plaintext HTTP).
 *
 * The `browser.fetch` / `http.fetch` / `http.post` / `webhook.send` connectors
 * previously called `fetch()` on an arbitrary URL with no guard: an agent could
 * point them at loopback, an RFC-1918 private address, a link-local cloud-metadata
 * endpoint, or follow a redirect from a public host to a private one —
 * exfiltrating internal services or reading cloud IAM credentials. `http`/
 * `webhook` also buffered the whole response body with no cap.
 *
 * This module is the single shared chokepoint. `fetchWithNetworkPolicy` resolves
 * a URL the way a strict egress proxy would:
 *   1. Reject non-http(s) schemes (no `file:`, `ftp:`, `data:`).
 *   2. Classify the host — IP literals and special hostnames synchronously,
 *      other hostnames via DNS `lookup({all:true})` — and reject loopback,
 *      private (RFC 1918 + IPv6 ULA), link-local, reserved/multicast, and
 *      cloud-metadata targets. DNS resolution fails closed.
 *   3. Review item 10 — PIN the validated IP into the connection: when the host
 *      is a (public-looking) hostname, resolve it ONCE here, pick a validated
 *      public IP, and hand `fetch` an IP-literal URL with the original `Host`
 *      header. `fetch` then connects to the IP WE validated (not a second DNS
 *      lookup that could rebind to a private address). This closes the TOCTOU/
 *      DNS-rebinding gap for HTTP. HTTPS uses a connection-time pinned lookup
 *      while keeping the original hostname for SNI and certificate validation.
 *   4. Fetch with `redirect: 'manual'` and RE-VALIDATE every redirect target
 *      (so a public host that 302s to `127.0.0.1` is blocked at the hop).
 *   5. Stream the response body with a byte cap, CANCELLING the stream once the
 *      cap is hit (review item 10: the old code released the reader lock without
 *      cancelling, so the producer kept pushing bytes into a buffered socket).
 */
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { URL } from 'node:url';
import { requestWithPinnedAddress } from './pinned-http.js';

export const DEFAULT_MAX_BYTES = 1_000_000;
export const DEFAULT_MAX_REDIRECTS = 5;
export const DEFAULT_TIMEOUT_MS = 8_000;

export type AddrClass = 'public' | 'loopback' | 'private' | 'linkLocal' | 'metadata' | 'reserved';

/** Why a host was rejected. */
export function reasonForClass(c: AddrClass): string {
  switch (c) {
    case 'loopback': return 'loopback address';
    case 'private': return 'private-network address';
    case 'linkLocal': return 'link-local address';
    case 'metadata': return 'cloud metadata host';
    case 'reserved': return 'reserved/multicast address';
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
  // Review item 10 — reserved / multicast / documentation / benchmark ranges
  // (no routeable public service legitimately lives here; block pre-flight).
  if (inRange(n, '224.0.0.0', '239.255.255.255')) return 'reserved'; // multicast 224.0.0.0/4
  if (inRange(n, '240.0.0.0', '255.255.255.255')) return 'reserved'; // reserved 240.0.0.0/4
  if (inRange(n, '192.0.2.0', '192.0.2.255')) return 'reserved'; // TEST-NET-1 (doc)
  if (inRange(n, '198.51.100.0', '198.51.100.255')) return 'reserved'; // TEST-NET-2 (doc)
  if (inRange(n, '203.0.113.0', '203.0.113.255')) return 'reserved'; // TEST-NET-3 (doc)
  if (inRange(n, '198.18.0.0', '198.19.255.255')) return 'reserved'; // benchmark 198.18.0.0/15
  return 'public';
}

/**
 * Expand an IPv6 string to 8 canonical 4-hex-digit groups (no `::`). Returns
 * null when the address cannot be expanded. Handles an embedded IPv4 tail
 * (`::ffff:127.0.0.1`, `::192.0.2.1`) by converting it to its two hextets.
 * Review item 10 — the old `classifyIPv6` only stripped a literal `::ffff:`
 * prefix and so missed the HEX form `::ffff:7f00:1` (= 127.0.0.1), letting a
 * loopback address slip through as public. Expanding first makes the
 * IPv4-mapped / IPv4-compatible forms parse uniformly.
 */
function expandIPv6(ip: string): string[] | null {
  const noZone = ip.toLowerCase().split('%')[0]!; // drop zone id; split yields ≥1
  const hasDoubleColon = noZone.includes('::');
  let leftStr = '';
  let rightStr = '';
  if (hasDoubleColon) {
    const parts = noZone.split('::');
    if (parts.length !== 2) return null; // only one `::` allowed
    leftStr = parts[0] ?? '';
    rightStr = parts[1] ?? '';
  } else {
    leftStr = noZone;
  }
  const left = leftStr ? leftStr.split(':') : [];
  const right = rightStr ? rightStr.split(':') : [];
  // An IPv4 dotted tail may appear at the very end (right when `::` is present,
  // left otherwise); it occupies the final two hextet slots. Return (rather
  // than closure-mutate) so TS can narrow the result inside the guards below.
  const pullIpv4Tail = (arr: string[]): string | null => {
    if (!arr.length) return null;
    const last = arr[arr.length - 1];
    if (last !== undefined && last.includes('.')) return arr.pop() ?? null;
    return null;
  };
  const tail = pullIpv4Tail(right) ?? (!hasDoubleColon ? pullIpv4Tail(left) : null);
  let tailOctets: [number, number, number, number] | null = null;
  if (tail !== null) {
    const octets = tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    tailOctets = [octets[0] ?? 0, octets[1] ?? 0, octets[2] ?? 0, octets[3] ?? 0];
  }
  const leftLen = left.length;
  const rightLen = right.length + (tailOctets !== null ? 2 : 0);
  const total = leftLen + rightLen;
  if (total > 8) return null;
  const fill = 8 - total;
  const groups: string[] = [];
  for (const g of left) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(g.padStart(4, '0'));
  }
  for (let i = 0; i < fill; i++) groups.push('0000');
  for (const g of right) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(g.padStart(4, '0'));
  }
  if (tailOctets !== null) {
    const [a, b, c, d] = tailOctets;
    groups.push(((a << 8) | b).toString(16).padStart(4, '0'));
    groups.push(((c << 8) | d).toString(16).padStart(4, '0'));
  }
  if (groups.length !== 8) return null;
  return groups;
}

/** Reconstruct the IPv4 string from the final two hextets (for mapped/compat). */
function ipv4FromTail(groups: string[]): string {
  const hi = groups[6]!;
  const lo = groups[7]!;
  return `${parseInt(hi.slice(0, 2), 16)}.${parseInt(hi.slice(2, 4), 16)}.${parseInt(lo.slice(0, 2), 16)}.${parseInt(lo.slice(2, 4), 16)}`;
}

function isAllZero(groups: string[], from = 0, to = 8): boolean {
  for (let i = from; i < to; i++) if (groups[i] !== '0000') return false;
  return true;
}

function classifyIPv6(ip: string): AddrClass {
  const groups = expandIPv6(ip);
  if (!groups) {
    // isIP already confirmed 6, so this is a defensive fallback. Preserve the
    // pre-item-10 best-effort behaviour (strip ::ffff: dotted only).
    const a = ip.toLowerCase().replace(/^::ffff:/, '');
    if (a !== ip.toLowerCase() && isIP(a) === 4) return classifyIPv4(a);
    if (a === '::1' || a === '::') return 'loopback';
    if (a.startsWith('fc') || a.startsWith('fd')) return 'private';
    if (a.startsWith('fe8') || a.startsWith('fe9') || a.startsWith('fea') || a.startsWith('feb')) return 'linkLocal';
    if (a.startsWith('ff')) return 'reserved'; // IPv6 multicast ff00::/8
    return 'public';
  }
  // ::1 loopback
  if (isAllZero(groups, 0, 7) && groups[7] === '0001') return 'loopback';
  // :: unspecified
  if (isAllZero(groups)) return 'loopback';
  // IPv4-mapped: ::ffff:a.b.c.d  → groups[0..5] = 0,0,0,0,0,ffff
  const isMapped = isAllZero(groups, 0, 5) && groups[5] === 'ffff';
  // IPv4-compatible (deprecated): ::a.b.c.d  → groups[0..5] all zero, tail non-zero
  const isCompat = !isMapped && isAllZero(groups, 0, 6) && !(groups[6] === '0000' && groups[7] === '0000');
  if (isMapped || isCompat) return classifyIPv4(ipv4FromTail(groups));
  // ULA fc00::/7
  if (groups[0]!.startsWith('fc') || groups[0]!.startsWith('fd')) return 'private';
  // link-local fe80::/10
  if (groups[0]!.startsWith('fe8') || groups[0]!.startsWith('fe9') || groups[0]!.startsWith('fea') || groups[0]!.startsWith('feb')) return 'linkLocal';
  // IPv6 multicast ff00::/8 is never a valid public unicast egress target.
  if (groups[0]!.startsWith('ff')) return 'reserved';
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
 * other hostname returns `'public'` and is deferred to DNS in `validateUrl` /
 * `prepareFetchTarget`. Exported for unit testing.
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
 * Validate that `raw` is an http(s) URL whose host is not a loopback / private /
 * link-local / reserved / metadata target. IP literals and special hostnames
 * are classified synchronously; other hostnames are resolved via DNS and EACH
 * resolved address is classified (fail closed on resolution failure). Does NOT
 * return the pinned IP — callers that need the pin (fetch) use
 * `prepareFetchTarget`; this is the pre-check / test surface.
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
      if (!addrs.length) return { ok: false, reason: `dns returned no addresses for ${host}`, host };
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

/** The `Host` header value for a pinned request (hostname + port if non-default). */
function hostHeaderFor(u: URL): string {
  if ((u.protocol === 'http:' && u.port === '80') || (u.protocol === 'https:' && u.port === '443') || u.port === '') {
    return u.hostname;
  }
  return u.host; // hostname:port
}

/**
 * Review item 10 — resolve the host ONCE and return a validated public IP to PIN
 * into the connection (so `fetch` cannot be re-bound to a private address by a
 * second DNS lookup). Strict: if ANY resolved address is non-public, the host is
 * rejected (a host advertising both public + private A records looks like a
 * DNS-rebinding setup → fail closed).
 */
async function resolveHostForFetch(host: string): Promise<{ ok: true; ip: string } | { ok: false; reason: string }> {
  let addrs: { address: string }[];
  try {
    addrs = await lookup(host, { all: true });
  } catch {
    return { ok: false, reason: `dns resolution failed for ${host}` };
  }
  if (!addrs.length) return { ok: false, reason: `dns returned no addresses for ${host}` };
  let publicIp: string | null = null;
  for (const a of addrs) {
    const c = classifyAddr(a.address);
    if (c !== 'public') return { ok: false, reason: `${reasonForClass(c)} (resolved from ${host})` };
    if (publicIp === null) publicIp = a.address;
  }
  return { ok: true, ip: publicIp! };
}

export interface PrepareResult {
  ok: true;
  /** The URL to request. HTTP hostnames are rewritten to an IP literal; HTTPS
   *  retains the hostname while `pinnedIp` controls connection-time lookup. */
  fetchUrl: string;
  /** The `Host` header to send (the original hostname) when the URL was
   *  IP-pinned; undefined when no pinning happened. */
  hostHeader?: string;
  /** Already-validated address used by the connection-time DNS pin. */
  pinnedIp?: string;
}
export type PrepareFetchTargetResult = PrepareResult | { ok: false; reason: string; host?: string };

export const HTTPS_TOCTOU_NOTE =
  'HTTPS hostname connections are pinned to the single validated address through a custom connection-time lookup while preserving the original hostname for SNI and certificate validation.';

/**
 * Validate and pin a fetch target. HTTP hostnames use an IP-literal URL plus
 * the original Host header. HTTPS retains the hostname for TLS identity while
 * the transport uses `pinnedIp` as its only connection-time lookup result.
 */
async function prepareFetchTarget(raw: string): Promise<PrepareFetchTargetResult> {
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

  // IP literal — already targets a validated address; no pin needed.
  if (isIP(host)) return { ok: true, fetchUrl: raw };

  // Hostname — resolve once + pin (HTTP only; HTTPS keeps the hostname).
  const r = await resolveHostForFetch(host);
  if (!r.ok) return { ok: false, reason: r.reason, host };
  if (u.protocol === 'https:') {
    // Keep the original hostname in the URL for TLS SNI and certificate checks,
    // but force connection-time resolution to the already validated address.
    return { ok: true, fetchUrl: raw, pinnedIp: r.ip };
  }
  const pinned = new URL(raw);
  pinned.hostname = r.ip;
  // Preserve the original port/path in the pinned URL; bracket IPv6 literals.
  return { ok: true, fetchUrl: pinned.toString(), hostHeader: hostHeaderFor(u) };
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

/** Read up to `maxBytes` from a web ReadableStream, truncating beyond it.
 *  Review item 10 — CANCEL the stream once the cap is hit (the old code only
 *  released the reader lock, so the producer kept pushing into a buffered
 *  socket). `reader.cancel()` signals the producer to stop and releases the
 *  lock; calling it on an already-completed stream is a harmless no-op. */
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
    // Cancel first so the producer stops pushing, then release the lock.
    if (truncated) {
      try { await reader.cancel(); } catch { /* already closed */ }
    }
    try { reader.releaseLock(); } catch { /* already released */ }
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { merged.set(c, off); off += c.length; }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(merged), truncated };
}

/**
 * Fetch `url` through the SSRF network policy: scheme + host validation (with
 * DNS), resolve-once IP pinning for HTTP hostnames (review item 10 TOCTOU),
 * manual redirect following with per-hop re-validation, and a streamed capped
 * body. Returns a structured result; never throws (errors are surfaced as
 * `{ success: false, error }`).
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
      const target = await prepareFetchTarget(current);
      if (!target.ok) {
        return { success: false, status: 0, statusText: '', body: '', truncated: false, finalUrl: current, redirects, error: `blocked: ${target.reason}` };
      }
      // Keep the original hostname for Host-based virtual hosting when pinned.
      const headers: Record<string, string> = { ...(opts.headers ?? {}) };
      if (target.hostHeader) headers.host = target.hostHeader;
      let res: Response;
      try {
        res = target.pinnedIp
          ? await requestWithPinnedAddress(target.fetchUrl, target.pinnedIp, {
              method: opts.method ?? 'GET',
              headers,
              body: opts.body,
              signal: ctrl.signal,
            })
          : await fetch(target.fetchUrl, {
              method: opts.method ?? 'GET',
              headers,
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
        // Resolve the redirect against the ORIGINAL url (not the pinned IP) so
        // the next hop validates the redirect TARGET hostname.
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