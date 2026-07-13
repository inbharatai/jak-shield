import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';
import type { LookupFunction } from 'node:net';

export interface PinnedRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
}

/**
 * Build a DNS lookup callback that can resolve exactly one expected hostname to
 * exactly one already-validated IP address. This is the connection-time pin:
 * TLS still receives the original hostname for SNI and certificate validation,
 * while the socket cannot perform a second attacker-controlled DNS lookup.
 */
export function createPinnedLookup(expectedHostname: string, pinnedIp: string): LookupFunction {
  const expected = expectedHostname.toLowerCase();
  const family = isIP(pinnedIp);
  if (family !== 4 && family !== 6) throw new Error('pinned address must be an IP literal');

  return ((hostname: string, options: unknown, callback?: unknown) => {
    const cb = (typeof options === 'function' ? options : callback) as (
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number,
    ) => void;

    if (typeof cb !== 'function') throw new TypeError('lookup callback is required');
    if (hostname.toLowerCase() !== expected) {
      const err = new Error(`pinned lookup hostname mismatch: expected ${expected}`) as NodeJS.ErrnoException;
      err.code = 'EPERM';
      cb(err, pinnedIp, family);
      return;
    }

    const all = typeof options === 'object' && options !== null && 'all' in options
      && Boolean((options as { all?: boolean }).all);
    if (all) cb(null, [{ address: pinnedIp, family }]);
    else cb(null, pinnedIp, family);
  }) as LookupFunction;
}

/**
 * Perform one HTTP(S) request using an already-validated connection address.
 * For HTTPS, `hostname` and `servername` remain the original hostname, so normal
 * CA, hostname and SNI verification still applies; only DNS resolution is
 * replaced with the pinned lookup callback.
 */
export async function requestWithPinnedAddress(
  rawUrl: string,
  pinnedIp: string,
  options: PinnedRequestOptions = {},
): Promise<Response> {
  const url = new URL(rawUrl);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`unsupported protocol: ${url.protocol}`);
  }
  if (url.username || url.password) {
    throw new Error('userinfo in outbound URLs is not allowed');
  }

  const originalHostname = url.hostname.toLowerCase();
  const lookup = createPinnedLookup(originalHostname, pinnedIp);
  const requester = url.protocol === 'https:' ? httpsRequest : httpRequest;
  const headers = { ...(options.headers ?? {}) };
  delete headers.host;
  delete headers.Host;
  headers.host = url.host;

  return await new Promise<Response>((resolve, reject) => {
    const req = requester({
      protocol: url.protocol,
      hostname: originalHostname,
      port: url.port || undefined,
      path: `${url.pathname}${url.search}`,
      method: options.method ?? 'GET',
      headers,
      lookup,
      ...(url.protocol === 'https:' ? { servername: originalHostname } : {}),
    }, (res) => {
      const responseHeaders = new Headers();
      for (const [name, value] of Object.entries(res.headers)) {
        if (Array.isArray(value)) {
          for (const item of value) responseHeaders.append(name, item);
        } else if (value !== undefined) {
          responseHeaders.set(name, String(value));
        }
      }

      const body = Readable.toWeb(res) as ReadableStream<Uint8Array>;
      resolve(new Response(body, {
        status: res.statusCode ?? 502,
        statusText: res.statusMessage ?? '',
        headers: responseHeaders,
      }));
    });

    req.once('error', reject);

    const abort = () => req.destroy(new DOMException('The operation was aborted', 'AbortError'));
    if (options.signal) {
      if (options.signal.aborted) abort();
      else options.signal.addEventListener('abort', abort, { once: true });
      req.once('close', () => options.signal?.removeEventListener('abort', abort));
    }

    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}
