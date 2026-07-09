import type { FastifyReply, FastifyRequest } from 'fastify';
import { consume, rateLimitCounter } from '@jak-shield/observability';

/**
 * Rate limit by API key (or by session userId, or by IP as last resort).
 *  - 60 requests / minute by default (1 req/s with burst 60)
 *  - /api/auth/* is more strict (10 req/min) to slow credential-stuffing
 *
 * P1-15: the key no longer trusts the raw `x-forwarded-for` header. That header
 * is client-set and trivially spoofable, so an attacker rotating it got a fresh
 * rate-limit bucket per request (an effective bypass). Use `req.ip` instead —
 * Fastify only derives `req.ip` from `X-Forwarded-For` when `trustProxy` is
 * configured (it is NOT here), so `req.ip` is the real socket remote address.
 * For a correct client IP behind a reverse proxy, set `trustProxy` to the
 * proxy's hop count / address in server.ts.
 *
 * Note: this hook is a global `preHandler` and runs BEFORE route-level auth, so
 * `req.auth` is usually unset here — unauthenticated requests are limited by
 * socket IP; authenticated requests are limited by apiKeyId when the route's
 * own auth preHandler has populated `req.auth` (re-consumed there is not done;
 * the IP bucket still bounds a single source). The spoofable-header bypass is
 * closed regardless.
 */
export async function rateLimitMiddleware(req: FastifyRequest, reply: FastifyReply): Promise<void> {
  const url = req.url ?? '';
  const isAuth = url.startsWith('/api/auth/');
  const config = isAuth
    ? { capacity: 10, refillPerSecond: 10 / 60 }
    : { capacity: 60, refillPerSecond: 1 };

  const key =
    req.auth?.apiKeyId ??
    req.auth?.userId ??
    req.ip ??
    'anonymous';
  const result = consume(`${key}:${isAuth ? 'auth' : 'api'}`, 1, config);
  if (!result.allowed) {
    rateLimitCounter.inc({ route: isAuth ? 'auth' : 'api' });
    reply.header('retry-after', Math.ceil(result.resetMs / 1000));
    reply.code(429).send({ error: 'rate_limited', retry_after_ms: result.resetMs });
  }
}
