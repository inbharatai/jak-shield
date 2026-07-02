import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Self-contained Stripe webhook signature verification — the documented
 * HMAC-SHA256 algorithm Stripe's own SDK uses internally. This module has no
 * Fastify/Prisma dependencies (only `node:crypto`) so the verifier can be unit
 * tested in isolation. The route in `billing.ts` calls `verifyStripeWebhook`
 * on the raw body captured by its scoped content-type parser.
 *
 * Algorithm (per Stripe's webhook docs):
 *   1. parse `Stripe-Signature` as `t=<unix-ts>,v1=<hex-hex>`.
 *   2. expected = HMAC-SHA256(secret, `${t}.${rawBody}`).
 *   3. constant-time-compare expected to the declared `v1`.
 *   4. reject a timestamp outside the replay window.
 * Needs only `STRIPE_WEBHOOK_SECRET` — no API key, no SDK, no network.
 */

/** Minimal Stripe event shape (only the fields the handler reads). Stripe
 *  objects are far richer; we touch `type`, `data.object`, and the
 *  subscription fields we persist. Unknown shapes degrade to a
 *  verified-but-no-op event. */
export interface StripeEvent {
  type: string;
  data?: { object?: Record<string, unknown> & { metadata?: Record<string, string> } };
}

export type StripeVerifyResult = { ok: true; event: StripeEvent } | { ok: false; error: string };

export function verifyStripeWebhook(
  rawBody: string,
  sigHeader: string,
  secret: string,
  toleranceSeconds = 300,
): StripeVerifyResult {
  const parts: Record<string, string> = {};
  for (const chunk of sigHeader.split(',')) {
    const eq = chunk.indexOf('=');
    if (eq > 0) parts[chunk.slice(0, eq).trim()] = chunk.slice(eq + 1).trim();
  }
  const t = parts['t'];
  const v1 = parts['v1'];
  if (!t || !v1) return { ok: false, error: 'invalid_signature_header' };
  const timestamp = Number(t);
  if (!Number.isFinite(timestamp)) return { ok: false, error: 'invalid_timestamp' };
  const age = Math.abs(Date.now() / 1000 - timestamp);
  if (age > toleranceSeconds) return { ok: false, error: 'stale_timestamp' };

  const expected = createHmac('sha256', secret).update(`${t}.${rawBody}`, 'utf8').digest();
  const provided = Buffer.from(v1, 'hex');
  if (provided.length !== expected.length || !timingSafeEqual(provided, expected)) {
    return { ok: false, error: 'signature_mismatch' };
  }
  try {
    return { ok: true, event: JSON.parse(rawBody) as StripeEvent };
  } catch {
    return { ok: false, error: 'invalid_json' };
  }
}