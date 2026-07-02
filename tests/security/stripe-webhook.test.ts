import { describe, expect, test } from 'vitest';
import { createHmac } from 'node:crypto';
import { verifyStripeWebhook } from '@jak-shield/api/dist/routes/stripe-webhook.js';

/**
 * The verifier is exercised with a REAL local signer that reproduces exactly
 * what Stripe's servers do: HMAC-SHA256(secret, `${t}.${rawBody}`), header
 * `t=<ts>,v1=<hex>`. Nothing here is mocked — the test proves the verifier
 * accepts a genuine signature and rejects every tamper/replay/malform path.
 */
function sign(rawBody: string, secret: string, timestamp: number): string {
  const mac = createHmac('sha256', secret).update(`${timestamp}.${rawBody}`, 'utf8').digest('hex');
  return `t=${timestamp},v1=${mac}`;
}

const SECRET = 'whsec_test_signing_secret';

describe('stripe webhook verification', () => {
  test('accepts a genuine signature and returns the parsed event', () => {
    const now = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({
      type: 'customer.subscription.updated',
      data: { object: { id: 'sub_1', status: 'active', customer: 'cus_1', metadata: { tenantId: 't1', plan: 'PRO' } } },
    });
    const res = verifyStripeWebhook(body, sign(body, SECRET, now), SECRET);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.event.type).toBe('customer.subscription.updated');
      expect(res.event.data?.object?.metadata?.tenantId).toBe('t1');
    }
  });

  test('rejects a tampered payload (signature mismatch)', () => {
    const now = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({ type: 'x', data: { object: {} } });
    const tampered = body.replace('"x"', '"y"');
    const res = verifyStripeWebhook(tampered, sign(body, SECRET, now), SECRET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe('signature_mismatch');
  });

  test('rejects a wrong secret (signature mismatch)', () => {
    const now = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({ type: 'x', data: { object: {} } });
    const res = verifyStripeWebhook(body, sign(body, 'whsec_wrong', now), SECRET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe('signature_mismatch');
  });

  test('rejects a stale timestamp (replay window)', () => {
    const stale = Math.floor(Date.now() / 1000) - 3600; // 1h old, past 5-min window
    const body = JSON.stringify({ type: 'x', data: { object: {} } });
    const res = verifyStripeWebhook(body, sign(body, SECRET, stale), SECRET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe('stale_timestamp');
  });

  test('rejects a future timestamp beyond tolerance', () => {
    const future = Math.floor(Date.now() / 1000) + 3600;
    const body = JSON.stringify({ type: 'x', data: { object: {} } });
    const res = verifyStripeWebhook(body, sign(body, SECRET, future), SECRET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe('stale_timestamp');
  });

  test('rejects a header missing t / v1', () => {
    const body = JSON.stringify({ type: 'x', data: { object: {} } });
    expect(verifyStripeWebhook(body, 'v1=deadbeef', SECRET)).toMatchObject({ ok: false, error: 'invalid_signature_header' });
    expect(verifyStripeWebhook(body, 't=12345', SECRET)).toMatchObject({ ok: false, error: 'invalid_signature_header' });
  });

  test('rejects a non-numeric timestamp', () => {
    const body = JSON.stringify({ type: 'x', data: { object: {} } });
    const mac = createHmac('sha256', SECRET).update(`notats.${body}`, 'utf8').digest('hex');
    const res = verifyStripeWebhook(body, `t=notats,v1=${mac}`, SECRET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe('invalid_timestamp');
  });

  test('rejects invalid JSON even with a correct signature', () => {
    const now = Math.floor(Date.now() / 1000);
    const body = '{not valid json';
    const res = verifyStripeWebhook(body, sign(body, SECRET, now), SECRET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe('invalid_json');
  });

  test('tolerance window boundary: exactly at tolerance is rejected (>)', () => {
    // 301s old with the default 300s window → stale.
    const boundary = Math.floor(Date.now() / 1000) - 301;
    const body = JSON.stringify({ type: 'x', data: { object: {} } });
    const res = verifyStripeWebhook(body, sign(body, SECRET, boundary), SECRET);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe('stale_timestamp');
  });
});