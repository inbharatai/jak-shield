/**
 * Review item 8 — the capability-token burn ledger is a pluggable, atomic
 * `TokenConsumptionStore` and `verifyCapability` is async (awaits the store).
 */
import { beforeEach, describe, expect, test } from 'vitest';
import {
  InMemoryTokenConsumptionStore,
  issueCapability,
  verifyCapability,
  setTokenConsumptionStore,
  resetTokenConsumptionStore,
  type TokenConsumptionStore,
} from '../capability-tokens.js';

beforeEach(() => {
  process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'token-store-test-secret';
  resetTokenConsumptionStore();
});

describe('InMemoryTokenConsumptionStore', () => {
  test('first consume wins, second (replay) loses', async () => {
    const s = new InMemoryTokenConsumptionStore();
    expect(await s.consumeOnce('jti-1', 9999999999, 't1')).toBe(true);
    expect(await s.consumeOnce('jti-1', 9999999999, 't1')).toBe(false);
  });

  test('distinct jtis are independent', async () => {
    const s = new InMemoryTokenConsumptionStore();
    expect(await s.consumeOnce('jti-a', 9999999999, 't1')).toBe(true);
    expect(await s.consumeOnce('jti-b', 9999999999, 't1')).toBe(true);
  });

  test('prunes entries past expiresAt', async () => {
    const s = new InMemoryTokenConsumptionStore(0); // prune every call
    // expired 1s ago
    expect(await s.consumeOnce('jti-old', Math.floor(Date.now() / 1000) - 1, 't1')).toBe(true);
    // After pruning, the expired entry is gone → a re-consume would win again.
    // (Pruning is about memory, not security; expiry is enforced separately by
    // the `exp` check in verifyCapability before the burn is even attempted.)
    expect(await s.consumeOnce('jti-old', 9999999999, 't1')).toBe(true);
  });
});

describe('verifyCapability is async + pluggable store', () => {
  test('verifyCapability returns a Promise (await is required)', () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'x', args: { a: 1 } });
    const result = verifyCapability(token, { tenantId: 't1', toolName: 'x', args: { a: 1 } });
    expect(result).toBeInstanceOf(Promise);
    return result.then((v) => expect(v.ok).toBe(true));
  });

  test('store.consumeOnce receives (jti, exp, tenantId)', async () => {
    const calls: Array<{ jti: string; exp: number; tenantId: string }> = [];
    const mock: TokenConsumptionStore = {
      async consumeOnce(jti, exp, tenantId) {
        calls.push({ jti, exp, tenantId });
        return true;
      },
    };
    setTokenConsumptionStore(mock);
    const token = issueCapability({ tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    const v = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    expect(v.ok).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.tenantId).toBe('t1');
    expect(calls[0]!.jti).toMatch(/^cap_/);
  });

  test('store returning false → already used (replay rejected by the ledger)', async () => {
    const mock: TokenConsumptionStore = {
      async consumeOnce() {
        return false;
      },
    };
    setTokenConsumptionStore(mock);
    const token = issueCapability({ tenantId: 't1', toolName: 'x', args: {} });
    const v = await verifyCapability(token, { tenantId: 't1', toolName: 'x', args: {} });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe('already used');
  });

  test('100 concurrent verifyCapability on one token → exactly one wins', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'x', args: { a: 1 } });
    const results = await Promise.all(
      Array.from({ length: 100 }, () =>
        verifyCapability(token, { tenantId: 't1', toolName: 'x', args: { a: 1 } }),
      ),
    );
    const winners = results.filter((r) => r.ok);
    expect(winners.length).toBe(1);
    const losers = results.filter((r) => !r.ok);
    expect(losers.length).toBe(99);
    expect(losers.every((r) => r.reason === 'already used')).toBe(true);
  });
});