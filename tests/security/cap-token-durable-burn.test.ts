/**
 * Review item 8 — durable capability-token burn.
 *
 * The OLD burn ledger was a module-global in-memory Map: a process restart
 * emptied it, so a single-use token that had already been burned became
 * reusable after a reboot (replay attack). The fix swaps that for a pluggable
 * `TokenConsumptionStore`; a durable store (Prisma in hosted mode) persists the
 * burn across restarts.
 *
 * There is no DB available in the unit test environment (getPrisma is a
 * singleton with no injection point), so the durable store is modelled by a
 * fake whose state lives in a closure that survives a "restart" (i.e. survives
 * `resetTokenConsumptionStore`, which only swaps the module's active store for a
 * fresh in-memory one — it does NOT touch the fake's persistent Map). The fake
 * is atomic (synchronous check-and-set, no await between), matching the
 * durability + atomicity guarantees of the real Prisma store (unique-jti insert).
 *
 * Guarantees:
 *  1. Burn in the durable store, then a restart-simulation that loses the
 *     in-memory default → re-verify SUCCEEDS (demonstrates the OLD gap), but
 *     re-installing the SAME durable store → re-verify FAILS 'already used'
 *     (the burn survived — the fix).
 *  2. 100 concurrent verifyCapability on one token → exactly one wins.
 *  3. The Prisma store's fail-closed posture is documented (not DB-testable
 *     here): a store error returns false → 'already used' → no execution.
 */
import { beforeEach, describe, expect, test } from 'vitest';
import {
  issueCapability,
  verifyCapability,
  setTokenConsumptionStore,
  resetTokenConsumptionStore,
  type TokenConsumptionStore,
} from '@jak-shield/policy-engine';

beforeEach(() => {
  process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'durable-burn-test-secret';
  resetTokenConsumptionStore();
});

/** A fake durable store: state in a closure Map that survives "restart". */
function makeDurableStore(): TokenConsumptionStore & { has(jti: string): boolean } {
  const burned = new Map<string, number>();
  return {
    async consumeOnce(jti, exp) {
      // Atomic within the event loop (no await between check and set), matching
      // the real store's unique-jti insert atomicity.
      if (burned.has(jti)) return false;
      burned.set(jti, exp);
      return true;
    },
    has(jti: string) {
      return burned.has(jti);
    },
  };
}

describe('review item 8 — durable cap-token burn survives restart', () => {
  test('in-memory default loses the burn on restart; a durable store keeps it', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    const durable = makeDurableStore();

    // 1) Burn with the durable store.
    setTokenConsumptionStore(durable);
    const v1 = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    expect(v1.ok).toBe(true);
    expect(durable.has((v1 as { ok: true; claims: { jti: string } }).claims.jti)).toBe(true);

    // 2) Restart simulation: the module reverts to a FRESH in-memory store (the
    //    pre-fix behavior). The burn is lost → the same token verifies again.
    //    This step deliberately demonstrates the gap the fix closes.
    resetTokenConsumptionStore();
    const v2 = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    expect(v2.ok).toBe(true); // ← the old bug: burn lost on restart

    // 3) Re-install the SAME durable store (its state survived). The burn it
    //    recorded in step 1 persists → the replay is rejected.
    setTokenConsumptionStore(durable);
    const v3 = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    expect(v3.ok).toBe(false);
    expect(v3.reason).toBe('already used'); // ← the fix: durable burn survives restart
  });

  test('100 concurrent verifyCapability on one token (durable store) → exactly one wins', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'x', args: { a: 1 } });
    setTokenConsumptionStore(makeDurableStore());
    const results = await Promise.all(
      Array.from({ length: 100 }, () => verifyCapability(token, { tenantId: 't1', toolName: 'x', args: { a: 1 } })),
    );
    expect(results.filter((r) => r.ok).length).toBe(1);
    expect(results.filter((r) => !r.ok && r.reason === 'already used').length).toBe(99);
  });

  test('a store that always fails closed (returns false) blocks every execution', async () => {
    const failClosed: TokenConsumptionStore = { async consumeOnce() { return false; } };
    setTokenConsumptionStore(failClosed);
    const token = issueCapability({ tenantId: 't1', toolName: 'x', args: {} });
    const v = await verifyCapability(token, { tenantId: 't1', toolName: 'x', args: {} });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe('already used');
  });
});