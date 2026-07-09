/**
 * Review item 9 — per-tenant Floodgate state survives a restart.
 *
 * The OLD behavior: a non-base tenant's security-level override lived only in
 * the in-memory `overrides` map + a fire-and-forget level-only write. On
 * restart the map emptied → `resolveTenant` returned the base level for every
 * non-base tenant → a persisted per-tenant Floodgate lockdown silently LIFTED.
 *
 * The fix: `setSecurityLevel` persists the FULL per-tenant state (level + reason
 * + actor + enteredAt + blockedCount) through the `pendingWrite` chain (so a
 * caller's `await flushSettings()` awaits it), and `hydrateTenantSecurityOverrides()`
 * repopulates the override map from the durable store at boot. Lifts are
 * fail-closed (persist-first-then-commit); tightens commit in-memory and
 * fire-and-forget the persist (the safe direction is to stay tight).
 *
 * No DB is available in the unit environment, so the durable store is the real
 * `JsonFileSettingsStore` (atomic temp-file + rename) for the restart case, and
 * a thin subclass of `InMemorySettingsStore` for the load-failure + malformed-
 * entry cases (those exercise `hydrateTenantSecurityOverrides` error/shape
 * handling, which is store-agnostic).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  closeFloodgate,
  getSecurityLevel,
  getFloodgateStatus,
  hydrateTenantSecurityOverrides,
  reopenFloodgate,
  setSecurityLevel,
  __resetSecurityLevelForTests,
  InMemorySettingsStore,
  JsonFileSettingsStore,
  setSettingsStore,
  loadSettings,
  flushSettings,
  __resetSettingsForTests,
  type SettingsStore,
} from '@jak-shield/risk-detectors';

const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'item9-durability-hmac-aaa';
  delete process.env.DATABASE_URL;
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
});

afterEach(() => {
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
});

describe('review item 9 — per-tenant Floodgate durability', () => {
  it('a per-tenant lockdown survives a restart (JSON-file sink + hydration)', async () => {
    const path = join(tmpdir(), `jak-item9-${Date.now()}-${Math.floor(Math.random() * 1e9)}.json`);
    setSettingsStore(new JsonFileSettingsStore(path));
    await loadSettings();

    // Tenant A (non-base) closes its floodgate. Tighten → commit in-memory +
    // fire-and-forget full-state persist through pendingWrite.
    const closed = await closeFloodgate('incident: exfiltration from tenant A prod DB', 'ops-a', 'tenantA');
    expect(closed).not.toBeNull();
    expect(getSecurityLevel('tenantA')).toBe('floodgate');
    await flushSettings(); // await the durable write before "restart"

    // Simulate a restart: wipe ALL in-memory state (cache + override map) and
    // re-hydrate from the SAME file. Without hydrateTenantSecurityOverrides the
    // override map would be empty → tenantA would inherit base (normal) → the
    // lockdown would have silently lifted (the bug this item closes).
    __resetSettingsForTests();
    __resetSecurityLevelForTests();
    setSettingsStore(new JsonFileSettingsStore(path));
    await loadSettings();
    await hydrateTenantSecurityOverrides();

    expect(getSecurityLevel('tenantA')).toBe('floodgate');
    expect(getFloodgateStatus('tenantA').locked).toBe(true);
    // The persisted metadata is restored too.
    expect(getFloodgateStatus('tenantA').reason).toBe('incident: exfiltration from tenant A prod DB');
    expect(getFloodgateStatus('tenantA').changedBy).toBe('ops-a');

    await fs.unlink(path).catch(() => undefined);
  });

  it('a lift (reopen) is fail-closed: if the durable write fails, the lockdown is NOT lifted', async () => {
    // A store whose saveTenantSecurityState REJECTS (simulates a durable-sink
    // failure mid-reopen). The in-memory level must stay at floodgate.
    const failingStore: SettingsStore = new (class extends InMemorySettingsStore {
      async saveTenantSecurityState(): Promise<void> {
        throw new Error('durable sink unavailable');
      }
    })();
    setSettingsStore(failingStore);
    await loadSettings();

    // Close (tighten) — commits in-memory; the persist is fire-and-forget and its
    // failure is logged, but the in-memory level stays floodgate (fail-closed).
    await closeFloodgate('incident: tenant A compromise', 'ops-a', 'tenantA');
    expect(getSecurityLevel('tenantA')).toBe('floodgate');

    // Reopen (LIFT) — must persist the new state FIRST. The store rejects → the
    // lift must NOT take effect → returns null + the level stays floodgate.
    const r = await reopenFloodgate('threat contained, all clear', 'admin-a', 'normal', 'tenantA');
    expect(r).toBeNull();
    expect(getSecurityLevel('tenantA')).toBe('floodgate');
    expect(getFloodgateStatus('tenantA').locked).toBe(true);
  });

  it('hydration failure does not throw; tenants inherit the base posture (defined state)', async () => {
    const throwingStore: SettingsStore = new (class extends InMemorySettingsStore {
      async listTenantSecurityStates(): Promise<Array<{ level: string; tenantId: string }>> {
        throw new Error('cannot read tenant states');
      }
    })();
    setSettingsStore(throwingStore);
    await loadSettings();

    // Hydration must not throw even though the store is broken.
    await expect(hydrateTenantSecurityOverrides()).resolves.toBeUndefined();

    // A tenant with a (now-unreadable) persisted override inherits the base level
    // rather than an undefined/crashed state. Base is normal here.
    expect(getSecurityLevel('tenantA')).toBe('normal');
    // And the control plane still works after the failed hydration.
    const r = await setSecurityLevel('strict', 'post-recovery tightening', 'ops', 'tenantA');
    expect(r).not.toBeNull();
    expect(getSecurityLevel('tenantA')).toBe('strict');
  });

  it('a malformed / future-version persisted level is rejected (skipped), not loaded as an invalid level', async () => {
    // A row persisted by a newer, incompatible schema version carries a level
    // the current process does not recognise. Hydration must SKIP it (the
    // tenant inherits base) rather than install an invalid level that would
    // break the decide() gate.
    const malformedStore: SettingsStore = new (class extends InMemorySettingsStore {
      async listTenantSecurityStates() {
        return [
          { tenantId: 'tenantA', level: 'ultra-paranoid-v2', reason: 'future', actor: 'future-op', enteredAt: null, blockedCount: 0 },
          { tenantId: 'tenantB', level: 'floodgate', reason: 'valid lockdown', actor: 'ops-b', enteredAt: null, blockedCount: 0 },
        ];
      }
    })();
    setSettingsStore(malformedStore);
    await loadSettings();
    await hydrateTenantSecurityOverrides();

    // tenantA's malformed level is rejected → inherits base (normal).
    expect(getSecurityLevel('tenantA')).toBe('normal');
    // tenantB's valid level is loaded → floodgate survives.
    expect(getSecurityLevel('tenantB')).toBe('floodgate');
  });
});