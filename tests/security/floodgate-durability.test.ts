/**
 * Review item 9 — per-tenant Floodgate state survives a restart.
 *
 * The OLD behavior: a non-base tenant's security-level override lived only in
 * the in-memory `overrides` map + a fire-and-forget level-only write. On
 * restart the map emptied → `resolveTenant` returned the base level for every
 * non-base tenant → a persisted per-tenant Floodgate lockdown silently LIFTED.
 *
 * The fix: `setSecurityLevel` persists the FULL per-tenant state (level + reason
 * + actor + enteredAt + blockedCount) through the awaited, rejecting
 * `pendingWrite` chain, and `hydrateTenantSecurityOverrides()` repopulates the
 * override map from the durable store at boot. BOTH lifts and tightens are now
 * fail-closed: the durable write is AWAITED, and on rejection the in-memory
 * level stays at the safe (tighter) side and `setSecurityLevel` returns null so
 * the operator sees the failure (no silent fire-and-forget that a restart would
 * revert). Hydration THROWS on a store read failure (the boot caller's
 * `mustFailClosedOnHydration` gate then fails-startup for hosted or recovers for
 * local), and a corrupt/unknown persisted level fails CLOSED to `floodgate`
 * rather than being skipped to inherit base=normal.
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
    // A store whose saveTenantSecurityState SUCCEEDS on the tighten (so the
    // lockdown durably lands) but REJECTS on the subsequent reopen (simulates a
    // durable-sink failure mid-reopen). The in-memory level must stay floodgate.
    let calls = 0;
    const failingLiftStore: SettingsStore = new (class extends InMemorySettingsStore {
      async saveTenantSecurityState(): Promise<void> {
        calls += 1;
        if (calls >= 2) throw new Error('durable sink unavailable');
      }
    })();
    setSettingsStore(failingLiftStore);
    await loadSettings();

    // Close (tighten) — commits in-memory FIRST, then awaits the durable write.
    // Save #1 succeeds → the lockdown durably lands and the call returns non-null.
    const closed = await closeFloodgate('incident: tenant A compromise', 'ops-a', 'tenantA');
    expect(closed).not.toBeNull();
    expect(getSecurityLevel('tenantA')).toBe('floodgate');

    // Reopen (LIFT) — must persist the new (lower) state FIRST. Save #2 rejects
    // → the lift must NOT take effect → returns null + the level stays floodgate.
    const r = await reopenFloodgate('threat contained, all clear', 'admin-a', 'normal', 'tenantA');
    expect(r).toBeNull();
    expect(getSecurityLevel('tenantA')).toBe('floodgate');
    expect(getFloodgateStatus('tenantA').locked).toBe(true);
  });

  it('hydration failure THROWS (fail-closed) so the boot gate can fail-startup or recover', async () => {
    // D3 reversal: a store read failure is NO LONGER swallowed inside the
    // helper (swallowing let every non-base tenant inherit base=normal → a
    // persisted Floodgate lockdown silently LIFTED on a flaky read). hydrate
    // now throws; the boot caller (apps/api server.ts mustFailClosedOnHydration)
    // decides startup-failure (hosted) vs recovery-continue (local/desktop).
    const throwingStore: SettingsStore = new (class extends InMemorySettingsStore {
      async listTenantSecurityStates(): Promise<Array<{ level: string; tenantId: string }>> {
        throw new Error('cannot read tenant states');
      }
    })();
    setSettingsStore(throwingStore);
    await loadSettings();

    await expect(hydrateTenantSecurityOverrides()).rejects.toThrow('cannot read tenant states');

    // Recovery: after the boot caller catches the throw, the override map is
    // empty → a tenant with an unreadable override inherits the base posture
    // (normal here), and the control plane still operates post-recovery.
    expect(getSecurityLevel('tenantA')).toBe('normal');
    const r = await setSecurityLevel('strict', 'post-recovery tightening', 'ops', 'tenantA');
    expect(r).not.toBeNull();
    expect(getSecurityLevel('tenantA')).toBe('strict');
  });

  it('a malformed / future-version persisted level fails CLOSED to floodgate, not silently lifted', async () => {
    // D3 reversal: a row carrying a level the current process does not
    // recognise is NO LONGER skipped (skipping inherited base=normal → a
    // lockdown silently lifted). The tenant is locked to `floodgate` until an
    // operator corrects the durable record. A VALID level still hydrates.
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

    // tenantA's unknown level → fail-closed to floodgate (NOT skipped to normal).
    expect(getSecurityLevel('tenantA')).toBe('floodgate');
    expect(getFloodgateStatus('tenantA').locked).toBe(true);
    // tenantB's valid level hydrates normally → floodgate survives.
    expect(getSecurityLevel('tenantB')).toBe('floodgate');
  });

  it('a tighten is fail-closed: if the durable write rejects, the level STILL tightens in-memory and the failure is surfaced (null)', async () => {
    // D5 fix: tightening is no longer fire-and-forget. The durable write is
    // awaited; on rejection the in-memory level stays at the TIGHTER level
    // (fail-closed = stay tight) and setSecurityLevel returns null so the
    // operator is alerted (no silent swallow that a restart would revert).
    const failingStore: SettingsStore = new (class extends InMemorySettingsStore {
      async saveTenantSecurityState(): Promise<void> {
        throw new Error('durable sink unavailable');
      }
    })();
    setSettingsStore(failingStore);
    await loadSettings();

    const r = await setSecurityLevel('floodgate', 'incident: tenant A compromise', 'ops-a', 'tenantA');
    expect(r).toBeNull(); // persist rejected → surfaced, not swallowed
    expect(getSecurityLevel('tenantA')).toBe('floodgate'); // in-memory tightened regardless
    expect(getFloodgateStatus('tenantA').locked).toBe(true);
  });
});