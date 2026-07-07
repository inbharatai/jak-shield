import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({
  get app() { return fe.app; },
}));

describe('local secret store', () => {
  beforeEach(() => { fe = makeFakeElectron(); vi.resetModules(); });
  afterEach(() => cleanup(fe));

  it('generates a 32-byte hex secret on first call', async () => {
    const { loadOrCreateSecret } = await import('../src/secret-store.js');
    const s = await loadOrCreateSecret();
    expect(s).toMatch(/^[0-9a-f]{64}$/);
  });

  it('persists the secret across calls (same process)', async () => {
    const { loadOrCreateSecret } = await import('../src/secret-store.js');
    const a = await loadOrCreateSecret();
    const b = await loadOrCreateSecret();
    expect(a).toBe(b);
  });

  it('regenerates when the persisted secret is corrupt', async () => {
    const { writeFileSync } = await import('node:fs');
    const { join } = await import('node:path');
    writeFileSync(join(fe._userData, 'shield-secret.json'), '{ "hmac": "short" }');
    const { loadOrCreateSecret } = await import('../src/secret-store.js');
    const s = await loadOrCreateSecret();
    expect(s).toMatch(/^[0-9a-f]{64}$/);
  });

  it('survives a fresh module load from disk (restart-durability)', async () => {
    const { loadOrCreateSecret } = await import('../src/secret-store.js');
    const first = await loadOrCreateSecret();
    // Drop the in-memory cache by re-importing the module; the top-level
    // electron mock (getter) still resolves to the same fake app + userData,
    // so the new instance reads the persisted secret from disk.
    vi.resetModules();
    const { loadOrCreateSecret: load2 } = await import('../src/secret-store.js');
    const second = await load2();
    expect(second).toBe(first);
  });
});