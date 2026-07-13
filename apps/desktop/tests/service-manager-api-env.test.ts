/**
 * ServiceManager.apiEnv() — desktop-profile shell-disable (review item H1).
 *
 * The shell connector's own doc claims the desktop profile sets
 * SHIELD_SHELL_ENABLED=false so an agent on a user's machine cannot spawn
 * processes. That claim was not wired: apiEnv() never set the flag, so the
 * connector stayed enabled (default) on every desktop install. This regression
 * pins that the API child the desktop spawns is launched with the flag set to
 * 'false' (the connector reads it at execute time and normalizes casing/
 * whitespace, so 'false' is honored reliably).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({ get app() { return fe.app; } }));

beforeEach(() => {
  fe = makeFakeElectron();
});

afterEach(() => {
  cleanup(fe);
});

describe('ServiceManager.apiEnv() desktop shell-disable (H1)', () => {
  it('launches the API child with SHIELD_SHELL_ENABLED=false', async () => {
    const { ServiceManager } = await import('../src/service-manager.js');
    const mgr = new ServiceManager();
    const env = (mgr as unknown as { apiEnv: () => Record<string, string> }).apiEnv();
    expect(env.SHIELD_SHELL_ENABLED).toBe('false');
  });

  it('still carries the local identity + derived secrets (only the shell flag is new)', async () => {
    const { ServiceManager } = await import('../src/service-manager.js');
    const mgr = new ServiceManager();
    const env = (mgr as unknown as { apiEnv: () => Record<string, string> }).apiEnv();
    // The desktop local-auth identity and the derived signing secrets must
    // remain present — the shell-disable flag is additive, not a replacement.
    expect(env.SHIELD_AUTH_OPTIONAL).toBe('1');
    expect(env.SHIELD_DEFAULT_TENANT_ID).toBe('local');
    expect(typeof env.JAK_SHIELD_DECISION_HMAC).toBe('string');
    expect(env.JAK_SHIELD_DECISION_HMAC.length).toBeGreaterThan(0);
    expect(typeof env.JAK_SHIELD_CAP_TOKEN_SECRET).toBe('string');
  });
});