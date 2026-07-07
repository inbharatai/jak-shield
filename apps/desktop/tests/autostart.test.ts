import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({
  get app() { return fe.app; },
}));

describe('auto-start', () => {
  beforeEach(() => { fe = makeFakeElectron(); });
  afterEach(() => cleanup(fe));

  it('enables open-at-login when set to true', async () => {
    const { setAutoStart, getAutoStart } = await import('../src/autostart.js');
    setAutoStart(true);
    expect(getAutoStart()).toBe(true);
  });

  it('disables open-at-login when set to false', async () => {
    const { setAutoStart, getAutoStart } = await import('../src/autostart.js');
    setAutoStart(true);
    setAutoStart(false);
    expect(getAutoStart()).toBe(false);
  });
});