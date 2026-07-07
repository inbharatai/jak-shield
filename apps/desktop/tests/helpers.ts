/**
 * Shared test utilities for the desktop package. Provides a fake `electron`
 * module backed by a real temp directory so the filesystem logic
 * (onboarding sentinel, secret store, paths) is exercised against real files,
 * not mocks of the unit under test.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export interface FakeElectron {
  app: {
    isPackaged: boolean;
    getAppPath: () => string;
    getPath: (name: string) => string;
    setLoginItemSettings: (opts: { openAtLogin: boolean }) => void;
    getLoginItemSettings: () => { openAtLogin: boolean };
    getPathUserData: string;
  };
  _userData: string;
}

export function makeFakeElectron(opts: { packaged?: boolean; appPath?: string } = {}): FakeElectron {
  const userData = mkdtempSync(join(tmpdir(), 'jak-desktop-'));
  let autostart = false;
  return {
    _userData: userData,
    app: {
      isPackaged: !!opts.packaged,
      getAppPath: () => opts.appPath ?? join(userData, 'repo'),
      getPath: (name: string) => (name === 'userData' ? userData : join(userData, name)),
      getPathUserData: userData,
      setLoginItemSettings: (o) => { autostart = o.openAtLogin; },
      getLoginItemSettings: () => ({ openAtLogin: autostart }),
    },
  };
}

export function cleanup(fe: FakeElectron): void {
  rmSync(fe._userData, { recursive: true, force: true });
}