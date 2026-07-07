import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({
  get app() { return fe.app; },
}));

describe('path resolution', () => {
  beforeEach(() => { fe = makeFakeElectron(); });
  afterEach(() => { cleanup(fe); process.resourcesPath = (process.resourcesPath ?? ''); });

  it('resolves the API server under apps/api in dev', async () => {
    const { apiServerPath } = await import('../src/paths.js');
    expect(apiServerPath()).toBe(join(fe.app.getAppPath(), 'apps', 'api', 'dist', 'server.js'));
  });

  it('resolves the API server under resourcesPath when packaged', async () => {
    fe.app.isPackaged = true;
    const resources = join(fe._userData, 'resources');
    process.resourcesPath = resources;
    const { apiServerPath } = await import('../src/paths.js');
    expect(apiServerPath()).toBe(join(resources, 'api', 'dist', 'server.js'));
    fe.app.isPackaged = false;
  });

  it('falls back to dist/stdio.js when no bundle is present', async () => {
    const { mcpStdioPath } = await import('../src/paths.js');
    expect(mcpStdioPath()).toBe(join(fe.app.getAppPath(), 'packages', 'mcp-server', 'dist', 'stdio.js'));
  });

  it('launches via next start when standalone is not built (dev fallback)', async () => {
    const { dashboardLaunch } = await import('../src/paths.js');
    const launch = dashboardLaunch();
    expect(launch.args).toContain('start');
    expect(launch.args).toContain('-p');
    expect(launch.cwd).toBe(join(fe.app.getAppPath(), 'apps', 'dashboard'));
  });

  it('launches via the standalone server when it exists (packaged path)', async () => {
    const standalone = join(fe.app.getAppPath(), 'apps', 'dashboard', '.next', 'standalone', 'apps', 'dashboard');
    mkdirSync(standalone, { recursive: true });
    writeFileSync(join(standalone, 'server.js'), 'module.exports={};');
    const { dashboardLaunch } = await import('../src/paths.js');
    const launch = dashboardLaunch();
    expect(launch.script).toBe(join(standalone, 'server.js'));
    expect(existsSync(launch.cwd)).toBe(true);
  });
});