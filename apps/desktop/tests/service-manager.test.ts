/**
 * Regression tests for ServiceManager process supervision.
 *
 * These pin the two behaviors that were previously broken:
 *   1. restart(which) restarts ONLY the named service. The old code called
 *      this.stop() (stops BOTH) + this.start() (starts BOTH), so restart('api')
 *      bounced the dashboard too and restart('dashboard') was a full restart.
 *      It also emitted a spurious 'crash' event on every intentional restart.
 *   2. A missing dashboard bundle is reported HONESTLY as 'crashed' (it does
 *      not hang forever on 'starting', and it must not take the engine down).
 *
 * The manager is driven against tiny dummy HTTP servers written to the fake
 * app tree (real spawn, real child processes, real health polling) — not mocks.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer, type Server } from 'node:net';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({ get app() { return fe.app; } }));

// Minimal HTTP server scripts the manager spawns. They read their port from env
// (the same env keys the real API/dashboard use) and respond to the health URL.
const API_SCRIPT = `
const http = require('http');
const s = http.createServer((req, res) => {
  if (req.url.startsWith('/health')) { res.setHeader('content-type','application/json'); res.end(JSON.stringify({ok:true})); }
  else { res.statusCode = 404; res.end(); }
});
s.listen(process.env.SHIELD_API_PORT, '127.0.0.1', () => process.stderr.write('api up\\n'));
process.on('SIGTERM', () => { s.close(); process.exit(0); });
`;
const DASH_SCRIPT_REAL = `
const http = require('http');
const s = http.createServer((req, res) => { res.statusCode = 200; res.end('ok'); });
s.listen(process.env.PORT, '127.0.0.1', () => process.stderr.write('dash up\\n'));
process.on('SIGTERM', () => { s.close(); process.exit(0); });
`;

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv: Server = createServer();
    srv.unref();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (addr && typeof addr === 'object') { const p = addr.port; srv.close(() => resolve(p)); }
      else reject(new Error('no port'));
    });
    srv.on('error', reject);
  });
}

async function importManager() {
  const { ServiceManager } = await import('../src/service-manager.js');
  return ServiceManager;
}

function awaitRunning(mgr: InstanceType<Awaited<ReturnType<typeof importManager>>>, timeoutMs = 8000): Promise<void> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('timed out waiting for running')), timeoutMs);
    const check = () => {
      const st = mgr.status;
      if (st.api === 'running' && st.dashboard === 'running') { clearTimeout(t); resolve(); }
    };
    mgr.on('status', check);
    check();
  });
}

describe('ServiceManager', () => {
  let apiPort: number;
  let dashPort: number;
  let envApi: string | undefined;
  let envDash: string | undefined;

  beforeEach(async () => {
    fe = makeFakeElectron();
    apiPort = await freePort();
    dashPort = await freePort();
    envApi = process.env.JAK_SHIELD_API_PORT;
    envDash = process.env.JAK_SHIELD_DASH_PORT;
    process.env.JAK_SHIELD_API_PORT = String(apiPort);
    process.env.JAK_SHIELD_DASH_PORT = String(dashPort);
  });

  afterEach(async () => {
    process.env.JAK_SHIELD_API_PORT = envApi;
    process.env.JAK_SHIELD_DASH_PORT = envDash;
    if (envApi === undefined) delete process.env.JAK_SHIELD_API_PORT;
    if (envDash === undefined) delete process.env.JAK_SHIELD_DASH_PORT;
    cleanup(fe);
  });

  it('restart(which) restarts ONLY the named service, with no spurious crash', async () => {
    const appPath = fe.app.getAppPath();
    mkdirSync(join(appPath, 'apps', 'api', 'dist'), { recursive: true });
    writeFileSync(join(appPath, 'apps', 'api', 'dist', 'server.js'), API_SCRIPT);
    const dash = join(appPath, 'apps', 'dashboard', '.next', 'standalone', 'apps', 'dashboard');
    mkdirSync(dash, { recursive: true });
    writeFileSync(join(dash, 'server.js'), DASH_SCRIPT_REAL);

    const ServiceManager = await importManager();
    const mgr = new ServiceManager();
    try {
      await mgr.start();
      await awaitRunning(mgr);

      // Capture every status + crash emit during an intentional restart('api').
      const statuses: { api: string; dashboard: string }[] = [];
      const crashes: string[] = [];
      const onStatus = (s: { api: string; dashboard: string }) => statuses.push({ api: s.api, dashboard: s.dashboard });
      const onCrash = (which: string) => crashes.push(which);
      mgr.on('status', onStatus);
      mgr.on('crash', onCrash);

      await mgr.restart('api');
      await awaitRunning(mgr);

      mgr.off('status', onStatus);
      mgr.off('crash', onCrash);

      // No crash event for an intentional restart.
      expect(crashes).toEqual([]);
      // The dashboard was untouched: every status emitted during the restart
      // still shows it 'running' (the old buggy this.stop() would have shown
      // 'stopped'/'starting' here).
      expect(statuses.length).toBeGreaterThan(0);
      for (const s of statuses) expect(s.dashboard).toBe('running');
      expect(mgr.status.api).toBe('running');
      expect(mgr.status.dashboard).toBe('running');

      // And the symmetric case: restart('dashboard') must not bounce the api.
      const statuses2: { api: string; dashboard: string }[] = [];
      const crashes2: string[] = [];
      const onStatus2 = (s: { api: string; dashboard: string }) => statuses2.push({ api: s.api, dashboard: s.dashboard });
      const onCrash2 = (which: string) => crashes2.push(which);
      mgr.on('status', onStatus2);
      mgr.on('crash', onCrash2);
      await mgr.restart('dashboard');
      await awaitRunning(mgr);
      mgr.off('status', onStatus2);
      mgr.off('crash', onCrash2);
      expect(crashes2).toEqual([]);
      for (const s of statuses2) expect(s.api).toBe('running');
      expect(mgr.status.api).toBe('running');
      expect(mgr.status.dashboard).toBe('running');
    } finally {
      await mgr.stop();
    }
  }, 30000);

  it('reports a missing dashboard bundle as crashed without taking the engine down', async () => {
    const appPath = fe.app.getAppPath();
    mkdirSync(join(appPath, 'apps', 'api', 'dist'), { recursive: true });
    writeFileSync(join(appPath, 'apps', 'api', 'dist', 'server.js'), API_SCRIPT);
    // Intentionally NO dashboard standalone, and no `next` binary in the fake
    // app tree — dashboardLaunch() falls back to `node next start ...`, which
    // exits non-zero because 'next' is not a script that exists. The manager
    // must report dashboard='crashed' honestly and keep the api running.

    const ServiceManager = await importManager();
    const mgr = new ServiceManager();
    try {
      await mgr.start();
      // api comes up; dashboard crashes quickly (node exits 1 on the missing
      // 'next' script). Wait for that honest state.
      const state = await new Promise<{ api: string; dashboard: string }>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('timed out')), 8000);
        const check = () => {
          const st = mgr.status;
          if (st.api === 'running' && st.dashboard === 'crashed') { clearTimeout(t); resolve({ api: st.api, dashboard: st.dashboard }); }
        };
        mgr.on('status', check);
        check();
      });
      expect(state.api).toBe('running');       // engine unaffected
      expect(state.dashboard).toBe('crashed'); // honest, not stuck on 'starting'
    } finally {
      await mgr.stop();
    }
  }, 30000);
});