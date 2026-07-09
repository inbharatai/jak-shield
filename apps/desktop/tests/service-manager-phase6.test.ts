/**
 * Phase 6 regression tests for ServiceManager — P1-12 + P1-13.
 *
 *   P1-13: a port already in use (another instance / another app on the fixed
 *          4100/3000 ports) is reported HONESTLY as a collision: the service is
 *          'crashed' with a 'port-collision' crash event, instead of spawning a
 *          doomed child that dies with an opaque EADDRINUSE.
 *   P1-12: a 'running' service that fails its health check is NOT left
 *          'running' forever. After HEALTH_FAIL_THRESHOLD (2) consecutive
 *          misses it transitions to 'crashed', kills the hung process, and
 *          emits a crash event — and a subsequent restart() works EVEN THOUGH
 *          the proc is null (the old early-returns made restart a no-op after a
 *          crash, exactly the case that needs it).
 *
 * Driven against tiny dummy HTTP servers written to the fake app tree (real
 * spawn, real child processes, real health polling) — not mocks.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer, type Server } from 'node:net';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({ get app() { return fe.app; } }));

// A stable API server: answers /health forever. Used for the post-restart
// respawn (the restart-when-null case must come back to 'running').
const STABLE_API = `
const http = require('http');
const s = http.createServer((req, res) => {
  if (req.url.startsWith('/health')) { res.setHeader('content-type','application/json'); res.end(JSON.stringify({ok:true})); }
  else { res.statusCode = 404; res.end(); }
});
s.listen(process.env.SHIELD_API_PORT, '127.0.0.1', () => process.stderr.write('api up\\n'));
process.on('SIGTERM', () => { s.close(); process.exit(0); });
`;

// A HANGING API server: answers the FIRST /health (so the manager marks it
// 'running'), then answers 500 to every later /health. `check()` treats a 500
// as down (only 2xx and 404 count as up), so after 2 consecutive misses the
// manager must crash it (P1-12). Responding 500 (rather than closing the
// listener) is deterministic: Node's `server.close()` leaves keep-alive
// connections serving, so undici would keep getting 200s and the service would
// stay 'running' — the exact bug. Lingers via setInterval so the process stays
// alive (a clean exit would exercise the child-exit path, not the health-poll
// path we are testing here).
const HANGING_API = `
const http = require('http');
let s;
let hung = false;
s = http.createServer((req, res) => {
  if (req.url.startsWith('/health')) {
    if (hung) { res.statusCode = 500; res.end(); return; }
    res.setHeader('content-type','application/json'); res.end(JSON.stringify({ok:true}));
    hung = true;
    setInterval(() => {}, 1000);
  } else { res.statusCode = 404; res.end(); }
});
s.listen(process.env.SHIELD_API_PORT, '127.0.0.1', () => process.stderr.write('api up\\n'));
process.on('SIGTERM', () => { try { s.close(); } catch {} process.exit(0); });
`;

const DASH_SCRIPT = `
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

function occupyPort(port: number): Promise<Server> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.listen(port, '127.0.0.1', () => resolve(srv));
    srv.on('error', reject);
  });
}

/** Poll until `port` is bindable again (the SIGKILLed child's TCP socket can
 *  linger briefly on Windows before the OS releases it). */
function waitForPortFree(port: number, timeoutMs = 6000): Promise<void> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`port ${port} never freed`)), timeoutMs);
    const check = () => {
      const srv = createServer();
      srv.unref();
      srv.once('error', () => setTimeout(check, 100));
      srv.listen(port, '127.0.0.1', () => srv.close(() => { clearTimeout(t); resolve(); }));
    };
    check();
  });
}

async function importManager() {
  const { ServiceManager } = await import('../src/service-manager.js');
  return ServiceManager;
}

type Mgr = InstanceType<Awaited<ReturnType<typeof importManager>>>;

function awaitRunning(mgr: Mgr, timeoutMs = 8000): Promise<void> {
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

describe('ServiceManager — P1-13 port collision + P1-12 health crash', () => {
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

  function writeDashboardBundle() {
    const appPath = fe.app.getAppPath();
    const dash = join(appPath, 'apps', 'dashboard', '.next', 'standalone', 'apps', 'dashboard');
    mkdirSync(dash, { recursive: true });
    writeFileSync(join(dash, 'server.js'), DASH_SCRIPT);
  }

  it('P1-13: reports a port collision honestly as crashed + a port-collision event', async () => {
    // Hold the API port with an external server BEFORE start() so the manager's
    // pre-spawn portInUse() check sees it bound.
    const squatter = await occupyPort(apiPort);
    writeDashboardBundle(); // dashboard port is free → it runs normally

    const ServiceManager = await importManager();
    const mgr = new ServiceManager();
    const crashes: Array<{ which: string; reason: unknown }> = [];
    mgr.on('crash', (which: string, reason: unknown) => crashes.push({ which, reason }));
    try {
      await mgr.start();
      const state = await new Promise<{ api: string; dashboard: string }>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('timed out waiting for collision state')), 8000);
        const check = () => {
          const st = mgr.status;
          // api crashed (collision); dashboard came up running — engine unaffected.
          if (st.api === 'crashed' && st.dashboard === 'running') { clearTimeout(t); resolve({ api: st.api, dashboard: st.dashboard }); }
        };
        mgr.on('status', check);
        check();
      });
      expect(state.api).toBe('crashed');
      expect(state.dashboard).toBe('running');
      expect(crashes).toContainEqual({ which: 'api', reason: 'port-collision' });
    } finally {
      await mgr.stop();
      squatter.close();
    }
  }, 30000);

  it('P1-12: crashes a hung running service after consecutive health misses, and restart() works when the proc is null', async () => {
    const appPath = fe.app.getAppPath();
    mkdirSync(join(appPath, 'apps', 'api', 'dist'), { recursive: true });
    writeFileSync(join(appPath, 'apps', 'api', 'dist', 'server.js'), HANGING_API);
    writeDashboardBundle();

    const ServiceManager = await importManager();
    const mgr = new ServiceManager();
    const crashes: Array<{ which: string; reason: unknown }> = [];
    mgr.on('crash', (which: string, reason: unknown) => crashes.push({ which, reason }));
    try {
      await mgr.start();
      await awaitRunning(mgr); // api answers its first /health → 'running'

      // Now the hanging api answers 500 to /health. Wait for the manager to
      // detect 2 consecutive misses (~4s of polling) and crash it. Watch the
      // STATE (not only the crash event) so the wait resolves as soon as the
      // transition lands; the crash-event assertion below proves it was the
      // health-poll path (a clean child exit would set state 'crashed' without
      // emitting a 'crash' event).
      const crashed = await new Promise<boolean>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('timed out waiting for health-crash')), 15000);
        const check = () => { if (mgr.status.api === 'crashed') { clearTimeout(t); resolve(true); } };
        mgr.on('status', check);
        check();
      });
      expect(crashed).toBe(true);
      expect(mgr.status.api).toBe('crashed');
      expect(crashes.some((c) => c.which === 'api')).toBe(true);

      // The crash killed the hung proc → apiProc is null. Wait for the OS to
      // release the killed child's TCP port (brief linger on Windows), then
      // overwrite the script with a stable server and restart. The old code
      // early-returned when the proc was null and never respawned; now it must
      // come back up — proving restart works in exactly the crashed case.
      await waitForPortFree(apiPort);
      writeFileSync(join(appPath, 'apps', 'api', 'dist', 'server.js'), STABLE_API);
      await mgr.restart('api');
      await awaitRunning(mgr);
      expect(mgr.status.api).toBe('running');
    } finally {
      await mgr.stop();
    }
  }, 40000);
});