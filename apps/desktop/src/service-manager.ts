/**
 * ServiceManager — spawns and supervises the local JAK Shield services.
 *
 * Two child processes, both bound to 127.0.0.1 (never 0.0.0.0 — the local
 * install must not expose its API or dashboard to the network):
 *   1. API   — apps/api/dist/server.js (Fastify, port 4100)
 *   2. Dash  — apps/dashboard standalone Next server (port 3000)
 *
 * The MCP stdio server is NOT spawned here. Claude Desktop launches it itself
 * from the config we write (see claude-desktop-config.ts).
 *
 * Health is polled, not assumed. Status changes emit events so the tray icon
 * and diagnostics page reflect the REAL state — never a fabricated "running".
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { join } from 'node:path';
import { createWriteStream, mkdirSync, existsSync, type WriteStream } from 'node:fs';
import { createServer, type Server } from 'node:net';
import { apiServerPath, dashboardLaunch, dataDir, nodeExecutable, mcpStdioPath } from './paths.js';
import { loadOrCreateSecret, deriveLocalSecrets } from './secret-store.js';

export type ServiceState = 'starting' | 'running' | 'stopped' | 'crashed';

export interface ServiceStatus {
  api: ServiceState;
  dashboard: ServiceState;
  apiPort: number;
  dashboardPort: number;
  pid?: number;
}

const API_PORT = Number(process.env.JAK_SHIELD_API_PORT ?? 4100);
const DASH_PORT = Number(process.env.JAK_SHIELD_DASH_PORT ?? 3000);

// P1-12: a 'running' service that fails this many CONSECUTIVE health polls is
// declared 'crashed' (was previously left 'running' — an honest-state bug). 2
// gives a 4s grace window so a single transient miss under load does not flap,
// while a genuinely hung/dead service is crashed within ~4s instead of never.
const HEALTH_FAIL_THRESHOLD = 2;

/**
 * P1-13: detect whether `port` is already bound on 127.0.0.1 before spawning,
 * so a second JAK Shield instance (or another app on the fixed 4100/3000 ports)
 * is reported honestly as a collision instead of spawning a doomed child that
 * dies with an opaque EADDRINUSE.
 */
function portInUse(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const srv: Server = createServer();
    srv.once('error', () => resolve(true)); // EADDRINUSE → in use
    srv.listen(port, '127.0.0.1', () => srv.close(() => resolve(false)));
  });
}

function logStream(name: string): WriteStream {
  const dir = join(dataDir(), 'logs');
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  return createWriteStream(join(dir, `${name}.log`), { flags: 'a' });
}

export class ServiceManager extends EventEmitter {
  private apiProc: ChildProcess | null = null;
  private dashProc: ChildProcess | null = null;
  private apiState: ServiceState = 'stopped';
  private dashState: ServiceState = 'stopped';
  private apiLog: WriteStream | null = null;
  private dashLog: WriteStream | null = null;
  private pollTimer: NodeJS.Timeout | null = null;
  private shuttingDown = false;
  private apiStartedAt = 0;
  private dashStartedAt = 0;
  private dashMissing = false;
  private apiFailCount = 0;
  private dashFailCount = 0;

  get status(): ServiceStatus {
    return {
      api: this.apiState,
      dashboard: this.dashState,
      apiPort: API_PORT,
      dashboardPort: DASH_PORT,
      pid: this.apiProc?.pid,
    };
  }

  async start(): Promise<void> {
    // P1-13: detect a port collision (another instance / another app on the
    // fixed 4100/3000 ports) BEFORE spawning. A colliding service is reported
    // honestly as 'crashed' with a port-collision reason instead of spawning a
    // doomed child that dies with an opaque EADDRINUSE.
    const [apiCollide, dashCollide] = await Promise.all([portInUse(API_PORT), portInUse(DASH_PORT)]);
    await Promise.all([
      apiCollide ? this.markCollision('api', API_PORT) : this.startApi(),
      dashCollide ? this.markCollision('dashboard', DASH_PORT) : this.startDashboard(),
    ]);
    this.startHealthPoll();
  }

  /** P1-13: report a port collision honestly without spawning a doomed child. */
  private markCollision(which: 'api' | 'dashboard', port: number): void {
    if (which === 'api') this.apiState = 'crashed';
    else this.dashState = 'crashed';
    this.emit('status', this.status);
    this.emit('crash', which, 'port-collision');
    console.error(`[jak-shield] ${which} port ${port} already in use — not spawning (collision).`);
  }

  private apiEnv(): Record<string, string> {
    const secret = loadOrCreateSecret();
    // P1-22: derive an independent subkey per signing concern (decision HMAC,
    // JWT, cookie, audit HMAC, capability-token HMAC) from the one persisted
    // high-entropy local secret via HKDF-SHA256. The bundled API has
    // NODE_ENV=production baked in, so it enforces real signing secrets at boot
    // (no dev-default signing). Each stream is now cryptographically distinct
    // — a leak of one derived key does not immediately forge the others, and
    // the audit / capability-token streams no longer share the decision key.
    const keys = deriveLocalSecrets(secret);
    const dir = dataDir();
    const stdio = mcpStdioPath();
    return {
      ...process.env,
      SHIELD_API_PORT: String(API_PORT),
      SHIELD_API_HOST: '127.0.0.1',
      SHIELD_AUTH_OPTIONAL: '1',
      JAK_SHIELD_DATA_DIR: dir,
      JAK_SHIELD_DECISION_HMAC: keys.decisionHmac,
      JAK_SHIELD_JWT_SECRET: keys.jwtSecret,
      JAK_SHIELD_COOKIE_SECRET: keys.cookieSecret,
      JAK_SHIELD_AUDIT_HMAC: keys.auditHmac,
      JAK_SHIELD_CAP_TOKEN_SECRET: keys.capTokenSecret,
      JAK_SHIELD_STDIO_PATH: stdio,
      JAK_SHIELD_SETTINGS_PATH: join(dir, 'settings.json'),
      SHIELD_DEFAULT_TENANT_ID: 'local',
      // Review item H1 — DISABLE the shell connector on the desktop profile so
      // an agent running on a user's machine cannot spawn processes at all.
      // The shell connector's own doc claims the desktop profile sets this; the
      // claim was not wired here, so the connector stayed enabled (default) on
      // every desktop install. `shellEnabled()` reads it at execute time and
      // normalizes casing/whitespace, so 'false' is honored reliably. Operators
      // who run the bundled API on a server they control (not a user's laptop)
      // and genuinely want shell.run can still override this by exporting
      // SHIELD_SHELL_ENABLED=true in the parent shell before launch — but the
      // safe default for a user's machine is OFF.
      SHIELD_SHELL_ENABLED: 'false',
    };
  }

  private async startApi(): Promise<void> {
    if (this.apiProc) return;
    this.apiState = 'starting';
    this.apiStartedAt = Date.now();
    this.emit('status', this.status);
    this.apiProc = spawn(nodeExecutable(), [apiServerPath()], { env: this.apiEnv(), windowsHide: true });
    // P1-12: capture THIS child so a stale 'exit'/'error' from a PREVIOUSLY
    // killed child cannot clobber a respawned child's state. When the health
    // poll crashes a hung service it SIGKILLs the proc and sets apiProc=null;
    // restart() then spawns a fresh child. The killed child's 'exit' fires
    // asynchronously and can land AFTER the respawn — without this guard it
    // would null the new apiProc and mark the healthy respawn 'crashed'.
    const proc = this.apiProc;
    this.apiLog = logStream('api');
    proc.stdout?.pipe(this.apiLog);
    proc.stderr?.pipe(this.apiLog);
    const onGone = (code: number | null) => {
      if (this.apiProc !== proc) return; // stale exit from a previous child — ignore
      this.apiState = this.shuttingDown ? 'stopped' : 'crashed';
      this.apiProc = null;
      this.emit('status', this.status);
      if (!this.shuttingDown && code !== 0) this.emit('crash', 'api', code ?? -1);
    };
    this.apiProc.on('exit', (code) => onGone(code));
    // A missing executable emits 'error' (ENOENT), NOT 'exit'. Without this
    // listener Node re-throws it and crashes the Electron main process.
    this.apiProc.on('error', (err) => {
      console.error('[jak-shield] api spawn error:', err.message);
      onGone(-1);
    });
  }

  private async startDashboard(): Promise<void> {
    if (this.dashProc) return;
    const launch = dashboardLaunch();
    // If the dashboard bundle is genuinely absent (packaged without standalone,
    // or dev with no built dashboard), do NOT spawn a doomed process whose
    // ENOENT 'error' would otherwise crash the main process. Report it honestly
    // as crashed and carry on — the tray + diagnostics say so, the engine still
    // protects via the API + MCP stdio.
    if (!existsSync(launch.script) && !launch.script.endsWith('next')) {
      this.dashState = 'crashed';
      this.dashStartedAt = 0;
      this.dashMissing = true;
      this.emit('status', this.status);
      console.warn('[jak-shield] dashboard not bundled — skipping dashboard spawn (engine + tray + popups still work).');
      return;
    }
    this.dashMissing = false;
    const dashEnv: Record<string, string> = {
      ...process.env,
      PORT: String(DASH_PORT),
      HOSTNAME: '127.0.0.1',
      NEXT_PUBLIC_SHIELD_MODE: 'local',
      NEXT_PUBLIC_SHIELD_API: `http://127.0.0.1:${API_PORT}`,
      // The standalone server resolves its own .next; cwd anchors it.
      NODE_ENV: 'production',
    };
    this.dashState = 'starting';
    this.dashStartedAt = Date.now();
    this.emit('status', this.status);
    this.dashProc = spawn(nodeExecutable(), [launch.script, ...launch.args], { env: dashEnv, cwd: launch.cwd, windowsHide: true });
    // P1-12: same stale-exit guard as startApi — a previously killed dashboard
    // child's late 'exit' must not clobber a respawned dashboard's state.
    const proc = this.dashProc;
    this.dashLog = logStream('dashboard');
    proc.stdout?.pipe(this.dashLog);
    proc.stderr?.pipe(this.dashLog);
    const onGone = (code: number | null) => {
      if (this.dashProc !== proc) return; // stale exit from a previous child — ignore
      this.dashState = this.shuttingDown ? 'stopped' : 'crashed';
      this.dashProc = null;
      this.emit('status', this.status);
      if (!this.shuttingDown && code !== 0) this.emit('crash', 'dashboard', code ?? -1);
    };
    this.dashProc.on('exit', (code) => onGone(code));
    this.dashProc.on('error', (err) => {
      console.error('[jak-shield] dashboard spawn error:', err.message);
      onGone(-1);
    });
  }

  private startHealthPoll(): void {
    this.pollTimer = setInterval(async () => {
      const apiUp = await this.check(`http://127.0.0.1:${API_PORT}/health`);
      const dashUp = this.dashMissing ? false : await this.check(`http://127.0.0.1:${DASH_PORT}/`);
      const prevApi = this.apiState;
      const prevDash = this.dashState;
      // P1-12: a 'running' service that fails its health check is NOT healthy.
      // After HEALTH_FAIL_THRESHOLD consecutive misses, transition honestly to
      // 'crashed' (and kill a hung-but-alive process); a single transient miss
      // is tolerated to avoid flapping. 'starting' stays 'starting' until the
      // 20s deadline below honestly marks it crashed. Previously a down
      // 'running' service was left 'running' forever (the lie).
      if (this.apiState !== 'crashed') {
        if (apiUp) { this.apiFailCount = 0; this.apiState = 'running'; }
        else if (this.apiState === 'running') {
          this.apiFailCount++;
          if (this.apiFailCount >= HEALTH_FAIL_THRESHOLD) {
            this.apiState = 'crashed';
            this.apiFailCount = 0;
            if (this.apiProc) { try { this.apiProc.kill('SIGKILL'); } catch { /* already gone */ } this.apiProc = null; }
            this.emit('crash', 'api', -1);
          }
        } else { this.apiState = 'starting'; }
      }
      if (this.dashState !== 'crashed') {
        if (dashUp) { this.dashFailCount = 0; this.dashState = 'running'; }
        else if (this.dashState === 'running') {
          this.dashFailCount++;
          if (this.dashFailCount >= HEALTH_FAIL_THRESHOLD) {
            this.dashState = 'crashed';
            this.dashFailCount = 0;
            if (this.dashProc) { try { this.dashProc.kill('SIGKILL'); } catch { /* already gone */ } this.dashProc = null; }
            this.emit('crash', 'dashboard', -1);
          }
        } else { this.dashState = 'starting'; }
      }
      // Honest deadline: if a service is still 'starting' after 20s, it is NOT
      // up — mark it crashed (and kill a stuck-but-alive process so it cannot
      // linger). This replaces the previous empty if-body that lied "starting".
      const deadline = 20_000;
      if (this.apiState === 'starting' && Date.now() - this.apiStartedAt > deadline) {
        if (this.apiProc) { try { this.apiProc.kill('SIGKILL'); } catch { /* already gone */ } this.apiProc = null; }
        this.apiState = 'crashed';
        this.emit('crash', 'api', -1);
      }
      if (this.dashState === 'starting' && this.dashStartedAt && Date.now() - this.dashStartedAt > deadline) {
        if (this.dashProc) { try { this.dashProc.kill('SIGKILL'); } catch { /* already gone */ } this.dashProc = null; }
        this.dashState = 'crashed';
        this.emit('crash', 'dashboard', -1);
      }
      if (prevApi !== this.apiState || prevDash !== this.dashState) this.emit('status', this.status);
    }, 2000);
  }

  private async check(url: string): Promise<boolean> {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(1500) });
      return res.ok || res.status === 404; // dashboard root may 404 on some routes; TCP up is enough
    } catch {
      return false;
    }
  }

  async stop(): Promise<void> {
    this.shuttingDown = true;
    if (this.pollTimer) clearInterval(this.pollTimer);
    this.pollTimer = null;
    const stop = (p: ChildProcess | null) =>
      new Promise<void>((resolve) => {
        if (!p) return resolve();
        p.once('exit', () => resolve());
        p.kill('SIGTERM');
        setTimeout(() => {
          try { p.kill('SIGKILL'); } catch { /* already gone */ }
          resolve();
        }, 4000);
      });
    await Promise.all([stop(this.apiProc), stop(this.dashProc)]);
    this.apiProc = null;
    this.dashProc = null;
    this.apiState = 'stopped';
    this.dashState = 'stopped';
    this.emit('status', this.status);
  }

  /**
   * Restart a single service. Restarts ONLY that service. P1-12: a crashed
   * service (proc null / state 'crashed') is exactly the case that NEEDS a
   * restart, so the previous early-returns when `apiProc`/`dashProc` was null
   * (which made restart a no-op after a crash) are gone. stopOne(null) is a
   * no-op, so this works whether the service is alive or already gone.
   */
  async restart(which: 'api' | 'dashboard'): Promise<void> {
    // Treat the stop as intentional so the child's 'exit' handler reports
    // 'stopped' (not 'crashed') and does NOT emit a spurious crash event.
    if (which === 'api') {
      this.shuttingDown = true;
      if (this.apiProc) await this.stopOne(this.apiProc);
      this.apiProc = null;
      this.shuttingDown = false;
      await this.startApi();
    } else {
      this.shuttingDown = true;
      if (this.dashProc) await this.stopOne(this.dashProc);
      this.dashProc = null;
      this.shuttingDown = false;
      await this.startDashboard();
    }
  }

  private stopOne(p: ChildProcess | null): Promise<void> {
    return new Promise((resolve) => {
      if (!p) return resolve();
      p.once('exit', () => resolve());
      p.kill('SIGTERM');
      setTimeout(() => {
        try { p.kill('SIGKILL'); } catch { /* already gone */ }
        resolve();
      }, 4000);
    });
  }
}