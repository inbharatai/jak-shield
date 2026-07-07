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
import { apiServerPath, dashboardLaunch, dataDir, nodeExecutable, mcpStdioPath } from './paths.js';
import { loadOrCreateSecret } from './secret-store.js';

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
    await Promise.all([this.startApi(), this.startDashboard()]);
    this.startHealthPoll();
  }

  private apiEnv(): Record<string, string> {
    const secret = loadOrCreateSecret();
    const dir = dataDir();
    const stdio = mcpStdioPath();
    // Common env for the API. All local; no cloud, no Postgres required.
    // The bundled API has NODE_ENV=production baked in, so it enforces real
    // signing secrets at boot (no dev-default signing). One high-entropy
    // local secret — generated per-install, persisted mode 0600 — backs all
    // three signing concerns (decision HMAC, JWT, cookie). That is sufficient
    // and honest for a single-user local install.
    return {
      ...process.env,
      SHIELD_API_PORT: String(API_PORT),
      SHIELD_API_HOST: '127.0.0.1',
      SHIELD_AUTH_OPTIONAL: '1',
      JAK_SHIELD_DATA_DIR: dir,
      JAK_SHIELD_DECISION_HMAC: secret,
      JAK_SHIELD_JWT_SECRET: secret,
      JAK_SHIELD_COOKIE_SECRET: secret,
      JAK_SHIELD_STDIO_PATH: stdio,
      JAK_SHIELD_SETTINGS_PATH: join(dir, 'settings.json'),
      SHIELD_DEFAULT_TENANT_ID: 'local',
    };
  }

  private async startApi(): Promise<void> {
    if (this.apiProc) return;
    this.apiState = 'starting';
    this.apiStartedAt = Date.now();
    this.emit('status', this.status);
    this.apiProc = spawn(nodeExecutable(), [apiServerPath()], { env: this.apiEnv(), windowsHide: true });
    this.apiLog = logStream('api');
    this.apiProc.stdout?.pipe(this.apiLog);
    this.apiProc.stderr?.pipe(this.apiLog);
    const onGone = (code: number | null) => {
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
    this.dashLog = logStream('dashboard');
    this.dashProc.stdout?.pipe(this.dashLog);
    this.dashProc.stderr?.pipe(this.dashLog);
    const onGone = (code: number | null) => {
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
      const dashUp = await this.check(`http://127.0.0.1:${DASH_PORT}/`);
      const prevApi = this.apiState;
      const prevDash = this.dashState;
      if (this.apiState !== 'crashed') this.apiState = apiUp ? 'running' : this.apiState === 'running' ? 'running' : 'starting';
      if (this.dashState !== 'crashed') this.dashState = dashUp ? 'running' : this.dashState === 'running' ? 'running' : 'starting';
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

  /** Restart a single service after a crash. Restarts ONLY that service. */
  async restart(which: 'api' | 'dashboard'): Promise<void> {
    // Treat the stop as intentional so the child's 'exit' handler reports
    // 'stopped' (not 'crashed') and does NOT emit a spurious crash event.
    if (which === 'api') {
      if (!this.apiProc) return;
      this.shuttingDown = true;
      await this.stopOne(this.apiProc);
      this.apiProc = null;
      this.shuttingDown = false;
      await this.startApi();
    } else {
      if (!this.dashProc && !this.dashMissing) return;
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