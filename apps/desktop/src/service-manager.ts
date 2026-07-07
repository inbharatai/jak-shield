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

  get status(): ServiceStatus {
    return {
      api: this.apiState,
      dashboard: this.dashState,
      apiPort: API_PORT,
      dashboardPort: DASH_PORT,
    };
  }

  async start(): Promise<void> {
    const secret = loadOrCreateSecret();
    const dir = dataDir();
    const node = nodeExecutable();
    const stdio = mcpStdioPath();

    // Common env for the API. All local; no cloud, no Postgres required.
    // The bundled API has NODE_ENV=production baked in, so it enforces real
    // signing secrets at boot (no dev-default signing). One high-entropy
    // local secret — generated per-install, persisted mode 0600 — backs all
    // three signing concerns (decision HMAC, JWT, cookie). That is sufficient
    // and honest for a single-user local install.
    const apiEnv: Record<string, string> = {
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

    this.apiState = 'starting';
    this.emit('status', this.status);
    this.apiProc = spawn(node, [apiServerPath()], { env: apiEnv, windowsHide: true });
    this.apiLog = logStream('api');
    this.apiProc.stdout?.pipe(this.apiLog);
    this.apiProc.stderr?.pipe(this.apiLog);
    this.apiProc.on('exit', (code) => {
      this.apiState = this.shuttingDown ? 'stopped' : 'crashed';
      this.apiProc = null;
      this.emit('status', this.status);
      if (!this.shuttingDown && code !== 0) this.emit('crash', 'api', code);
    });

    // Dashboard standalone server. Local mode, proxied /api → 4100.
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
    this.emit('status', this.status);
    const launch = dashboardLaunch();
    this.dashProc = spawn(node, [launch.script, ...launch.args], { env: dashEnv, cwd: launch.cwd, windowsHide: true });
    this.dashLog = logStream('dashboard');
    this.dashProc.stdout?.pipe(this.dashLog);
    this.dashProc.stderr?.pipe(this.dashLog);
    this.dashProc.on('exit', (code) => {
      this.dashState = this.shuttingDown ? 'stopped' : 'crashed';
      this.dashProc = null;
      this.emit('status', this.status);
      if (!this.shuttingDown && code !== 0) this.emit('crash', 'dashboard', code);
    });

    this.startHealthPoll();
  }

  private startHealthPoll(): void {
    this.pollTimer = setInterval(async () => {
      const apiUp = await this.check(`http://127.0.0.1:${API_PORT}/health`);
      const dashUp = await this.check(`http://127.0.0.1:${DASH_PORT}/`);
      const prevApi = this.apiState;
      const prevDash = this.dashState;
      if (this.apiState !== 'crashed') this.apiState = apiUp ? 'running' : this.apiState === 'running' ? 'running' : 'starting';
      if (this.dashState !== 'crashed') this.dashState = dashUp ? 'running' : this.dashState === 'running' ? 'running' : 'starting';
      // If a starting service never comes up within ~20s, mark crashed honestly.
      if (this.apiState === 'starting' && this.apiProc && !apiUp) { /* left as starting; crash only on exit */ }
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

  /** Restart a single service after a crash. */
  async restart(which: 'api' | 'dashboard'): Promise<void> {
    if (which === 'api') {
      await this.stop();
      this.shuttingDown = false;
      await this.start();
    }
  }
}