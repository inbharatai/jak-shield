/**
 * Diagnostics gatherer. Collects real, locally-computed state for the
 * diagnostics page and the early-tester "copy report" button. Nothing here
 * reaches the cloud; it reads the local API, the filesystem, and the OS.
 */
import { app } from 'electron';
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { platform, arch, release } from 'node:os';
import { localApi } from './api-client.js';
import { dataDir, mcpStdioPath, apiServerPath } from './paths.js';
import type { ServiceStatus } from './service-manager.js';

export interface Diagnostics {
  app: { version: string; packaged: boolean; electron: string; node: string };
  os: { platform: string; arch: string; release: string };
  paths: { userData: string; dataDir: string; mcpStdio: string; apiServer: string };
  services: ServiceStatus;
  api: { reachable: boolean; level?: string; locked?: boolean; blockedCallCount?: number; recentBlockedCalls?: unknown[]; availableLevels?: string[]; apiVersion?: string; db?: string; authMode?: string; uptimeMs?: number };
  engine: { decisionHmacConfigured?: boolean; jwtSecretConfigured?: boolean; cookieSecretConfigured?: boolean; classifierConfigured?: boolean };
  claudeDesktop: { installed: boolean; connected: boolean; mcpEntryReady: boolean };
  logs: { name: string; bytes: number }[];
  logTail: string;
}

function tail(path: string, max = 4000): string {
  try {
    const stat = statSync(path);
    const len = Math.min(stat.size, max);
    const fd = readFileSync(path, { encoding: 'utf8', flag: 'r' });
    return fd.slice(fd.length - len);
  } catch {
    return '';
  }
}

export async function gatherDiagnostics(services: ServiceStatus): Promise<Diagnostics> {
  let apiReachable = false;
  let level: string | undefined;
  let locked: boolean | undefined;
  let blockedCallCount: number | undefined;
  let recentBlockedCalls: unknown[] | undefined;
  let availableLevels: string[] | undefined;
  let apiVersion: string | undefined;
  let db: string | undefined;
  let authMode: string | undefined;
  let uptimeMs: number | undefined;
  let decisionHmacConfigured: boolean | undefined;
  let jwtSecretConfigured: boolean | undefined;
  let cookieSecretConfigured: boolean | undefined;
  let classifierConfigured: boolean | undefined;
  let claudeDesktop: Diagnostics['claudeDesktop'] = { installed: false, connected: false, mcpEntryReady: false };
  try {
    // The /api/diagnostics endpoint authoritatively reports engine state +
    // claude-desktop detection; we use it as the single source of truth.
    const diag = await localApi.apiDiagnostics();
    apiReachable = true;
    level = diag.floodgate.level;
    locked = diag.floodgate.locked;
    blockedCallCount = diag.floodgate.blocked_call_count;
    recentBlockedCalls = diag.floodgate.recent_blocked_calls;
    availableLevels = diag.floodgate.available_levels;
    apiVersion = diag.app.version;
    db = diag.engine.db;
    authMode = diag.engine.authMode;
    uptimeMs = diag.uptime_ms;
    decisionHmacConfigured = diag.engine.decisionHmacConfigured;
    jwtSecretConfigured = diag.engine.jwtSecretConfigured;
    cookieSecretConfigured = diag.engine.cookieSecretConfigured;
    classifierConfigured = diag.engine.classifierConfigured;
    claudeDesktop = {
      installed: diag.claudeDesktop.installed,
      connected: diag.claudeDesktop.connected,
      mcpEntryReady: diag.claudeDesktop.mcpEntryReady,
    };
  } catch {
    // API not reachable — reported honestly below (all engine fields stay undefined).
  }

  const logDir = join(dataDir(), 'logs');
  let logs: { name: string; bytes: number }[] = [];
  try {
    if (existsSync(logDir)) {
      logs = readdirSync(logDir).map((name) => {
        let bytes = 0;
        try { bytes = statSync(join(logDir, name)).size; } catch { /* ignore */ }
        return { name, bytes };
      });
    }
  } catch { /* ignore */ }

  const logTail = tail(join(logDir, 'api.log'));

  return {
    app: { version: app.getVersion(), packaged: app.isPackaged, electron: process.versions.electron ?? '', node: process.versions.node ?? '' },
    os: { platform: platform(), arch: arch(), release: release() },
    paths: { userData: app.getPath('userData'), dataDir: dataDir(), mcpStdio: mcpStdioPath(), apiServer: apiServerPath() },
    services,
    api: { reachable: apiReachable, level, locked, blockedCallCount, recentBlockedCalls, availableLevels, apiVersion, db, authMode, uptimeMs },
    engine: { decisionHmacConfigured, jwtSecretConfigured, cookieSecretConfigured, classifierConfigured },
    claudeDesktop,
    logs,
    logTail,
  };
}