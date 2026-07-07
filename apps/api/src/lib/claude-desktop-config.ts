/**
 * Claude Desktop configuration service.
 *
 * Reads, backs up, and edits the user's `claude_desktop_config.json` so the
 * local dashboard can connect JAK Shield to Claude Desktop with one click and
 * cleanly restore the original on disconnect — without the user touching JSON.
 *
 * Design rules (from the product brief):
 *  - Back up the existing config before any write.
 *  - Merge only the `mcpServers.jak-shield` key; never touch unrelated keys.
 *  - Keep a stable named backup (`.pre-jak-shield`) so uninstall can restore
 *    the exact pre-install state, regardless of how many times the user
 *    reconnected. A timestamped backup is also kept for forensic safety.
 *  - Detect the Claude config directory from `%APPDATA%\Claude` on Windows,
 *    `~/Library/Application Support/Claude` on macOS, `~/.config/Claude` on
 *    Linux. Return `null` when the directory does not exist (Claude not
 *    installed / never run) — callers surface this as "not detected", never
 *    as an exception.
 *  - All file writes are atomic (temp + rename) so a crash mid-write cannot
 *    corrupt the user's Claude config.
 */
import { existsSync, readFileSync, writeFileSync, copyFileSync, mkdirSync, renameSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir, platform } from 'node:os';

export const JAK_SHIELD_MCP_KEY = 'jak-shield';

export interface ClaudeDesktopStatus {
  installed: boolean;
  configPath: string | null;
  connected: boolean;
  jakShieldEntry?: unknown;
  mcpServerCount?: number;
  preJakShieldBackup: boolean;
  /** ISO timestamp of the last time JAK Shield wrote the config, if known. */
  connectedAt?: string;
}

function configDir(): string | null {
  const p = platform();
  if (p === 'win32') {
    const appdata = process.env.APPDATA ?? join(homedir(), 'AppData', 'Roaming');
    return join(appdata, 'Claude');
  }
  if (p === 'darwin') {
    return join(homedir(), 'Library', 'Application Support', 'Claude');
  }
  // Linux / others.
  const xdg = process.env.XDG_CONFIG_HOME ?? join(homedir(), '.config');
  return join(xdg, 'Claude');
}

export function claudeConfigPath(): string | null {
  const dir = configDir();
  if (!dir || !existsSync(dir)) return null;
  return join(dir, 'claude_desktop_config.json');
}

function readConfig(path: string): Record<string, unknown> | null {
  try {
    const raw = readFileSync(path, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function atomicWrite(path: string, data: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, data, 'utf8');
  renameSync(tmp, path);
}

/** The stable backup used for one-click restore on uninstall. */
function preBackupPath(cfgPath: string): string {
  return `${cfgPath}.pre-jak-shield`;
}

export function readStatus(): ClaudeDesktopStatus {
  const cfgPath = claudeConfigPath();
  if (!cfgPath) {
    return { installed: false, configPath: null, connected: false, preJakShieldBackup: false };
  }
  const cfg = readConfig(cfgPath);
  if (!cfg) {
    // Config dir exists but the file is missing or corrupt — Claude is
    // installed but not yet configured. We can still connect (we'll create it).
    return { installed: true, configPath: cfgPath, connected: false, preJakShieldBackup: existsSync(preBackupPath(cfgPath)) };
  }
  const servers = (cfg.mcpServers ?? {}) as Record<string, unknown>;
  const entry = servers[JAK_SHIELD_MCP_KEY];
  return {
    installed: true,
    configPath: cfgPath,
    connected: Boolean(entry),
    jakShieldEntry: entry,
    mcpServerCount: Object.keys(servers).length,
    preJakShieldBackup: existsSync(preBackupPath(cfgPath)),
  };
}

export interface ConnectOptions {
  /** Absolute path to the JAK Shield MCP stdio entry (dist/stdio.js or the bundled stdio.cjs). */
  stdioPath: string;
  /** Extra env vars to set on the MCP server entry (e.g. OPENAI_API_KEY). */
  env?: Record<string, string>;
}

export interface ConnectResult {
  ok: boolean;
  configPath: string;
  backupPath: string;
  connected: boolean;
  error?: string;
}

export function connectClaudeDesktop(opts: ConnectOptions): ConnectResult {
  const cfgPath = claudeConfigPath();
  if (!cfgPath) {
    return { ok: false, configPath: '', backupPath: '', connected: false, error: 'Claude Desktop not detected. Install Claude Desktop and open it once, then retry.' };
  }
  if (!existsSync(opts.stdioPath)) {
    return { ok: false, configPath: cfgPath, backupPath: '', connected: false, error: `JAK Shield MCP entry not found: ${opts.stdioPath}` };
  }

  let cfg: Record<string, unknown> = {};
  if (existsSync(cfgPath)) {
    const parsed = readConfig(cfgPath);
    if (parsed === null) {
      return { ok: false, configPath: cfgPath, backupPath: '', connected: false, error: 'Existing Claude config is not valid JSON. Back it up manually before connecting.' };
    }
    cfg = parsed;
  }

  // Stable pre-install backup (only the first time) + a fresh timestamped one.
  if (!existsSync(preBackupPath(cfgPath))) {
    copyFileSync(cfgPath, preBackupPath(cfgPath));
  }
  const tsBackup = `${cfgPath}.backup-${Date.now()}`;
  if (existsSync(cfgPath)) copyFileSync(cfgPath, tsBackup);

  const servers = (cfg.mcpServers ?? {}) as Record<string, unknown>;
  const env = {
    SHIELD_AUTH_OPTIONAL: '1',
    SHIELD_DEFAULT_TENANT_ID: 'claude-desktop',
    SHIELD_DEFAULT_USER_ID: 'claude-desktop-user',
    SHIELD_DEFAULT_USER_ROLE: 'TENANT_ADMIN',
    ...(opts.env ?? {}),
  };
  servers[JAK_SHIELD_MCP_KEY] = {
    command: 'node',
    args: [opts.stdioPath],
    env,
  };
  cfg.mcpServers = servers;
  cfg['_jakShieldConnectedAt'] = new Date().toISOString();

  atomicWrite(cfgPath, JSON.stringify(cfg, null, 2));
  return { ok: true, configPath: cfgPath, backupPath: preBackupPath(cfgPath), connected: true };
}

export interface RestoreResult {
  ok: boolean;
  configPath: string;
  connected: boolean;
  restoredFromBackup: boolean;
  error?: string;
}

export function disconnectClaudeDesktop(): RestoreResult {
  const cfgPath = claudeConfigPath();
  if (!cfgPath) {
    return { ok: true, configPath: '', connected: false, restoredFromBackup: false };
  }
  const backup = preBackupPath(cfgPath);
  if (existsSync(backup)) {
    // Restore the exact pre-install state.
    copyFileSync(backup, cfgPath);
    return { ok: true, configPath: cfgPath, connected: false, restoredFromBackup: true };
  }
  // No stable backup — just remove the jak-shield key surgically.
  const cfg = readConfig(cfgPath);
  if (!cfg) {
    return { ok: false, configPath: cfgPath, connected: false, restoredFromBackup: false, error: 'Claude config is not valid JSON; cannot edit it.' };
  }
  const servers = (cfg.mcpServers ?? {}) as Record<string, unknown>;
  delete servers[JAK_SHIELD_MCP_KEY];
  cfg.mcpServers = servers;
  atomicWrite(cfgPath, JSON.stringify(cfg, null, 2));
  return { ok: true, configPath: cfgPath, connected: false, restoredFromBackup: false };
}

/** Whether the bundled stdio entry exists at the default repo path. */
export function defaultStdioPath(): string {
  return process.env.JAK_SHIELD_STDIO_PATH ?? '';
}

export function stdioEntryExists(): boolean {
  const p = defaultStdioPath();
  if (!p) return false;
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}