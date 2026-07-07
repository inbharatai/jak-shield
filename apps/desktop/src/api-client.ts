/**
 * Tiny typed client for the local JAK Shield API (127.0.0.1:4100).
 *
 * Used only by the Electron main process. Renderers never call the network
 * directly — they IPC to main, which calls this. Keeps secrets and the local
 * network surface in one audited place.
 */
import { apiServerPath } from './paths.js';

const API_PORT = Number(process.env.JAK_SHIELD_API_PORT ?? 4100);
const BASE = `http://127.0.0.1:${API_PORT}`;

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers: { 'content-type': 'application/json', ...(init?.headers ?? {}) },
    signal: init?.signal ?? AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(`${res.status} ${await res.text().catch(() => '')}`);
  return (await res.json()) as T;
}

export interface ApprovalRecord {
  id: string;
  tenantId: string;
  toolName: string;
  argsRedacted: Record<string, unknown>;
  reason: string;
  rule?: string;
  risk: string;
  status: string;
  /** Wire field is `requestedAt` (canonical ApprovalRecord in @jak-shield/shared). */
  requestedAt: string;
}

export interface ClaudeDesktopStatus {
  installed: boolean;
  connected: boolean;
  preJakShieldBackup: boolean;
  mcpServerCount: number;
  configPath: string | null;
}

export interface LocalConnections {
  claudeDesktop: ClaudeDesktopStatus;
  jakShieldMcpEntry: string | null;
  mcpEntryReady: boolean;
}

export const localApi = {
  health: () => call<{ ok: boolean }>('/health'),
  pendingApprovals: (limit = 50) =>
    call<ApprovalRecord[]>(`/api/approvals?status=PENDING&limit=${limit}`),
  decide: (id: string, status: 'APPROVED' | 'REJECTED', decidedBy: string, note?: string) =>
    call<ApprovalRecord>(`/api/approvals/${id}/decide`, {
      method: 'POST',
      body: JSON.stringify({ status, decidedBy, note }),
    }),
  connections: () => call<LocalConnections>('/api/local/connections'),
  connectClaudeDesktop: (env?: Record<string, string>) =>
    call<{ ok: boolean; configPath: string; backupPath: string; connected: boolean; error?: string }>(
      '/api/local/claude-desktop/connect',
      { method: 'POST', body: JSON.stringify({ env }) },
    ),
  disconnectClaudeDesktop: () =>
    call<{ ok: boolean; connected: boolean; restoredFromBackup: boolean; error?: string }>(
      '/api/local/claude-desktop',
      { method: 'DELETE' },
    ),
  floodgateStatus: () =>
    call<{
      level: string;
      locked: boolean;
      reason?: string;
      blocked_call_count: number;
      recent_blocked_calls: unknown[];
      available_levels?: string[];
    }>('/api/floodgate/status'),
  apiDiagnostics: () =>
    call<{
      app: { name: string; version: string; node: string; electron: string | null };
      uptime_ms: number;
      os: { platform: string; arch: string; release: string };
      engine: {
        classifierConfigured: boolean;
        db: string;
        decisionHmacConfigured: boolean;
        jwtSecretConfigured: boolean;
        cookieSecretConfigured: boolean;
        authMode: string;
      };
      floodgate: { level: string; locked: boolean; blocked_call_count: number; recent_blocked_calls: unknown[]; available_levels: string[] };
      claudeDesktop: {
        installed: boolean; connected: boolean; preJakShieldBackup: boolean;
        mcpServerCount: number; configPath: string | null; mcpEntryReady: boolean; stdioPath: string;
      };
      paths: { dataDir: string; settingsPath: string; stdioPath: string };
      logs: { name: string; bytes: number }[];
    }>('/api/diagnostics'),
  setLevel: (level: string, reason?: string) =>
    call<{ ok: boolean }>('/api/floodgate/level', { method: 'POST', body: JSON.stringify({ level, reason }) }),
  audit: (limit = 50) => call<unknown[]>(`/api/audit?limit=${limit}`),
};

export { apiServerPath };