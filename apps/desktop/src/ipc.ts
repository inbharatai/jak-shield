/**
 * IPC handlers — the only bridge between the trusted main process and the
 * isolated renderers. Each handler does one real thing via the local API or
 * the service manager; nothing fabricates state.
 */
import { ipcMain } from 'electron';
import { localApi } from './api-client.js';
import type { ServiceManager } from './service-manager.js';
import { completeOnboarding, getOnboardingState } from './onboarding.js';
import { gatherDiagnostics } from './diagnostics.js';
import { setAutoStart, getAutoStart } from './autostart.js';

export function registerIpc(services: ServiceManager): void {
  ipcMain.handle('shield:health', async () => {
    try { return await localApi.health(); } catch { return { ok: false }; }
  });

  ipcMain.handle('shield:pending-approvals', async () => {
    try { return await localApi.pendingApprovals(50); } catch { return []; }
  });

  ipcMain.handle('shield:decide', async (_e, id: string, status: 'APPROVED' | 'REJECTED', note?: string) => {
    try {
      await localApi.decide(id, status, 'desktop-user', note);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  });

  ipcMain.handle('shield:connections', async () => {
    try { return await localApi.connections(); } catch { return { claudeDesktop: { installed: false, connected: false, preJakShieldBackup: false, mcpServerCount: 0, configPath: null }, jakShieldMcpEntry: null, mcpEntryReady: false }; }
  });

  ipcMain.handle('shield:connect-claude', async (_e, env?: Record<string, string>) => {
    try { return await localApi.connectClaudeDesktop(env); } catch (err) { return { ok: false, connected: false, configPath: '', backupPath: '', error: String(err) }; }
  });

  ipcMain.handle('shield:disconnect-claude', async () => {
    try { return await localApi.disconnectClaudeDesktop(); } catch (err) { return { ok: false, connected: false, restoredFromBackup: false, error: String(err) }; }
  });

  ipcMain.handle('shield:floodgate-status', async () => {
    // Never fabricate a "normal/unlocked" state when the engine is unreachable —
    // that would be a fail-open lie. Report unreachable honestly so any renderer
    // consuming this can show "protection status unavailable".
    try { return await localApi.floodgateStatus(); } catch { return { level: 'unavailable', locked: false, unreachable: true }; }
  });

  ipcMain.handle('shield:set-level', async (_e, level: string, reason?: string) => {
    try { await localApi.setLevel(level, reason); return { ok: true }; } catch (err) { return { ok: false, error: String(err) }; }
  });

  ipcMain.handle('shield:onboarding-state', () => getOnboardingState());
  ipcMain.handle('shield:complete-onboarding', async (_e, connected: boolean, level: string) => {
    completeOnboarding({ connectedClaudeDesktop: connected, securityLevel: level });
    return { ok: true };
  });

  ipcMain.handle('shield:diagnostics', async () => gatherDiagnostics(services.status));

  ipcMain.handle('shield:set-autostart', async (_e, enabled: boolean) => {
    setAutoStart(enabled);
    return { ok: true, enabled: getAutoStart() };
  });
  ipcMain.handle('shield:get-autostart', () => getAutoStart());

  ipcMain.handle('shield:services', () => services.status);
}