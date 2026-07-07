/**
 * Preload — exposes a minimal, audited API to renderers via contextBridge.
 *
 * Renderers (the dashboard, the approval popup, the onboarding window) get
 * exactly these methods and nothing else: no Node, no require, no fs. Every
 * call round-trips through ipcMain in the trusted main process.
 */
import { contextBridge, ipcRenderer } from 'electron';

const api = {
  health: () => ipcRenderer.invoke('shield:health'),
  pendingApprovals: () => ipcRenderer.invoke('shield:pending-approvals'),
  decide: (id: string, status: 'APPROVED' | 'REJECTED', note?: string) =>
    ipcRenderer.invoke('shield:decide', id, status, note),
  connections: () => ipcRenderer.invoke('shield:connections'),
  connectClaudeDesktop: (env?: Record<string, string>) =>
    ipcRenderer.invoke('shield:connect-claude', env),
  disconnectClaudeDesktop: () => ipcRenderer.invoke('shield:disconnect-claude'),
  floodgateStatus: () => ipcRenderer.invoke('shield:floodgate-status'),
  setSecurityLevel: (level: string, reason?: string) =>
    ipcRenderer.invoke('shield:set-level', level, reason),
  onboardingState: () => ipcRenderer.invoke('shield:onboarding-state'),
  completeOnboarding: (connected: boolean, level: string) =>
    ipcRenderer.invoke('shield:complete-onboarding', connected, level),
  diagnostics: () => ipcRenderer.invoke('shield:diagnostics'),
  setAutoStart: (enabled: boolean) => ipcRenderer.invoke('shield:set-autostart', enabled),
  getAutoStart: () => ipcRenderer.invoke('shield:get-autostart'),
  services: () => ipcRenderer.invoke('shield:services'),
  onApprovalPending: (cb: (approvals: unknown[]) => void) => {
    const handler = (_e: unknown, approvals: unknown[]) => cb(approvals);
    ipcRenderer.on('shield:approval-pending', handler);
    return () => ipcRenderer.removeListener('shield:approval-pending', handler);
  },
};

contextBridge.exposeInMainWorld('jakShield', api);

export type JakShieldApi = typeof api;