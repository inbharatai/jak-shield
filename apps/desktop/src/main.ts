/**
 * JAK Shield desktop shell — Electron main entry.
 *
 * Responsibilities:
 *  - Single instance: a second launch focuses the existing window.
 *  - Start the local API + dashboard (ServiceManager) and keep the tray honest.
 *  - First run → onboarding window; later runs → main dashboard window.
 *  - Pending agent approvals → native approval popup (SSE + poll).
 *  - Graceful shutdown: stop services before quit so no orphaned child procs.
 *
 * Security: all renderers contextIsolated, no nodeIntegration. Secrets stay in
 * the main process. The API binds to 127.0.0.1 only.
 */
import { app, BrowserWindow, Menu } from 'electron';
import { ServiceManager } from './service-manager.js';
import { TrayController } from './tray.js';
import { ApprovalWatcher } from './approvals.js';
import { createMainWindow, createApprovalPopup, createOnboardingWindow, createDiagnosticsWindow } from './windows.js';
import { registerIpc } from './ipc.js';
import { getOnboardingState } from './onboarding.js';
import { gatherDiagnostics } from './diagnostics.js';

// Single instance — second launch just focuses the first.
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    const wins = BrowserWindow.getAllWindows();
    const w = wins[0];
    if (!w) return;
    if (w.isMinimized()) w.restore();
    w.show();
    w.focus();
  });
  void main();
}

const services = new ServiceManager();
let mainWindow: BrowserWindow | null = null;
let onboardingWindow: BrowserWindow | null = null;
let approvalPopup: BrowserWindow | null = null;
let tray: TrayController | null = null;
let startedHidden = false;

async function main(): Promise<void> {
  startedHidden = process.argv.includes('--autostarted') || process.argv.includes('--hidden');

  // Tray app: closing all windows keeps the app running in the tray.
  // The only way out is the tray "Quit" item, which sets `quitting` and quits.
  app.on('window-all-closed', () => {
    if (quitting) app.quit();
  });

  await app.whenReady();
  Menu.setApplicationMenu(null); // no default menu in the local app

  registerIpc(services);
  await services.start();

  tray = new TrayController(
    services,
    () => showMainWindow(),
    () => quit(),
    () => createDiagnosticsWindow(),
  );
  await tray.init();

  // Approval watcher — opens a popup whenever there are real pending approvals.
  const watcher = new ApprovalWatcher();
  watcher.on('pending', (approvals) => {
    if (approvalPopup && !approvalPopup.isDestroyed()) {
      approvalPopup.webContents.send('shield:approval-pending', approvals);
      approvalPopup.show();
      return;
    }
    approvalPopup = createApprovalPopup();
    approvalPopup.on('closed', () => { approvalPopup = null; });
    approvalPopup.webContents.once('did-finish-load', () => {
      approvalPopup?.webContents.send('shield:approval-pending', approvals);
    });
  });
  watcher.start();

  if (!getOnboardingState().completed) {
    onboardingWindow = createOnboardingWindow();
    onboardingWindow.on('closed', () => {
      onboardingWindow = null;
      showMainWindow();
    });
  } else if (!startedHidden) {
    showMainWindow();
  }

  // Surface crashes honestly via diagnostics (logged to data dir).
  services.on('crash', (which, code) => {
    void gatherDiagnostics(services.status).then((d) => {
      console.error(`[jak-shield] ${which} crashed (code ${code})`, JSON.stringify(d.services));
    });
  });
}

let quitting = false;
async function quit(): Promise<void> {
  quitting = true;
  await services.stop();
  app.quit();
}

function showMainWindow(): void {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.show();
    mainWindow.focus();
    return;
  }
  mainWindow = createMainWindow();
  mainWindow.on('closed', () => { mainWindow = null; });
}

// Graceful shutdown on OS signals / before-quit.
app.on('before-quit', (e) => {
  if (!quitting) {
    e.preventDefault();
    void quit();
  }
});

process.on('SIGINT', () => void quit());
process.on('SIGTERM', () => void quit());