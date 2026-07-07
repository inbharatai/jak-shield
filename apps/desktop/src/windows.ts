/**
 * Window management for the desktop shell.
 *
 *  - Main window: loads the local dashboard at http://127.0.0.1:3000/app.
 *    Hidden until the dashboard server responds, so the user never sees a
 *    "cannot reach site" frame.
 *  - Approval popup: a small always-on-top window for one pending approval.
 *  - Onboarding window: a first-run file:// page (does not depend on the API).
 *
 * All windows use contextIsolation + no nodeIntegration + sandbox; the
 * preload (contextBridge + ipcRenderer only) is the sole bridge to the main
 * process. sandbox:true further restricts the renderer to a limited API
 * surface even if a page is compromised — safe here because the preload
 * touches no Node globals.
 */
import { BrowserWindow, shell } from 'electron';
import { join } from 'node:path';
import { existsSync } from 'node:fs';
import { app } from 'electron';

const DASH_PORT = Number(process.env.JAK_SHIELD_DASH_PORT ?? 3000);

function preloadPath(): string {
  return join(__dirname, 'preload.js');
}

function staticDir(): string {
  return join(__dirname, '..', 'static');
}

export function createMainWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 900,
    minHeight: 600,
    show: false,
    backgroundColor: '#0d1117',
    title: 'JAK Shield',
    icon: join(__dirname, '..', 'static', 'icon.png'),
    webPreferences: {
      preload: preloadPath(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.once('ready-to-show', () => win.show());

  // Open external links (GitHub, docs) in the system browser, never in-app.
  win.webContents.setWindowOpenHandler(({ url }) => {
    void shell.openExternal(url);
    return { action: 'deny' };
  });

  // In dev, load the Next dev server; packaged, load the spawned standalone.
  if (!app.isPackaged && process.env.JAK_SHIELD_DASHBOARD_URL) {
    void win.loadURL(process.env.JAK_SHIELD_DASHBOARD_URL);
  } else {
    void win.loadURL(`http://127.0.0.1:${DASH_PORT}/app`);
  }
  return win;
}

export function createApprovalPopup(): BrowserWindow {
  const popup = new BrowserWindow({
    width: 460,
    height: 520,
    resizable: false,
    minimizable: false,
    alwaysOnTop: true,
    skipTaskbar: true,
    show: true,
    backgroundColor: '#0d1117',
    title: 'JAK Shield — approval required',
    webPreferences: {
      preload: preloadPath(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  const file = join(staticDir(), 'approval.html');
  if (existsSync(file)) void popup.loadFile(file);
  return popup;
}

export function createOnboardingWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 720,
    height: 620,
    resizable: false,
    minimizable: false,
    maximizable: false,
    show: true,
    backgroundColor: '#0d1117',
    title: 'JAK Shield — set up protection',
    webPreferences: {
      preload: preloadPath(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  const file = join(staticDir(), 'onboarding.html');
  if (existsSync(file)) void win.loadFile(file);
  return win;
}

/** Native diagnostics window — a static file:// page (works without the dashboard). */
export function createDiagnosticsWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 720,
    height: 720,
    minWidth: 560,
    minHeight: 480,
    show: true,
    backgroundColor: '#0d1117',
    title: 'JAK Shield — diagnostics',
    webPreferences: {
      preload: preloadPath(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  const file = join(staticDir(), 'diagnostics.html');
  if (existsSync(file)) void win.loadFile(file);
  return win;
}

export { DASH_PORT };