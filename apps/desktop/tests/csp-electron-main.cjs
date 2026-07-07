// Headless Electron verifier for the static pages' CSP hardening.
// Run by the vitest test tests/csp-static-pages.test.ts via:
//   electron.exe tests/csp-electron-main.cjs
// It loads each static HTML page with the REAL preload (contextBridge + sandbox:true,
// matching production) and minimal IPC handlers, then checks that the EXTERNAL
// script actually executed under `script-src 'self'` (no 'unsafe-inline'):
//   - no CSP "Refused to load the script" console message for any *.js
//   - a per-page observable side-effect proving the script ran
// Prints `CSP_RESULT=<json>` to stdout and quits.
const { app, BrowserWindow, ipcMain } = require('electron');
const { join } = require('node:path');
const { existsSync } = require('node:fs');

const desktop = join(__dirname, '..');
const preload = join(desktop, 'dist', 'preload.js');
const staticDir = join(desktop, 'static');

const out = { ok: false, preloadExists: existsSync(preload), pages: [] };

// Minimal IPC handlers so each page's render path completes (the goal is to
// verify the external SCRIPT executes under CSP 'self', not the API itself).
ipcMain.handle('shield:diagnostics', async () => { throw new Error('no engine in verifier'); });
ipcMain.handle('shield:pending-approvals', async () => []);
ipcMain.handle('shield:health', async () => ({ ok: false }));
ipcMain.handle('shield:connections', async () => ({ claudeDesktop: { installed: false, connected: false, preJakShieldBackup: false, mcpServerCount: 0, configPath: null }, jakShieldMcpEntry: null, mcpEntryReady: false }));
ipcMain.handle('shield:connect-claude-desktop', async () => ({ ok: false, connected: false, error: 'verifier' }));
ipcMain.handle('shield:set-level', async () => ({ ok: true }));
ipcMain.handle('shield:complete-onboarding', async () => ({ ok: true }));

app.disableHardwareAcceleration();
app.on('window-all-closed', () => { /* let the verifier close windows itself */ });

function loadPage(file, signalJs) {
  return new Promise((resolve) => {
    const cspViolations = [];
    const win = new BrowserWindow({
      show: false,
      webPreferences: { preload, contextIsolation: true, nodeIntegration: false, sandbox: true },
    });
    win.webContents.on('console-message', (_e, arg) => {
      const msg = (typeof arg === 'object' && arg && arg.message) ? arg.message : String(arg);
      if (/Refused to load the script|violates the following Content Security Policy|Refused to apply inline script/i.test(msg)) {
        cspViolations.push(msg);
      }
    });
    win.loadFile(join(staticDir, file)).then(async () => {
      // Give the external script a moment to run + the catch/render path to settle.
      await new Promise((r) => setTimeout(r, 1200));
      let ran = false;
      let detail = '';
      try {
        const res = await win.webContents.executeJavaScript(signalJs);
        ran = !!res.ran;
        detail = String(res.detail ?? '');
      } catch (e) {
        detail = 'executeJavaScript threw: ' + (e && e.message);
      }
      out.pages.push({ file, ran, cspViolations, detail });
      win.destroy();
      resolve();
    }).catch((err) => {
      out.pages.push({ file, ran: false, cspViolations, detail: 'loadFile failed: ' + (err && err.message) });
      win.destroy();
      resolve();
    });
  });
}

app.whenReady().then(async () => {
  if (!out.preloadExists) { console.log('CSP_RESULT=' + JSON.stringify(out)); app.quit(); return; }
  // diagnostics: script ran iff the catch path overwrote "Gathering…" (api.diagnostics throws).
  await loadPage('diagnostics.html', `(function(){
    const b = document.getElementById('body');
    const ran = b && b.textContent && !b.textContent.includes('Gathering') && b.className !== 'loading';
    return { ran, detail: b ? b.textContent.slice(0,80) : 'no body' };
  })()`);
  // approval: pending-approvals returns [] -> render() shows "No pending approvals".
  await loadPage('approval.html', `(function(){
    const r = document.getElementById('root');
    const ran = r && r.textContent && r.textContent.includes('No pending approvals');
    return { ran, detail: r ? r.textContent.slice(0,80) : 'no root' };
  })()`);
  // onboarding: the script attaches onclick at top level (before the health loop),
  // so a loaded script => btn-connect.onclick is a function. CSP-blocked => null.
  await loadPage('onboarding.html', `(function(){
    const btn = document.getElementById('btn-connect');
    const ran = btn && typeof btn.onclick === 'function';
    return { ran, detail: btn ? typeof btn.onclick : 'no btn' };
  })()`);

  const anyCsp = out.pages.some((p) => p.cspViolations.length > 0);
  out.ok = !anyCsp && out.pages.every((p) => p.ran);
  console.log('CSP_RESULT=' + JSON.stringify(out));
  app.quit();
});

// Hard backstop in case whenReady never fires.
setTimeout(() => { console.log('CSP_RESULT=' + JSON.stringify({ ok: false, pages: [], timeout: true })); app.quit(); }, 20000);