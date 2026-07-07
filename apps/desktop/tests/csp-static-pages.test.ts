import { describe, it, expect } from 'vitest';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { existsSync } from 'node:fs';

// Spawns the real Electron binary headless with tests/csp-electron-main.cjs.
// That main loads diagnostics/approval/onboarding.html with the REAL preload
// (contextBridge + sandbox:true, matching production) under CSP `script-src 'self'`
// and asserts each external *.js actually executes (no 'unsafe-inline', no CSP
// refusal). This is the regression guard for the external-script CSP hardening —
// it does not assume renderer behaviour from a typecheck; it loads real pages.

const electronExe = join(__dirname, '..', 'node_modules', 'electron', 'dist', 'electron.exe');
const mainCjs = join(__dirname, 'csp-electron-main.cjs');

function run(): Promise<{ ok: boolean; preloadExists: boolean; pages: any[]; timeout?: boolean }> {
  return new Promise((resolve, reject) => {
    const proc = spawn(electronExe, [mainCjs], { env: { ...process.env }, windowsHide: true });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', (d) => { stdout += d.toString(); });
    proc.stderr.on('data', (d) => { stderr += d.toString(); });
    const timer = setTimeout(() => { proc.kill(); reject(new Error('electron verifier timed out\n' + stderr)); }, 45000);
    proc.on('close', () => {
      clearTimeout(timer);
      const m = stdout.match(/CSP_RESULT=(\{.*\})/);
      if (!m) return reject(new Error('no CSP_RESULT line\n--- stdout ---\n' + stdout + '\n--- stderr ---\n' + stderr));
      try { resolve(JSON.parse(m[1])); } catch { reject(new Error('bad CSP_RESULT json: ' + m[1])); }
    });
    proc.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

describe('static-page CSP hardening (real Electron headless)', () => {
  it('uses script-src self with external scripts and each page runs', async () => {
    if (!existsSync(electronExe)) return expect(true).toBe(true); // no electron installed -> skip gracefully in CI without deps
    const res = await run();
    expect(res.timeout, 'verifier hard-backstop fired').toBeFalsy();
    expect(res.preloadExists, 'dist/preload.js must be built (run pnpm build)').toBe(true);
    expect(res.pages.length).toBe(3);
    for (const p of res.pages) {
      expect(p.cspViolations, `${p.file}: CSP refused the external script under 'self'\n` + (p.cspViolations || []).join('\n')).toEqual([]);
      expect(p.ran, `${p.file}: external script did not run (${p.detail})`).toBe(true);
    }
  }, 60000);
});