/**
 * Boots the esbuild-bundled self-contained API and probes its real endpoints.
 * Run after `bundle-api.mjs`. Proves the packaged API needs no node_modules.
 * Exits non-zero on any failure.
 */
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const bundle = join(__dirname, '..', 'staging', 'api', 'bin', 'server.cjs');

const data = mkdtempSync(join(tmpdir(), 'jak-bundle-'));
const appdata = mkdtempSync(join(tmpdir(), 'jak-appdata-'));
// No Claude dir → installed:false; isolates us from the real machine.
const PORT = String(4299);

const env = {
  ...process.env,
  SHIELD_API_PORT: PORT,
  SHIELD_API_HOST: '127.0.0.1',
  SHIELD_AUTH_OPTIONAL: '1',
  JAK_SHIELD_DATA_DIR: data,
  JAK_SHIELD_DECISION_HMAC: 'a'.repeat(64),
  JAK_SHIELD_JWT_SECRET: 'b'.repeat(64),
  JAK_SHIELD_COOKIE_SECRET: 'c'.repeat(64),
  SHIELD_DEFAULT_TENANT_ID: 'local',
  APPDATA: appdata,
  JAK_SHIELD_STDIO_PATH: join(__dirname, '..', 'staging', 'noop'),
};

// stdio: ignore stdout (we don't read it), pipe stderr for diagnostics only.
// Keeping the handle count minimal avoids a libuv assertion on Windows when
// process.exit() tears down child pipe handles.
const proc = spawn(process.execPath, [bundle], { env, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
let stderr = '';
proc.stderr.on('data', (d) => { stderr += d; });

async function get(path, { json = true } = {}) {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${PORT}${path}`, { signal: AbortSignal.timeout(1000) });
      if (json) return { status: res.status, body: await res.json() };
      return { status: res.status, body: await res.text() };
    } catch { await new Promise((r) => setTimeout(r, 250)); }
  }
  throw new Error(`${path} never came up. stderr:\n${stderr}`);
}

let failed = false;
try {
  const health = await get('/health');
  console.log('health:', JSON.stringify(health));
  if (health.status !== 200 || !health.body?.ok) throw new Error('health not ok');

  const fg = await get('/api/floodgate/status');
  console.log('floodgate:', JSON.stringify(fg));
  if (fg.status !== 200 || fg.body?.level !== 'normal') throw new Error('floodgate status wrong');

  const conn = await get('/api/local/connections');
  console.log('connections:', JSON.stringify(conn));
  if (conn.status !== 200 || conn.body?.claudeDesktop?.installed !== false) throw new Error('connections not isolated/not detected');

  const diag = await get('/api/diagnostics');
  console.log('diagnostics:', JSON.stringify({ status: diag.status, app: diag.body?.app, engine: diag.body?.engine }));
  if (diag.status !== 200 || !diag.body?.app?.version || diag.body?.engine?.decisionHmacConfigured !== true) {
    throw new Error('diagnostics endpoint missing/incorrect: ' + JSON.stringify(diag));
  }

  // A real decision through the engine: evaluate a clearly dangerous call.
  const evalRes = await fetch(`http://127.0.0.1:${PORT}/api/evaluate`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      tool_name: 'postgres.query',
      args: { query: 'DROP TABLE users;' },
      execute: false,
    }),
    signal: AbortSignal.timeout(3000),
  });
  const ev = await evalRes.json();
  console.log('evaluate(dangerous):', JSON.stringify({ status: evalRes.status, action: ev?.decision?.action ?? ev?.action, rule: ev?.decision?.provenance?.decidedBy }));
  const action = ev?.decision?.action ?? ev?.action;
  if (evalRes.status !== 200 || (action !== 'block' && action !== 'require_approval')) {
    throw new Error('dangerous DROP TABLE was not blocked/escalated: ' + JSON.stringify(ev));
  }

  console.log('\nBUNDLED API VERIFIED: boots, serves, gates a dangerous call. No node_modules needed.');
} catch (e) {
  console.error('VERIFY FAILED:', e.message);
  console.error('stderr:\n', stderr);
  failed = true;
} finally {
  await new Promise((resolve) => {
    const done = () => resolve();
    proc.once('exit', done);
    proc.kill('SIGTERM');
    setTimeout(() => { try { proc.kill('SIGKILL'); } catch {} ; done(); }, 2000);
  });
  try { proc.stderr?.destroy(); } catch {}
  try { proc.unref(); } catch {}
  rmSync(data, { recursive: true, force: true });
  rmSync(appdata, { recursive: true, force: true });
  process.exitCode = failed ? 1 : 0;
}