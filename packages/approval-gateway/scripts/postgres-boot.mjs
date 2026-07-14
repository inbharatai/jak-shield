// Level B integration test — real compiled API boot against PostgreSQL.
//
// Proves the P0 ESM fix end-to-end: the compiled API (`apps/api/dist/server.js`)
// boots under NODE_ENV=production with DATABASE_URL set (the path that
// previously threw `ReferenceError: require is not defined` and crashed), an
// authenticated action emits an audit event, that event PERSISTS in PostgreSQL,
// and the per-tenant audit CHAIN CONTINUES across a process restart (the
// logger hydrates the chain head from Postgres and links the next entry to it).
//
// No Prisma is mocked: a real PrismaClient queries the same database the API
// writes to. The API itself is the real compiled build, not an in-process
// import of TypeScript.
//
// Run (CI sets the env; locally point DATABASE_URL at a throwaway Postgres):
//   node packages/approval-gateway/scripts/postgres-boot.test.mjs
//
// Required env: DATABASE_URL, JAK_SHIELD_JWT_SECRET, JAK_SHIELD_COOKIE_SECRET,
// JAK_SHIELD_DECISION_HMAC (+ optional JAK_SHIELD_AUDIT_HMAC, JAK_SHIELD_FIELD_KEY).
// NODE_ENV=production and SHIELD_DEPLOYMENT_PROFILE=self-hosted-single-tenant
// are set by the caller; this script passes its full env through to the API.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const { PrismaClient } = await import('@prisma/client');

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, '../../..'); // packages/approval-gateway/scripts → repo root
const API_ENTRY = resolve(REPO_ROOT, 'apps/api/dist/server.js');

const PORT = Number(process.env.SHIELD_API_PORT ?? 4100);
const HOST = process.env.SHIELD_API_HOST ?? '127.0.0.1';
const BASE = `http://${HOST}:${PORT}`;
const LOG_FILE = process.env.BOOT_TEST_LOG ?? resolve(REPO_ROOT, 'postgres-boot.log');
const HARD_TIMEOUT_MS = Number(process.env.BOOT_TEST_TIMEOUT_MS ?? 120_000);

const log = (...a) => console.log('[boot-test]', ...a);
const fail = (msg) => {
  console.error('[boot-test] FAIL:', msg);
  process.exitCode = 1;
};

if (!process.env.DATABASE_URL) {
  fail('DATABASE_URL is required (this test exercises the PostgreSQL-backed boot path).');
  process.exit(1);
}

let child = null;
let prisma = null;
let captured = ''; // combined child stdout+stderr
const watchDog = setTimeout(() => {
  fail(`hard timeout (${HARD_TIMEOUT_MS}ms) exceeded`);
  cleanupAndExit();
}, HARD_TIMEOUT_MS);
watchDog.unref();

function startApi() {
  captured = '';
  child = spawn('node', [API_ENTRY], {
    env: process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const onChunk = (buf) => {
    const s = buf.toString();
    captured += s;
    process.stdout.write(`[api] ${s}`);
  };
  child.stdout.on('data', onChunk);
  child.stderr.on('data', onChunk);
  child.on('exit', (code, signal) => {
    log(`API exited code=${code} signal=${signal}`);
  });
}

function stopApi() {
  return new Promise((r) => {
    if (!child || child.exitCode !== null) return r();
    let done = false;
    const finish = () => { if (!done) { done = true; r(); } };
    child.once('exit', finish);
    child.kill('SIGTERM');
    // Force-kill if it doesn't drain within 5s.
    setTimeout(() => {
      if (child && child.exitCode === null) child.kill('SIGKILL');
      setTimeout(finish, 500);
    }, 5000).unref();
  });
}

async function waitForHealth(label) {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (child && child.exitCode !== null) {
      fail(`${label}: API process exited before /health (exit=${child.exitCode}). Output:\n${captured}`);
      throw new Error('api-exited-before-health');
    }
    try {
      const r = await fetch(`${BASE}/health`);
      if (r.ok) { log(`${label}: /health OK`); return; }
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  fail(`${label}: /health did not respond within 30s. Output:\n${captured}`);
  throw new Error('health-timeout');
}

function scanForRequireError() {
  // The P0 signature: an ESM runtime has no `require`, so the old lazy
  // require('./prisma-sink.js') surfaced as exactly this. Catch it (and the
  // generic ReferenceError) in the API's boot output.
  if (/require is not defined/i.test(captured) || /ReferenceError/i.test(captured)) {
    fail(`API output contains the P0 ESM-require signature. Output:\n${captured}`);
    return false;
  }
  return true;
}

async function signup() {
  const email = `boot-${randomUUID()}@jak-shield.local`;
  const body = { email, password: 'Boot-Test-Passphrase-9f3k2!', tenantName: `boot-${randomUUID()}`, name: 'Boot Test' };
  const r = await fetch(`${BASE}/api/auth/signup`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok || !j.token || !j.tenant?.id) {
    fail(`signup failed (${r.status}): ${JSON.stringify(j)}\n${captured}`);
    throw new Error('signup-failed');
  }
  return { token: j.token, tenantId: j.tenant.id, email };
}

async function evaluate(token) {
  const r = await fetch(`${BASE}/api/evaluate`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ tool_name: 'filesystem.list', args: { path: '.' }, execute: false, context: { agentId: 'boot-test' } }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.decision) {
    fail(`/api/evaluate failed (${r.status}): ${JSON.stringify(j)}\n${captured}`);
    throw new Error('evaluate-failed');
  }
  return j.decision;
}

async function latestEntry(tenantId) {
  // Real Prisma, real DB — no mock. Latest audit row for this tenant by time.
  const row = await prisma.auditLogEntry.findFirst({
    where: { tenantId },
    orderBy: { timestamp: 'desc' },
  });
  return row;
}

async function countToolCallReceived(tenantId) {
  return prisma.auditLogEntry.count({
    where: { tenantId, action: 'TOOL_CALL_RECEIVED' },
  });
}

// Poll Postgres until at least `min` TOOL_CALL_RECEIVED rows for the tenant
// exist, or time out. The audit write is async (serialized per tenant); polling
// avoids a fixed sleep that could race on a slow CI runner.
async function waitForCount(tenantId, min, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let n = await countToolCallReceived(tenantId);
  while (n < min && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 150));
    n = await countToolCallReceived(tenantId);
  }
  return n;
}

let exiting = false;
async function cleanupAndExit() {
  if (exiting) return;
  exiting = true;
  try {
    if (prisma && process.env.BOOT_TEST_CLEANUP !== '0' && process.env.BOOT_TEST_TENANT_ID) {
      await prisma.auditLogEntry.deleteMany({ where: { tenantId: process.env.BOOT_TEST_TENANT_ID } });
      await prisma.user.deleteMany({ where: { tenantId: process.env.BOOT_TEST_TENANT_ID } }).catch(() => {});
      await prisma.tenant.delete({ where: { id: process.env.BOOT_TEST_TENANT_ID } }).catch(() => {});
    }
  } catch (e) {
    console.error('[boot-test] cleanup error (non-fatal):', String(e).slice(0, 200));
  }
  await stopApi();
  try { await prisma?.$disconnect(); } catch {}
  clearTimeout(watchDog);
  // Persist the captured API log for the CI artifact upload.
  try { mkdirSync(dirname(LOG_FILE), { recursive: true }); writeFileSync(LOG_FILE, captured); } catch {}
  if (process.exitCode === 1) {
    console.error('[boot-test] RESULT: FAIL');
    process.exit(1);
  }
  log('RESULT: PASS');
  process.exit(0);
}

try {
  prisma = new PrismaClient({ log: ['error'] });

  // --- Boot #1 -------------------------------------------------------------
  log('booting compiled API against PostgreSQL (NODE_ENV=production)…');
  startApi();
  await waitForHealth('boot-1');
  if (!scanForRequireError()) throw new Error('p0-signature');

  log('signing up a tenant + authenticating…');
  const { token, tenantId, email } = await signup();
  process.env.BOOT_TEST_TENANT_ID = tenantId;
  log(`tenant=${tenantId} email=${email}`);

  log('issuing an auditable /api/evaluate call…');
  const d1 = await evaluate(token);
  log(`decision-1 action=${d1.action ?? d1.decision ?? 'unknown'}`);

  // Poll for persistence (async audit write) rather than a fixed sleep.
  const count1 = await waitForCount(tenantId, 1);
  const lastBefore = await latestEntry(tenantId);
  log(`after boot-1: TOOL_CALL_RECEIVED rows=${count1} lastHash=${lastBefore?.hash ?? 'none'}`);
  if (count1 < 1) { fail('audit event did not persist to PostgreSQL after boot-1'); throw new Error('no-persist'); }
  if (!lastBefore?.hash) { fail('last audit entry has no hash — chain not stamped'); throw new Error('no-hash'); }

  // --- Restart -------------------------------------------------------------
  log('stopping API (SIGTERM)…');
  await stopApi();
  log('restarting API against the SAME PostgreSQL database…');
  startApi();
  await waitForHealth('boot-2');
  if (!scanForRequireError()) throw new Error('p0-signature-restart');

  // Durable: the row written before the restart must still be in Postgres.
  const count2 = await countToolCallReceived(tenantId);
  log(`after restart: TOOL_CALL_RECEIVED rows=${count2}`);
  if (count2 < count1) { fail('audit rows were lost across restart — durability broken'); throw new Error('not-durable'); }

  log('issuing a second auditable /api/evaluate call after restart…');
  const d2 = await evaluate(token);
  log(`decision-2 action=${d2.action ?? d2.decision ?? 'unknown'}`);

  const count3 = await waitForCount(tenantId, count2 + 1);
  const lastAfter = await latestEntry(tenantId);
  log(`after boot-2: TOOL_CALL_RECEIVED rows=${count3} lastHash=${lastAfter?.hash?.slice(0, 8)} prevHash=${lastAfter?.prevHash?.slice(0, 8)}`);
  if (count3 <= count2) { fail('second audit event did not persist after restart'); throw new Error('no-persist-2'); }

  // Chain continuity across restart. The logger hydrated the pre-restart
  // chain head (lastBefore.hash) from Postgres on first use after the
  // restart, then linked the FIRST post-restart entry's prevHash to it.
  // Each /api/evaluate writes two entries (TOOL_CALL_RECEIVED then the
  // POLICY_DECISION), so the latest-by-timestamp entry after the 2nd call is
  // the decision — whose prevHash points to its own TOOL_CALL_RECEIVED
  // sibling, NOT to the pre-restart head. The correct, robust check is
  // therefore: does a post-restart entry exist whose prevHash === the
  // pre-restart head? lastBefore was the head, so no pre-restart row links to
  // it; only the first post-restart row does. Finding it proves the chain
  // continued across the restart instead of resetting to genesis.
  const continued = await prisma.auditLogEntry.findFirst({
    where: { tenantId, prevHash: lastBefore.hash },
  });
  if (!continued) {
    fail(`audit chain did not continue across restart: no post-restart entry links prevHash to the pre-restart head ${lastBefore.hash}`);
    throw new Error('chain-broken');
  }
  log(`chain continuity across restart: post-restart entry ${continued.id} links prevHash=${continued.prevHash?.slice(0, 8)} → pre-restart head ${lastBefore.hash.slice(0, 8)} ✓`);
} catch (e) {
  fail(`exception: ${String(e?.stack || e).slice(0, 600)}`);
} finally {
  await cleanupAndExit();
}