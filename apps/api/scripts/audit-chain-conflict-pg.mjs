// Level B integration test — cross-process audit-chain-fork detection + recovery
// against a REAL PostgreSQL (audit-chain item 4).
//
// The in-process serializeTenantWrite lane only serializes hash+write WITHIN one
// AuditLogger instance. A second instance (or a second process) sharing the
// same durable store can hydrate the same chain head and try to commit first.
// The storage-layer `@@unique([tenantId, prevHash])` constraint must reject the
// loser (Prisma P2002), the PrismaAuditSink must surface that as
// AuditChainConflictError, and the AuditLogger must re-hydrate the tenant head
// and re-link the entry onto the single canonical chain. This script proves all
// three against a throwaway local Postgres with REAL HMACs (no mocks):
//
//   1. CONSTRAINT: a second row with the same (tenantId, prevHash) is rejected.
//   2. SINK TRANSLATION: PrismaAuditSink.write throws AuditChainConflictError.
//   3. LOGGER RECOVERY: a second logger whose cached head is stale (genesis)
//      conflicts on its first write, retries, re-links onto the winner, and
//      produces a chain whose HMAC verification is VALID (no fork).
//
// This is a deterministic single-process proof of the full recovery path. The
// multi-process SOAK (many OS processes racing under load) is a separate,
// human-gated validation and is NOT claimed here.
//
// Lives under apps/api so bare `@jak-shield/*` specifiers resolve from
// apps/api/node_modules (audit-log, core, shared, approval-gateway all linked
// here). Not a vitest unit test (named .mjs, not .test.mjs) so it is not
// auto-collected without DATABASE_URL. Run:
//   DATABASE_URL=postgresql://jaksaudit:...@127.0.0.1:55432/jakshield_p4 \
//   JAK_SHIELD_AUDIT_HMAC=test-secret node apps/api/scripts/audit-chain-conflict-pg.mjs
import { getPrisma } from '@jak-shield/approval-gateway';
import { AuditLogger, PrismaAuditSink, AuditChainConflictError } from '@jak-shield/audit-log';
import { AUDIT_CHAIN_GENESIS, verifyAuditChainEntries } from '@jak-shield/core';
import { AuditAction, AuditSeverity } from '@jak-shield/shared';

const fail = (msg) => { console.error('FAIL:', msg); process.exitCode = 1; };
const ok = (msg) => console.log('PASS:', msg);
// Random per-run tenant suffix (Date.now/Math.random are fine here — this is a
// plain node script, not a Workflow runtime).
const TENANT = `p4-conflict-${process.pid}-${Date.now()}`;

if (!process.env.DATABASE_URL) {
  fail('DATABASE_URL is required');
  process.exit(1);
}
// Stable audit HMAC so the entries' hashes are real + reproducible for verify.
process.env.JAK_SHIELD_AUDIT_HMAC = process.env.JAK_SHIELD_AUDIT_HMAC || 'audit-chain-p4-test-secret';

const prisma = getPrisma();

async function cleanup() {
  try {
    await prisma.auditLogEntry.deleteMany({ where: { tenantId: TENANT } });
    await prisma.tenant.deleteMany({ where: { id: TENANT } });
  } catch { /* non-fatal */ }
  await prisma.$disconnect();
}

try {
  await prisma.tenant.upsert({ where: { id: TENANT }, create: { id: TENANT, name: TENANT }, update: {} });

  // --- TEST 1: storage-layer constraint rejects a duplicate prevHash ----------
  await prisma.auditLogEntry.create({
    data: {
      id: 'row-1', tenantId: TENANT, action: 'TOOL_CALL_RECEIVED', severity: 'INFO',
      details: { who: 'first' }, timestamp: new Date(), prevHash: AUDIT_CHAIN_GENESIS, hash: 'hash-1',
    },
  });
  let p2002 = null;
  try {
    await prisma.auditLogEntry.create({
      data: {
        id: 'row-2', tenantId: TENANT, action: 'TOOL_CALL_RECEIVED', severity: 'INFO',
        details: { who: 'second-fork' }, timestamp: new Date(),
        prevHash: AUDIT_CHAIN_GENESIS, hash: 'hash-2',
      },
    });
  } catch (e) {
    p2002 = e;
  }
  if (!p2002 || p2002.code !== 'P2002') {
    fail(`constraint did NOT reject a duplicate prevHash (got ${p2002 ? p2002.code : 'no error'}) — @@unique([tenantId, prevHash]) missing or not enforced`);
    throw new Error('constraint-missing');
  }
  ok(`@@unique([tenantId, prevHash]) rejects a duplicate prevHash (P2002, meta=${JSON.stringify(p2002.meta)})`);

  // --- TEST 2: PrismaAuditSink surfaces P2002 as AuditChainConflictError ------
  const sink = new PrismaAuditSink();
  let sinkErr = null;
  try {
    await sink.write({
      id: 'row-3', tenantId: TENANT, action: AuditAction.TOOL_CALL_RECEIVED, severity: AuditSeverity.INFO,
      details: { who: 'sink-fork' }, timestamp: new Date().toISOString(),
      prevHash: AUDIT_CHAIN_GENESIS, hash: 'hash-3',
    });
  } catch (e) {
    sinkErr = e;
  }
  if (!(sinkErr instanceof AuditChainConflictError)) {
    fail(`PrismaAuditSink did not surface AuditChainConflictError (got ${sinkErr?.name ?? 'none'}: ${sinkErr?.message})`);
    throw new Error('sink-translation-missing');
  }
  ok(`PrismaAuditSink.write throws AuditChainConflictError on a duplicate prevHash`);

  // Wipe the seed rows so the recovery test starts clean for this tenant.
  await prisma.auditLogEntry.deleteMany({ where: { tenantId: TENANT } });

  // --- TEST 3: AuditLogger recovery re-links onto the winner (valid HMAC) ----
  // Two logger instances share the durable store. loggerB is hydrated to the
  // empty-DB head (genesis) BEFORE loggerA writes; loggerA then commits the
  // genesis slot. loggerB's cached head is now stale → its first write conflicts
  // → retry → re-hydrate (sees loggerA's entry) → re-link → success.
  const loggerA = new AuditLogger(new PrismaAuditSink());
  const loggerB = new AuditLogger(new PrismaAuditSink());
  await loggerB.hydrateTenantChain(TENANT); // caches head = genesis (DB empty)

  const entryA = await loggerA.log({ tenantId: TENANT, action: AuditAction.TOOL_CALL_RECEIVED, details: { n: 1 } });
  // Sanity: A linked to genesis and was persisted.
  if (entryA.prevHash !== AUDIT_CHAIN_GENESIS) {
    fail(`loggerA entry did not start at genesis (prevHash=${entryA.prevHash})`);
    throw new Error('a-genesis');
  }
  const persistedA = await prisma.auditLogEntry.findUnique({ where: { id: entryA.id } });
  if (!persistedA) { fail('loggerA entry was not persisted'); throw new Error('a-not-persisted'); }

  // loggerB's cached head is still genesis → conflicts with A → must recover.
  const entryB = await loggerB.log({ tenantId: TENANT, action: AuditAction.POLICY_DECISION, details: { n: 2 } });

  if (entryB.prevHash !== entryA.hash) {
    fail(`loggerB did NOT re-link onto loggerA's head: B.prevHash=${entryB.prevHash} expected A.hash=${entryA.hash}`);
    throw new Error('no-relink');
  }
  ok(`loggerB recovered from conflict and re-linked onto loggerA's head (B.prevHash === A.hash)`);

  // Exactly ONE row for this tenant may have prevHash=genesis (A). A fork would
  // leave two. B must point at A.
  const genesisRows = await prisma.auditLogEntry.count({ where: { tenantId: TENANT, prevHash: AUDIT_CHAIN_GENESIS } });
  if (genesisRows !== 1) {
    fail(`expected exactly 1 genesis-prevHash row, found ${genesisRows} — chain forked`);
    throw new Error('fork-detected');
  }
  ok(`exactly one genesis-prevHash row persisted (no fork) — ${genesisRows} row(s)`);

  // Full HMAC chain verification over the durable rows: must be VALID.
  const rows = await prisma.auditLogEntry.findMany({ where: { tenantId: TENANT }, orderBy: { timestamp: 'asc' } });
  const chain = rows.map((r) => ({
    id: r.id, tenantId: r.tenantId, action: r.action, severity: r.severity,
    resource: r.resource ?? undefined, details: r.details, timestamp: r.timestamp.toISOString(),
    prevHash: r.prevHash ?? undefined, hash: r.hash ?? undefined,
  }));
  const verification = AuditLogger.verifyChain(chain);
  if (!verification.valid) {
    fail(`recovered chain FAILED HMAC verification at index ${verification.brokenAtIndex}: ${verification.reason}`);
    throw new Error('chain-invalid');
  }
  ok(`recovered durable chain verifies (HMAC chain valid, ${verification.verified} entries, 0 breaks)`);

  console.log('\nRESULT: PASS — cross-process audit-chain-fork detection + recovery verified against PostgreSQL');
} catch (e) {
  fail(`exception: ${String(e?.stack || e).slice(0, 800)}`);
} finally {
  await cleanup();
  if (process.exitCode === 1) process.exit(1);
  process.exit(0);
}