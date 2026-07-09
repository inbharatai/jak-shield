/**
 * Phase 6 — fail-closed audit + hardening tail (P1-9,10,14,15,17).
 *
 * Covers the Phase 6 fixes that do NOT depend on the filesystem sandbox env
 * being set before `@jak-shield/policy-engine` first loads. The filesystem
 * realpath test (P1-11) lives in its own file because it must set
 * `SHIELD_FS_SANDBOX_ROOT` before any policy-engine import — and this file
 * imports `decide` from policy-engine at the top, which captures the sandbox
 * root at module-load. P1-12/P1-13 (desktop health state machine + port
 * collision) live in apps/desktop/tests alongside the existing service-manager
 * harness.
 *
 *   - P1-10: tamper-evident hash chain on the general audit log (HMAC + chain)
 *            + opt-in fail-closed sink error.
 *   - P1-9 : a failing detector pack no longer sinks the scan (fail OPEN) but
 *            its error is RECORDED on the case provenance, not swallowed.
 *   - P1-14: the SQL tokenizer — UPDATE/DELETE WITH a WHERE clause no longer
 *            false-positive to approval; an injected `; DROP TABLE` is blocked
 *            globally; a WHERE hidden in a comment does not satisfy the check.
 *   - P1-15: the rate-limit key uses `req.ip` (real socket remote), not the
 *            spoofable `x-forwarded-for` header.
 *   - P1-17: the billing plan-change gate distinguishes UPGRADE from downgrade
 *            so a self-serve TENANT_ADMIN cannot grant themselves a higher plan.
 *
 * No mocks of the unit under test. The rate-limit key is observed through the
 * REAL token-bucket store (`consume(key, 0, cfg)` is a pure read — cost 0
 * debits nothing, returns the bucket's remaining tokens), so after the
 * middleware debits 1 from whichever key it chose, reading each candidate
 * bucket reveals which key it used. `vi.spyOn(console, 'error')` is used ONLY
 * in the fail-open audit test to assert the error is reported to stderr.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { hashAuditEntry, verifyAuditChainEntries, AUDIT_CHAIN_GENESIS, type AuditChainEntry } from '@jak-shield/core';
import { AuditLogger } from '@jak-shield/audit-log';
import type { AuditEntry, AuditSink } from '@jak-shield/audit-log';
import { scan } from '@jak-shield/risk-detectors';
import { registerDetectorPack, clearDetectorRegistry } from '@jak-shield/risk-detectors/shared';
import { decide } from '@jak-shield/policy-engine';
import { DecisionAction, AuditAction } from '@jak-shield/shared';
import { consume, resetRateLimit } from '@jak-shield/observability';
import { req } from './helpers.js';
import { isPlanUpgrade } from '@jak-shield/api/dist/routes/billing.js';
import { rateLimitMiddleware } from '@jak-shield/api/dist/middleware/rate-limit.js';

// ----------------------------------------------------------------------------

function entry(i: number, action = `act-${i}`): AuditChainEntry {
  return {
    id: `e-${i}`,
    action,
    severity: 'INFO',
    timestamp: `2026-07-09T00:00:0${i}Z`,
    tenantId: 'tenant-a',
    userId: `u-${i}`,
    details: { n: i },
  };
}

describe('P1-10 audit hash chain — stamp + verify', () => {
  beforeEach(() => { process.env.JAK_SHIELD_DECISION_HMAC = 'phase6-test-secret'; });
  afterEach(() => { delete process.env.JAK_SHIELD_DECISION_HMAC; delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS; });

  it('stamps a prevHash + HMAC and verifies a clean chain', () => {
    const e1 = hashAuditEntry(entry(1), AUDIT_CHAIN_GENESIS);
    const e2 = hashAuditEntry(entry(2), e1.hash);
    const e3 = hashAuditEntry(entry(3), e2.hash);

    expect(e1.prevHash).toBe(AUDIT_CHAIN_GENESIS);
    expect(e2.prevHash).toBe(e1.hash);
    expect(e3.prevHash).toBe(e2.hash);
    expect(e1.hash).toMatch(/^[0-9a-f]{64}$/);

    const v = verifyAuditChainEntries([e1, e2, e3]);
    expect(v.valid).toBe(true);
    expect(v.brokenAtIndex).toBe(-1);
    expect(v.verified).toBe(3);
  });

  it('detects tampering of an entry (hash mismatch)', () => {
    const e1 = hashAuditEntry(entry(1), AUDIT_CHAIN_GENESIS);
    const e2 = hashAuditEntry(entry(2), e1.hash);
    const tampered = { ...e2, action: 'NOT-WHAT-WAS-SIGNED' }; // edit after stamping
    const v = verifyAuditChainEntries([e1, tampered]);
    expect(v.valid).toBe(false);
    expect(v.brokenAtIndex).toBe(1);
    expect(v.reason).toContain('hash mismatch');
  });

  it('detects deletion / reordering (prevHash link break)', () => {
    const e1 = hashAuditEntry(entry(1), AUDIT_CHAIN_GENESIS);
    const e2 = hashAuditEntry(entry(2), e1.hash);
    const e3 = hashAuditEntry(entry(3), e2.hash);
    // Middle entry deleted: e3.prevHash (== e2.hash) no longer follows e1.hash.
    const v = verifyAuditChainEntries([e1, e3]);
    expect(v.valid).toBe(false);
    expect(v.brokenAtIndex).toBe(1);
    expect(v.reason).toContain('prevHash mismatch');
  });

  it('verifies a chain under a rotated secret via _PREVIOUS', () => {
    const e1 = hashAuditEntry(entry(1), AUDIT_CHAIN_GENESIS);
    const e2 = hashAuditEntry(entry(2), e1.hash);
    // Rotate: new primary secret, old one declared as previous.
    process.env.JAK_SHIELD_DECISION_HMAC = 'phase6-NEW-secret';
    process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS = 'phase6-test-secret';
    const v = verifyAuditChainEntries([e1, e2]);
    expect(v.valid).toBe(true); // old hashes still verify against the previous secret
  });
});

describe('P1-10 AuditLogger — fail-closed vs fail-open on sink error', () => {
  beforeEach(() => { process.env.JAK_SHIELD_DECISION_HMAC = 'phase6-test-secret'; });
  afterEach(() => { delete process.env.JAK_SHIELD_DECISION_HMAC; });

  const throwingSink: AuditSink = {
    async write() { throw new Error('sink dead'); },
    async query() { return []; },
    async lastEntryForTenant() { return null; },
  };

  it('fail-closed: a sink error REJECTS log() so a caller cannot proceed unaudited', async () => {
    const logger = new AuditLogger(throwingSink, { failClosed: true });
    await expect(logger.log({ tenantId: 't', action: AuditAction.POLICY_DECISION })).rejects.toThrow('sink dead');
  });

  it('default fail-open: a sink error is swallowed (audit must not break the caller)', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const logger = new AuditLogger(throwingSink); // failClosed defaults to false
    await expect(logger.log({ tenantId: 't', action: AuditAction.POLICY_DECISION })).resolves.toBeDefined();
    expect(spy).toHaveBeenCalled(); // honest stderr note, not a silent swallow
    spy.mockRestore();
  });

  it('stamps every persisted entry with a hash + chain and the chain verifies', async () => {
    const logger = new AuditLogger(); // in-memory ConsoleAuditSink
    const a = await logger.log({ tenantId: 't', action: AuditAction.POLICY_DECISION, details: { i: 1 } });
    const b = await logger.log({ tenantId: 't', action: AuditAction.POLICY_DECISION, details: { i: 2 } });
    const c = await logger.log({ tenantId: 't', action: AuditAction.POLICY_DECISION, details: { i: 3 } });

    expect(a.prevHash).toBe(AUDIT_CHAIN_GENESIS);
    expect(b.prevHash).toBe(a.hash);
    expect(c.prevHash).toBe(b.hash);

    const stored = await logger.query({ tenantId: 't' }) as AuditEntry[];
    expect(stored.length).toBe(3);
    expect(AuditLogger.verifyChain(stored).valid).toBe(true);
  });
});

describe('P1-9 scan — a failing detector pack is recorded, not swallowed', () => {
  afterEach(() => { clearDetectorRegistry(); });

  it('records packErrors on the case provenance when a pack throws', async () => {
    // Override the 'scam' pack with one that explodes on run. Vitest isolates
    // the detector registry per test file, and no other test in this file uses
    // scan, so the override is safe.
    registerDetectorPack({
      name: 'scam',
      matches: () => true,
      run: async () => { throw new Error('pack exploded'); },
    });
    const case_ = await scan(
      { kind: 'email', content: 'x' },
      { packs: ['scam'] },
    );
    // Fail-OPEN: the scan still completes (does not throw), action is ALLOW
    // with no findings.
    expect(case_.findings).toHaveLength(0);
    expect(case_.provenance.packErrors).toEqual([{ pack: 'scam', error: 'pack exploded' }]);
  });
});

describe('P1-14 dangerous-sql tokenizer — fewer false positives, injection still blocked', () => {
  it('UPDATE / DELETE WITH a WHERE clause is allowed (was a false positive)', () => {
    expect(decide(req('postgres.query', { sql: 'UPDATE accounts SET x = 1 WHERE id = 2' })).action).toBe(DecisionAction.ALLOW);
    expect(decide(req('postgres.query', { sql: 'DELETE FROM accounts WHERE id = 2' })).action).toBe(DecisionAction.ALLOW);
  });

  it('UPDATE / DELETE without a WHERE clause requires approval', () => {
    const d = decide(req('postgres.query', { sql: 'UPDATE accounts SET x = 1' }));
    expect(d.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(d.rule).toBe('dangerous-sql');
  });

  it('an injected `; DROP TABLE` is blocked globally regardless of position', () => {
    const d = decide(req('supabase.query', { sql: "SELECT 1; DROP TABLE users" }));
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe('dangerous-sql');
  });

  it('a WHERE hidden in a comment does NOT satisfy the WHERE check', () => {
    // Without a real WHERE this is unsafe DML → approval. The old regex was
    // fooled by a `-- WHERE` comment; the tokenizer strips comments first.
    const d = decide(req('postgres.query', { sql: 'DELETE FROM accounts -- WHERE' }));
    expect(d.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(d.rule).toBe('dangerous-sql');
  });

  it('TRUNCATE is blocked (unchanged)', () => {
    expect(decide(req('supabase.query', { sql: 'TRUNCATE TABLE logs' })).action).toBe(DecisionAction.BLOCK);
  });
});

describe('P1-15 rate-limit key — uses req.ip, not the spoofable X-Forwarded-For', () => {
  // The middleware's key is observed through the REAL token-bucket store: a
  // `consume(key, 0, cfg)` call is a pure read (cost 0 → no debit, returns the
  // bucket's remaining tokens), so after the middleware debits 1 from whichever
  // key it chose, we read each candidate bucket and check which one dropped.
  // No mock of the middleware or of observability — the real `consume` is the
  // external boundary, read-only here.
  const API_CFG = { capacity: 60, refillPerSecond: 1 };

  beforeEach(() => { resetRateLimit(); });

  function fakeReq(overrides: { ip?: string; xff?: string; auth?: { apiKeyId?: string; userId?: string }; url?: string }) {
    return {
      url: overrides.url ?? '/api/widgets',
      ip: overrides.ip,
      headers: overrides.xff ? { 'x-forwarded-for': overrides.xff } : {},
      auth: overrides.auth,
    } as unknown as Parameters<typeof rateLimitMiddleware>[0];
  }
  const fakeReply = { header() { return this; }, code() { return this; }, send() {} } as unknown as Parameters<typeof rateLimitMiddleware>[1];

  it('derives the key from req.ip and IGNORES a spoofed X-Forwarded-For', async () => {
    await rateLimitMiddleware(fakeReq({ ip: '5.6.7.8', xff: '9.9.9.9, 8.8.8.8' }), fakeReply);
    // The ip bucket was debited (remaining < 60); the XFF bucket was never
    // touched (read creates it fresh at 60). That is only possible if the key
    // was built from req.ip, not the spoofable header.
    expect(consume('5.6.7.8:api', 0, API_CFG).remaining).toBeLessThan(60);
    expect(consume('9.9.9.9:api', 0, API_CFG).remaining).toBe(60);
  });

  it('prefers the authenticated apiKeyId over the socket ip', async () => {
    await rateLimitMiddleware(fakeReq({ ip: '5.6.7.8', auth: { apiKeyId: 'key_123' } }), fakeReply);
    expect(consume('key_123:api', 0, API_CFG).remaining).toBeLessThan(60);
    expect(consume('5.6.7.8:api', 0, API_CFG).remaining).toBe(60); // ip NOT used when auth present
  });

  it('uses the auth route bucket suffix for /api/auth/* paths', async () => {
    await rateLimitMiddleware(fakeReq({ ip: '5.6.7.8', url: '/api/auth/login' }), fakeReply);
    // auth routes use the ':auth' suffix with a tighter capacity (10), so the
    // debited bucket is '5.6.7.8:auth' (remaining < 10) — NOT '5.6.7.8:api'.
    expect(consume('5.6.7.8:auth', 0, { capacity: 10, refillPerSecond: 10 / 60 }).remaining).toBeLessThan(10);
    expect(consume('5.6.7.8:api', 0, API_CFG).remaining).toBe(60);
  });
});

describe('P1-17 billing plan-change gate — self-serve UPGRADE vs DOWNGRADE', () => {
  it('flags higher-tier changes as upgrades', () => {
    expect(isPlanUpgrade('FREE', 'PRO')).toBe(true);
    expect(isPlanUpgrade('FREE', 'ENTERPRISE')).toBe(true);
    expect(isPlanUpgrade('PRO', 'ENTERPRISE')).toBe(true);
  });

  it('does NOT flag downgrades or same-plan changes as upgrades', () => {
    expect(isPlanUpgrade('PRO', 'FREE')).toBe(false); // downgrade / cancel
    expect(isPlanUpgrade('ENTERPRISE', 'PRO')).toBe(false);
    expect(isPlanUpgrade('FREE', 'FREE')).toBe(false); // no-op
  });
});