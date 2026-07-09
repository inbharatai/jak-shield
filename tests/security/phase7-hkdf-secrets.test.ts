/**
 * Phase 7 — P1-22: HKDF local secret separation.
 *
 * The local install persists ONE high-entropy secret. Previously that single
 * raw secret was fed to every signing concern (decision HMAC, JWT, cookie, the
 * audit stream, capability-token HMAC). P1-22 derives an independent subkey per
 * concern via HKDF-SHA256 and gives the audit stream its OWN env key
 * (`JAK_SHIELD_AUDIT_HMAC`) so it is cryptographically distinct from the
 * decision stream. Capability tokens already preferred
 * `JAK_SHIELD_CAP_TOKEN_SECRET`; the desktop shell now sets it (HKDF-derived).
 *
 * No mocks: the real HKDF, the real HMAC signing/verification, the real env-
 * preference fallbacks. `deriveLocalSecrets` lives in `@jak-shield/core` (pure,
 * no Electron dependency) so it is unit-testable directly.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { deriveLocalSecrets, signAuditEvent, verifyAuditEventSignature, hashAuditEntry, verifyAuditChainEntries, AUDIT_CHAIN_GENESIS, type AuditChainEntry } from '@jak-shield/core';
import { issueCapability, verifyCapability } from '@jak-shield/policy-engine';

describe('P1-22 deriveLocalSecrets — HKDF separation', () => {
  it('derives five keys, each 64 hex chars (32 bytes)', () => {
    const k = deriveLocalSecrets('root-secret-abc');
    for (const v of [k.decisionHmac, k.jwtSecret, k.cookieSecret, k.auditHmac, k.capTokenSecret]) {
      expect(v).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('the five keys are pairwise distinct (no shared key across concerns)', () => {
    const k = deriveLocalSecrets('root-secret-abc');
    const uniq = new Set([k.decisionHmac, k.jwtSecret, k.cookieSecret, k.auditHmac, k.capTokenSecret]);
    expect(uniq.size).toBe(5);
  });

  it('is deterministic — the same root secret yields the same keys', () => {
    expect(deriveLocalSecrets('root-secret-abc')).toEqual(deriveLocalSecrets('root-secret-abc'));
  });

  it('different root secrets yield different keys', () => {
    expect(deriveLocalSecrets('root-A').auditHmac).not.toBe(deriveLocalSecrets('root-B').auditHmac);
  });

  it('no derived key equals the raw root secret (HKDF, not passthrough)', () => {
    const k = deriveLocalSecrets('root-secret-abc');
    expect(k.decisionHmac).not.toBe('root-secret-abc');
  });
});

describe('P1-22 audit stream — prefers JAK_SHIELD_AUDIT_HMAC, distinct from the decision key', () => {
  beforeEach(() => {
    process.env.JAK_SHIELD_AUDIT_HMAC = 'audit-key';
    process.env.JAK_SHIELD_DECISION_HMAC = 'decision-key';
    delete process.env.JAK_SHIELD_AUDIT_HMAC_PREVIOUS;
    delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  });
  afterEach(() => {
    delete process.env.JAK_SHIELD_AUDIT_HMAC;
    delete process.env.JAK_SHIELD_DECISION_HMAC;
  });

  const ev = (i: number) => ({ id: `a-${i}`, action: 'FLOODGATE_ENTERED', severity: 'WARN', timestamp: `2026-07-09T00:00:0${i}Z`, tenantId: 't', actor: 'op' });

  it('signs + verifies against JAK_SHIELD_AUDIT_HMAC', () => {
    const e = signAuditEvent(ev(1));
    expect(verifyAuditEventSignature(e)).toBe(true);
  });

  it('the audit key is DISTINCT from the decision key — an audit signature does NOT verify once the audit key is removed (falls back to decision-key, mismatch)', () => {
    const e = signAuditEvent(ev(1)); // signed with audit-key
    delete process.env.JAK_SHIELD_AUDIT_HMAC; // fall back to decision-key
    expect(verifyAuditEventSignature(e)).toBe(false);
  });
});

describe('P1-22 audit hash chain — prefers JAK_SHIELD_AUDIT_HMAC', () => {
  beforeEach(() => {
    process.env.JAK_SHIELD_AUDIT_HMAC = 'chain-audit';
    process.env.JAK_SHIELD_DECISION_HMAC = 'chain-decision';
    delete process.env.JAK_SHIELD_AUDIT_HMAC_PREVIOUS;
    delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  });
  afterEach(() => {
    delete process.env.JAK_SHIELD_AUDIT_HMAC;
    delete process.env.JAK_SHIELD_DECISION_HMAC;
  });

  const entry = (i: number): AuditChainEntry => ({ id: `e-${i}`, action: 'TOOL_CALL_EXECUTED', severity: 'INFO', timestamp: `2026-07-09T00:00:0${i}Z`, tenantId: 't', userId: 'u', details: { n: i } });

  it('stamps + verifies a chain under the audit key', () => {
    const e1 = hashAuditEntry(entry(1), AUDIT_CHAIN_GENESIS);
    const e2 = hashAuditEntry(entry(2), e1.hash);
    expect(verifyAuditChainEntries([e1, e2]).valid).toBe(true);
  });

  it('the chain key is distinct from the decision key — a chain stamped under the audit key does NOT verify once the audit key is removed', () => {
    const e1 = hashAuditEntry(entry(1), AUDIT_CHAIN_GENESIS);
    const e2 = hashAuditEntry(entry(2), e1.hash);
    delete process.env.JAK_SHIELD_AUDIT_HMAC; // fall back to decision-key
    expect(verifyAuditChainEntries([e1, e2]).valid).toBe(false);
  });
});

describe('P1-22 capability tokens — JAK_SHIELD_CAP_TOKEN_SECRET is its own key', () => {
  afterEach(() => {
    delete process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
    delete process.env.JAK_SHIELD_JWT_SECRET;
  });

  it('a token signed with CAP_TOKEN_SECRET does not verify once that key is removed (distinct from the dev fallback / JWT)', () => {
    process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'cap-key';
    const t1 = issueCapability({ tenantId: 't', toolName: 'x', args: { a: 1 } });
    expect(verifyCapability(t1, { tenantId: 't', toolName: 'x', args: { a: 1 } }).ok).toBe(true);
    // A second token (fresh jti) signed with cap-key; remove the cap key so
    // verification falls back to the dev default / JWT — must NOT verify.
    const t2 = issueCapability({ tenantId: 't', toolName: 'x', args: { a: 1 } });
    delete process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
    expect(verifyCapability(t2, { tenantId: 't', toolName: 'x', args: { a: 1 } }).ok).toBe(false);
  });
});