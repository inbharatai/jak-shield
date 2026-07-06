import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { signAuditEvent, verifyAuditEventSignature, type AuditEventCanonical } from '../sign-audit.js';

const base: AuditEventCanonical = {
  id: 'aud_01',
  action: 'FLOODGATE_ENTERED',
  severity: 'CRITICAL',
  timestamp: '2026-07-06T12:00:00.000Z',
  tenantId: 'tenant-a',
  actor: 'user-1',
  resource: 'security-level:floodgate',
  details: { from: 'normal', to: 'floodgate', reason: 'incident response' },
};

describe('signAuditEvent', () => {
  const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;
  beforeEach(() => { process.env.JAK_SHIELD_DECISION_HMAC = 'test-secret-aaa'; });
  afterEach(() => {
    if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
    else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
  });

  it('signs and verifies an event round-trip', () => {
    const signed = signAuditEvent(base);
    expect(typeof signed.signature).toBe('string');
    expect(signed.signature).toHaveLength(64);
    expect(verifyAuditEventSignature(signed)).toBe(true);
  });

  it('is deterministic for identical input', () => {
    expect(signAuditEvent(base).signature).toBe(signAuditEvent({ ...base }).signature);
  });

  it('fails verification when any load-bearing field is mutated', () => {
    const signed = signAuditEvent(base);
    expect(verifyAuditEventSignature({ ...signed, action: 'FLOODGATE_EXITED' })).toBe(false);
    expect(verifyAuditEventSignature({ ...signed, severity: 'INFO' })).toBe(false);
    expect(verifyAuditEventSignature({ ...signed, actor: 'attacker' })).toBe(false);
    expect(verifyAuditEventSignature({ ...signed, tenantId: 'tenant-b' })).toBe(false);
    expect(verifyAuditEventSignature({ ...signed, details: { ...base.details, to: 'normal' } })).toBe(false);
    expect(verifyAuditEventSignature({ ...signed, timestamp: '2026-07-06T13:00:00.000Z' })).toBe(false);
  });

  it('detaches signature → unverified', () => {
    const signed = signAuditEvent(base);
    const { signature: _sig, ...rest } = signed;
    void _sig;
    expect(verifyAuditEventSignature(rest)).toBe(false);
  });

  it('accepts the previous secret during a rotation window', () => {
    process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS = 'test-secret-aaa';
    process.env.JAK_SHIELD_DECISION_HMAC = 'new-secret-bbb';
    const signed = signAuditEvent(base); // signed with 'new-secret-bbb'
    expect(verifyAuditEventSignature(signed)).toBe(true); // current matches
    // An event signed with the old secret still verifies via previousSecret
    process.env.JAK_SHIELD_DECISION_HMAC = 'test-secret-aaa';
    const oldSigned = signAuditEvent(base);
    process.env.JAK_SHIELD_DECISION_HMAC = 'new-secret-bbb';
    expect(verifyAuditEventSignature(oldSigned)).toBe(true);
  });

  it('rejects a forged signature', () => {
    const forged = { ...base, signature: '0'.repeat(64) };
    expect(verifyAuditEventSignature(forged)).toBe(false);
  });
});