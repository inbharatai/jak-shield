import { beforeEach, describe, expect, test } from 'vitest';
import { signRiskCase, verifyRiskCaseSignature } from '../sign-decision.js';

const sampleCase = () => ({
  artifactId: 'art_abc123',
  score: 0.9,
  recommendedAction: 'block' as const,
  risk: 'HIGH' as const,
  caseId: 'case_0001',
  compliance: ['DPDP'],
  provenance: {
    evidence: [
      { source: 'tender-signals:emd-private-account', detail: 'EMD to private account', weight: 0.9, validators: ['account-type'] },
    ],
  },
});

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-risk-case-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  process.env.NODE_ENV = 'test';
});

describe('RiskCase signing', () => {
  test('signed case verifies', () => {
    const signed = signRiskCase(sampleCase());
    expect(signed.signature).toBeTruthy();
    expect(verifyRiskCaseSignature(signed)).toBe(true);
  });

  test('mutated score invalidates signature', () => {
    const signed = signRiskCase(sampleCase());
    const mutated = { ...signed, score: 0.1 };
    expect(verifyRiskCaseSignature(mutated)).toBe(false);
  });

  test('mutated recommended action invalidates signature', () => {
    const signed = signRiskCase(sampleCase());
    const mutated = { ...signed, recommendedAction: 'allow' as const };
    expect(verifyRiskCaseSignature(mutated)).toBe(false);
  });

  test('mutated evidence weight invalidates signature', () => {
    const signed = signRiskCase(sampleCase());
    const tamperedEvidence = signed.provenance!.evidence.map((e) =>
      e.source === 'tender-signals:emd-private-account' ? { ...e, weight: 0.1 } : e,
    );
    const mutated = { ...signed, provenance: { ...signed.provenance!, evidence: tamperedEvidence } };
    expect(verifyRiskCaseSignature(mutated)).toBe(false);
  });

  test('rotation: old signature accepted with previous-key window', () => {
    process.env.JAK_SHIELD_DECISION_HMAC = 'old-key';
    const oldSigned = signRiskCase(sampleCase());
    process.env.JAK_SHIELD_DECISION_HMAC = 'new-key';
    process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS = 'old-key';
    expect(verifyRiskCaseSignature(oldSigned)).toBe(true);
  });

  test('unsigned case fails verification', () => {
    expect(verifyRiskCaseSignature(sampleCase())).toBe(false);
  });

  test('disclaimer is non-load-bearing: adding findings/disclaimer does NOT change signature', () => {
    // Raw findings[] are intentionally not part of the canonical form, so a
    // reviewer editing a disclaimer (non-load-bearing) must not invalidate it.
    const signed = signRiskCase(sampleCase());
    const withDisclaimer = { ...signed, findings: [{ disclaimer: 'edited by reviewer' }] };
    expect(verifyRiskCaseSignature(withDisclaimer as unknown as Parameters<typeof verifyRiskCaseSignature>[0])).toBe(true);
  });
});