/**
 * Phase 7 — P1-19: risk-case signature coverage of findings[].
 *
 * The signed `RiskCase` canonical previously covered the verdict header (score /
 * action / risk / caseId / artifactId) + the provenance evidence projection, but
 * NOT the raw `findings[]` — so a tamperer who edited a finding's score or
 * signals, or reordered findings, left the signature valid. P1-19 binds a sha256
 * over the load-bearing projection of `findings[]` (`findingsHash`) into the
 * signed canonical and recomputes it from the LIVE findings at verify time.
 *
 * No mocks: the real signRiskCase / verifyRiskCaseSignature / hashFindings /
 * buildRiskReport. Cases are hand-built (deterministic) so the assertions do not
 * depend on which signals a detector pack happens to emit.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { signRiskCase, verifyRiskCaseSignature, hashFindings } from '@jak-shield/core';
import { DecisionAction, RiskLevel, ComplianceTag } from '@jak-shield/shared';
import type { RiskCase, RiskFinding, DetectorPackName } from '@jak-shield/risk-detectors';
import { scan, buildRiskReport } from '@jak-shield/risk-detectors';
import type { ArtifactRef } from '@jak-shield/risk-detectors';

function finding(pack: DetectorPackName, score: number, weight = 0.5): RiskFinding {
  return {
    detectorPack: pack,
    artifactId: 'art-1',
    signals: [{ source: `${pack}:s`, detail: 'd', weight, confidence: 0.9, validators: [] }],
    score,
    recommendedAction: DecisionAction.ALLOW,
    compliance: [],
    disclaimer: 'signals, not a verdict',
  };
}

function baseCase(): RiskCase {
  return {
    artifactId: 'art-1',
    artifact: { kind: 'document', content: 'x' },
    findings: [finding('scam', 0.7), finding('tender-risk', 0.3)],
    score: 0.7,
    recommendedAction: DecisionAction.ALLOW,
    risk: RiskLevel.HIGH,
    compliance: [ComplianceTag.GDPR],
    provenance: { evidence: [], decidedBy: 'test', aggregateRiskScore: 0.7 },
    caseId: 'case-1',
  } as RiskCase;
}

describe('P1-19 risk-case signature covers findings[]', () => {
  beforeEach(() => { process.env.JAK_SHIELD_DECISION_HMAC = 'p19-test'; });
  afterEach(() => { delete process.env.JAK_SHIELD_DECISION_HMAC; });

  it('signs a case with a findingsHash and verifies clean', () => {
    const signed = signRiskCase(baseCase());
    expect(signed.findingsHash).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyRiskCaseSignature(signed)).toBe(true);
  });

  it('tampering a finding SCORE invalidates the signature', () => {
    const signed = signRiskCase(baseCase());
    const tampered: RiskCase = { ...signed, findings: [{ ...signed.findings[0], score: 0.99 }, signed.findings[1]] };
    expect(verifyRiskCaseSignature(tampered)).toBe(false);
  });

  it('tampering a finding SIGNAL weight invalidates the signature', () => {
    const signed = signRiskCase(baseCase());
    const f0 = signed.findings[0];
    const tampered: RiskCase = {
      ...signed,
      findings: [{ ...f0, signals: [{ ...f0.signals[0], weight: 0.01 }] }, signed.findings[1]],
    };
    expect(verifyRiskCaseSignature(tampered)).toBe(false);
  });

  it('reordering findings invalidates the signature (array order is bound)', () => {
    const signed = signRiskCase(baseCase());
    const reordered: RiskCase = { ...signed, findings: [signed.findings[1], signed.findings[0]] };
    expect(verifyRiskCaseSignature(reordered)).toBe(false);
  });

  it('dropping a finding invalidates the signature', () => {
    const signed = signRiskCase(baseCase());
    const dropped: RiskCase = { ...signed, findings: [signed.findings[0]] };
    expect(verifyRiskCaseSignature(dropped)).toBe(false);
  });

  it('tampering the verdict SCORE still invalidates the signature (unchanged behavior)', () => {
    const signed = signRiskCase(baseCase());
    const tampered: RiskCase = { ...signed, score: 0.01 };
    expect(verifyRiskCaseSignature(tampered)).toBe(false);
  });

  it('a stripped signature does not verify', () => {
    const signed = signRiskCase(baseCase());
    expect(verifyRiskCaseSignature({ ...signed, signature: undefined })).toBe(false);
  });

  it('back-compat: a case with empty findings has no findingsHash and still verifies', () => {
    const empty = { ...baseCase(), findings: [] } as RiskCase;
    const signed = signRiskCase(empty);
    expect(signed.findingsHash).toBeUndefined();
    expect(verifyRiskCaseSignature(signed)).toBe(true);
  });
});

describe('P1-19 hashFindings — deterministic + order-sensitive', () => {
  it('same findings → same hash', () => {
    expect(hashFindings([finding('scam', 0.7)])).toBe(hashFindings([finding('scam', 0.7)]));
  });
  it('a different score → a different hash', () => {
    expect(hashFindings([finding('scam', 0.7)])).not.toBe(hashFindings([finding('scam', 0.8)]));
  });
  it('a different signal weight → a different hash', () => {
    expect(hashFindings([finding('scam', 0.7, 0.5)])).not.toBe(hashFindings([finding('scam', 0.7, 0.6)]));
  });
  it('reordered findings → a different hash', () => {
    expect(hashFindings([finding('scam', 0.7), finding('tender-risk', 0.3)]))
      .not.toBe(hashFindings([finding('tender-risk', 0.3), finding('scam', 0.7)]));
  });
});

describe('P1-19 report surfaces findings coverage', () => {
  beforeEach(() => { process.env.JAK_SHIELD_DECISION_HMAC = 'p19-test'; });
  afterEach(() => { delete process.env.JAK_SHIELD_DECISION_HMAC; });

  it('a clean case reports findingsHash + findingsTampered=false + signatureValid=true', () => {
    const signed = signRiskCase(baseCase());
    const report = buildRiskReport(signed);
    expect(report.findingsHash).toMatch(/^[0-9a-f]{64}$/);
    expect(report.findingsTampered).toBe(false);
    expect(report.signatureValid).toBe(true);
  });

  it('a findings-tampered case reports findingsTampered=true + signatureValid=false', () => {
    const signed = signRiskCase(baseCase());
    const tampered: RiskCase = { ...signed, findings: [{ ...signed.findings[0], score: 0.99 }, signed.findings[1]] };
    const report = buildRiskReport(tampered);
    expect(report.findingsTampered).toBe(true);
    expect(report.signatureValid).toBe(false);
  });

  it('a verdict-tampered case (findings intact) reports findingsTampered=false but signatureValid=false', () => {
    const signed = signRiskCase(baseCase());
    const tampered: RiskCase = { ...signed, score: 0.01 };
    const report = buildRiskReport(tampered);
    expect(report.findingsTampered).toBe(false);
    expect(report.signatureValid).toBe(false);
  });
});

describe('P1-19 integration — a real scan() case verifies and detects tampering', () => {
  beforeEach(() => { process.env.JAK_SHIELD_DECISION_HMAC = 'p19-test'; });
  afterEach(() => { delete process.env.JAK_SHIELD_DECISION_HMAC; });

  it('verifies a freshly scanned case and rejects a tampered score', async () => {
    const c = await scan({ kind: 'url', content: 'http://example.com/' } as ArtifactRef, {});
    expect(verifyRiskCaseSignature(c)).toBe(true);
    const tampered = { ...c, score: c.score === 0 ? 0.95 : 0.01 } as RiskCase;
    expect(verifyRiskCaseSignature(tampered)).toBe(false);
  });
});