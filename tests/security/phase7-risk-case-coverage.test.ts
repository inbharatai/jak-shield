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

// ─── P1-19 hostile hardening (drop-all evasion, NaN, count, version, golden) ────
// These tests target the evasions the original P1-19 implementation left open:
//   - dropping ALL findings to [] made the live hash undefined → mismatch check
//     skipped → stripped case still verified (the drop-all evasion).
//   - JSON.stringify(NaN)==='null' so NaN and null collided in the hash.
//   - no findings count / no canonical version / no frozen golden vector.
describe('P1-19 hardening — drop-all evasion + NaN + count + version', () => {
  beforeEach(() => { process.env.JAK_SHIELD_DECISION_HMAC = 'p19-test'; });
  afterEach(() => { delete process.env.JAK_SHIELD_DECISION_HMAC; });

  it('dropping ALL findings to [] INVALIDATES the signature (drop-all evasion fixed)', () => {
    const signed = signRiskCase(baseCase());
    expect(signed.findingsHash).toBeDefined();
    expect(signed.findingsCount).toBe(2);
    // Strip every finding — the old verifier accepted this; the hardened one must not.
    const stripped: RiskCase = { ...signed, findings: [] } as RiskCase;
    expect(verifyRiskCaseSignature(stripped)).toBe(false);
  });

  it('a signed case with findingsCount present but findings replaced by a different non-empty set invalidates', () => {
    const signed = signRiskCase(baseCase());
    // Replace with ONE different finding — count changes (2 → 1) AND hash changes.
    const replaced: RiskCase = { ...signed, findings: [finding('scam', 0.55)] } as RiskCase;
    expect(verifyRiskCaseSignature(replaced)).toBe(false);
  });

  it('buildRiskReport flags a drop-to-[] case as findingsTampered (report channel closed)', () => {
    const signed = signRiskCase(baseCase());
    const stripped = { ...signed, findings: [] } as RiskCase;
    const report = buildRiskReport(stripped);
    expect(report.findingsTampered).toBe(true);
    expect(report.signatureValid).toBe(false);
  });

  it('signRiskCase refuses to sign a finding carrying NaN (no NaN-signing)', () => {
    const withNaN = { ...baseCase(), findings: [{ ...finding('scam', NaN) }] } as RiskCase;
    expect(() => signRiskCase(withNaN)).toThrow();
  });

  it('signRiskCase refuses to sign a finding carrying Infinity', () => {
    const withInf = { ...baseCase(), findings: [{ ...finding('scam', 0.7), signals: [{ ...finding('scam', 0.7).signals[0]!, weight: Infinity }] }] } as RiskCase;
    expect(() => signRiskCase(withInf)).toThrow();
  });

  it('a tampered case with NaN injected post-sign does not verify (verify rejects, not throws)', () => {
    const signed = signRiskCase(baseCase());
    const poisoned: RiskCase = { ...signed, findings: [{ ...signed.findings[0]!, score: NaN }, signed.findings[1]!] } as RiskCase;
    // Must return false (reject), NOT throw — verify is a boolean predicate.
    expect(() => verifyRiskCaseSignature(poisoned)).not.toThrow();
    expect(verifyRiskCaseSignature(poisoned)).toBe(false);
  });

  it('NaN score and null score do NOT collide (NaN is rejected, null is not a valid number field either — both fail to verify when swapped in)', () => {
    const signed = signRiskCase(baseCase());
    // Swapping a real score for null invalidates (type/verdict mismatch in canonical).
    const nulled: RiskCase = { ...signed, findings: [{ ...signed.findings[0]!, score: null as unknown as number }, signed.findings[1]!] } as RiskCase;
    expect(verifyRiskCaseSignature(nulled)).toBe(false);
  });

  it('object-key reorder within a finding does not evade (stable stringify sorts keys)', () => {
    const signed = signRiskCase(baseCase());
    // Rebuild the same finding with keys emitted in a different order — must still verify.
    const f0 = signed.findings[0]!;
    const reorderedSignals = f0.signals.map((s) => ({
      confidence: s.confidence, // reversed order
      weight: s.weight,
      detail: s.detail,
      source: s.source,
      validators: s.validators,
    }));
    const reordered: RiskCase = { ...signed, findings: [{ ...f0, signals: reorderedSignals }, signed.findings[1]!] } as RiskCase;
    expect(verifyRiskCaseSignature(reordered)).toBe(true);
  });

  it('signals-array reorder within a finding INVALIDATES (array order is bound)', () => {
    const signed = signRiskCase({
      ...baseCase(),
      findings: [{
        detectorPack: 'scam',
        artifactId: 'art-1',
        signals: [
          { source: 'scam:a', detail: 'd1', weight: 0.4, confidence: 0.9, validators: [] },
          { source: 'scam:b', detail: 'd2', weight: 0.6, confidence: 0.8, validators: [] },
        ],
        score: 0.7,
        recommendedAction: DecisionAction.ALLOW,
        compliance: [],
        disclaimer: 'x',
      }, finding('tender-risk', 0.3)],
    } as RiskCase);
    const f0 = signed.findings[0]!;
    const reordered: RiskCase = { ...signed, findings: [{ ...f0, signals: [f0.signals[1]!, f0.signals[0]!] }, signed.findings[1]!] } as RiskCase;
    expect(verifyRiskCaseSignature(reordered)).toBe(false);
  });

  it('confidence mutation invalidates the signature', () => {
    const signed = signRiskCase(baseCase());
    const f0 = signed.findings[0]!;
    const tampered: RiskCase = { ...signed, findings: [{ ...f0, signals: [{ ...f0.signals[0]!, confidence: 0.11 }] }, signed.findings[1]!] } as RiskCase;
    expect(verifyRiskCaseSignature(tampered)).toBe(false);
  });

  it('a signed case carries findingsCount equal to findings.length', () => {
    const signed = signRiskCase(baseCase());
    expect(signed.findingsCount).toBe(signed.findings.length);
    expect(signed.findingsCount).toBe(2);
  });
});

// Separate-process golden vector: a FROZEN expected hash for a fixed finding
// projection, asserted literally. A canonicalization regression (key order,
// field set, version) changes this hash and fails the test. Captured from the
// hardened implementation on 2026-07-09.
describe('P1-19 golden vector — frozen canonicalization', () => {
  it('a fixed finding projection hashes to the frozen golden value', () => {
    const fixed = finding('scam', 0.7, 0.5);
    expect(hashFindings([fixed])).toBe('d198814616ab6f77c570a44905fd91cbb546cb33a37bc6dc12f30ceb1c7c1eaa');
  });
});