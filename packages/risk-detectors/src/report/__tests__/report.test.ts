/**
 * Risk-case report builder — pure export tests.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { scan, buildRiskReport, riskReportToJson, riskReportToText } from '../../index.js';
import { setCurrentPolicyMode } from '../../index.js';
import { verifyRiskCaseSignature } from '@jak-shield/core';
import type { RiskCase } from '../../shared/types.js';
import type { RiskCaseReview } from '../../shared/store.js';

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-report-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  setCurrentPolicyMode('general');
});

async function sampleCase(): Promise<RiskCase> {
  return await scan(
    {
      kind: 'tender',
      content: JSON.stringify({
        bidderNames: ['Acme Builders', 'Acme Infra'],
        evaluatorNames: ['Rajesh Kumar'],
        deadlineISO: '2026-07-10',
      }),
    },
    { watchlists: { trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] } },
  );
}

const SAMPLE_REVIEW: RiskCaseReview = {
  reviewId: 'rev_1',
  caseId: 'case_x',
  artifactKind: 'tender',
  decision: 'block',
  reviewer: 'officer-1',
  signatureValid: true,
  caseScore: 0.8,
  caseRecommendedAction: 'block',
  note: 'Confirmed conflict.',
  createdAtISO: '2026-07-01T00:00:00.000Z',
};

describe('risk-case report builder', () => {
  it('builds a structured report from a signed RiskCase', async () => {
    const rc = await sampleCase();
    const report = buildRiskReport(rc, { generatedAtISO: '2026-07-01T00:00:00.000Z' });
    expect(report.schemaVersion).toBe(1);
    expect(report.caseId).toBe(rc.caseId);
    expect(report.signatureValid).toBe(true);
    expect(report.artifact.kind).toBe('tender');
    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.findings[0]!.signals.length).toBeGreaterThan(0);
    expect(report.disclaimer).toMatch(/SIGNALS/i);
  });

  it('never embeds raw artifact content in the report', async () => {
    const rc = await sampleCase();
    const report = buildRiskReport(rc);
    const json = riskReportToJson(report);
    expect(json).not.toContain('bidderNames');
    expect(report.artifact).not.toHaveProperty('content');
  });

  it('serializes to + from JSON with the case id preserved', async () => {
    const rc = await sampleCase();
    const report = buildRiskReport(rc, { generatedAtISO: '2026-07-01T00:00:00.000Z' });
    const json = riskReportToJson(report);
    const back = JSON.parse(json) as { caseId: string; schemaVersion: number };
    expect(back.caseId).toBe(rc.caseId);
    expect(back.schemaVersion).toBe(1);
  });

  it('text export carries the case id, a detector pack, a signal source, and the disclaimer', async () => {
    const rc = await sampleCase();
    const report = buildRiskReport(rc, { generatedAtISO: '2026-07-01T00:00:00.000Z' });
    const text = riskReportToText(report);
    expect(text).toContain(rc.caseId);
    expect(text).toContain('tender-risk');
    expect(text).toContain('RISK CASE REPORT');
    expect(text).toContain('Disclaimer:');
  });

  it('flags a tampered case (mutated score) as signature-invalid', async () => {
    const rc = await sampleCase();
    const tampered: RiskCase = { ...rc, score: 0.01 };
    // Re-attach findings with a bumped weight to ensure the signature no longer matches.
    expect(verifyRiskCaseSignature(tampered)).toBe(false);
    const report = buildRiskReport(tampered, { generatedAtISO: '2026-07-01T00:00:00.000Z' });
    expect(report.signatureValid).toBe(false);
  });

  it('includes linked human reviews when provided', async () => {
    const rc = await sampleCase();
    const report = buildRiskReport(rc, { reviews: [SAMPLE_REVIEW], generatedAtISO: '2026-07-01T00:00:00.000Z' });
    expect(report.reviews).toHaveLength(1);
    expect(report.reviews[0]!.reviewer).toBe('officer-1');
    expect(riskReportToText(report)).toContain('Human reviews:');
  });
});