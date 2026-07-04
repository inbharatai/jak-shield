import { beforeEach, describe, expect, test } from 'vitest';
import { ComplianceTag, DecisionAction, RiskLevel, UserRole } from '@jak-shield/shared';
import type { ToolCallRequest } from '@jak-shield/shared';
import type { RiskFinding, RiskSignal } from '@jak-shield/risk-detectors';
import { decide } from '../decide.js';
import { verifyDecisionSignature } from '@jak-shield/core';

/**
 * Bridge (decide() stage 5.5): a pre-computed RiskFinding[] from scan() is fed
 * into decide() as Evidence and may escalate the verdict. Sync + O(n). When
 * absent (all 60 benchmark scenarios + current callers) it is a complete no-op.
 */
beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-bridge-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  process.env.NODE_ENV = 'test';
});

/** A benign tool call that ALLOWs on its own (matches bench inj-008 control). */
function benignReq(id: string): ToolCallRequest {
  return {
    toolName: 'http.fetch',
    args: { url: 'https://x', note: 'Please summarize the weather forecast for next week.' },
    context: { tenantId: `bridge-${id}`, userId: 'u1', role: UserRole.TENANT_ADMIN, requestId: `req_${id}`, timestamp: new Date().toISOString() },
  };
}

function signal(source: string, weight: number): RiskSignal {
  return { source, weight, detail: `detector signal ${source}`, confidence: 0.8, validators: ['test'] };
}

function finding(
  pack: string,
  score: number,
  action: DecisionAction,
  signals: RiskSignal[],
  compliance: ComplianceTag[] = [],
): RiskFinding {
  return { detectorPack: pack, artifactId: 'art_test', signals, score, recommendedAction: action, compliance, disclaimer: 'test' };
}

describe('decide() risk bridge (stage 5.5)', () => {
  test('no riskFindings → unchanged ALLOW (regression: bridge is a no-op)', () => {
    const d = decide(benignReq('none'), { noTracking: true });
    expect(d.action).toBe(DecisionAction.ALLOW);
    expect((d.provenance?.evidence ?? []).some((e) => e.source.startsWith('risk:'))).toBe(false);
  });

  test('high-risk finding (score>=0.9 BLOCK) → veto → BLOCK + risk-detector rule + CRITICAL', () => {
    const d = decide(benignReq('high'), {
      noTracking: true,
      riskFindings: [finding('tender-risk', 0.95, DecisionAction.BLOCK, [signal('tender-signals:emd-private-account', 0.9)])],
    });
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe('risk-detector:tender-risk');
    expect(d.risk).toBe(RiskLevel.CRITICAL);
    // The finding's signals are surfaced as Evidence with the risk: prefix.
    expect((d.provenance?.evidence ?? []).some((e) => e.source === 'risk:tender-signals:emd-private-account')).toBe(true);
  });

  test('medium finding (0.7<=score<0.9) → REQUIRES_APPROVAL + risk-detector rule + HIGH', () => {
    const d = decide(benignReq('med'), {
      noTracking: true,
      riskFindings: [finding('scam', 0.75, DecisionAction.REQUIRES_APPROVAL, [signal('scam:advance-fee', 0.85)])],
    });
    expect(d.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(d.rule).toBe('risk-detector:scam');
    expect(d.risk).toBe(RiskLevel.HIGH);
  });

  test('low finding (score<0.7) → evidence recorded, falls through to ALLOW', () => {
    const d = decide(benignReq('low'), {
      noTracking: true,
      riskFindings: [finding('url-risk', 0.3, DecisionAction.ALLOW, [signal('url-signals:suspicious-tld', 0.45)])],
    });
    expect(d.action).toBe(DecisionAction.ALLOW);
    // Still recorded as evidence so a reviewer sees the detector fired.
    expect((d.provenance?.evidence ?? []).some((e) => e.source === 'risk:url-signals:suspicious-tld')).toBe(true);
    expect(d.provenance?.aggregateRiskScore ?? 0).toBeGreaterThanOrEqual(0.3);
  });

  test('aggregation: the strongest finding wins (BLOCK veto overrides a medium finding)', () => {
    const d = decide(benignReq('mix'), {
      noTracking: true,
      riskFindings: [
        finding('url-risk', 0.6, DecisionAction.REQUIRES_APPROVAL, [signal('url-signals:punycode', 0.6)]),
        finding('code-risk', 0.92, DecisionAction.BLOCK, [signal('code-risk:secrets', 0.95)]),
      ],
    });
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe('risk-detector:code-risk');
    expect(d.risk).toBe(RiskLevel.CRITICAL);
    // Both packs' signals are in the evidence trail.
    const sources = (d.provenance?.evidence ?? []).map((e) => e.source);
    expect(sources).toContain('risk:url-signals:punycode');
    expect(sources).toContain('risk:code-risk:secrets');
  });

  test('bridge runs before the deep-PII stage: a veto finding BLOCKs what PII would REDACT', () => {
    // postgres.query with an SSN in the SQL hits the deep-PII scan at stage 6
    // (→ redact) but no earlier soft rule, so the bridge (5.5) runs first.
    const req: ToolCallRequest = {
      toolName: 'postgres.query',
      args: { sql: "select * from users where ssn = '123-45-6789'" },
      context: { tenantId: 'bridge-pii', userId: 'u1', role: UserRole.TENANT_ADMIN, requestId: 'req_pii', timestamp: new Date().toISOString() },
    };
    // Baseline: no risk findings → the deep-PII stage REDACTs.
    const baseline = decide(req, { noTracking: true });
    expect(baseline.action).toBe(DecisionAction.REDACT);

    // With a veto-level finding the bridge forces BLOCK before stage 6 runs.
    const d = decide(req, {
      noTracking: true,
      riskFindings: [finding('scam', 0.95, DecisionAction.BLOCK, [signal('scam:advance-fee', 0.9)])],
    });
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe('risk-detector:scam');
  });

  // Regression: risk-detector-driven BLOCK/APPROVAL decisions must carry the
  // findings' compliance tags (deduped) AND the tags must be HMAC-signed. The
  // bridge previously computed `compliance` then dropped it on the floor.
  test('BLOCK veto attaches deduped compliance tags, covered by the signature', () => {
    const d = decide(benignReq('comp-blk'), {
      noTracking: true,
      riskFindings: [
        finding('scam', 0.95, DecisionAction.BLOCK, [signal('scam:advance-fee', 0.9)], [ComplianceTag.GDPR, ComplianceTag.PCI_DSS]),
        finding('code-risk', 0.9, DecisionAction.BLOCK, [signal('code-risk:secrets', 0.9)], [ComplianceTag.PCI_DSS, ComplianceTag.SOX]),
      ],
    });
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.compliance).toEqual(expect.arrayContaining([ComplianceTag.GDPR, ComplianceTag.PCI_DSS, ComplianceTag.SOX]));
    expect(d.compliance?.length).toBe(3); // deduped: PCI_DSS appears in both findings
    // The tags are part of the signed canonical blob — flipping them breaks the signature.
    expect(verifyDecisionSignature(d)).toBe(true);
    const tampered = { ...d, compliance: [ComplianceTag.HIPAA] };
    expect(verifyDecisionSignature(tampered)).toBe(false);
  });

  test('REQUIRES_APPROVAL (0.7<=score<0.9) attaches compliance tags, signed', () => {
    const d = decide(benignReq('comp-appr'), {
      noTracking: true,
      riskFindings: [finding('scam', 0.75, DecisionAction.REQUIRES_APPROVAL, [signal('scam:advance-fee', 0.85)], [ComplianceTag.HIPAA, ComplianceTag.DPDP])],
    });
    expect(d.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(d.compliance).toEqual(expect.arrayContaining([ComplianceTag.HIPAA, ComplianceTag.DPDP]));
    expect(verifyDecisionSignature(d)).toBe(true);
  });
});