/**
 * Risk-case evidence report builder (pure — no I/O, no deps).
 *
 * `buildRiskReport()` turns a signed `RiskCase` (+ optional linked reviews) into
 * a structured, serializable `RiskReport`: a case header, the artifact
 * reference, per-pack findings with every signal (source/weight/confidence/
 * validators/citation/sample), the cumulative score + recommended action,
 * compliance tags, the full provenance tree, safe-alternative guidance, and
 * signature verification status. This is the evidence export that feeds the
 * REST `/api/risk/report` (JSON / PDF / text) surface and the
 * `shield.export_report` MCP tool.
 *
 * Honesty: the report records `signatureValid` and `verifiedAt` but never
 * strips the disclaimer strings — a printed report must carry the same
 * "this is signals, not a verdict" posture as the live scan.
 */
import { verifyRiskCaseSignature, hashFindings } from '@jak-shield/core';
import type { ComplianceTag, DecisionProvenance } from '@jak-shield/shared';
import { DecisionAction, RiskLevel } from '@jak-shield/shared';
import type { RiskCase, RiskFinding, RiskSignal, ArtifactRef } from '../shared/types.js';
import type { RiskCaseReview } from '../shared/store.js';

export interface RiskReportSignal {
  source: string;
  weight: number;
  confidence: number;
  detail: string;
  validators: string[];
  citation?: string;
  sample?: string;
  field?: string;
}

export interface RiskReportFinding {
  detectorPack: string;
  score: number;
  recommendedAction: DecisionAction;
  safeAlternative?: string;
  compliance: ComplianceTag[];
  disclaimer: string;
  signals: RiskReportSignal[];
}

export interface RiskReport {
  /** Report schema version — bump on breaking shape changes. */
  schemaVersion: 1;
  caseId: string;
  generatedAtISO: string;
  signatureValid: boolean;
  /** P1-19: sha256 over the load-bearing projection of findings[], bound into
   *  the case signature. Surfaced so an audit reader can independently confirm
   *  the findings coverage (recompute and compare). */
  findingsHash?: string;
  /** P1-19: false when the case carries a signed findingsHash but the live
   *  findings hash diverges — i.e. findings were mutated after signing. */
  findingsTampered: boolean;
  artifact: {
    kind: ArtifactRef['kind'];
    name?: string;
    mimeType?: string;
    sizeBytes?: number;
    url?: string;
    /** content is intentionally excluded — reports never embed raw artifact bytes. */
  };
  score: number;
  risk: RiskLevel;
  recommendedAction: DecisionAction;
  safeAlternative?: string;
  compliance: ComplianceTag[];
  provenance: DecisionProvenance;
  findings: RiskReportFinding[];
  reviews: RiskCaseReview[];
  disclaimer: string;
}

const REPORT_DISCLAIMER =
  'This report records detector SIGNALS, not an authoritative verdict. A low score is not a clean bill; ' +
  'a high score is not proof of harm. Each finding carries its own disclaimer describing what it does NOT establish. ' +
  'Signature validity confirms the case is tamper-evident, not that the underlying assessment is correct.';

/** Build a structured report from a signed RiskCase + optional linked reviews. */
export function buildRiskReport(
  riskCase: RiskCase,
  opts: { reviews?: RiskCaseReview[]; generatedAtISO?: string } = {},
): RiskReport {
  const reviews = opts.reviews ?? [];
  const signatureValid = verifyRiskCaseSignature(riskCase);
  // P1-19: surface the signed findings hash + whether the LIVE findings diverge
  // from it, so a reader can distinguish "findings mutated after signing" from
  // a verdict-header or secret mismatch.
  //
  // Drop-all evasion fix: a signed case (findingsHash present) is TAMPERED if
  // the live findings fail to reproduce the signed hash — including the case
  // where all findings were stripped to `[]` (liveFindingsHash undefined). The
  // old `liveFindingsHash !== undefined` guard skipped exactly that case, letting
  // a stripped case report `findingsTampered: false`. Now any signed case whose
  // live findings don't reproduce the signed hash (empty, mutated, or carrying
  // NaN) is reported tampered. `hashFindings` throws on NaN/Infinity; we treat
  // a throwing hash as tampered (a degenerate finding is not a faithful copy).
  let liveFindingsHash: string | undefined;
  try {
    liveFindingsHash = riskCase.findings.length > 0
      ? hashFindings(riskCase.findings.map((f) => ({
          detectorPack: f.detectorPack,
          score: f.score,
          recommendedAction: String(f.recommendedAction),
          safeAlternative: f.safeAlternative,
          compliance: f.compliance,
          signals: f.signals.map((s) => ({ source: s.source, detail: s.detail, weight: s.weight, confidence: s.confidence })),
        })))
      : undefined;
  } catch {
    liveFindingsHash = undefined; // NaN/Infinity in a finding → not a faithful live copy.
  }
  const findingsTampered =
    riskCase.findingsHash !== undefined && riskCase.findingsHash !== liveFindingsHash;
  return {
    schemaVersion: 1,
    caseId: riskCase.caseId,
    generatedAtISO: opts.generatedAtISO ?? new Date().toISOString(),
    signatureValid,
    findingsHash: riskCase.findingsHash,
    findingsTampered,
    artifact: {
      kind: riskCase.artifact.kind,
      name: riskCase.artifact.name,
      mimeType: riskCase.artifact.mimeType,
      sizeBytes: riskCase.artifact.sizeBytes,
      url: riskCase.artifact.url,
    },
    score: riskCase.score,
    risk: riskCase.risk,
    recommendedAction: riskCase.recommendedAction,
    safeAlternative: riskCase.safeAlternative,
    compliance: riskCase.compliance,
    provenance: riskCase.provenance,
    findings: riskCase.findings.map(findingToReport),
    reviews,
    disclaimer: REPORT_DISCLAIMER,
  };
}

function findingToReport(f: RiskFinding): RiskReportFinding {
  return {
    detectorPack: f.detectorPack,
    score: f.score,
    recommendedAction: f.recommendedAction,
    safeAlternative: f.safeAlternative,
    compliance: f.compliance,
    disclaimer: f.disclaimer,
    signals: f.signals.map(signalToReport),
  };
}

function signalToReport(s: RiskSignal): RiskReportSignal {
  return {
    source: s.source,
    weight: s.weight,
    confidence: s.confidence,
    detail: s.detail,
    validators: s.validators,
    citation: s.citation,
    sample: s.sample,
    field: s.field,
  };
}

/** Pretty JSON serialization (stable key order for deterministic output). */
export function riskReportToJson(report: RiskReport): string {
  return JSON.stringify(report, null, 2);
}

/** Human-readable plain-text fallback (no PDF renderer needed). */
export function riskReportToText(report: RiskReport): string {
  const lines: string[] = [];
  lines.push('JAK SHIELD — RISK CASE REPORT');
  lines.push('='.repeat(60));
  lines.push(`Case ID:        ${report.caseId}`);
  lines.push(`Generated:      ${report.generatedAtISO}`);
  lines.push(`Signature:      ${report.signatureValid ? 'VALID (tamper-evident)' : 'INVALID — possible tampering'}`);
  if (report.findingsHash) {
    lines.push(`Findings hash:   ${report.findingsHash.slice(0, 16)}…  ${report.findingsTampered ? 'FINDINGS TAMPERED' : 'findings covered'}`);
  }
  lines.push(`Artifact:       ${report.artifact.kind}${report.artifact.name ? ` — ${report.artifact.name}` : ''}${report.artifact.url ? ` (${report.artifact.url})` : ''}`);
  lines.push(`Score:          ${report.score.toFixed(3)}  (risk: ${report.risk})`);
  lines.push(`Action:         ${report.recommendedAction}`);
  if (report.safeAlternative) lines.push(`Safe alternative: ${report.safeAlternative}`);
  if (report.compliance.length) lines.push(`Compliance:      ${report.compliance.join(', ')}`);
  lines.push('');
  for (const f of report.findings) {
    lines.push(`- [${f.detectorPack}] score ${f.score.toFixed(3)} → ${f.recommendedAction}`);
    if (f.safeAlternative) lines.push(`  safe alternative: ${f.safeAlternative}`);
    for (const s of f.signals) {
      lines.push(`  • ${s.source} (w=${s.weight.toFixed(2)} conf=${s.confidence.toFixed(2)}) — ${s.detail}`);
      if (s.citation) lines.push(`    citation: ${s.citation}`);
    }
    lines.push(`  disclaimer: ${f.disclaimer}`);
  }
  if (report.reviews.length) {
    lines.push('');
    lines.push('Human reviews:');
    for (const r of report.reviews) {
      lines.push(`  • ${r.reviewId} [${r.decision}] by ${r.reviewer} (${r.createdAtISO})${r.note ? ` — ${r.note}` : ''}`);
    }
  }
  lines.push('');
  lines.push('Disclaimer:');
  lines.push(report.disclaimer);
  return lines.join('\n');
}