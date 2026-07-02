import { ComplianceTag } from '@jak-shield/shared';
import { registerDetectorPack, type ScanContext } from '../shared/registry.js';
import { actionFromScore, combineSignals } from '../shared/score.js';
import type { ArtifactKind, ArtifactRef, RiskFinding } from '../shared/types.js';
import { parseTender } from './tender-parser.js';
import { tenderSignals } from './tender-signals.js';
import { conflictSignals } from './conflict-signals.js';
import { vendorGraphSignals, VENDOR_GRAPH_DISCLAIMER } from './vendor-graph.js';
import { bidPatternSignals, BID_PATTERN_DISCLAIMER } from './bid-patterns.js';

export const TENDER_RISK_DISCLAIMER = [
  'tender-risk is heuristic + lexical. It DOES validate quoted GSTINs structurally and against the official',
  'mod-36 checksum (a fabricated GSTIN is a computable fraud indicator), but structural/checksum validity is',
  'NOT proof of active registration or of the claimed legal name — live GSTN status needs the authenticated',
  'GSTN API. It does not resolve vendor ownership graphs / director linkage from a live corporate registry',
  '(MCA/GST) without a configured provider. Historical bid collusion IS analysed from a local per-tenant',
  'bid-history store (see the bid-pattern note) — but a first scan has no history, so cross-tender collusion',
  'signals need accumulated scans to fire.',
  VENDOR_GRAPH_DISCLAIMER,
  BID_PATTERN_DISCLAIMER,
  'A low score is not a clean-bill-of-tender; use with live registry data for procurement decisions.',
].join(' ');

export const tenderRiskPack = {
  name: 'tender-risk' as const,
  matches: (kind: ArtifactKind) => kind === 'tender' || kind === 'document',
  async run(artifact: ArtifactRef, ctx: ScanContext): Promise<RiskFinding> {
    const descriptor = await parseTender(artifact);
    const signals = [
      ...tenderSignals(descriptor),
      ...conflictSignals(descriptor),
      ...(await vendorGraphSignals(descriptor, ctx)),
      ...(await bidPatternSignals(descriptor, ctx)),
    ];
    const score = combineSignals(signals);
    const compliance = score >= 0.5 ? [ComplianceTag.DPDP] : [];
    return {
      detectorPack: 'tender-risk',
      artifactId: '',
      signals,
      score,
      recommendedAction: actionFromScore(score),
      compliance,
      disclaimer: TENDER_RISK_DISCLAIMER,
      safeAlternative: score >= 0.5 ? 'Route EMD to the official treasury account; extend the submission window; widen eligibility.' : undefined,
    };
  },
};

registerDetectorPack(tenderRiskPack);