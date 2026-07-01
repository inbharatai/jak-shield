import { ComplianceTag } from '@jak-shield/shared';
import { getDetectorPack, registerDetectorPack, type ScanContext } from '../shared/registry.js';
import { actionFromScore, combineSignals } from '../shared/score.js';
import type { ArtifactKind, ArtifactRef, RiskFinding, RiskSignal } from '../shared/types.js';
import { scamSignals, extractUrls } from './scam-signals.js';
import { paymentAccountSignals } from './payment-account-signals.js';

export const SCAM_DISCLAIMER =
  'scam detection is lexical + structural. It flags common social-engineering patterns and watchlisted ' +
  'accounts; it does not analyze sender reputation, DKIM/SPF, or behavioral history in Phase 1. ' +
  'A clean scan is not proof a message is safe.';

export const scamPack = {
  name: 'scam' as const,
  matches: (kind: ArtifactKind) => kind === 'email' || kind === 'document',
  async run(artifact: ArtifactRef, ctx: ScanContext): Promise<RiskFinding> {
    const signals: RiskSignal[] = [
      ...scamSignals(artifact),
      ...paymentAccountSignals(artifact, ctx),
    ];

    // Fold URL reputation in for any links present (cross-pack via registry, no
    // direct import) — phishing links inside an email raise the scam verdict.
    const urlPack = getDetectorPack('url-risk');
    for (const raw of extractUrls(artifact)) {
      if (!urlPack) break;
      const urlFinding = await urlPack.run({ kind: 'url', content: raw }, ctx);
      for (const s of urlFinding.signals) {
        signals.push({ ...s, source: `scam:embedded-url:${s.source}`, weight: Math.min(0.95, s.weight + 0.1) });
      }
    }

    const score = combineSignals(signals);
    const hasPayment = signals.some((s) => s.source.startsWith('scam:payment') || s.source === 'scam:emd-private-account' || s.source === 'scam:watchlisted-account');
    const compliance = hasPayment ? [ComplianceTag.PCI_DSS] : [];
    return {
      detectorPack: 'scam',
      artifactId: '',
      signals,
      score,
      recommendedAction: actionFromScore(score),
      compliance,
      disclaimer: SCAM_DISCLAIMER,
      safeAlternative: score >= 0.5 ? 'Do not pay or share codes/credentials; verify through an independent channel.' : undefined,
    };
  },
};

registerDetectorPack(scamPack);