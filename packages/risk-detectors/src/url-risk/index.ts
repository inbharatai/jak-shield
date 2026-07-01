import { ComplianceTag } from '@jak-shield/shared';
import { registerDetectorPack, type ScanContext } from '../shared/registry.js';
import { actionFromScore, combineSignals } from '../shared/score.js';
import type { ArtifactKind, ArtifactRef, RiskFinding } from '../shared/types.js';
import { urlSignals } from './url-signals.js';

export const URL_RISK_DISCLAIMER =
  'URL risk is heuristic + lexical. It does not query live WHOIS, registration age, or reputation ' +
  'services in Phase 1; a clean scan is not an endorsement. Use with reputation data before high-stakes decisions.';

export const urlRiskPack = {
  name: 'url-risk' as const,
  matches: (kind: ArtifactKind) => kind === 'url',
  run(artifact: ArtifactRef, ctx: ScanContext): RiskFinding {
    const signals = urlSignals(artifact, ctx);
    const score = combineSignals(signals);
    return {
      detectorPack: 'url-risk',
      artifactId: '',
      signals,
      score,
      recommendedAction: actionFromScore(score),
      compliance: [],
      disclaimer: URL_RISK_DISCLAIMER,
      safeAlternative: score >= 0.5 ? 'Do not open; verify the destination through an independent channel.' : undefined,
    };
  },
};

registerDetectorPack(urlRiskPack);