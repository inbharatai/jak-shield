import { ComplianceTag } from '@jak-shield/shared';
import { registerDetectorPack, type ScanContext } from '../shared/registry.js';
import { actionFromScore, combineSignals } from '../shared/score.js';
import type { ArtifactKind, ArtifactRef, RiskFinding } from '../shared/types.js';
import { registrySignals, urlSignals } from './url-signals.js';

export const URL_RISK_DISCLAIMER =
  'URL risk combines lexical/heuristic signals (scheme, denylist, punycode, typosquat, IP-literal, suspicious TLD, ' +
  'insecure login) with REAL RDAP registry signals (registration age, status) when a registry provider is configured. ' +
  'A clean scan is not an endorsement; a failed lookup is recorded honestly, never as "verified clean".';

export const urlRiskPack = {
  name: 'url-risk' as const,
  matches: (kind: ArtifactKind) => kind === 'url',
  async run(artifact: ArtifactRef, ctx: ScanContext): Promise<RiskFinding> {
    const lexical = urlSignals(artifact, ctx);
    const registry = await registrySignals(artifact, ctx);
    const signals = [...lexical, ...registry];
    const score = combineSignals(signals);
    void ComplianceTag;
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