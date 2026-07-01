import { ComplianceTag } from '@jak-shield/shared';
import { registerDetectorPack, type ScanContext } from '../shared/registry.js';
import { actionFromScore, combineSignals } from '../shared/score.js';
import type { ArtifactKind, ArtifactRef, RiskFinding } from '../shared/types.js';
import { secretsRisk } from './secrets-risk.js';
import { dangerousCodeRisk } from './dangerous-code.js';
import { bugPatternsRisk } from './bug-patterns.js';
import { dependencyRisk } from './dependency-risk.js';
import { testGapRisk } from './test-gap-risk.js';

export const CODE_RISK_DISCLAIMER =
  'code-risk is static + heuristic. It reuses the DLP secret detector and mirrors the tool-call ' +
  'dangerous-shell/SQL patterns, but does NOT run a full SAST engine, dependency CVE feed, or test-coverage ' +
  'analysis in Phase 1. Test-gap detection needs diff context (GitHub PR / IDE integration, Phase 2). ' +
  'A clean scan is not a security sign-off.';

export const codeRiskPack = {
  name: 'code-risk' as const,
  matches: (kind: ArtifactKind) => kind === 'code',
  run(artifact: ArtifactRef, _ctx: ScanContext): RiskFinding {
    const signals = [
      ...secretsRisk(artifact),
      ...dangerousCodeRisk(artifact),
      ...bugPatternsRisk(artifact),
      ...dependencyRisk(artifact),
      ...testGapRisk(artifact),
    ];
    const score = combineSignals(signals);
    const compliance = signals.some((s) => s.source === 'code-risk:secrets') ? [ComplianceTag.PCI_DSS] : [];
    return {
      detectorPack: 'code-risk',
      artifactId: '',
      signals,
      score,
      recommendedAction: actionFromScore(score),
      compliance,
      disclaimer: CODE_RISK_DISCLAIMER,
      safeAlternative: score >= 0.5 ? 'Remove the secret/dangerous pattern; rotate any leaked credentials.' : undefined,
    };
  },
};

registerDetectorPack(codeRiskPack);