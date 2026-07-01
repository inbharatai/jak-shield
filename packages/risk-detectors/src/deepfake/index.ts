/**
 * Deepfake / media-forensics pack — Phase 2 stub.
 *
 * HONESTY NOTE: Phase 1 ships NO media-forensics capability. A heuristic-only
 * deepfake detector is the detector most prone to overclaiming accuracy, so it
 * is deliberately held until a pluggable provider interface (heuristic +
 * optional hosted API) exists in Phase 2. This pack self-registers so the
 * framework is wired, and returns a finding that states the gap explicitly —
 * a scan must never claim "media verified authentic" when nothing ran.
 */
import { registerDetectorPack, type ScanContext } from '../shared/registry.js';
import { actionFromScore, combineSignals } from '../shared/score.js';
import type { ArtifactKind, ArtifactRef, RiskFinding, RiskSignal } from '../shared/types.js';

export const DEEPFAKE_DISCLAIMER =
  'Deepfake / media-forensics is NOT configured in Phase 1. This finding does not assess the media and ' +
  'must not be read as verification of authenticity. Configure a media-forensics provider (Phase 2) to enable detection.';

export const deepfakePack = {
  name: 'deepfake' as const,
  matches: (kind: ArtifactKind) => kind === 'image' || kind === 'deepfake',
  async run(artifact: ArtifactRef, _ctx: ScanContext): Promise<RiskFinding> {
    const signals: RiskSignal[] = [
      {
        source: 'deepfake:not-configured',
        weight: 0,
        detail: 'No media-forensics provider configured; media was NOT assessed',
        confidence: 1,
        validators: ['provider-absent'],
      },
    ];
    void artifact;
    const score = combineSignals(signals); // 0
    return {
      detectorPack: 'deepfake',
      artifactId: '',
      signals,
      score,
      recommendedAction: actionFromScore(score),
      compliance: [],
      disclaimer: DEEPFAKE_DISCLAIMER,
    };
  },
};

registerDetectorPack(deepfakePack);