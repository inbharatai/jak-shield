/**
 * Deepfake / media-forensics detector pack.
 *
 * Phase 2: runs a pluggable `DeepfakeProvider` (default = local forensics) over
 * the image bytes and wraps the returned signals into a signed `RiskFinding`.
 * If no provider is configured, or the artifact carries no decodable image
 * bytes, the pack returns an honest "not assessed" finding — a scan must NEVER
 * claim "media verified authentic" when nothing ran.
 *
 * The artifact may carry image bytes as:
 *   - a data URL (`data:image/jpeg;base64,…`)
 *   - raw base64 in `content`
 *   - `contentRefId` for large staged files (not decoded locally — recorded as
 *     a not-assessed gap so the verdict stays honest)
 */
import { registerDetectorPack, type ScanContext } from '../shared/registry.js';
import { actionFromScore, combineSignals } from '../shared/score.js';
import type { ArtifactKind, ArtifactRef, RiskFinding, RiskSignal } from '../shared/types.js';
import { getDeepfakeProvider } from './provider.js';
import { LOCAL_FORENSICS_DISCLAIMER } from './local-forensics.js';

export const DEEPFAKE_NOT_CONFIGURED_DISCLAIMER =
  'Deepfake / media-forensics is NOT configured. This finding does not assess the media and must not be read ' +
  'as verification of authenticity. Configure a media-forensics provider to enable detection.';

export const DEEPFAKE_NOT_ASSESSED_DISCLAIMER =
  'Media was NOT assessed for manipulation — no decodable image bytes (JPEG/PNG) were present in the artifact. ' +
  'This finding must not be read as verification of authenticity.';

function bytesFromArtifact(artifact: ArtifactRef): Uint8Array | null {
  const c = artifact.content?.trim();
  if (!c) return null;
  if (c.startsWith('data:')) {
    const comma = c.indexOf(',');
    if (comma < 0) return null;
    return Buffer.from(c.slice(comma + 1), 'base64');
  }
  // Base64 heuristic: only plausible base64 of a real image (≥16 chars, %4==0).
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(c) && c.length % 4 === 0 && c.length >= 16) {
    const buf = Buffer.from(c, 'base64');
    // Reject if it doesn't sniff as JPEG/PNG — avoids mis-scoring arbitrary text.
    if (buf.length >= 3 && ((buf[0] === 0xff && buf[1] === 0xd8) || (buf[0] === 0x89 && buf[1] === 0x50))) {
      return buf;
    }
  }
  return null;
}

function notAssessedFinding(reason: string, disclaimer: string): RiskFinding {
  const signals: RiskSignal[] = [
    {
      source: 'deepfake:not-assessed',
      weight: 0,
      detail: reason,
      confidence: 1,
      validators: ['provider-or-bytes-absent'],
    },
  ];
  return {
    detectorPack: 'deepfake',
    artifactId: '',
    signals,
    score: 0,
    recommendedAction: actionFromScore(0),
    compliance: [],
    disclaimer,
  };
}

export const deepfakePack = {
  name: 'deepfake' as const,
  matches: (kind: ArtifactKind) => kind === 'image' || kind === 'deepfake',
  async run(artifact: ArtifactRef, _ctx: ScanContext): Promise<RiskFinding> {
    const provider = getDeepfakeProvider();
    if (!provider) {
      return notAssessedFinding(
        'No media-forensics provider configured; media was NOT assessed',
        DEEPFAKE_NOT_CONFIGURED_DISCLAIMER,
      );
    }

    const bytes = bytesFromArtifact(artifact);
    if (!bytes) {
      if (artifact.contentRefId) {
        return notAssessedFinding(
          `Image referenced by contentRefId "${artifact.contentRefId}" was NOT decoded locally; media was NOT assessed`,
          DEEPFAKE_NOT_ASSESSED_DISCLAIMER,
        );
      }
      return notAssessedFinding(
        'No decodable image bytes present in artifact; media was NOT assessed',
        DEEPFAKE_NOT_ASSESSED_DISCLAIMER,
      );
    }

    const signals = await provider.analyze({ bytes, mimeType: artifact.mimeType });
    const score = combineSignals(signals);
    return {
      detectorPack: 'deepfake',
      artifactId: '',
      signals,
      score,
      recommendedAction: actionFromScore(score),
      compliance: [],
      disclaimer: LOCAL_FORENSICS_DISCLAIMER,
      safeAlternative:
        score >= 0.5
          ? 'Treat as unverified media; corroborate via an independent channel before publication or evidentiary use. For high-stakes cases, submit to a hosted neural deepfake-analysis provider.'
          : undefined,
    };
  },
};

registerDetectorPack(deepfakePack);