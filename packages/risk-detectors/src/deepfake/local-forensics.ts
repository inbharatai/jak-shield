/**
 * LocalForensicsProvider — the Phase 2 default deepfake provider.
 *
 * Runs entirely on-device (no network): decodes JPEG/PNG pixels, walks metadata
 * segments/chunks, and raises honest signals from generator metadata, JPEG
 * error-level analysis, a perceptual-hash match against a curated known-deepfake
 * bank, Content Credentials (C2PA), and weak corroboration (missing/duplicate
 * EXIF, format mismatch, noise uniformity, implausible dimensions).
 *
 * HONESTY: this detects *artifacts of manipulation/generation*, NOT neural
 * provenance. A clean scan is never an authenticity verdict. Self-registers as
 * the default provider on import so the framework runs real forensics out of the
 * box; deployments can swap to a hosted neural provider via
 * `setDefaultDeepfakeProvider`.
 */
import type { RiskSignal } from '../shared/types.js';
import {
  c2paSignal,
  dimensionSignal,
  elaSignal,
  formatMismatchSignal,
  generatorMetadataSignals,
  knownDeepfakeSignal,
  noiseUniformitySignal,
} from './forensics.js';
import { decodeImage, detectFormat } from './image-codec.js';
import { registerDeepfakeProvider, type DeepfakeProvider } from './provider.js';

/** A curated known-deepfake perceptual-hash bank (hex pHash strings). */
let knownBank: string[] = [];
const envBank = process.env.DEEPFAKE_KNOWN_BANK ?? '';
if (envBank) knownBank = envBank.split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);

/** Set the curated known-deepfake bank at runtime (e.g. from a managed store). */
export function setKnownDeepfakeBank(hashes: string[]): void {
  knownBank = [...hashes];
}

export const LOCAL_FORENSICS_DISCLAIMER =
  'Local media forensics detects artifacts of manipulation/generation (metadata signatures, JPEG error-level ' +
  'analysis, perceptual-hash matches, Content Credentials) — it does NOT establish neural-generation provenance. ' +
  'A clean scan is not an authenticity verdict; recall improves with a hosted neural provider (Phase 3).';

export const LocalForensicsProvider: DeepfakeProvider = {
  name: 'local-forensics',
  analyze(input): RiskSignal[] {
    const { bytes, mimeType } = input;
    const format = detectFormat(bytes);
    if (!format) {
      // Honest: bytes were not a decodable JPEG/PNG — do not silently score 0.
      return [
        {
          source: 'deepfake:undecodable',
          weight: 0,
          detail: 'Image bytes could not be decoded as JPEG/PNG; media was NOT assessed for manipulation',
          confidence: 0.9,
          validators: ['magic-byte-sniff'],
        },
      ];
    }

    const signals: RiskSignal[] = [];

    // Metadata + C2PA (segment/chunk walk — no pixel decode needed).
    const mismatch = formatMismatchSignal(mimeType, bytes);
    if (mismatch) signals.push(mismatch);
    const meta = generatorMetadataSignals(bytes, format);
    signals.push(...meta.signals);
    const c2pa = c2paSignal(meta.hasC2PA);
    if (c2pa) signals.push(c2pa);

    // Pixel-level forensics.
    const img = decodeImage(bytes);
    if (img) {
      const ela = elaSignal(img);
      if (ela) signals.push(ela);
      const known = knownDeepfakeSignal(img, input.knownBank ?? knownBank);
      if (known) signals.push(known);
      const noise = noiseUniformitySignal(img);
      if (noise) signals.push(noise);
      const dims = dimensionSignal(img);
      if (dims) signals.push(dims);
    }

    return signals;
  },
};

registerDeepfakeProvider(LocalForensicsProvider);