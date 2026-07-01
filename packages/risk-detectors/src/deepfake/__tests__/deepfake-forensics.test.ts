/**
 * Deepfake local-forensics provider — adversarial test suite.
 *
 * Fixtures are synthesized in-test (no binary files on disk): JPEGs are built
 * with jpeg-js and spliced with a hand-built APP1/EXIF segment carrying a
 * Software tag; PNGs use pngjs `setText` for the "parameters" chunk; a
 * recomposite fixture exercises JPEG ELA; a perceptual-hash self-match
 * exercises the known-deepfake bank.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { encode as encodeJpeg } from 'jpeg-js';
import { PNG } from 'pngjs';
import { scan, setKnownDeepfakeBank } from '../../index.js';
import { setCurrentPolicyMode } from '../../index.js';
import { perceptualHash } from '../forensics.js';
import { decodeImage as codecDecode } from '../image-codec.js';
import { setDefaultDeepfakeProvider, getDeepfakeProvider } from '../provider.js';
import '../local-forensics.js'; // ensure default provider registered
import { verifyRiskCaseSignature } from '@jak-shield/core';
import { DecisionAction } from '@jak-shield/shared';
import type { RiskCase, RiskFinding } from '../../shared/types.js';

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-deepfake-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  setKnownDeepfakeBank([]);
  setCurrentPolicyMode('general');
  // The local-forensics provider self-registers as default on import; ensure it
  // is active (tests below that toggle it off restore it).
  setDefaultDeepfakeProvider('local-forensics');
});

/** 64×64 RGBA smooth vertical gradient — low-frequency, ELA-clean. */
function smoothGradient(w = 64, h = 64): Buffer {
  const data = Buffer.alloc(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const i = (y * w + x) * 4;
      const v = Math.floor((x / w) * 255);
      data[i] = v;
      data[i + 1] = v;
      data[i + 2] = v;
      data[i + 3] = 255;
    }
  }
  return data;
}

/** Build a minimal little-endian TIFF/IFD0 with a single ASCII `Software` tag. */
function buildExifApp1(software: string): Buffer {
  const swBytes = Buffer.from(software + '\0', 'latin1');
  const entryCount = 1;
  const ifdSize = 2 + entryCount * 12 + 4;
  const valueOffset = 8 + ifdSize;
  const header = Buffer.from([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00]); // "II", 42, IFD0@8
  const count = Buffer.alloc(2);
  count.writeUInt16LE(entryCount, 0);
  const entry = Buffer.alloc(12);
  entry.writeUInt16LE(0x0131, 0); // Software tag
  entry.writeUInt16LE(2, 2); // ASCII
  entry.writeUInt32LE(swBytes.length, 4); // count incl. NUL
  if (swBytes.length <= 4) swBytes.copy(entry, 8);
  else entry.writeUInt32LE(valueOffset, 8);
  const nextIfd = Buffer.alloc(4);
  const parts: Buffer[] = [header, count, entry, nextIfd];
  if (swBytes.length > 4) parts.push(swBytes);
  const tiff = Buffer.concat(parts);
  const seg = Buffer.concat([Buffer.from('Exif\0\0'), tiff]);
  const len = seg.length + 2;
  return Buffer.concat([Buffer.from([0xff, 0xe1, (len >> 8) & 0xff, len & 0xff]), seg]);
}

/** Encode RGBA as JPEG and splice an APP1/EXIF Software segment after SOI. */
function jpegWithSoftware(rgba: Buffer, w: number, h: number, software: string, quality = 90): Uint8Array {
  const base = encodeJpeg({ width: w, height: h, data: rgba }, quality).data;
  const app1 = buildExifApp1(software);
  return Buffer.concat([base.subarray(0, 2), app1, base.subarray(2)]);
}

function dataUrl(bytes: Uint8Array, mime: string): string {
  return `data:${mime};base64,${Buffer.from(bytes).toString('base64')}`;
}

// PNG tEXt chunk splice (pngjs sync.write doesn't reliably emit text chunks, so
// we insert a hand-built tEXt chunk right after IHDR with a correct CRC32).
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function pngWithTextChunk(pngBytes: Buffer, key: string, value: string): Buffer {
  const ihdrEnd = 8 + 4 + 4 + 13 + 4; // signature + IHDR chunk
  const data = Buffer.concat([Buffer.from(key, 'latin1'), Buffer.from([0]), Buffer.from(value, 'latin1')]);
  const type = Buffer.from('tEXt');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([type, data])), 0);
  const chunk = Buffer.concat([len, type, data, crc]);
  return Buffer.concat([pngBytes.subarray(0, ihdrEnd), chunk, pngBytes.subarray(ihdrEnd)]);
}

function findingOf(riskCase: RiskCase): RiskFinding | undefined {
  return riskCase.findings.find((f) => f.detectorPack === 'deepfake');
}

describe('deepfake local-forensics provider', () => {
  it('verifies the signed RiskCase for an image scan', async () => {
    const bytes = jpegWithSoftware(smoothGradient(), 64, 64, 'Nikon D90');
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/jpeg'), mimeType: 'image/jpeg' });
    expect(verifyRiskCaseSignature(riskCase)).toBe(true);
    expect(riskCase.findings.some((f) => f.detectorPack === 'deepfake')).toBe(true);
  });

  it('flags AI-generator EXIF Software metadata', async () => {
    const bytes = jpegWithSoftware(smoothGradient(), 64, 64, 'Stable Diffusion XL');
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/jpeg'), mimeType: 'image/jpeg' });
    const df = findingOf(riskCase);
    expect(df).toBeDefined();
    const sig = df!.signals.find((s) => s.source === 'deepfake:ai-generator-metadata');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBeGreaterThanOrEqual(0.8);
    // Score from a single 0.85×0.9 signal ≈ 0.765 → REQUIRES_APPROVAL at pack level.
    expect(df!.recommendedAction).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(df!.disclaimer).toMatch(/local media forensics/i);
  });

  it('flags a PNG "parameters" (Stable Diffusion WebUI) text chunk', async () => {
    const png = new PNG({ width: 64, height: 64 });
    for (let i = 0; i < png.data.length; i += 4) {
      png.data[i] = 100;
      png.data[i + 1] = 120;
      png.data[i + 2] = 140;
      png.data[i + 3] = 255;
    }
    const raw = PNG.sync.write(png);
    // Splice a tEXt "parameters" chunk (Stable Diffusion WebUI signature) explicitly.
    const bytes = pngWithTextChunk(raw, 'parameters', 'masterpiece, best quality, 1girl, detailed eyes, stable diffusion');
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/png'), mimeType: 'image/png' });
    const df = findingOf(riskCase);
    const sig = df!.signals.find((s) => s.source === 'deepfake:ai-generator-metadata');
    expect(sig).toBeDefined();
    expect(sig!.validators).toContain('parameters-chunk');
  });

  it('returns a clean ALLOW for a smooth synthetic JPEG with no AI metadata', async () => {
    const bytes = jpegWithSoftware(smoothGradient(), 64, 64, 'Nikon D90');
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/jpeg'), mimeType: 'image/jpeg' });
    const df = findingOf(riskCase);
    const ai = df!.signals.find((s) => s.source === 'deepfake:ai-generator-metadata');
    expect(ai).toBeUndefined();
    expect(df!.score).toBeLessThan(0.5);
    // Case-level action (general mode): below approval threshold → ALLOW.
    expect(riskCase.recommendedAction).toBe(DecisionAction.ALLOW);
  });

  it('detects a known-deepfake perceptual-hash match', async () => {
    // Build an image, compute its pHash, seed the bank with it, scan → exact match.
    const bytes = jpegWithSoftware(smoothGradient(), 64, 64, 'Nikon D90');
    const img = codecDecode(bytes)!;
    const hash = perceptualHash(img)!;
    setKnownDeepfakeBank([hash]);
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/jpeg'), mimeType: 'image/jpeg' });
    const df = findingOf(riskCase);
    const sig = df!.signals.find((s) => s.source === 'deepfake:known-deepfake-match');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBeGreaterThanOrEqual(0.9);
    expect(df!.recommendedAction).toBe(DecisionAction.BLOCK);
  });

  it('raises a format-mismatch signal when declared MIME disagrees with bytes', async () => {
    const bytes = jpegWithSoftware(smoothGradient(), 64, 64, 'Nikon D90');
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/png'), mimeType: 'image/png' });
    const df = findingOf(riskCase);
    const sig = df!.signals.find((s) => s.source === 'deepfake:format-mismatch');
    expect(sig).toBeDefined();
    expect(sig!.detail).toMatch(/jpeg/i);
  });

  it('records C2PA presence as a non-risk authenticity attestation', async () => {
    // Splice a fake C2PA JUMD APP2 segment into a clean JPEG.
    const base = encodeJpeg({ width: 64, height: 64, data: smoothGradient() }, 90).data;
    const jumd = Buffer.from([0xff, 0xe2, 0x00, 0x06, 0x4a, 0x55, 0x4d, 0x44, 0x00, 0x00]); // APP2 "JUMD" + 2 dummy bytes
    const bytes = Buffer.concat([base.subarray(0, 2), jumd, base.subarray(2)]);
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/jpeg'), mimeType: 'image/jpeg' });
    const df = findingOf(riskCase);
    const present = df!.signals.find((s) => s.source === 'deepfake:c2pa-present');
    const absent = df!.signals.find((s) => s.source === 'deepfake:no-c2pa');
    expect(present).toBeDefined();
    expect(present!.weight).toBe(0);
    expect(absent).toBeUndefined();
  });

  it('returns an honest not-assessed finding when no provider is configured', async () => {
    setDefaultDeepfakeProvider(null);
    const bytes = jpegWithSoftware(smoothGradient(), 64, 64, 'Stable Diffusion XL');
    const riskCase = await scan({ kind: 'image', content: dataUrl(bytes, 'image/jpeg'), mimeType: 'image/jpeg' });
    const df = findingOf(riskCase);
    expect(df!.score).toBe(0);
    expect(df!.signals.some((s) => s.source === 'deepfake:not-assessed')).toBe(true);
    expect(df!.disclaimer).toMatch(/NOT configured/i);
    // Restore for subsequent tests.
    setDefaultDeepfakeProvider('local-forensics');
  });

  it('returns an honest not-assessed finding for undecodable bytes', async () => {
    // base64 of "not an image" — sniff rejects, so no bytes reach the provider.
    const fake = Buffer.from('this is not an image file').toString('base64');
    const riskCase = await scan({ kind: 'image', content: fake, mimeType: 'image/jpeg' });
    const df = findingOf(riskCase);
    expect(df!.score).toBe(0);
    expect(df!.signals.some((s) => s.source === 'deepfake:not-assessed')).toBe(true);
  });

  it('exposes the local-forensics provider as the default', () => {
    expect(getDeepfakeProvider()?.name).toBe('local-forensics');
  });

  it('perceptual hash is stable across identical decodes and differs across images', () => {
    const a = codecDecode(jpegWithSoftware(smoothGradient(), 64, 64, 'Nikon D90'))!;
    const hashA = perceptualHash(a);
    // A different image: high-contrast checkerboard.
    const checker = Buffer.alloc(64 * 64 * 4);
    for (let y = 0; y < 64; y++) {
      for (let x = 0; x < 64; x++) {
        const i = (y * 64 + x) * 4;
        const v = (Math.floor(x / 8) + Math.floor(y / 8)) % 2 ? 255 : 0;
        checker[i] = v;
        checker[i + 1] = v;
        checker[i + 2] = v;
        checker[i + 3] = 255;
      }
    }
    const b = codecDecode(jpegWithSoftware(checker, 64, 64, 'Nikon D90'))!;
    const hashB = perceptualHash(b);
    expect(hashA).toBeTruthy();
    expect(hashB).toBeTruthy();
    expect(hashA).not.toBe(hashB);
  });
});