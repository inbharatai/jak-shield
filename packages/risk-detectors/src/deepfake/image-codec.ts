/**
 * Image codec + structural inspection for the deepfake forensics pack.
 *
 * Pure JS, no native deps: JPEG decode/encode via `jpeg-js`, PNG decode via
 * `pngjs`. On top of raw pixel access we walk JPEG segments (APP1 EXIF, APP2
 * C2PA/JUMD, DQT quantization tables) and PNG chunks (tEXt/iTXt/zTXt generator
 * metadata, caBX C2PA) so the forensics layer can raise honest signals from
 * BOTH pixel-level (ELA, perceptual hash, noise residual) and metadata-level
 * (AI-generator signatures, Content Credentials, format mismatch) evidence.
 *
 * No external/network calls — this is local forensics only.
 */
import { decode as decodeJpeg, encode as encodeJpeg } from 'jpeg-js';
import { PNG } from 'pngjs';

export type ImageFormat = 'jpeg' | 'png';

export interface DecodedImage {
  format: ImageFormat;
  width: number;
  height: number;
  /** RGBA, 4 bytes/pixel, row-major. */
  data: Uint8Array;
}

/** Detect format from magic bytes (sniffing, not trusting the declared MIME). */
export function detectFormat(bytes: Uint8Array): ImageFormat | null {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'jpeg';
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  )
    return 'png';
  return null;
}

/** Decode to RGBA pixels. Returns null for undecodable/unsupported bytes. */
export function decodeImage(bytes: Uint8Array): DecodedImage | null {
  const format = detectFormat(bytes);
  if (!format) return null;
  try {
    if (format === 'jpeg') {
      const img = decodeJpeg(Buffer.from(bytes), { useTArray: true });
      return { format, width: img.width, height: img.height, data: img.data };
    }
    const png = PNG.sync.read(Buffer.from(bytes));
    return { format, width: png.width, height: png.height, data: new Uint8Array(png.data) };
  } catch {
    return null;
  }
}

/**
 * Re-encode an RGBA image as JPEG at a given quality. Used for error-level
 * analysis (ELA): the forensic signal is the per-block difference between the
 * original and a deliberately low-quality re-compression.
 */
export function encodeJpegAtQuality(img: DecodedImage, quality: number): Uint8Array | null {
  try {
    const out = encodeJpeg({ width: img.width, height: img.height, data: Buffer.from(img.data) }, quality);
    return new Uint8Array(out.data);
  } catch {
    return null;
  }
}

export interface JpegInspection {
  software?: string;
  make?: string;
  model?: string;
  dateTime?: string;
  /** C2PA / Content Credentials JUMD manifest present in an APP2 segment. */
  hasC2PA: boolean;
  /** Number of APP1 segments (EXIF). >1 is itself a mild forensics flag. */
  app1Count: number;
  /** True if no APP1/EXIF segment exists at all (common, but notable for a "photo"). */
  noExif: boolean;
}

function readUtf8(bytes: Uint8Array, offset: number, len: number): string {
  let s = '';
  for (let i = 0; i < len; i++) {
    const c = bytes[offset + i];
    if (c === undefined || c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}

/**
 * Minimal TIFF/IFD0 parser for the EXIF tags we care about (Make, Model,
 * Software, DateTime). Returns ASCII values only — enough to spot AI-generator
 * signatures. Deliberately small; not a full EXIF reader.
 */
function parseExifAscii(exif: Uint8Array): { make?: string; model?: string; software?: string; dateTime?: string } {
  // TIFF header: byte order (II/MM), magic 42, IFD0 offset.
  if (exif.length < 8) return {};
  const littleEndian = exif[0] === 0x49 && exif[1] === 0x49;
  const u16 = (off: number) => (littleEndian ? exif[off]! | (exif[off + 1]! << 8) : (exif[off]! << 8) | exif[off + 1]!);
  const u32 = (off: number) =>
    littleEndian
      ? (exif[off]! | (exif[off + 1]! << 8) | (exif[off + 2]! << 16) | (exif[off + 3]! << 24)) >>> 0
      : ((exif[off]! << 24) | (exif[off + 1]! << 16) | (exif[off + 2]! << 8) | exif[off + 3]!) >>> 0;
  const ifd0 = u32(4);
  if (ifd0 + 2 > exif.length) return {};
  const count = u16(ifd0);
  const out: { make?: string; model?: string; software?: string; dateTime?: string } = {};
  for (let i = 0; i < count; i++) {
    const entry = ifd0 + 2 + i * 12;
    if (entry + 12 > exif.length) break;
    const tag = u16(entry);
    const type = u16(entry + 2);
    // ASCII type = 2. We only read inline/short ASCII here (value fits in 4 bytes
    // when count<=4); longer strings need the offset, which we also handle.
    const count2 = u32(entry + 4);
    const valueOffset = entry + 8;
    const ptr = count2 <= 4 ? valueOffset : u32(valueOffset);
    if (type !== 2) continue; // ASCII only
    if (ptr + count2 > exif.length) continue;
    const val = readUtf8(exif, ptr, count2).replace(/\0+$/, '').trim();
    if (!val) continue;
    if (tag === 0x010f) out.make = val;
    else if (tag === 0x0110) out.model = val;
    else if (tag === 0x0131) out.software = val;
    else if (tag === 0x0132) out.dateTime = val;
  }
  return out;
}

/** Walk JPEG segments for EXIF ASCII fields + C2PA/JUMD presence. */
export function inspectJpeg(bytes: Uint8Array): JpegInspection {
  const ins: JpegInspection = { hasC2PA: false, app1Count: 0, noExif: true };
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return ins;
  let i = 2;
  while (i + 4 <= bytes.length) {
    if (bytes[i] !== 0xff) break;
    const marker = bytes[i + 1]!;
    // Standalone markers (no length payload).
    if (marker === 0xd8 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7)) {
      i += 2;
      continue;
    }
    const len = (bytes[i + 2]! << 8) | bytes[i + 3]!;
    const segStart = i + 4;
    const segEnd = i + 2 + len;
    if (segEnd > bytes.length) break;
    if (marker === 0xe1) {
      // APP1 — could be EXIF ("Exif\0\0") or XMP.
      ins.app1Count += 1;
      ins.noExif = false;
      if (len >= 6 && bytes[segStart] === 0x45 && bytes[segStart + 1] === 0x78 && bytes[segStart + 2] === 0x69 && bytes[segStart + 3] === 0x66) {
        // "Exif\0\0" → TIFF starts at segStart+6.
        const tiff = bytes.subarray(segStart + 6, segEnd);
        const ascii = parseExifAscii(tiff);
        ins.make ??= ascii.make;
        ins.model ??= ascii.model;
        ins.software ??= ascii.software;
        ins.dateTime ??= ascii.dateTime;
      }
    } else if (marker === 0xe2) {
      // APP2 — C2PA/JUMD manifests begin with the ASCII "JUMD".
      if (len >= 4 && bytes[segStart] === 0x4a && bytes[segStart + 1] === 0x55 && bytes[segStart + 2] === 0x4d && bytes[segStart + 3] === 0x44) {
        ins.hasC2PA = true;
      }
    }
    // 0xFFDA (SOS) begins entropy-coded data — stop segment walk.
    if (marker === 0xda) break;
    i = segEnd;
  }
  return ins;
}

export interface PngInspection {
  /** Decoded tEXt/iTXt/zTXt fields (key → value), used to spot generator metadata. */
  textFields: Record<string, string>;
  /** C2PA `caBX` chunk present. */
  hasC2PA: boolean;
}

import { inflateSync } from 'node:zlib';

/** Walk PNG chunks for textual metadata + C2PA caBX presence. */
export function inspectPng(bytes: Uint8Array): PngInspection {
  const out: PngInspection = { textFields: {}, hasC2PA: false };
  if (bytes.length < 8) return out;
  let i = 8;
  while (i + 8 <= bytes.length) {
    const len = ((bytes[i]! << 24) | (bytes[i + 1]! << 16) | (bytes[i + 2]! << 8) | bytes[i + 3]!) >>> 0;
    const type = readUtf8(bytes, i + 4, 4);
    const dataStart = i + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > bytes.length) break;
    const data = bytes.subarray(dataStart, dataEnd);
    if (type === 'tEXt') {
      const nul = data.indexOf(0);
      if (nul > 0) {
        const key = readUtf8(data, 0, nul);
        const val = readUtf8(data, nul + 1, len - nul - 1);
        out.textFields[key] = val;
      }
    } else if (type === 'zTXt') {
      const nul = data.indexOf(0);
      if (nul > 0) {
        const key = readUtf8(data, 0, nul);
        try {
          const val = inflateSync(Buffer.from(data.subarray(nul + 2))).toString('utf8');
          out.textFields[key] = val;
        } catch {
          /* skip undecodable compressed text */
        }
      }
    } else if (type === 'iTXt') {
      const nul = data.indexOf(0);
      if (nul > 0) {
        const key = readUtf8(data, 0, nul);
        // iTXt layout after key\0: compressionFlag(1) method(1) langKey\0 translatedKey\0 text
        let p = nul + 1 + 1 + 1;
        while (p < data.length && data[p] !== 0) p++;
        p++;
        while (p < data.length && data[p] !== 0) p++;
        p++;
        const flag = data[nul + 1]!;
        try {
          const val = flag === 1 ? inflateSync(Buffer.from(data.subarray(p))).toString('utf8') : readUtf8(data, p, data.length - p);
          out.textFields[key] = val;
        } catch {
          /* skip */
        }
      }
    } else if (type === 'caBX') {
      out.hasC2PA = true;
    } else if (type === 'IEND') {
      break;
    }
    i = dataEnd + 4; // skip CRC
  }
  return out;
}