/**
 * Real GSTIN validation — the official GSTN mod-36 check-digit algorithm +
 * structural + state-code validation. 100% offline, free, deterministic: a
 * fraud tender that quotes a *fabricated* GSTIN is caught here without any
 * external API.
 *
 * GSTIN structure (15 chars):
 *   [1-2]  2-digit state/UT code (01–37, plus 96 = OIDAR/other-country)
 *   [3-12] 10-char PAN — shape LLLLL NNNN L (5 letters, 4 digits, 1 letter)
 *   [13]   entity number (1–9 for repeat regs under one PAN; Z = default)
 *   [14]   always 'Z' (reserved)
 *   [15]   mod-36 check digit over the first 14 chars
 *
 * Check-digit algorithm (verified to reproduce `27AAPFU0939F1ZV` and other
 * published valid GSTINs):
 *   - charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" (0–35)
 *   - for i in 0..13: product = codepoint(char[i]) * (i even ? 1 : 2)
 *     total += floor(product / 36) + (product % 36)
 *   - check = (36 - (total % 36)) % 36  →  charset[check]
 *
 * HONESTY: structural + checksum validity is NOT proof of active registration.
 * A GSTIN that passes here may still be suspended/cancelled, or belong to a
 * different legal name than the one claiming it. Live legal-name + status
 * verification needs the authenticated GSTN API (via a GST Suvidha Provider);
 * `validateGstin()` only ever returns "well-formed" or "malformed", never
 * "verified active". Callers surface that distinction in their disclaimers.
 */
import type { RiskSignal } from '../shared/types.js';

const CHARSET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';

/** Valid GST state/UT codes (per the GSTN code list: 01–37 excluding the
 *  gaps, plus 96 = other-country/OIDAR). */
const VALID_STATE_CODES = new Set([
  '01', '02', '03', '04', '05', '06', '07', '08', '09', '10',
  '12', '18', '19', '20', '21', '22', '23', '24',
  '27', '29', '30', '32', '33', '36', '37', '96',
]);

export interface GstinValidation {
  gstin: string;
  /** Structurally + checksum valid. NOT "active registration". */
  wellFormed: boolean;
  stateCode: string;
  pan: string;
  /** Why it failed, when wellFormed is false. */
  reason?: 'length' | 'charset' | 'state-code' | 'pan-shape' | 'entity' | 'reserved-z' | 'checksum';
}

function codepoint(ch: string): number {
  return CHARSET.indexOf(ch);
}

/** Compute the official mod-36 check digit char for the first 14 chars. */
export function gstinCheckDigit(first14: string): string | null {
  if (first14.length !== 14) return null;
  let total = 0;
  for (let i = 0; i < 14; i++) {
    const cp = codepoint(first14[i]!);
    if (cp < 0) return null;
    const factor = i % 2 === 0 ? 1 : 2;
    const product = cp * factor;
    total += Math.floor(product / 36) + (product % 36);
  }
  const checkValue = (36 - (total % 36)) % 36;
  return CHARSET[checkValue]!;
}

/** Validate a single GSTIN string structurally + checksum. Offline, free. */
export function validateGstin(input: string): GstinValidation {
  const gstin = input.toUpperCase();
  const stateCode = gstin.slice(0, 2);
  const pan = gstin.slice(2, 12);
  const base: GstinValidation = { gstin, wellFormed: false, stateCode, pan };

  if (gstin.length !== 15) return { ...base, reason: 'length' };
  if (![...gstin].every((c) => codepoint(c) >= 0)) return { ...base, reason: 'charset' };
  if (!VALID_STATE_CODES.has(stateCode)) return { ...base, reason: 'state-code' };
  // PAN shape: positions 2..11 → 5 letters, 4 digits, 1 letter.
  if (!/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(pan)) return { ...base, reason: 'pan-shape' };
  // Entity number (char 13, 0-indexed 12): 1–9, or Z for default.
  const entity = gstin[12]!;
  if (!/[1-9Z]/.test(entity)) return { ...base, reason: 'entity' };
  // Reserved 'Z' at char 14 (0-indexed 13).
  if (gstin[13] !== 'Z') return { ...base, reason: 'reserved-z' };

  const check = gstinCheckDigit(gstin.slice(0, 14));
  if (check !== gstin[14]) return { ...base, reason: 'checksum' };

  return { ...base, wellFormed: true };
}

const GSTIN_CANDIDATE_RE = /\b([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]{3})\b/g;

/** Extract GSTIN-shaped tokens from free text for validation. */
export function extractGstins(text: string): string[] {
  return [...text.toUpperCase().matchAll(GSTIN_CANDIDATE_RE)].map((m) => m[1]!);
}

/**
 * Build honest `RiskSignal`s for every GSTIN quoted in `text`. A GSTIN that
 * fails the official checksum / state code / PAN shape is a strong, computable
 * fraud indicator. A GSTIN that passes emits NO signal here — structural
 * validity is not "active registration", and the pack disclaimer says so.
 */
export function gstinSignals(text: string): RiskSignal[] {
  const candidates = extractGstins(text);
  if (candidates.length === 0) return [];
  const signals: RiskSignal[] = [];
  const seen = new Set<string>();
  for (const c of candidates) {
    if (seen.has(c)) continue;
    seen.add(c);
    const v = validateGstin(c);
    if (v.wellFormed) continue; // honest: no "verified" signal
    const weight = v.reason === 'checksum' ? 0.85 : v.reason === 'state-code' ? 0.6 : 0.55;
    const reasonText =
      v.reason === 'checksum' ? 'fails the official mod-36 checksum (likely fabricated)'
      : v.reason === 'state-code' ? `uses an invalid state code ("${v.stateCode}")`
      : v.reason === 'pan-shape' ? 'has a malformed PAN segment'
      : v.reason === 'reserved-z' ? 'is missing the reserved Z position'
      : v.reason === 'entity' ? 'has an invalid entity number'
      : v.reason === 'length' ? 'is not 15 characters'
      : 'contains invalid characters';
    signals.push({
      source: 'tender-risk:gstin-invalid',
      weight,
      detail: `Quoted GSTIN ${c} ${reasonText}`,
      confidence: v.reason === 'checksum' ? 0.9 : 0.75,
      validators: ['gstin-mod36-checksum', 'gstin-structure'],
      citation: 'GSTN check-digit spec (mod-36, RFC-style checksum)',
      sample: c,
    });
  }
  return signals;
}