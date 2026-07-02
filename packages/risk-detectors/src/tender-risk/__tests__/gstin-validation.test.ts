/**
 * Real GSTIN validation tests — the official mod-36 check-digit algorithm +
 * structural + state-code validation. Free + offline.
 *
 * Valid fixtures are GSTINs whose check digit reproduces under the algorithm
 * (e.g. `27AAPFU0939F1ZV` is a published Maharashtra sample). We do NOT assert
 * that any GSTIN is an active registration — only structural/checksum truth.
 */
import { describe, it, expect } from 'vitest';
import { validateGstin, gstinCheckDigit, extractGstins, gstinSignals } from '../gstin-validation.js';

describe('gstinCheckDigit (mod-36 algorithm)', () => {
  it('reproduces the published valid GSTIN 27AAPFU0939F1ZV', () => {
    expect(gstinCheckDigit('27AAPFU0939F1Z')).toBe('V');
  });

  it('returns null for a non-base36 / wrong-length input', () => {
    expect(gstinCheckDigit('27AAPFU0939F1')).toBeNull(); // too short
    expect(gstinCheckDigit('27AAPFU0939F1-')).toBeNull(); // bad char
  });
});

describe('validateGstin', () => {
  it('accepts a well-formed GSTIN', () => {
    const v = validateGstin('27AAPFU0939F1ZV');
    expect(v.wellFormed).toBe(true);
    expect(v.stateCode).toBe('27');
    expect(v.pan).toBe('AAPFU0939F');
  });

  it('is case-insensitive', () => {
    expect(validateGstin('27aapfu0939f1zv').wellFormed).toBe(true);
  });

  it('rejects a checksum-transposition (single-char tamper)', () => {
    // Flip the check digit → must fail the checksum.
    expect(validateGstin('27AAPFU0939F1Z5').wellFormed).toBe(false);
    expect(validateGstin('27AAPFU0939F1Z5').reason).toBe('checksum');
  });

  it('rejects an invalid state code', () => {
    // 11 is excluded from the GST state code list.
    const v = validateGstin('11AAPFU0939F1Z' + (gstinCheckDigit('11AAPFU0939F1Z') ?? '0'));
    expect(v.wellFormed).toBe(false);
    expect(v.reason).toBe('state-code');
  });

  it('rejects a malformed PAN segment', () => {
    const v = validateGstin('271AAPFU093F1Z' + (gstinCheckDigit('271AAPFU093F1Z') ?? '0'));
    expect(v.wellFormed).toBe(false);
    expect(v.reason).toBe('pan-shape');
  });

  it('rejects a missing reserved Z (position 14)', () => {
    const base = '27AAPFU0939F1A'; // last base char A instead of Z
    const v = validateGstin(base + (gstinCheckDigit(base) ?? '0'));
    expect(v.wellFormed).toBe(false);
    expect(v.reason).toBe('reserved-z');
  });

  it('rejects wrong length + bad charset', () => {
    expect(validateGstin('27AAPFU0939F1Z').reason).toBe('length');
    expect(validateGstin('27AAPFU0939F1ZV!').reason).toBe('length');
  });
});

describe('extractGstins + gstinSignals', () => {
  it('extracts GSTIN-shaped tokens from prose', () => {
    const text = 'Vendor GSTIN 27AAPFU0939F1ZV and a fake one 27AAPFU0939F1Z5.';
    expect(extractGstins(text)).toEqual(['27AAPFU0939F1ZV', '27AAPFU0939F1Z5']);
  });

  it('emits a strong signal only for the fabricated GSTIN (the valid one stays silent)', () => {
    const text = 'Vendor GSTIN 27AAPFU0939F1ZV and a fake one 27AAPFU0939F1Z5.';
    const sigs = gstinSignals(text);
    expect(sigs).toHaveLength(1);
    expect(sigs[0]!.source).toBe('tender-risk:gstin-invalid');
    expect(sigs[0]!.weight).toBe(0.85); // checksum failure
    expect(sigs[0]!.sample).toBe('27AAPFU0939F1Z5');
    // Honest: a VALID gstin emits no "verified" signal.
  });

  it('returns [] when no GSTIN is quoted', () => {
    expect(gstinSignals('no tax ids here')).toEqual([]);
  });
});