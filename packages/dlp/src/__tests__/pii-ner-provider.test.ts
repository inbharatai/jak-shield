import { describe, expect, test } from 'vitest';
import { detectPIIv2, detectPIIv2WithNer, type PIIScanResultV2 } from '../pii-detector-v2.js';
import type { PiiNerFinding, PiiNerProvider } from '../pii-ner-provider.js';

/** Build a stub NER provider returning a fixed finding set. */
function stubNer(findings: PiiNerFinding[], name = 'stub-ner'): PiiNerProvider {
  return {
    name,
    async detect() {
      return findings;
    },
  };
}

/** A booster that re-throws — simulates a Presidio endpoint failure. */
function throwingNer(): PiiNerProvider {
  return {
    name: 'throwing',
    async detect(): Promise<PiiNerFinding[]> {
      throw new Error('presidio down');
    },
  };
}

describe('detectPIIv2WithNer — floor-never-downgraded contract', () => {
  test('no ner → byte-identical to the deterministic floor', async () => {
    const text = 'Contact John Smith at 555-123-4567.';
    const floor = detectPIIv2(text);
    const boosted = await detectPIIv2WithNer(text, { ner: null });
    expect(boosted).toEqual(floor);
  });

  test('ner returning [] (unavailable) → byte-identical to the floor', async () => {
    const text = 'Call 555-123-4567 anytime.';
    const floor = detectPIIv2(text);
    const boosted = await detectPIIv2WithNer(text, { ner: stubNer([]) });
    expect(boosted).toEqual(floor);
  });

  test('ner throwing → floor stands alone (no rejection, identical result)', async () => {
    const text = 'SSN: 123-45-6789';
    const floor = detectPIIv2(text);
    const boosted = await detectPIIv2WithNer(text, { ner: throwingNer() });
    expect(boosted).toEqual(floor);
  });

  test('ner adds a non-overlapping PERSON_NAME finding, capped at 0.85', async () => {
    const text = 'Patient Jane Doe is stable.';
    const floor = detectPIIv2(text);
    expect(floor.findings.find((f) => f.type === 'PERSON_NAME')).toBeUndefined();

    const nameIdx = text.indexOf('Jane Doe');
    const boosted: PIIScanResultV2 = await detectPIIv2WithNer(text, {
      ner: stubNer([
        { type: 'PERSON_NAME', sample: 'Jane Doe', startIndex: nameIdx, endIndex: nameIdx + 8, confidence: 0.99, validators: ['ner-presidio'] },
      ]),
    });
    const name = boosted.findings.find((f) => f.type === 'PERSON_NAME');
    expect(name).toBeDefined();
    expect(name!.confidence).toBeLessThanOrEqual(0.85); // capped
    expect(name!.validators).toContain('ner-presidio');
    expect(boosted.redacted).toContain('[REDACTED-NAME]');
    expect(boosted.redacted).not.toContain('Jane Doe');
  });

  test('ner span overlapping a deterministic finding is dropped (floor wins)', async () => {
    // The SSN floor finding occupies [5,17). An NER finding claiming the same
    // span as a PERSON_NAME must be dropped, not merged.
    const text = 'SSN: 123-45-6789';
    const ssnIdx = text.indexOf('123-45-6789');
    const boosted = await detectPIIv2WithNer(text, {
      ner: stubNer([
        { type: 'PERSON_NAME', sample: '123-45-6789', startIndex: ssnIdx, endIndex: ssnIdx + 11, confidence: 0.8, validators: ['ner-presidio'] },
      ]),
    });
    expect(boosted.findings.find((f) => f.type === 'PERSON_NAME')).toBeUndefined();
    expect(boosted.findings.some((f) => f.type === 'SSN')).toBe(true);
  });

  test('ner types outside the NER-only set are ignored', async () => {
    const text = 'Card 4111111111111111';
    const boosted = await detectPIIv2WithNer(text, {
      ner: stubNer([
        // A booster trying to assert a structured type — must be ignored; the
        // floor owns structured types via checksums.
        { type: 'CREDIT_CARD', sample: '4111111111111111', startIndex: 5, endIndex: 20, confidence: 0.9, validators: ['ner'] },
      ]),
    });
    // The floor's own CREDIT_CARD finding (Luhn-validated) is the only CC one.
    const ccs = boosted.findings.filter((f) => f.type === 'CREDIT_CARD');
    for (const cc of ccs) expect(cc.validators).not.toContain('ner');
  });

  test('pii-fp-luhn regression — a 16-digit ref the floor rejects stays clean with NER off-ish', async () => {
    // The bench's pii-fp-luhn guard: a 16-digit reference number that does NOT
    // pass Luhn must not become a CREDIT_CARD. Adding an NER booster must not
    // change that (NER only adds NER-only types, and only a stub that emits
    // nothing here).
    const text = 'ref 1234567812345678';
    const floor = detectPIIv2(text);
    const boosted = await detectPIIv2WithNer(text, { ner: stubNer([]) });
    expect(boosted.findings.filter((f) => f.type === 'CREDIT_CARD')).toEqual(
      floor.findings.filter((f) => f.type === 'CREDIT_CARD'),
    );
  });

  test('MEDICAL_CONDITION NER finding is redacted with the condition label', async () => {
    const text = 'He was diagnosed recently.';
    const idx = text.indexOf('diagnosed');
    const boosted = await detectPIIv2WithNer(text, {
      ner: stubNer([
        { type: 'MEDICAL_CONDITION', sample: 'diagnosed', startIndex: idx, endIndex: idx + 9, confidence: 0.7, validators: ['ner-presidio'] },
      ]),
    });
    expect(boosted.redacted).toContain('[REDACTED-CONDITION]');
    expect(boosted.redacted).not.toContain('diagnosed');
  });
});