import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { scanAndRedact, scanAndRedactObject } from '@jak-shield/dlp';

describe('property-based DLP hardening', () => {
  it('handles arbitrary Unicode input without throwing or returning non-string output', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 2_000 }), (text) => {
        const result = scanAndRedact(text);
        expect(typeof result.redacted).toBe('string');
        expect(Array.isArray(result.pii.found)).toBe(true);
        expect(Array.isArray(result.secrets.found)).toBe(true);
      }),
      { numRuns: 500 },
    );
  });

  it('never emits prototype-polluting object keys for arbitrary values', () => {
    fc.assert(
      fc.property(fc.jsonValue(), (value) => {
        const input = Object.create(null) as Record<string, unknown>;
        Object.defineProperty(input, '__proto__', { value, enumerable: true });
        Object.defineProperty(input, 'prototype', { value, enumerable: true });
        Object.defineProperty(input, 'constructor', { value, enumerable: true });
        input.safe = value;

        const { redacted } = scanAndRedactObject(input);

        expect(Object.prototype.hasOwnProperty.call(redacted, '__proto__')).toBe(false);
        expect(Object.prototype.hasOwnProperty.call(redacted, 'prototype')).toBe(false);
        expect(Object.prototype.hasOwnProperty.call(redacted, 'constructor')).toBe(false);
        expect(Object.prototype.hasOwnProperty.call(redacted, 'safe')).toBe(true);
        expect(Object.getPrototypeOf(redacted)).toBe(Object.prototype);
      }),
      { numRuns: 500 },
    );
  });
});
