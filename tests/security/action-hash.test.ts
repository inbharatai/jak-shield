import { describe, expect, test } from 'vitest';
import { hashArgs } from '@jak-shield/core';

describe('canonical action hashing', () => {
  test('returns the complete SHA-256 digest for a deterministic canonical object', () => {
    const value = { z: [3, 'x'], a: 1, nested: { b: true, a: null } };

    expect(hashArgs(value)).toBe(
      '825f9f985d26317e2b4422eea34c3cc523b8ca32772d6c1a19e896627ff254ea',
    );
    expect(hashArgs(value)).toHaveLength(64);
  });

  test('is independent of object insertion order', () => {
    expect(hashArgs({ b: 2, a: { y: 2, x: 1 } })).toBe(
      hashArgs({ a: { x: 1, y: 2 }, b: 2 }),
    );
  });

  test('fails closed for values that cannot be represented canonically', () => {
    expect(() => hashArgs({ value: undefined })).toThrow(/unsupported value type/i);
    expect(() => hashArgs({ value: Number.NaN })).toThrow(/non-finite/i);

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => hashArgs(cyclic)).toThrow(/cyclic/i);
  });
});
