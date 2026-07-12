import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { hashArgs } from '@jak-shield/core';

describe('canonical action hashing', () => {
  test('returns the full 256-bit SHA-256 digest', () => {
    const args = { tool: 'github.create_issue', repo: 'inbharatai/jak-shield' };
    const digest = hashArgs(args);

    expect(digest).toMatch(/^[a-f0-9]{64}$/);
    expect(digest).toBe(
      createHash('sha256')
        .update('{"repo":"inbharatai/jak-shield","tool":"github.create_issue"}', 'utf8')
        .digest('hex'),
    );
  });

  test('is stable across nested object key insertion order', () => {
    const first = {
      z: [{ b: 2, a: 1 }],
      a: { d: true, c: 'value' },
    };
    const second = {
      a: { c: 'value', d: true },
      z: [{ a: 1, b: 2 }],
    };

    expect(hashArgs(first)).toBe(hashArgs(second));
  });

  test('distinguishes materially different actions', () => {
    const approved = { repo: 'inbharatai/jak-shield', issue: 42, state: 'closed' };
    const altered = { repo: 'inbharatai/jak-shield', issue: 43, state: 'closed' };

    expect(hashArgs(approved)).not.toBe(hashArgs(altered));
  });

  test.each([
    ['undefined object property', { safe: true, hidden: undefined }],
    ['non-finite number', { amount: Number.POSITIVE_INFINITY }],
    ['bigint', { amount: BigInt(1) }],
    ['non-plain object', { when: new Date('2026-01-01T00:00:00.000Z') }],
  ])('fails closed for %s', (_label, value) => {
    expect(() => hashArgs(value)).toThrow(TypeError);
  });

  test('fails closed for cyclic structures', () => {
    const value: Record<string, unknown> = { action: 'delete' };
    value.self = value;

    expect(() => hashArgs(value)).toThrow('Cannot hash cyclic structures');
  });
});
