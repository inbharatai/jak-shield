import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { hashArgs } from '@jak-shield/core';

const DOMAIN = 'jak-shield:action:v1\n';

describe('canonical action hashing', () => {
  test('uses the full domain-separated SHA-256 digest', () => {
    const canonical = '{"body":"release notes","repo":"octocat/Hello-World","title":"ship v1"}';
    const expected = createHash('sha256').update(DOMAIN).update(canonical).digest('hex');

    const digest = hashArgs({ title: 'ship v1', repo: 'octocat/Hello-World', body: 'release notes' });

    expect(digest).toBe(expected);
    expect(digest).toMatch(/^[a-f0-9]{64}$/);
  });

  test('sorts object keys recursively but preserves array order', () => {
    const first = {
      z: [{ b: 2, a: 1 }, 'second'],
      a: { y: true, x: null },
    };
    const reordered = {
      a: { x: null, y: true },
      z: [{ a: 1, b: 2 }, 'second'],
    };
    const changedArrayOrder = {
      a: { x: null, y: true },
      z: ['second', { a: 1, b: 2 }],
    };

    expect(hashArgs(first)).toBe(hashArgs(reordered));
    expect(hashArgs(first)).not.toBe(hashArgs(changedArrayOrder));
  });

  test('normalises negative zero to its JSON representation', () => {
    expect(hashArgs({ amount: -0 })).toBe(hashArgs({ amount: 0 }));
  });

  test.each([
    ['undefined property', { command: 'deploy', optional: undefined }],
    ['non-finite number', { amount: Number.POSITIVE_INFINITY }],
    ['bigint', { amount: 1n }],
    ['non-plain object', { when: new Date('2026-01-01T00:00:00.000Z') }],
  ])('rejects ambiguous non-JSON action arguments: %s', (_label, input) => {
    expect(() => hashArgs(input)).toThrow(TypeError);
  });

  test('rejects cyclic action arguments', () => {
    const cyclic: Record<string, unknown> = { command: 'deploy' };
    cyclic.self = cyclic;

    expect(() => hashArgs(cyclic)).toThrow(/cyclic/i);
  });
});
