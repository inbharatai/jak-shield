import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { hashArgs } from '../hash.js';

describe('hashArgs integrity boundary', () => {
  test('returns the full 256-bit SHA-256 digest', () => {
    const args = { tool: 'github.create_issue', body: 'release' };
    const canonical = '{"body":"release","tool":"github.create_issue"}';
    const expected = createHash('sha256').update(canonical, 'utf8').digest('hex');

    expect(hashArgs(args)).toBe(expected);
    expect(hashArgs(args)).toMatch(/^[a-f0-9]{64}$/);
  });

  test('is canonical across nested object key order', () => {
    const first = {
      outer: { z: 1, a: [{ y: true, x: 'value' }] },
      tenantId: 'tenant-a',
    };
    const reordered = {
      tenantId: 'tenant-a',
      outer: { a: [{ x: 'value', y: true }], z: 1 },
    };

    expect(hashArgs(first)).toBe(hashArgs(reordered));
  });

  test('changes when an approved action changes', () => {
    const approved = { repo: 'org/repo', title: 'ship', body: 'v1' };
    const modified = { repo: 'org/repo', title: 'ship', body: 'v2' };

    expect(hashArgs(approved)).not.toBe(hashArgs(modified));
  });
});
