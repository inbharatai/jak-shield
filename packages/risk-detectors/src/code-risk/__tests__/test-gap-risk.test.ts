/** Test-gap risk — real colocated-test detection from a PR diff. */
import { describe, it, expect } from 'vitest';
import { testGapRisk } from '../test-gap-risk.js';
import type { ArtifactRef } from '../../shared/types.js';

function artifact(content: string): ArtifactRef {
  return { kind: 'code', content };
}

describe('testGapRisk', () => {
  it('returns [] for a non-diff single source file (cannot assess)', () => {
    expect(testGapRisk(artifact('export function add(a,b){return a+b}'))).toEqual([]);
  });

  it('flags a PR that adds substantial source but no tests', () => {
    const diff = [
      'diff --git a/src/billing.ts b/src/billing.ts',
      'index 1..2 100644',
      '--- a/src/billing.ts',
      '+++ b/src/billing.ts',
      '@@ -1,1 +1,40 @@',
      ...Array.from({ length: 39 }, (_, i) => `+const line${i} = ${i};`),
      '+export function charge() {}',
    ].join('\n');
    const sigs = testGapRisk(artifact(diff));
    expect(sigs.length).toBeGreaterThanOrEqual(1);
    expect(sigs.some((s) => s.source === 'code-risk:test-gap-no-tests')).toBe(true);
    expect(sigs.some((s) => s.source === 'code-risk:test-gap-new-source')).toBe(true);
  });

  it('does NOT flag when a colocated test is added in the same PR', () => {
    const diff = [
      'diff --git a/src/billing.ts b/src/billing.ts',
      '--- a/src/billing.ts',
      '+++ b/src/billing.ts',
      '@@ -1,1 +1,40 @@',
      ...Array.from({ length: 39 }, (_, i) => `+const line${i} = ${i};`),
      '+export function charge() {}',
      'diff --git a/src/billing.test.ts b/src/billing.test.ts',
      '--- a/src/billing.test.ts',
      '+++ b/src/billing.test.ts',
      '@@ -1,1 +1,5 @@',
      '+import { charge } from "./billing";',
      '+test("charges", () => { charge(); });',
    ].join('\n');
    const sigs = testGapRisk(artifact(diff));
    // No per-file new-source gap (colocated test added); no whole-PR no-test
    // gap either since a test file is present.
    expect(sigs.some((s) => s.source === 'code-risk:test-gap-new-source')).toBe(false);
    expect(sigs.some((s) => s.source === 'code-risk:test-gap-no-tests')).toBe(false);
  });

  it('skips generated/lock/binary files (not counted as source or tests)', () => {
    const diff = [
      'diff --git a/dist/build.js b/dist/build.js',
      '--- a/dist/build.js',
      '+++ b/dist/build.js',
      '@@ -1,1 +1,40 @@',
      ...Array.from({ length: 39 }, (_, i) => `+var line${i}=${i};`),
      '+var charge=function(){};',
    ].join('\n');
    expect(testGapRisk(artifact(diff))).toEqual([]);
  });
});