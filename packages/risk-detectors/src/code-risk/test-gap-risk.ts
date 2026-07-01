/**
 * Test-gap risk. Standalone, a code artifact can't tell whether risky changes
 * are covered — that requires diff + coverage context, which arrives with the
 * GitHub PR / IDE integration in Phase 2. Phase 1 emits no signals from this
 * module; the pack disclaimer surfaces the gap so the case never claims
 * "tests reviewed" when they weren't.
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';

export function testGapRisk(_artifact: ArtifactRef): RiskSignal[] {
  // Phase 2: compare changed lines against colocated *.test.* coverage.
  return [];
}