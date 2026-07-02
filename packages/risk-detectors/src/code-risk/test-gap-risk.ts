/**
 * Test-gap risk — real detection from a PR diff (no coverage execution needed).
 *
 * A unified diff is enough to compute a real, useful signal: "this PR adds
 * source code but adds no tests for it." That is a genuine review flag — it
 * makes NO claim about runtime coverage (we don't execute tests), only that
 * the change introduced new code without colocated test additions in the same
 * PR. Honest: a deletion, a single source file with no diff context, or a
 * non-diff artifact returns [] (we can't assess test-gap from one file).
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';
import { parsePullDiff, scannableFiles, type ParsedDiffFile } from './diff-parser.js';

const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|kts|rb|php|cs|swift)$/i;
const TEST_RE = /(\.|_)(test|spec)\.[tj]sx?$|(^|\/)__tests__\/|(^|\/)tests?\/|_test\.go$|^test_.*\.py$|\.spec\.ts$/i;

function isTestPath(p: string): boolean {
  return TEST_RE.test(p);
}
function isSourcePath(p: string): boolean {
  return SOURCE_EXT.test(p) && !isTestPath(p);
}

function looksLikeDiff(text: string): boolean {
  return /^diff --git /m.test(text) || /^\+\+\+ b\//m.test(text);
}

/** Build honest test-gap signals from a unified diff. Returns [] for non-diffs. */
export function testGapRisk(artifact: ArtifactRef): RiskSignal[] {
  const text = artifact.content ?? '';
  if (!text || !looksLikeDiff(text)) return [];

  const files = scannableFiles(parsePullDiff(text));
  const addedSources = files.filter((f) => isSourcePath(f.path));
  const addedTests = files.filter((f) => isTestPath(f.path));
  if (addedSources.length === 0) return [];

  const totalAddedSourceLines = addedSources.reduce((n, f) => n + f.addedLineCount, 0);
  const signals: RiskSignal[] = [];

  // Whole-PR gap: source added, zero test files added in the PR.
  if (addedTests.length === 0 && totalAddedSourceLines >= 15) {
    signals.push({
      source: 'code-risk:test-gap-no-tests',
      weight: totalAddedSourceLines >= 150 ? 0.7 : totalAddedSourceLines >= 60 ? 0.55 : 0.4,
      detail: `PR adds ${totalAddedSourceLines} source line(s) across ${addedSources.length} file(s) but no tests`,
      confidence: 0.8,
      validators: ['diff-colocated-test'],
      sample: addedSources.map((f) => f.path).slice(0, 5).join(', '),
    });
  }

  // Per-file gap: a new source file with a colocated-test sibling absent from
  // the PR's added files (e.g. `foo.ts` added but neither `foo.test.ts` nor
  // `foo.spec.ts` was added). Honest: absence in the diff ≠ absence in the
  // repo — the signal says "no test added in THIS PR for this new code".
  for (const f of addedSources) {
    if (f.addedLineCount < 30) continue;
    const colocated = addedTests.some((t) => isColocatedTest(f.path, t.path));
    if (!colocated) {
      signals.push({
        source: 'code-risk:test-gap-new-source',
        weight: 0.5,
        detail: `New source "${f.path}" (+${f.addedLineCount} lines) has no colocated test added in this PR`,
        confidence: 0.7,
        validators: ['diff-colocated-test'],
        sample: f.path,
      });
    }
  }

  return signals;
}

/** True if `testPath` is a colocated test sibling of `sourcePath`
 *  (same basename, .test/.spec inserted before the extension). */
function isColocatedTest(sourcePath: string, testPath: string): boolean {
  const dir = sourcePath.slice(0, sourcePath.lastIndexOf('/') + 1);
  const base = sourcePath.slice(dir.length).replace(/\.[tj]sx?$/i, '');
  const sibling = (ext: string) => `${dir}${base}${ext}`;
  return testPath === sibling('.test.ts') || testPath === sibling('.test.tsx')
    || testPath === sibling('.spec.ts') || testPath === sibling('.spec.tsx')
    || testPath === sibling('.test.js') || testPath === sibling('.test.jsx');
}