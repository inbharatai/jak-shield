/**
 * Pull-request diff parser — tests.
 */
import { describe, it, expect } from 'vitest';
import { parsePullDiff, scannableFiles } from '../diff-parser.js';

const DIFF = `diff --git a/src/config.ts b/src/config.ts
index 1111111..2222222 100644
--- a/src/config.ts
+++ b/src/config.ts
@@ -1,3 +1,5 @@
 const old = 'kept';
-const removed = 'gone';
+const apiKey = 'AKIAIOSFODNN7EXAMPLE';
+const token = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';
 const end = 1;
diff --git a/logo.png b/logo.png
new file mode 100644
index 0000000..3333333
Binary files /dev/null and b/logo.png differ
diff --git a/pnpm-lock.yaml b/pnpm-lock.yaml
index 4444444..5555555 100644
--- a/pnpm-lock.yaml
+++ b/pnpm-lock.yaml
@@ -1,1 +1,2 @@
 lockfileVersion: 5
+  new-dep: 1.0.0
diff --git a/README.md b/README.md
index 6666666..7777777 100644
--- a/README.md
+++ b/README.md
@@ -1,1 +1,2 @@
 # Title
+
`;

describe('parsePullDiff', () => {
  it('extracts added text per file and counts added/deleted lines', () => {
    const files = parsePullDiff(DIFF);
    const cfg = files.find((f) => f.path === 'src/config.ts')!;
    expect(cfg).toBeDefined();
    expect(cfg.addedLineCount).toBe(2);
    expect(cfg.deletedLineCount).toBe(1);
    expect(cfg.addedText).toContain('AKIAIOSFODNN7EXAMPLE');
    expect(cfg.addedText).toContain('ghp_');
  });

  it('marks binary files as skipped', () => {
    const files = parsePullDiff(DIFF);
    const logo = files.find((f) => f.path === 'logo.png')!;
    expect(logo.isBinary).toBe(true);
    expect(logo.skipped).toBe('binary');
  });

  it('skips generated/lock files', () => {
    const files = parsePullDiff(DIFF);
    const lock = files.find((f) => f.path === 'pnpm-lock.yaml')!;
    expect(lock.skipped).toBe('generated-or-lock');
  });

  it('skips files that add nothing (empty additions)', () => {
    const files = parsePullDiff(DIFF);
    const readme = files.find((f) => f.path === 'README.md')!;
    expect(readme.skipped).toBe('empty');
  });

  it('scannableFiles returns only the code file with real additions', () => {
    const scannable = scannableFiles(parsePullDiff(DIFF));
    expect(scannable.map((f) => f.path)).toEqual(['src/config.ts']);
  });

  it('handles a diff without the "diff --git" header (only +++ lines)', () => {
    const minimal = `--- a/lib.ts
+++ b/lib.ts
@@ -1,1 +1,2 @@
 const x = 1;
+const y = eval(userInput);
`;
    const files = parsePullDiff(minimal);
    const lib = files.find((f) => f.path === 'lib.ts')!;
    expect(lib.addedText).toContain('eval(userInput)');
    expect(lib.addedLineCount).toBe(1);
  });
});