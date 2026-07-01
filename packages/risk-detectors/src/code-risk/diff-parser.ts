/**
 * Pull-request unified-diff parser — extracts per-file ADDED text so the
 * code-risk pack can scan only what a PR introduces (the review surface a
 * human or CI cares about), not the whole file.
 *
 * Pure + synchronous so it is trivially testable. Used by the PR-review CLI
 * (`scripts/pr-review.mjs`) and the `jak-shield-pr-review` GitHub Action.
 *
 * Honesty: deleted lines are counted but not scanned (a deletion can't
 * introduce a secret or a dangerous pattern); binary + generated/lock files
 * are skipped and reported as such, never silently treated as "clean code".
 */
export interface ParsedDiffFile {
  path: string;
  addedText: string;
  addedLineCount: number;
  deletedLineCount: number;
  isBinary: boolean;
  /** Reason the file was skipped from scanning, if applicable. */
  skipped?: 'binary' | 'generated-or-lock' | 'empty';
}

const GENERATED_OR_LOCK = [
  /\.lock$/i,
  /(^|\/)package-lock\.json$/i,
  /(^|\/)pnpm-lock\.yaml$/i,
  /(^|\/)yarn\.lock$/i,
  /\.min\.(js|css)$/i,
  /\.map$/i,
  /\.snap$/i,
  /(^|\/)dist\//i,
  /(^|\/)node_modules\//i,
];

/**
 * Parse a `git diff` (unified) blob into per-file added-text slices.
 * Accepts diffs with or without the `diff --git` header lines.
 */
export function parsePullDiff(diff: string): ParsedDiffFile[] {
  const lines = diff.split(/\r?\n/);
  const files: ParsedDiffFile[] = [];
  let current: ParsedDiffFile | null = null;
  let inHunk = false;

  const pushCurrent = () => {
    if (!current) return;
    if (current.isBinary) current.skipped = 'binary';
    else if (isGeneratedOrLock(current.path)) current.skipped = 'generated-or-lock';
    else if (!current.addedText.trim()) current.skipped = 'empty';
    files.push(current);
    current = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';

    // New file header: "diff --git a/path b/path"
    const gitHdr = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
    if (gitHdr) {
      pushCurrent();
      current = { path: gitHdr[2]!, addedText: '', addedLineCount: 0, deletedLineCount: 0, isBinary: false };
      inHunk = false;
      continue;
    }
    // "+++ b/path" — also a reliable path source (and the only one for some diffs).
    const plusHdr = /^\+\+\+ b\/(.+)$/.exec(line);
    if (plusHdr) {
      if (!current) current = { path: plusHdr[1]!, addedText: '', addedLineCount: 0, deletedLineCount: 0, isBinary: false };
      else current.path = plusHdr[1]!;
      inHunk = false;
      continue;
    }
    if (/^--- a\//.test(line) || /^--- \/dev\/null/.test(line)) {
      inHunk = false;
      continue;
    }
    if (/^Binary files/.test(line) || /^GIT binary patch/.test(line)) {
      if (current) current.isBinary = true;
      continue;
    }
    if (/^@@/.test(line)) {
      inHunk = true;
      continue;
    }
    if (!inHunk || !current) continue;

    if (line.startsWith('+') && !line.startsWith('+++')) {
      current.addedText += line.slice(1) + '\n';
      current.addedLineCount++;
    } else if (line.startsWith('-') && !line.startsWith('---')) {
      current.deletedLineCount++;
    }
  }
  pushCurrent();
  return files;
}

function isGeneratedOrLock(path: string): boolean {
  return GENERATED_OR_LOCK.some((re) => re.test(path));
}

/** Files worth scanning (not skipped). */
export function scannableFiles(files: ParsedDiffFile[]): ParsedDiffFile[] {
  return files.filter((f) => !f.skipped);
}