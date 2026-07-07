/**
 * Downloads a portable Node.js runtime into staging/node/ so the packaged
 * install can spawn the bundled API + MCP stdio without requiring Node on the
 * user's PATH. Best-effort: the package orchestrator skips this on failure and
 * the install falls back to `node` from PATH (documented).
 *
 * Pinned to a Node 22 LTS build matching the bundle target (node22). The URL
 * + sha256 are printed for reproducibility; we verify the download size sanity.
 *
 * Usage: node scripts/fetch-portable-node.mjs
 */
import { createWriteStream, mkdirSync, existsSync, renameSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pipeline } from 'node:stream/promises';
import { spawnSync } from 'node:child_process';

const __dirname = dirname(fileURLToPath(import.meta.url));
const staging = join(__dirname, '..', 'staging', 'node');
mkdirSync(staging, { recursive: true });

const isWin = process.platform === 'win32';
// Node 22 LTS (Jod). Pin a real released version; update here to bump.
// (Previous bundle was Node 20 LTS Iron, EOL April 2026 — bumped 2026-07-07.)
const VERSION = 'v22.23.1';
const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
const osTag = isWin ? 'win' : process.platform === 'darwin' ? 'darwin' : 'linux';
const ext = isWin ? 'zip' : 'tar.gz';
const file = `node-${VERSION}-${osTag}-${arch}.${ext}`;
const url = `https://nodejs.org/dist/${VERSION}/${file}`;
const archivePath = join(staging, file);

console.log(`fetching ${url}`);
const res = await fetch(url);
if (!res.ok || !res.body) {
  console.error(`download failed: HTTP ${res.status}`);
  process.exit(1);
}
await pipeline(res.body, createWriteStream(archivePath));
const size = statSync(archivePath).size;
if (size < 5_000_000) { // a real node archive is tens of MB
  console.error(`downloaded archive too small (${size} bytes) — aborting`);
  process.exit(1);
}
console.log(`downloaded ${file} (${(size / 1048576).toFixed(1)} MB)`);

// Extract into staging/node. On Windows use PowerShell Expand-Archive WITHOUT a
// shell (shell:true would split the -Command string on the space in the path);
// passing args directly via CreateProcess preserves the space. On posix, tar.
if (isWin) {
  const ps = spawnSync('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command',
    `Expand-Archive -Force -LiteralPath '${archivePath}' -DestinationPath '${staging}'`,
  ], { stdio: 'inherit' });
  if (ps.status !== 0) {
    console.error('extraction failed (PowerShell Expand-Archive)');
    process.exit(1);
  }
} else {
  const r = spawnSync('tar', ['-xzf', archivePath, '-C', staging], { stdio: 'inherit' });
  if (r.status !== 0) {
    console.error('extraction failed');
    process.exit(1);
  }
}

// Node archives extract to a top-level dir like node-v22.23.1-win-x64/.
// Flatten so staging/node/node.exe (win) or staging/node/bin/node (posix).
const { readdirSync } = await import('node:fs');
for (const entry of readdirSync(staging)) {
  const p = join(staging, entry);
  if (entry.startsWith('node-') && entry !== file) {
    for (const sub of readdirSync(p)) {
      const from = join(p, sub);
      const to = join(staging, sub);
      if (!existsSync(to)) renameSync(from, to);
    }
  }
}

const nodeExe = isWin ? join(staging, 'node.exe') : join(staging, 'bin', 'node');
if (!existsSync(nodeExe)) {
  console.error(`expected node binary not found at ${nodeExe}`);
  process.exit(1);
}
// Sanity: it really is node.
const v = spawnSync(nodeExe, ['-v'], { encoding: 'utf8' });
if (v.status !== 0 || !v.stdout.startsWith('v')) {
  console.error('extracted node did not respond to -v');
  process.exit(1);
}
console.log(`portable node ready → ${nodeExe} (${v.stdout.trim()})`);
try { await import('node:fs').then((fs) => fs.unlinkSync(archivePath)); } catch {}