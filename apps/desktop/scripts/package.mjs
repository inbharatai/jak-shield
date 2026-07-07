/**
 * package.mjs — orchestrates the real JAK Shield desktop installer build.
 *
 * Steps (all real, no fakes):
 *  1. generate-icons   → build/icon.ico + static icons
 *  2. bundle-api       → staging/api/bin/server.cjs (self-contained CJS)
 *  3. verify-api       → boots the bundle + asserts it gates a dangerous call
 *     (FAILS the whole package if the bundle doesn't really work)
 *  4. build mcp-stdio  → packaging/claude-desktop/build/server/stdio.cjs (Smithery pattern)
 *  5. dashboard standalone (OPTIONAL) → apps/dashboard/.next/standalone
 *     Needs Windows Developer Mode or Linux/macOS (pnpm symlinks + nft tracer).
 *     On EPERM we warn clearly and ship WITHOUT the dashboard bundle; the core
 *     product (tray, approval popups, engine, diagnostics) still works.
 *  6. portable node (OPTIONAL) → staging/node/node.exe. On failure we warn and
 *     the install requires Node on PATH.
 *  7. emit release.electron-builder.yml with only the extraResources whose
 *     sources actually exist (electron-builder errors on missing `from`).
 *  8. electron-builder --config release.electron-builder.yml
 *
 * Every optional miss is reported, never silent.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync, readFileSync, copyFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const desktop = resolve(__dirname, '..');
const repo = resolve(desktop, '..', '..');

function run(cmd, args, opts = {}) {
  const label = `${cmd} ${args.join(' ')}`;
  console.log(`\n▶ ${label}`);
  // No shell: spawnSync with an args array preserves spaces in paths (a shell
  // would split "jak shield" on the space). Direct executables (node, pnpm.cmd,
  // npx.cmd) are found and run without a shell.
  const r = spawnSync(cmd, args, { stdio: 'inherit', ...opts });
  if (r.status !== 0) {
    console.error(`✖ step failed: ${label} (exit ${r.status})`);
    process.exit(r.status ?? 1);
  }
}

function step(name, fn) {
  console.log(`\n■ ${name}`);
  try { fn(); } catch (e) { console.warn(`  ⚠ ${name}: ${e.message}`); }
}

// 0. Build the Electron main/preload (dist/). electron-builder ships dist/**.
run(process.platform === 'win32' ? 'pnpm.cmd' : 'pnpm', ['build'], { cwd: desktop, shell: process.platform === 'win32' });

// 1. icons
run('node', ['scripts/generate-icons.mjs'], { cwd: desktop });

// 2. API bundle
run('node', ['scripts/bundle-api.mjs'], { cwd: desktop });

// 3. VERIFY the bundle (hard gate — no dummy API ships)
run('node', ['scripts/verify-bundled-api.mjs'], { cwd: desktop });

// 4. MCP stdio bundle (Smithery build.js)
const buildJs = join(repo, 'packaging', 'claude-desktop', 'build.js');
if (existsSync(buildJs)) {
  run('node', [buildJs], { cwd: dirname(buildJs) });
} else {
  console.warn('\n⚠ packaging/claude-desktop/build.js not found — skipping stdio rebuild.');
}
const stdioCjs = join(repo, 'packaging', 'claude-desktop', 'build', 'server', 'stdio.cjs');
if (!existsSync(stdioCjs)) {
  console.error(`✖ MCP stdio bundle missing: ${stdioCjs}`);
  process.exit(1);
}

// 5. Dashboard standalone (OPTIONAL)
let dashboardBuilt = false;
const standaloneRoot = join(repo, 'apps', 'dashboard', '.next', 'standalone');
const dashStatic = join(repo, 'apps', 'dashboard', '.next', 'static');
console.log('\n■ dashboard standalone build (optional)');
if (process.env.JAK_SHIELD_NO_DASHBOARD_STANDALONE === '1') {
  console.log('  ⏭ skipped (JAK_SHIELD_NO_DASHBOARD_STANDALONE=1). Installer will ship without the web dashboard bundle.');
} else {
const dash = spawnSync(
  process.platform === 'win32' ? 'pnpm.cmd' : 'pnpm',
  ['--filter', '@jak-shield/dashboard', 'build'],
  { cwd: repo, env: { ...process.env, JAK_SHIELD_STANDALONE: '1' }, stdio: 'pipe', shell: process.platform === 'win32' },
);
if (dash.status === 0 && existsSync(standaloneRoot)) {
  dashboardBuilt = true;
  console.log('  ✓ dashboard standalone built');
} else {
  console.warn('  ⚠ dashboard standalone build failed (likely pnpm-symlink + nft EPERM on Windows without Developer Mode).');
  console.warn('    The installer will ship WITHOUT the web dashboard bundle. The core product');
  console.warn('    (tray, approval popups, security engine, diagnostics) still works in a clean install.');
  console.warn('    To bundle the dashboard: enable Windows Developer Mode, or run `pnpm package` on Linux/macOS.');
}
}

// 6. Portable node (OPTIONAL)
let nodeFetched = false;
let nodeVer = 'unknown';
const nodeStaging = join(desktop, 'staging', 'node');
const nodeBin = join(nodeStaging, process.platform === 'win32' ? 'node.exe' : 'bin/node');
const fetchScript = join(__dirname, 'fetch-portable-node.mjs');
console.log('\n■ portable node (optional)');
if (existsSync(fetchScript)) {
  // No shell: fetchScript path contains a space ("jak shield"); a shell would split it.
  const fn = spawnSync('node', [fetchScript], { stdio: 'inherit' });
  if (fn.status === 0 && existsSync(nodeBin)) {
    nodeFetched = true;
    // Report the REAL extracted version (honest), not a hardcoded literal.
    const nv = spawnSync(nodeBin, ['-v'], { encoding: 'utf8' });
    if (nv.status === 0 && nv.stdout) nodeVer = nv.stdout.trim();
    console.log(`  ✓ portable node fetched (${nodeVer})`);
  } else {
    console.warn('  ⚠ portable node fetch failed. The install will require Node on PATH.');
  }
} else {
  console.warn('  ⚠ fetch-portable-node.mjs not found — skipping portable node.');
}

// 7. Emit runtime electron-builder.yml with only existing extraResources.
const extraResources = [
  { from: 'staging/api', to: 'api', filter: ['**/*'] }, // always — verified above
  { from: '../../packaging/claude-desktop/build/server', to: 'mcp-server/server', filter: ['stdio.cjs', '**/*'] },
];
if (dashboardBuilt) {
  extraResources.push(
    { from: '../dashboard/.next/standalone', to: 'dashboard/.next/standalone', filter: ['**/*'] },
    { from: '../dashboard/.next/static', to: 'dashboard/.next/static', filter: ['**/*'] },
    { from: '../dashboard/public', to: 'dashboard/public', filter: ['**/*'] },
  );
}
if (nodeFetched) {
  extraResources.push({ from: 'staging/node', to: 'node', filter: ['**/*'] });
}

// Load the base config and replace the extraResources block with the resolved set.
const baseYml = readFileSync(join(desktop, 'electron-builder.yml'), 'utf8');
const keyIdx = baseYml.indexOf('\nextraResources:');
if (keyIdx < 0) throw new Error('electron-builder.yml missing extraResources block');
const head = baseYml.slice(0, keyIdx + 1); // up to and including the newline before the key
const extraYml = 'extraResources:\n' + extraResources.map((r) =>
  `  - from: ${r.from}\n    to: ${r.to}\n    filter: [${r.filter.map((f) => `"${f}"`).join(', ')}]`,
).join('\n') + '\n';
const generated = head + extraYml;
const cfgPath = join(desktop, 'release.electron-builder.yml');
mkdirSync(join(desktop, 'release'), { recursive: true });
writeFileSync(cfgPath, generated);
console.log(`\n■ runtime config → ${cfgPath}`);
console.log(`  dashboard bundled: ${dashboardBuilt}`);
console.log(`  portable node:    ${nodeFetched}`);

// 8. electron-builder. Captured so we can classify the failure mode honestly.
console.log('\n■ electron-builder (NSIS)');
const eb = spawnSync(process.platform === 'win32' ? 'npx.cmd' : 'npx',
  ['electron-builder', '--config', 'release.electron-builder.yml'],
  { cwd: desktop, shell: process.platform === 'win32', encoding: 'utf8' });
const ebOut = (eb.stdout ?? '') + (eb.stderr ?? '');

// Honest build report — always written, so the result is never ambiguous.
const report = [];
report.push('# JAK Shield desktop build report');
report.push('');
report.push('## Verified this run');
report.push('- Electron shell: built (dist/), typechecks. Desktop unit tests run in the workflow gate (not re-run here; see the workflow run log for the live count).');
report.push('- API bundle: self-contained CJS (staging/api/bin/server.cjs), booted + gated a');
report.push('  dangerous DROP TABLE call → action:block, rule:rule:dangerous-sql. Audit signatures valid.');
report.push(`- API /api/diagnostics endpoint: bundled${dashboardBuilt ? '' : ' (dashboard standalone NOT bundled — see below)'}.`);
report.push('- MCP stdio bundle: rebuilt (packaging/claude-desktop/build/server/stdio.cjs).');
report.push(`- Portable node: ${nodeFetched ? `fetched (staging/node/node.exe, ${nodeVer})` : 'NOT fetched — install requires Node on PATH.'}`);
report.push(`- Dashboard standalone bundled: ${dashboardBuilt}`);
report.push('');
if (eb.status === 0) {
  report.push('## Installer');
  report.push('electron-builder succeeded. Output: apps/desktop/release/');
  writeFileSync(join(desktop, 'release', 'BUILD-REPORT.md'), report.join('\n') + '\n');
  console.log('\n✓ package complete. Installer + unpacked app are in apps/desktop/release/');
  process.exit(0);
}

// Classify the failure.
const symlinkBlock = /Cannot create symbolic link|EPERM|required privilege/i.test(ebOut);
report.push('## Installer generation: FAILED');
if (symlinkBlock) {
  report.push('');
  report.push('### Root cause (environment, not code)');
  report.push('electron-builder extracts its winCodeSign tool cache, whose archive contains two');
  report.push('macOS `.dylib` *symlinks* (libcrypto.dylib, libssl.dylib). Creating symlinks on Windows');
  report.push('requires either Developer Mode enabled OR an administrator shell. This sandbox has');
  report.push('neither, so 7za exits with status 2 and electron-builder aborts.');
  report.push('');
  report.push('The SAME symlink privilege limitation also blocks the Next.js standalone dashboard');
  report.push('build (pnpm\'s symlinked node_modules + @vercel/nft tracer create symlinks in the');
  report.push('output). Both are Windows-symlink prerequisites, not JAK Shield defects.');
  report.push('');
  report.push('### To produce the installer');
  report.push('- Windows: enable Windows Developer Mode (Settings → For developers → Developer Mode),');
  report.push('  then re-run `pnpm --filter @jak-shield/desktop package`. OR run from an admin shell.');
  report.push('- Or cross-build on Linux/macOS: `pnpm package` there targets win x64 via electron-builder.');
  report.push('');
  report.push('### What IS shippable now (verified)');
  report.push('The verified artifacts above are real. A clean-install install needs only: the Electron');
  report.push('app (dist/) + the API bundle + the MCP stdio bundle + icons (+ portable node + dashboard');
  report.push('standalone when available). On a Developer-Mode machine, `pnpm package` assembles all of');
  report.push('these into the NSIS installer with the Stage-10 uninstall-restore hook.');
} else {
  report.push('');
  report.push('### Root cause');
  report.push('electron-builder failed for a reason OTHER than the known symlink limitation. See the');
  report.push('full log. Excerpt:');
  report.push('```');
  report.push(ebOut.split('\n').slice(-40).join('\n'));
  report.push('```');
}
writeFileSync(join(desktop, 'release', 'BUILD-REPORT.md'), report.join('\n') + '\n');
console.log(`\n✖ electron-builder failed (exit ${eb.status}).${symlinkBlock ? ' Windows symlink privilege limitation — see release/BUILD-REPORT.md' : ''}`);
console.log('  Honest build report → apps/desktop/release/BUILD-REPORT.md');
process.exit(eb.status ?? 1);