/**
 * Bundles the JAK Shield API into one self-contained CJS file so the packaged
 * desktop install needs NO node_modules for the API (mirrors the proven
 * Smithery stdio.cjs bundle pattern). esbuild inlines all workspace + npm
 * deps; node builtins stay external.
 *
 *   node apps/desktop/scripts/bundle-api.mjs
 *   → apps/desktop/staging/api/server.cjs
 *
 * Then `node server.cjs` boots the whole Fastify API with the same env flags
 * the ServiceManager passes in dev.
 */
import { build } from 'esbuild';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdirSync, rmSync, writeFileSync, readFileSync } from 'node:fs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repo = resolve(__dirname, '..', '..', '..'); // scripts → desktop → apps → repo root
const entry = join(repo, 'apps', 'api', 'src', 'server.ts');
// server.cjs lives in bin/; a companion package.json at the parent makes the
// runtime `createRequire(here)('../package.json').version` (from the bundled
// MCP server) resolve to a real file with the real version. esbuild cannot
// statically bundle a createRequire(import.meta.url) call, so we satisfy it.
const outDir = join(__dirname, '..', 'staging', 'api', 'bin');
const outFile = join(outDir, 'server.cjs');
const companionPkg = join(__dirname, '..', 'staging', 'api', 'package.json');
mkdirSync(outDir, { recursive: true });
const apiVersion = JSON.parse(readFileSync(join(repo, 'apps', 'api', 'package.json'), 'utf8')).version;

const nodeBuiltins = new Set([
  'node:fs', 'node:path', 'node:os', 'node:crypto', 'node:child_process',
  'node:net', 'node:http', 'node:https', 'node:url', 'node:util', 'node:stream',
  'node:zlib', 'node:buffer', 'node:events', 'node:querystring', 'node:string_decoder',
  'node:timers', 'node:assert', 'node:worker_threads', 'node:perf_hooks', 'node:readline',
  'node:tls', 'node:dns', 'node:process', 'node:console',
]);

await build({
  entryPoints: [entry],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  target: 'node20',
  outfile: outFile,
  minify: false,
  sourcemap: false,
  logLevel: 'info',
  // Mark node builtins external (they can't be bundled).
  packages: 'bundle',
  external: [...nodeBuiltins],
  // .prisma/client is generated JS — let esbuild bundle it; if it ever fails,
  // mark '@prisma/client' external and ship it. Local mode never opens a DB.
  define: { 'process.env.NODE_ENV': '"production"' },
  banner: { js: '#!/usr/bin/env node' },
  loader: { '.node': 'file' },
});

console.log('api bundled →', outFile);

// Companion package.json so the bundled MCP server's
// `createRequire(here)('../package.json').version` resolves at runtime.
writeFileSync(
  companionPkg,
  JSON.stringify({ name: '@jak-shield/api', version: apiVersion, type: 'commonjs' }, null, 2) + '\n',
);
console.log('companion package.json →', companionPkg, `(v${apiVersion})`);