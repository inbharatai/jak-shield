#!/usr/bin/env node
/**
 * Build a .mcpb (Model Context Protocol Bundle) for one-click install
 * into Claude Desktop / Smithery. Bundles the JAK Shield MCP stdio entry
 * plus ALL of its runtime dependencies (including the private @jak-shield/*
 * workspace packages, which are not on npm) into a single self-contained
 * CommonJS file via esbuild. The resulting .mcpb needs no `npm install` and
 * no workspace resolution — `node server/stdio.cjs` just runs.
 *
 * Output: packaging/claude-desktop/jak-shield-<version>.mcpb
 *
 * Spec: https://www.anthropic.com/engineering/desktop-extensions
 */

import { existsSync, mkdirSync, copyFileSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { execSync } from 'node:child_process';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');
const BUILD_DIR = path.join(__dirname, 'build');
const SERVER_DIR = path.join(BUILD_DIR, 'server');
const MANIFEST_SRC = path.join(__dirname, 'manifest.json');
const MANIFEST_DST = path.join(BUILD_DIR, 'manifest.json');
const STDIO_SRC = path.join(ROOT, 'packages', 'mcp-server', 'src', 'stdio.ts');
const STDIO_DST = path.join(SERVER_DIR, 'stdio.cjs');

function log(msg) {
  process.stdout.write(`[mcpb-build] ${msg}\n`);
}

function ensureDir(p) {
  if (!existsSync(p)) mkdirSync(p, { recursive: true });
}

function main() {
  const pkg = JSON.parse(readFileSync(path.join(ROOT, 'packages', 'mcp-server', 'package.json'), 'utf-8'));
  const version = pkg.version;

  log('Cleaning build directory…');
  if (existsSync(BUILD_DIR)) rmSync(BUILD_DIR, { recursive: true, force: true });
  ensureDir(SERVER_DIR);

  log(`Writing manifest (version ${version})…`);
  const manifest = JSON.parse(readFileSync(MANIFEST_SRC, 'utf-8'));
  // Keep the manifest version in sync with the package version so it never
  // goes stale across releases.
  manifest.version = version;
  writeFileSync(MANIFEST_DST, JSON.stringify(manifest, null, 2));

  log('Bundling MCP server + all deps into a single self-contained stdio.cjs…');
  // CommonJS is required: @prisma/client (a transitive dep via approval-gateway)
  // uses dynamic `require('node:fs')`, which ESM bundles cannot perform.
  // platform=node keeps Node built-ins external; --packages=bundle inlines
  // every npm + workspace dep so the bundle has no external imports to resolve.
  esbuild.buildSync({
    entryPoints: [STDIO_SRC],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node20',
    outfile: STDIO_DST,
    packages: 'bundle',
    sourcemap: false,
    minify: false,
    banner: { js: '// JAK Shield MCP server (self-contained .mcpb build) — see manifest.json\n' },
    logLevel: 'warning',
  });

  // The bundled stdio.cjs reads its version from `../package.json` at runtime
  // (see createShieldServer in server.ts), so a package.json must sit next to
  // server/. Mark private + type:commonjs so Node treats .cjs correctly.
  writeFileSync(
    path.join(BUILD_DIR, 'package.json'),
    JSON.stringify(
      {
        name: 'jak-shield-mcpb',
        version,
        private: true,
        type: 'commonjs',
        main: 'server/stdio.cjs',
      },
      null,
      2,
    ),
  );

  // .mcpb is just a zip file with a different extension. Write the zip first
  // (Compress-Archive on Windows refuses non-.zip extensions), then rename.
  const finalOut = path.join(__dirname, `jak-shield-${version}.mcpb`);
  const tmpZip = path.join(__dirname, `jak-shield-${version}.zip`);
  log(`Writing ${finalOut}`);
  if (existsSync(finalOut)) rmSync(finalOut, { force: true });
  if (existsSync(tmpZip)) rmSync(tmpZip, { force: true });
  if (process.platform === 'win32') {
    execSync(
      `powershell -NoProfile -Command "Compress-Archive -Path '${BUILD_DIR}\\*' -DestinationPath '${tmpZip}' -Force"`,
    );
  } else {
    execSync(`cd '${BUILD_DIR}' && zip -r '${tmpZip}' .`);
  }
  copyFileSync(tmpZip, finalOut);
  rmSync(tmpZip, { force: true });
  log('Done.');
}

main();