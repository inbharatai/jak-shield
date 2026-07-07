/**
 * Path resolution for the JAK Shield desktop shell.
 *
 * Two worlds:
 *  - Dev (`!app.isPackaged`): scripts live in the repo build outputs
 *    (apps/api/dist, packages/mcp-server/dist, apps/dashboard/.next).
 *  - Packaged (`app.isPackaged`): scripts live under `process.resourcesPath`
 *    because electron-builder copies them there via `extraResources` / `files`.
 *
 * Nothing here is hardcoded to a user's machine. Every path is derived from
 * the running app's own location, so the same code works in dev and in the
 * installed product.
 */
import { app } from 'electron';
import { join } from 'node:path';
import { existsSync, mkdirSync } from 'node:fs';

const DASH_PORT = Number(process.env.JAK_SHIELD_DASH_PORT ?? 3000);

/** Per-user, per-machine data dir for the local install (approvals, audit, settings, secret). */
export function dataDir(): string {
  const dir = join(app.getPath('userData'), 'data');
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  return dir;
}

/** Resources root: repo root in dev, `process.resourcesPath` packaged. */
function resourcesRoot(): string {
  return app.isPackaged ? process.resourcesPath : app.getAppPath();
}

/** Built API server entry. Packaged = self-contained esbuild CJS bundle (no node_modules). */
export function apiServerPath(): string {
  // Packaged: the esbuild-bundled self-contained CJS (verified to boot + gate
  // with no node_modules — see scripts/verify-bundled-api.mjs). A companion
  // package.json ships at resources/api/package.json so the bundled MCP
  // server's createRequire('../package.json') resolves at runtime.
  if (app.isPackaged) return join(process.resourcesPath, 'api', 'bin', 'server.cjs');
  return join(app.getAppPath(), 'apps', 'api', 'dist', 'server.js');
}

/** Built MCP stdio entry that Claude Desktop will launch. */
export function mcpStdioPath(): string {
  // Prefer the self-contained bundled stdio.cjs (no node_modules needed) when present,
  // else the normal ESM build output.
  if (app.isPackaged) {
    const bundled = join(process.resourcesPath, 'mcp-server', 'server', 'stdio.cjs');
    if (existsSync(bundled)) return bundled;
    return join(process.resourcesPath, 'mcp-server', 'dist', 'stdio.js');
  }
  const bundled = join(app.getAppPath(), 'packaging', 'claude-desktop', 'build', 'server', 'stdio.cjs');
  if (existsSync(bundled)) return bundled;
  return join(app.getAppPath(), 'packages', 'mcp-server', 'dist', 'stdio.js');
}

/** Next.js standalone server entry for the local dashboard (packaged build only). */
export function dashboardServerPath(): string {
  if (app.isPackaged) {
    return join(process.resourcesPath, 'dashboard', '.next', 'standalone', 'apps', 'dashboard', 'server.js');
  }
  return join(app.getAppPath(), 'apps', 'dashboard', '.next', 'standalone', 'apps', 'dashboard', 'server.js');
}

/** The dashboard app directory (for `next start` in dev). */
export function dashboardDir(): string {
  if (app.isPackaged) return join(process.resourcesPath, 'dashboard');
  return join(app.getAppPath(), 'apps', 'dashboard');
}

/**
 * Resolve how to launch the dashboard. Prefer the standalone server (built with
 * JAK_SHIELD_STANDALONE=1 for the packaged install); fall back to `next start`
 * against the standard build in dev. Returns the node argv + cwd.
 */
export function dashboardLaunch(): { script: string; args: string[]; cwd: string } {
  const standalone = dashboardServerPath();
  if (existsSync(standalone)) {
    return { script: standalone, args: [], cwd: join(standalone, '..', '..', '..') };
  }
  // Dev fallback: `next start` against the standard `.next` build.
  const bin = nextCliBin();
  return { script: bin, args: ['start', '-p', String(DASH_PORT)], cwd: dashboardDir() };
}

function nextCliBin(): string {
  const repo = app.isPackaged ? process.resourcesPath : app.getAppPath();
  const candidates = [
    join(repo, 'apps', 'dashboard', 'node_modules', 'next', 'dist', 'bin', 'next'),
    join(repo, 'node_modules', 'next', 'dist', 'bin', 'next'),
    join(repo, 'apps', 'dashboard', 'node_modules', '.bin', 'next'),
  ];
  for (const c of candidates) if (existsSync(c)) return c;
  // Last resort — let the system resolve `next`.
  return 'next';
}

/** Static directory the standalone Next server serves (next.config copyPublicFiles). */
export function dashboardStaticDir(): string {
  if (app.isPackaged) return join(process.resourcesPath, 'dashboard', '.next', 'static');
  return join(app.getAppPath(), 'apps', 'dashboard', '.next', 'static');
}

/** Absolute path to a Node executable usable to spawn the API + dashboard. */
export function nodeExecutable(): string {
  const override = process.env.JAK_SHIELD_NODE_PATH;
  if (override && existsSync(override)) return override;
  if (app.isPackaged) {
    // Bundled portable node from extraResources (scripts/fetch-portable-node.mjs).
    const win = join(process.resourcesPath, 'node', 'node.exe');
    const nix = join(process.resourcesPath, 'node', 'bin', 'node');
    if (existsSync(win)) return win;
    if (existsSync(nix)) return nix;
  }
  // Dev: rely on PATH.
  return 'node';
}

export { resourcesRoot, join };