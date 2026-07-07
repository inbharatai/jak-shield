/**
 * Environment-aware frontend configuration.
 *
 * One Next.js codebase is deployed two ways:
 *
 *  - `marketing` — the public JAK Shield website hosted on Vercel. Routes
 *    under `/jak-shield/*`. Must NOT require the API, Postgres, MCP server, or
 *    any auth backend. Product previews use clearly-labelled demonstration data
 *    only — never fake live status.
 *  - `local` — the operational dashboard bundled inside the local JAK Shield
 *    install. Routes under `/app/*`. Talks to the locally-running API at
 *    127.0.0.1, shows only real connector + protection state, single local
 *    user (no login / no Postgres).
 *  - `dev` — local development with everything on (legacy SaaS dashboard routes
 *    under `/dashboard`, `/connectors`, etc. remain available here).
 *
 * Mode is selected by `NEXT_PUBLIC_SHIELD_MODE` (build-time public env var).
 * The API base is `NEXT_PUBLIC_SHIELD_API`, defaulting per mode so the local
 * build is pinned to 127.0.0.1 (not localhost, not 0.0.0.0 — see the security
 * note below) and the marketing build never has a live backend.
 */
export type ShieldMode = 'marketing' | 'local' | 'dev';

function readMode(): ShieldMode {
  const raw = (process.env.NEXT_PUBLIC_SHIELD_MODE ?? 'dev').toLowerCase();
  if (raw === 'marketing' || raw === 'local') return raw;
  return 'dev';
}

export const SHIELD_MODE: ShieldMode = readMode();

export function isMarketing(): boolean {
  return SHIELD_MODE === 'marketing';
}

export function isLocal(): boolean {
  return SHIELD_MODE === 'local';
}

/**
 * The absolute API base used by the local dashboard. In marketing mode this is
 * intentionally empty — marketing pages must not call the API. In local mode
 * it is pinned to 127.0.0.1:4100 unless overridden by NEXT_PUBLIC_SHIELD_API.
 *
 * Security note: 127.0.0.1 (not 0.0.0.0) so the local dashboard only reaches
 * the local API on the loopback interface and never crosses a network
 * boundary.
 */
export function apiBase(): string {
  if (isMarketing()) return '';
  return process.env.NEXT_PUBLIC_SHIELD_API ?? 'http://127.0.0.1:4100';
}

/** Relative `/api/...` path used by the browser through the next rewrite. */
export function apiPath(path: string): string {
  if (!path.startsWith('/')) path = `/${path}`;
  return `/api${path}`;
}