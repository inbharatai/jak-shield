/**
 * Resolve the CORS origin allowlist for the JAK Shield API.
 *
 * Security model: the API must never *reflect* an arbitrary request Origin.
 * With `origin: true` + credentials, any website a user visits could drive
 * credentialed requests at the local API (and in auth-optional local mode act
 * as admin — e.g. close the floodgate). Instead we allow a fixed, narrow set:
 *
 *   - Local/desktop install (no SHIELD_DASHBOARD_URL): the three loopback
 *     hostnames on the dashboard port — 127.0.0.1, localhost and [::1] — so a
 *     dev dashboard on `localhost:3000`, the packaged Electron dashboard on
 *     `127.0.0.1:3000`, and an IPv6 loopback dashboard all work, while every
 *     non-loopback origin is rejected.
 *   - Cloud deploy (SHIELD_DASHBOARD_URL set to a non-loopback origin, e.g.
 *     https://app.example.com): ONLY that origin. Loopback is not added.
 *   - If SHIELD_DASHBOARD_URL is itself a loopback origin, the full loopback
 *     set is allowed (equivalence), matching the local case.
 */
export function resolveCorsOrigins(env: NodeJS.ProcessEnv = process.env): string[] {
  const dashPort = String(env.JAK_SHIELD_DASH_PORT ?? '3000');
  const explicit = env.SHIELD_DASHBOARD_URL?.trim();
  const loopback = [
    `http://127.0.0.1:${dashPort}`,
    `http://localhost:${dashPort}`,
    `http://[::1]:${dashPort}`,
  ];
  if (!explicit) return loopback;
  return loopback.includes(explicit) ? loopback : [explicit];
}