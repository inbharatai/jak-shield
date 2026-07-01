/**
 * Watchlist control-layer surface. Re-exports the cached, sync-read getters +
 * mutators from `store.ts`, which owns the in-memory cache and write-throughs
 * every mutation to the active durable sink (`InMemory` / `JsonFile` / `Prisma`).
 *
 * Detector packs receive the lists via `ScanOptions.watchlists` (read from
 * `getWatchlists()` by the MCP tools), so they stay pure functions of
 * (artifact, watchlists). Mutations made here persist across restarts when a
 * durable sink is configured (`JAK_SHIELD_SETTINGS_PATH` or injected Prisma).
 */
export {
  getWatchlists,
  setWatchlists,
  addToWatchlist,
  isTrustedVendor,
  isBlockedDomain,
  isSuspiciousAccount,
  resetWatchlists,
} from './store.js';