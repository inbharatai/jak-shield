/**
 * Durable settings store — the persistence spine for the control layer.
 *
 * Owns the in-memory cache for watchlists + the active policy mode + risk-case
 * reviews, and write-throughs every mutation to a pluggable `SettingsStore`:
 *
 *   - `InMemorySettingsStore`  — default; no I/O; used by tests, bench, CLI.
 *   - `JsonFileSettingsStore`  — dep-free durable backing for local MCP / CLI /
 *     desktop deployments. Activated by `JAK_SHIELD_SETTINGS_PATH`. Atomic
 *     (temp-file + rename). Needs no database.
 *   - `PrismaSettingsStore`    — hosted/Postgres backing (multi-process, SaaS).
 *     Lives in `@jak-shield/approval-gateway` and is injected at boot via
 *     `setSettingsStore(getDurableSettingsStore())` when `DATABASE_URL` is set.
 *
 * Reads stay SYNCHRONOUS (the detector packs + scan() call `getWatchlists()` /
 * `getCurrentPolicyMode()` synchronously, and that contract is preserved). The
 * cache is updated synchronously on every mutation; the durable write is
 * fire-and-forget with errors swallowed + audit-logged, so a slow or failing
 * sink never blocks a scan or corrupts the in-process state. `loadSettings()`
 * hydrates the cache from the sink at boot; `flushSettings()` awaits the
 * pending write for callers that want crash-certainty.
 *
 * Per-tenant scoping is Phase 3 (hosted SaaS); the interface is single-tenant
 * today, matching the existing in-memory store's process-global semantics.
 */
import { promises as fs } from 'node:fs';
import { dirname, resolve as resolvePath } from 'node:path';
import type { PolicyMode, Watchlists } from './types.js';

/** A human-review record opened against a previously-scanned RiskCase. */
export interface RiskCaseReview {
  reviewId: string;
  caseId: string;
  artifactKind: string;
  decision: 'approve' | 'block' | 'defer';
  reviewer: string;
  signatureValid: boolean;
  caseScore: number;
  caseRecommendedAction: string;
  note?: string;
  /** ISO timestamp. Stored as a string so the JSON-file sink is deterministic. */
  createdAtISO: string;
}

/** Pluggable durable backing for the cached settings. */
export interface SettingsStore {
  readonly name: string;
  loadWatchlists(): Promise<Watchlists>;
  saveWatchlists(lists: Watchlists): Promise<void>;
  loadPolicyMode(): Promise<PolicyMode>;
  savePolicyMode(mode: PolicyMode): Promise<void>;
  loadReviews(): Promise<RiskCaseReview[]>;
  saveReview(review: RiskCaseReview): Promise<void>;
  /** Clear all stored settings + reviews (test/admin reset). */
  reset(): Promise<void>;
}

const DEFAULT_WATCHLISTS: Watchlists = {
  trustedVendors: [],
  blockedDomains: [],
  suspiciousPaymentAccounts: [],
};

function normalizeWatchlists(lists: Watchlists): Watchlists {
  return {
    trustedVendors: [...new Set((lists.trustedVendors ?? []).map((s) => s.toLowerCase()))],
    blockedDomains: [...new Set((lists.blockedDomains ?? []).map((s) => s.toLowerCase()))],
    suspiciousPaymentAccounts: [...new Set(lists.suspiciousPaymentAccounts ?? [])],
  };
}

/* -------------------------------------------------------------------------- */
/* In-memory sink (default)                                                   */
/* -------------------------------------------------------------------------- */

export class InMemorySettingsStore implements SettingsStore {
  readonly name = 'in-memory';
  private watchlists: Watchlists = { ...DEFAULT_WATCHLISTS };
  private mode: PolicyMode = 'general';
  private reviews: RiskCaseReview[] = [];

  async loadWatchlists(): Promise<Watchlists> {
    return { ...this.watchlists };
  }
  async saveWatchlists(lists: Watchlists): Promise<void> {
    this.watchlists = normalizeWatchlists(lists);
  }
  async loadPolicyMode(): Promise<PolicyMode> {
    return this.mode;
  }
  async savePolicyMode(mode: PolicyMode): Promise<void> {
    this.mode = mode;
  }
  async loadReviews(): Promise<RiskCaseReview[]> {
    return [...this.reviews];
  }
  async saveReview(review: RiskCaseReview): Promise<void> {
    this.reviews.push(review);
  }
  async reset(): Promise<void> {
    this.watchlists = { ...DEFAULT_WATCHLISTS };
    this.mode = 'general';
    this.reviews = [];
  }
}

/* -------------------------------------------------------------------------- */
/* JSON-file sink (local / CLI / desktop — dep-free durable)                  */
/* -------------------------------------------------------------------------- */

interface JsonFileShape {
  watchlists: Watchlists;
  policyMode: PolicyMode;
  reviews: RiskCaseReview[];
}

export class JsonFileSettingsStore implements SettingsStore {
  readonly name = 'json-file';
  private readonly path: string;
  private cache: JsonFileShape | null = null;

  constructor(path: string) {
    this.path = resolvePath(path);
  }

  private defaults(): JsonFileShape {
    return { watchlists: { ...DEFAULT_WATCHLISTS }, policyMode: 'general', reviews: [] };
  }

  private async read(): Promise<JsonFileShape> {
    if (this.cache) return this.cache;
    try {
      const raw = await fs.readFile(this.path, 'utf8');
      const parsed = JSON.parse(raw) as Partial<JsonFileShape>;
      this.cache = {
        watchlists: normalizeWatchlists(parsed.watchlists ?? DEFAULT_WATCHLISTS),
        policyMode: parsed.policyMode ?? 'general',
        reviews: Array.isArray(parsed.reviews) ? parsed.reviews : [],
      };
      return this.cache;
    } catch {
      // Missing/corrupt file → start from defaults (do NOT throw — a fresh
      // install must boot cleanly).
      this.cache = this.defaults();
      return this.cache;
    }
  }

  private async write(shape: JsonFileShape): Promise<void> {
    this.cache = shape;
    await fs.mkdir(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp-${process.pid}`;
    await fs.writeFile(tmp, JSON.stringify(shape, null, 2), 'utf8');
    // Atomic replace — a crash mid-write leaves the old file intact.
    await fs.rename(tmp, this.path);
  }

  async loadWatchlists(): Promise<Watchlists> {
    const s = await this.read();
    return { ...s.watchlists };
  }
  async saveWatchlists(lists: Watchlists): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, watchlists: normalizeWatchlists(lists) });
  }
  async loadPolicyMode(): Promise<PolicyMode> {
    const s = await this.read();
    return s.policyMode;
  }
  async savePolicyMode(mode: PolicyMode): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, policyMode: mode });
  }
  async loadReviews(): Promise<RiskCaseReview[]> {
    const s = await this.read();
    return [...s.reviews];
  }
  async saveReview(review: RiskCaseReview): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, reviews: [...s.reviews, review] });
  }
  async reset(): Promise<void> {
    await this.write(this.defaults());
  }
}

/* -------------------------------------------------------------------------- */
/* Singleton + injection seam                                                 */
/* -------------------------------------------------------------------------- */

let active: SettingsStore | null = null;
let pendingWrite: Promise<unknown> = Promise.resolve();

/** The active durable sink. Resolution order: injected (`setSettingsStore`) >
 * `JAK_SHIELD_SETTINGS_PATH` JSON-file > in-memory default. */
export function getSettingsStore(): SettingsStore {
  if (active) return active;
  const path = process.env.JAK_SHIELD_SETTINGS_PATH;
  if (path && path.trim()) {
    active = new JsonFileSettingsStore(path);
  } else {
    active = new InMemorySettingsStore();
  }
  return active;
}

/** Inject a durable sink (e.g. the Prisma-backed store from approval-gateway at
 *  boot). Subsequent `getSettingsStore()` calls return it. */
export function setSettingsStore(store: SettingsStore): void {
  active = store;
}

/* -------------------------------------------------------------------------- */
/* Cached, sync-read settings (the surface detector packs + scan() use)       */
/* -------------------------------------------------------------------------- */

let watchlistsCache: Watchlists = { ...DEFAULT_WATCHLISTS };
let policyModeCache: PolicyMode = 'general';

function persistWatchlists(): void {
  const store = getSettingsStore();
  const snapshot = getWatchlists();
  pendingWrite = pendingWrite
    .then(() => store.saveWatchlists(snapshot))
    .catch((err) => {
      // A failing sink must never break a scan. Log to stderr; the cache is
      // already updated synchronously so in-process behavior is correct.
      // eslint-disable-next-line no-console
      console.error('[jak-shield] watchlist persist failed:', err);
    });
}
function persistPolicyMode(): void {
  const store = getSettingsStore();
  const mode = policyModeCache;
  pendingWrite = pendingWrite
    .then(() => store.savePolicyMode(mode))
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[jak-shield] policy-mode persist failed:', err);
    });
}

/** Current watchlists (sync, copy-out). Source of truth for detector packs. */
export function getWatchlists(): Watchlists {
  return {
    trustedVendors: [...watchlistsCache.trustedVendors],
    blockedDomains: [...watchlistsCache.blockedDomains],
    suspiciousPaymentAccounts: [...watchlistsCache.suspiciousPaymentAccounts],
  };
}

/** Replace all watchlists (sync cache update + fire-and-forget durable write). */
export function setWatchlists(lists: Watchlists): void {
  watchlistsCache = normalizeWatchlists(lists);
  persistWatchlists();
}

export function addToWatchlist(kind: keyof Watchlists, values: string[]): void {
  const normalized = kind === 'suspiciousPaymentAccounts' ? values : values.map((v) => v.toLowerCase());
  const merged = [...new Set([...watchlistsCache[kind], ...normalized])];
  watchlistsCache = { ...watchlistsCache, [kind]: merged };
  persistWatchlists();
}

export function isTrustedVendor(name: string): boolean {
  return watchlistsCache.trustedVendors.includes(name.toLowerCase());
}
export function isBlockedDomain(domain: string): boolean {
  return watchlistsCache.blockedDomains.includes(domain.toLowerCase());
}
export function isSuspiciousAccount(account: string): boolean {
  return watchlistsCache.suspiciousPaymentAccounts.includes(account);
}

export function resetWatchlists(): void {
  watchlistsCache = { ...DEFAULT_WATCHLISTS };
  persistWatchlists();
}

export function getCurrentPolicyMode(): PolicyMode {
  return policyModeCache;
}

export function setCurrentPolicyMode(mode: PolicyMode): void {
  policyModeCache = mode;
  persistPolicyMode();
}

/* -------------------------------------------------------------------------- */
/* Boot hydration + flush                                                     */
/* -------------------------------------------------------------------------- */

/** Hydrate the in-memory cache from the durable sink. Call once at boot (MCP
 *  server / API startup). Safe to call repeatedly. */
export async function loadSettings(): Promise<void> {
  const store = getSettingsStore();
  const [w, m] = await Promise.all([store.loadWatchlists(), store.loadPolicyMode()]);
  watchlistsCache = normalizeWatchlists(w);
  policyModeCache = m;
}

/** Await the most recent durable write. Callers that need crash-certainty
 *  (e.g. a CLI exiting right after `set_policy_mode`) can await this. */
export async function flushSettings(): Promise<void> {
  await pendingWrite;
}

/** Reset the cache AND the durable sink. Used by tests + an admin reset tool. */
export async function resetSettings(): Promise<void> {
  watchlistsCache = { ...DEFAULT_WATCHLISTS };
  policyModeCache = 'general';
  await getSettingsStore().reset();
}

/** Internal: clear the singleton + cache so the next `getSettingsStore()`
 *  re-resolves from the env. TEST ONLY — used by test setup so suites don't
 *  share state or trip the JSON-file env. */
export function __resetSettingsForTests(): void {
  active = null;
  watchlistsCache = { ...DEFAULT_WATCHLISTS };
  policyModeCache = 'general';
  pendingWrite = Promise.resolve();
}