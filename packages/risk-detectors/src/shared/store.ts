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
 * Per-tenant scoping (Phase 3): the durable `SettingsStore` methods accept an
 * optional `tenantId`. The Prisma sink scopes every query by it; the in-memory +
 * JSON-file sinks are single-tenant by design (local / CLI / desktop / MCP stdio
 * = one tenant per process) and ignore the param. The sync cache
 * (`getWatchlists()`/`getCurrentPolicyMode()`) stays single-tenant — it backs
 * the MCP stdio scan tools, which serve one tenant per process. The multi-tenant
 * HTTP API uses the async `loadTenant*`/`saveTenant*` helpers below, which read
 * the durable store directly per tenant and fall back to the sync cache only
 * when no tenant is present (local / unauthed), preserving every existing test.
 */
import { promises as fs } from 'node:fs';
import { dirname, resolve as resolvePath } from 'node:path';
import type { PolicyMode, Sector, SecurityLevel, Watchlists } from './types.js';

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

/** Pluggable durable backing for the cached settings. The optional `tenantId`
 *  scopes a single sink to many tenants (Prisma/hosted); single-tenant sinks
 *  (in-memory, JSON-file) accept and ignore it. */
export interface SettingsStore {
  readonly name: string;
  loadWatchlists(tenantId?: string): Promise<Watchlists>;
  saveWatchlists(lists: Watchlists, tenantId?: string): Promise<void>;
  loadPolicyMode(tenantId?: string): Promise<PolicyMode>;
  savePolicyMode(mode: PolicyMode, tenantId?: string): Promise<void>;
  loadSector(tenantId?: string): Promise<Sector>;
  saveSector(sector: Sector, tenantId?: string): Promise<void>;
  loadSecurityLevel(tenantId?: string): Promise<SecurityLevel>;
  saveSecurityLevel(level: SecurityLevel, tenantId?: string): Promise<void>;
  /**
   * Full per-tenant security-level state (review item 9). Persisting the whole
   * state — not just the level — so a per-tenant Floodgate lockdown (level +
   * reason + actor + enteredAt + blockedCount) survives a restart and can be
   * rehydrated. `loadTenantSecurityState` returns null when the tenant has no
   * persisted override (inherit base); `listTenantSecurityStates` returns every
   * persisted override (used for eager boot hydration).
   */
  loadTenantSecurityState(tenantId: string): Promise<TenantSecurityState | null>;
  saveTenantSecurityState(state: TenantSecurityState, tenantId: string): Promise<void>;
  listTenantSecurityStates(): Promise<Array<TenantSecurityState & { tenantId: string }>>;
  loadReviews(tenantId?: string): Promise<RiskCaseReview[]>;
  saveReview(review: RiskCaseReview, tenantId?: string): Promise<void>;
  /** Clear all stored settings + reviews (test/admin reset). */
  reset(tenantId?: string): Promise<void>;
}

/**
 * The full per-tenant security-level state persisted durably (review item 9) so
 * a Floodgate lockdown survives a process restart. `enteredAt` / `blockedCount`
 * are restored on hydration; the in-process ring buffer + signed audit trail
 * are runtime-only (re-emitted going forward).
 */
export interface TenantSecurityState {
  level: SecurityLevel;
  reason: string | null;
  actor: string | null;
  /** ISO timestamp of the last transition (null until a level is first set). */
  enteredAt: string | null;
  blockedCount: number;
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
  private sector: Sector = 'general';
  private securityLevel: SecurityLevel = 'normal';
  private reviews: RiskCaseReview[] = [];
  private tenantSecurityStates = new Map<string, TenantSecurityState>();

  async loadWatchlists(_tenantId?: string): Promise<Watchlists> {
    return { ...this.watchlists };
  }
  async saveWatchlists(lists: Watchlists, _tenantId?: string): Promise<void> {
    this.watchlists = normalizeWatchlists(lists);
  }
  async loadPolicyMode(_tenantId?: string): Promise<PolicyMode> {
    return this.mode;
  }
  async savePolicyMode(mode: PolicyMode, _tenantId?: string): Promise<void> {
    this.mode = mode;
  }
  async loadSector(_tenantId?: string): Promise<Sector> {
    return this.sector;
  }
  async saveSector(sector: Sector, _tenantId?: string): Promise<void> {
    this.sector = sector;
  }
  async loadSecurityLevel(_tenantId?: string): Promise<SecurityLevel> {
    return this.securityLevel;
  }
  async saveSecurityLevel(level: SecurityLevel, _tenantId?: string): Promise<void> {
    this.securityLevel = level;
  }
  async loadTenantSecurityState(tenantId: string): Promise<TenantSecurityState | null> {
    const s = this.tenantSecurityStates.get(tenantId);
    return s ? { ...s } : null;
  }
  async saveTenantSecurityState(state: TenantSecurityState, tenantId: string): Promise<void> {
    this.tenantSecurityStates.set(tenantId, { ...state });
  }
  async listTenantSecurityStates(): Promise<Array<TenantSecurityState & { tenantId: string }>> {
    return Array.from(this.tenantSecurityStates.entries()).map(([tenantId, s]) => ({ ...s, tenantId }));
  }
  async loadReviews(_tenantId?: string): Promise<RiskCaseReview[]> {
    return [...this.reviews];
  }
  async saveReview(review: RiskCaseReview, _tenantId?: string): Promise<void> {
    this.reviews.push(review);
  }
  async reset(_tenantId?: string): Promise<void> {
    this.watchlists = { ...DEFAULT_WATCHLISTS };
    this.mode = 'general';
    this.sector = 'general';
    this.securityLevel = 'normal';
    this.reviews = [];
    this.tenantSecurityStates.clear();
  }
}

/* -------------------------------------------------------------------------- */
/* JSON-file sink (local / CLI / desktop — dep-free durable)                  */
/* -------------------------------------------------------------------------- */

interface JsonFileShape {
  watchlists: Watchlists;
  policyMode: PolicyMode;
  sector: Sector;
  securityLevel: SecurityLevel;
  reviews: RiskCaseReview[];
  tenantSecurityStates: Array<TenantSecurityState & { tenantId: string }>;
}

export class JsonFileSettingsStore implements SettingsStore {
  readonly name = 'json-file';
  private readonly path: string;
  private cache: JsonFileShape | null = null;

  constructor(path: string) {
    this.path = resolvePath(path);
  }

  private defaults(): JsonFileShape {
    return { watchlists: { ...DEFAULT_WATCHLISTS }, policyMode: 'general', sector: 'general', securityLevel: 'normal', reviews: [], tenantSecurityStates: [] };
  }

  private async read(): Promise<JsonFileShape> {
    if (this.cache) return this.cache;
    try {
      const raw = await fs.readFile(this.path, 'utf8');
      const parsed = JSON.parse(raw) as Partial<JsonFileShape>;
      this.cache = {
        watchlists: normalizeWatchlists(parsed.watchlists ?? DEFAULT_WATCHLISTS),
        policyMode: parsed.policyMode ?? 'general',
        sector: (parsed.sector as Sector) ?? 'general',
        securityLevel: (parsed.securityLevel as SecurityLevel) ?? 'normal',
        reviews: Array.isArray(parsed.reviews) ? parsed.reviews : [],
        tenantSecurityStates: Array.isArray(parsed.tenantSecurityStates) ? parsed.tenantSecurityStates : [],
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

  async loadWatchlists(_tenantId?: string): Promise<Watchlists> {
    const s = await this.read();
    return { ...s.watchlists };
  }
  async saveWatchlists(lists: Watchlists, _tenantId?: string): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, watchlists: normalizeWatchlists(lists) });
  }
  async loadPolicyMode(_tenantId?: string): Promise<PolicyMode> {
    const s = await this.read();
    return s.policyMode;
  }
  async savePolicyMode(mode: PolicyMode, _tenantId?: string): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, policyMode: mode });
  }
  async loadSector(_tenantId?: string): Promise<Sector> {
    const s = await this.read();
    return s.sector;
  }
  async saveSector(sector: Sector, _tenantId?: string): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, sector });
  }
  async loadSecurityLevel(_tenantId?: string): Promise<SecurityLevel> {
    const s = await this.read();
    return s.securityLevel;
  }
  async saveSecurityLevel(level: SecurityLevel, _tenantId?: string): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, securityLevel: level });
  }
  async loadTenantSecurityState(tenantId: string): Promise<TenantSecurityState | null> {
    const s = await this.read();
    const row = s.tenantSecurityStates.find((r) => r.tenantId === tenantId);
    if (!row) return null;
    return { level: row.level, reason: row.reason, actor: row.actor, enteredAt: row.enteredAt, blockedCount: row.blockedCount };
  }
  async saveTenantSecurityState(state: TenantSecurityState, tenantId: string): Promise<void> {
    const s = await this.read();
    const rest = s.tenantSecurityStates.filter((r) => r.tenantId !== tenantId);
    await this.write({ ...s, tenantSecurityStates: [...rest, { ...state, tenantId }] });
  }
  async listTenantSecurityStates(): Promise<Array<TenantSecurityState & { tenantId: string }>> {
    const s = await this.read();
    return s.tenantSecurityStates.map((r) => ({ ...r }));
  }
  async loadReviews(_tenantId?: string): Promise<RiskCaseReview[]> {
    const s = await this.read();
    return [...s.reviews];
  }
  async saveReview(review: RiskCaseReview, _tenantId?: string): Promise<void> {
    const s = await this.read();
    await this.write({ ...s, reviews: [...s.reviews, review] });
  }
  async reset(_tenantId?: string): Promise<void> {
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
let sectorCache: Sector = 'general';
let securityLevelCache: SecurityLevel = 'normal';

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
function persistSector(): void {
  const store = getSettingsStore();
  const sector = sectorCache;
  pendingWrite = pendingWrite
    .then(() => store.saveSector(sector))
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[jak-shield] sector persist failed:', err);
    });
}
function persistSecurityLevel(): void {
  const store = getSettingsStore();
  const level = securityLevelCache;
  pendingWrite = pendingWrite
    .then(() => store.saveSecurityLevel(level))
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[jak-shield] security-level persist failed:', err);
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

/** Current sector (sync). Source of truth for `scan()` sector resolution. */
export function getCurrentSector(): Sector {
  return sectorCache;
}

/** Replace the active sector (sync cache update + fire-and-forget durable write). */
export function setCurrentSector(sector: Sector): void {
  sectorCache = sector;
  persistSector();
}

/** Current security level (sync). Source of truth for the decide() gate. */
export function getCurrentSecurityLevel(): SecurityLevel {
  return securityLevelCache;
}

/** Replace the active security level (sync cache update + fire-and-forget
 *  durable write). The floodgate/state metadata (reason, timestamps, blocked
 *  count) lives in `security-level.ts` — this is just the level cache. */
export function setCurrentSecurityLevel(level: SecurityLevel): void {
  securityLevelCache = level;
  persistSecurityLevel();
}

/* -------------------------------------------------------------------------- */
/* Per-tenant async helpers (the HTTP API control layer uses these)           */
/* -------------------------------------------------------------------------- */

/** The tenant id used when no per-request tenant is present (local / CLI /
 *  MCP stdio = one tenant per process). Mirrors the env convention used by the
 *  Prisma sink + the auth middleware's fallback. */
export const DEFAULT_TENANT = 'default';

/** Resolve a request tenant id, falling back to the env/default tenant. */
export function resolveTenantId(tenantId?: string): string {
  return tenantId ?? process.env.JAK_SHIELD_TENANT_ID ?? DEFAULT_TENANT;
}

/**
 * Per-tenant reads/writes for the multi-tenant HTTP API. When `tenantId` is
 * omitted (local / unauthed / MCP stdio) these fall back to the sync cache
 * (default tenant), preserving the existing single-tenant behavior + every
 * existing test. When `tenantId` is present they read/write the durable store
 * directly, scoped to that tenant — the Prisma sink filters by `tenantId`, the
 * in-memory/JSON sinks ignore it. Writes for the default tenant also refresh
 * the sync cache so a co-located MCP scan path stays consistent.
 */
export async function loadTenantWatchlists(tenantId?: string): Promise<Watchlists> {
  if (tenantId === undefined) return getWatchlists();
  return normalizeWatchlists(await getSettingsStore().loadWatchlists(tenantId));
}

export async function saveTenantWatchlists(lists: Watchlists, tenantId?: string): Promise<void> {
  const normalized = normalizeWatchlists(lists);
  if (tenantId === undefined) {
    setWatchlists(normalized);
    await flushSettings();
    return;
  }
  await getSettingsStore().saveWatchlists(normalized, tenantId);
  if (tenantId === resolveTenantId(undefined)) setWatchlists(normalized);
}

export async function loadTenantPolicyMode(tenantId?: string): Promise<PolicyMode> {
  if (tenantId === undefined) return getCurrentPolicyMode();
  return getSettingsStore().loadPolicyMode(tenantId);
}

export async function saveTenantPolicyMode(mode: PolicyMode, tenantId?: string): Promise<void> {
  if (tenantId === undefined) {
    setCurrentPolicyMode(mode);
    await flushSettings();
    return;
  }
  await getSettingsStore().savePolicyMode(mode, tenantId);
  if (tenantId === resolveTenantId(undefined)) setCurrentPolicyMode(mode);
}

export async function loadTenantSector(tenantId?: string): Promise<Sector> {
  if (tenantId === undefined) return getCurrentSector();
  return getSettingsStore().loadSector(tenantId);
}

export async function saveTenantSector(sector: Sector, tenantId?: string): Promise<void> {
  if (tenantId === undefined) {
    setCurrentSector(sector);
    await flushSettings();
    return;
  }
  await getSettingsStore().saveSector(sector, tenantId);
  if (tenantId === resolveTenantId(undefined)) setCurrentSector(sector);
}

export async function loadTenantSecurityLevel(tenantId?: string): Promise<SecurityLevel> {
  if (tenantId === undefined) return getCurrentSecurityLevel();
  return getSettingsStore().loadSecurityLevel(tenantId);
}

export async function saveTenantSecurityLevel(level: SecurityLevel, tenantId?: string): Promise<void> {
  if (tenantId === undefined) {
    setCurrentSecurityLevel(level);
    await flushSettings();
    return;
  }
  await getSettingsStore().saveSecurityLevel(level, tenantId);
  if (tenantId === resolveTenantId(undefined)) setCurrentSecurityLevel(level);
}

/**
 * Full per-tenant security-state persistence (review item 9). Writes the whole
 * state (level + reason + actor + enteredAt + blockedCount) so a per-tenant
 * Floodgate lockdown survives a restart. The `persistTenantSecurityState`
 * variant chains the write through `pendingWrite` so a caller's
 * `await flushSettings()` actually waits for the per-tenant state write to land
 * (the old `void saveTenantSecurityLevel` was fire-and-forget OUTSIDE the
 * pendingWrite chain, so the route's `await flushSettings()` did NOT await it).
 */
export async function saveTenantSecurityStateFull(state: TenantSecurityState, tenantId: string): Promise<void> {
  await getSettingsStore().saveTenantSecurityState(state, tenantId);
}

export async function loadTenantSecurityStateFull(tenantId: string): Promise<TenantSecurityState | null> {
  return getSettingsStore().loadTenantSecurityState(tenantId);
}

/** Eager boot hydration: every persisted per-tenant override, for repopulating
 *  the in-memory override map so a lockdown survives restart (review item 9). */
export async function listTenantSecurityStates(): Promise<Array<TenantSecurityState & { tenantId: string }>> {
  return getSettingsStore().listTenantSecurityStates();
}

/** Fire-and-forget full-state persist chained through `pendingWrite` so
 *  `await flushSettings()` awaits it. Errors are logged, not thrown.
 *
 *  NOTE: as of the D5 fail-closed fix, both the tighten AND lift paths in
 *  `security-level.ts` use the awaited, rejecting `saveTenantSecurityStateChained`
 *  so a failed persist is surfaced (returns null) rather than silently swallowed.
 *  This fire-and-forget helper is retained for compatibility but is no longer on
 *  the security-level control path — do NOT route fail-closed state through it. */
export function persistTenantSecurityState(state: TenantSecurityState, tenantId: string): void {
  const store = getSettingsStore();
  pendingWrite = pendingWrite
    .then(() => store.saveTenantSecurityState(state, tenantId))
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[jak-shield] tenant security-state persist failed:', err);
    });
}

/** Awaitable full-state persist chained through `pendingWrite` (serialized with
 *  other writes) that REJECTS on sink failure — used by the fail-closed LIFT
 *  path in `setSecurityLevel`: the caller awaits this, and if it rejects the
 *  in-memory level is NOT lifted (the lockdown stays). Contrast with
 *  `persistTenantSecurityState` (fire-and-forget, for tightens). */
export function saveTenantSecurityStateChained(state: TenantSecurityState, tenantId: string): Promise<void> {
  const store = getSettingsStore();
  return new Promise<void>((resolve, reject) => {
    pendingWrite = pendingWrite
      .then(() => store.saveTenantSecurityState(state, tenantId))
      .then(() => resolve(), reject);
  });
}

export async function loadTenantReviews(tenantId?: string): Promise<RiskCaseReview[]> {
  return getSettingsStore().loadReviews(tenantId);
}

export async function saveTenantReview(review: RiskCaseReview, tenantId?: string): Promise<void> {
  await getSettingsStore().saveReview(review, tenantId);
}

/* -------------------------------------------------------------------------- */
/* Boot hydration + flush                                                     */
/* -------------------------------------------------------------------------- */

/** Hydrate the in-memory cache from the durable sink. Call once at boot (MCP
 *  server / API startup). Safe to call repeatedly. */
export async function loadSettings(): Promise<void> {
  const store = getSettingsStore();
  const [w, m, s, sl] = await Promise.all([
    store.loadWatchlists(),
    store.loadPolicyMode(),
    store.loadSector(),
    store.loadSecurityLevel(),
  ]);
  watchlistsCache = normalizeWatchlists(w);
  policyModeCache = m;
  sectorCache = s;
  securityLevelCache = sl;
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
  sectorCache = 'general';
  securityLevelCache = 'normal';
  await getSettingsStore().reset();
}

/** Internal: clear the singleton + cache so the next `getSettingsStore()`
 *  re-resolves from the env. TEST ONLY — used by test setup so suites don't
 *  share state or trip the JSON-file env. */
export function __resetSettingsForTests(): void {
  active = null;
  watchlistsCache = { ...DEFAULT_WATCHLISTS };
  policyModeCache = 'general';
  sectorCache = 'general';
  securityLevelCache = 'normal';
  pendingWrite = Promise.resolve();
}