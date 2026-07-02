/**
 * US SAM.gov corporate-registry provider — a per-jurisdiction provider consulted
 * IN ADDITION to the Open Corporates universal fallback.
 *
 * SAM.gov (https://sam.gov) is the official U.S. federal registry of entities
 * doing business with the U.S. government. Its Entity Information API (v3) is
 * the real, documented, free path — no scraping, no mocks.
 *
 *   - Search by name: GET {base}/entity-information/v3/entities?legalBusinessName=<name>&api_key=<key>
 *     → { entities: [ { entityRegistration: { legalBusinessName, samRegistration: 'Y'|'N',
 *       registrationStatus?: 'ACTIVE'|'INACTIVE'|..., ueiSAM?, ueiDUNS?, ... },
 *       coreData: { ... } }, ... ] }
 *
 * Free, requires an `api_key` from https://sam.gov/api-key. The key is read from
 * `SHIELD_SAMGOV_API_KEY`. When it is absent the provider is NOT configured →
 * tender-risk honestly marks director linkage NOT assessed (never a fake "no
 * conflict"). `SHIELD_SAMGOV_ENABLE=0` forces it off even when a key is set
 * (bench/CI determinism).
 *
 * HONEST LIMITATION: SAM.gov's public Entity API does NOT expose
 * officers/directors. So `directors` is ALWAYS `[]` from this provider. The
 * value it adds is company existence + registration status — an INACTIVE status
 * feeds vendor-graph's dormant-status signal. It does NOT contribute to
 * director-overlap linkage. State this honestly in any consumer output.
 *
 * Design rules (mirror open-corporates.ts / url-risk/rdap.ts):
 *   - Injectable `fetch` (defaults to global fetch) so tests run no network.
 *   - Bounded timeout (default 4 s) + in-memory cache (24 h TTL) keyed by
 *     normalized name so repeat scans don't burn the small free quota.
 *   - Name-match verification: SAM.gov search is loose. The top hit is only
 *     accepted when its name shares ≥50% tokens with the query — otherwise
 *     return null rather than attach the wrong company to the bidder.
 *   - Offline-fail-honest: any fetch/parse/rate-limit failure returns null;
 *     detectors record "registry unavailable", never "verified clean".
 *   - Never raises signals itself; it only resolves a `CorporateRecord`. The
 *     vendor-graph engine turns the record into honest `RiskSignal`s.
 */
import type { CorporateRecord, CorporateRegistryProvider } from '../shared/types.js';

export interface SamGovOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 4000 ms. */
  timeoutMs?: number;
  /** API base URL. Default `https://api.sam.gov` (override via
   *  `SHIELD_SAMGOV_BASE_URL`). */
  baseUrl?: string;
  /** Cache TTL. Default 86_400_000 ms (24 h) — the free quota is small. */
  cacheTtlMs?: number;
  /** Override the API key (else read from `SHIELD_SAMGOV_API_KEY`). */
  apiKey?: string;
}

interface CacheEntry {
  at: number;
  rec: CorporateRecord | null;
}

const NOISE = new Set([
  'llc', 'inc', 'corp', 'co', 'company', 'the', 'and', 'of', 'limited', 'ltd', 'group',
]);

function normalize(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9\s]/g, '').trim();
}
function tokens(name: string): Set<string> {
  return new Set(normalize(name).split(/\s+/).filter((t) => t.length > 1 && !NOISE.has(t)));
}
function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  return inter / (a.size + b.size - inter);
}

/** Project a SAM.gov `entity` hit into a `CorporateRecord`. Directors are NOT
 *  available from SAM.gov's public Entity API — `directors` is always `[]`.
 *  This provider contributes existence + registration-status only. */
function recordFromEntity(e: any): CorporateRecord {
  const reg = e?.entityRegistration ?? {};
  const legalBusinessName: string = typeof reg?.legalBusinessName === 'string' ? reg.legalBusinessName : '';
  const registrationStatus: string =
    typeof reg?.registrationStatus === 'string' && reg.registrationStatus
      ? reg.registrationStatus
      : reg?.samRegistration === 'Y'
        ? 'active'
        : 'inactive';
  const companyNumber: string | undefined =
    (typeof reg?.ueiSAM === 'string' && reg.ueiSAM) ||
    (typeof reg?.ueiDUNS === 'string' && reg.ueiDUNS) ||
    undefined;
  return {
    name: legalBusinessName,
    available: true,
    directors: [], // SAM.gov public Entity API does NOT expose officers/directors.
    status: registrationStatus,
    source: 'sam-gov',
    companyNumber,
    jurisdiction: 'us',
  };
}

/** Create a SAM.gov `CorporateRegistryProvider`. Returns a provider whose
 *  lookups fail honest (null) until an API key is available. */
export function createSamGovProvider(opts: SamGovOptions = {}): CorporateRegistryProvider {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 4000;
  const baseUrl = opts.baseUrl ?? process.env.SHIELD_SAMGOV_BASE_URL ?? 'https://api.sam.gov';
  const cacheTtlMs = opts.cacheTtlMs ?? 86_400_000;
  const apiKey = opts.apiKey ?? process.env.SHIELD_SAMGOV_API_KEY;
  const cache = new Map<string, CacheEntry>();

  return {
    name: 'sam-gov',
    async lookupCompany(name: string): Promise<CorporateRecord | null> {
      if (!name?.trim()) return null;
      const key = normalize(name);
      if (!key) return null;
      const cached = cache.get(key);
      if (cached && Date.now() - cached.at < cacheTtlMs) return cached.rec;

      if (!fetchImpl || !apiKey) {
        cache.set(key, { at: Date.now(), rec: null });
        return null;
      }

      try {
        // 1) Search by legal business name.
        const searchUrl = new URL(baseUrl + '/entity-information/v3/entities');
        searchUrl.searchParams.set('legalBusinessName', name);
        searchUrl.searchParams.set('api_key', apiKey);
        const searchJson = await getJson(fetchImpl, searchUrl.toString(), timeoutMs);
        const hits: any[] = searchJson?.entities ?? [];
        if (!hits.length) {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        // 2) Pick the best name match among the hits — SAM.gov search is loose
        //    and may return partial/word-order matches; only accept a hit whose
        //    name shares enough tokens with the query.
        const qTokens = tokens(name);
        let chosen: any | null = null;
        let bestScore = 0;
        for (const h of hits) {
          const legalName = h?.entityRegistration?.legalBusinessName;
          if (!legalName) continue;
          const sc = jaccard(qTokens, tokens(legalName));
          if (sc > bestScore) {
            bestScore = sc;
            chosen = h;
          }
        }
        if (!chosen || bestScore < 0.5) {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        const rec = recordFromEntity(chosen);
        cache.set(key, { at: Date.now(), rec });
        return rec;
      } catch {
        // Network/timeout/parse/rate-limit → honest null.
        cache.set(key, { at: Date.now(), rec: null });
        return null;
      }
    },
  };
}

async function getJson(fetchImpl: typeof globalThis.fetch, url: string, timeoutMs: number): Promise<any> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      signal: ctrl.signal,
      headers: { accept: 'application/json' },
      redirect: 'follow',
    });
    if (!res.ok) return null; // 401/403/404/503 → honest null
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/** Shared singleton SAM.gov provider (used by the MCP/API layer when an API key
 *  is configured + the provider is enabled). */
let shared: CorporateRegistryProvider | null = null;
export function getSamGovProvider(): CorporateRegistryProvider {
  if (!shared) shared = createSamGovProvider();
  return shared;
}

/** Whether SAM.gov lookups are active for the process. ON only when
 *  `SHIELD_SAMGOV_API_KEY` is set and `SHIELD_SAMGOV_ENABLE !== '0'`;
 *  otherwise tender-risk honestly marks the SAM.gov signal NOT assessed. */
export function samGovEnabled(): boolean {
  return (
    process.env.SHIELD_SAMGOV_ENABLE !== '0' &&
    Boolean((process.env.SHIELD_SAMGOV_API_KEY ?? '').trim())
  );
}