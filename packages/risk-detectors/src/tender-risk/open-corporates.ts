/**
 * Open Corporates corporate-registry provider — the Phase 3 real integration
 * behind tender-risk's director-linkage / dormant-status signals.
 *
 * Open Corporates (https://opencorporates.com) aggregates official company
 * registries across 140+ jurisdictions. Its REST API (v0.4) is the real,
 * documented, free-for-open-data path — no scraping, no mocks.
 *
 *   - Search by name:  GET /v0.4/companies/search?q=<name>&api_token=<tok>
 *     → results.companies[].company { name, company_number, jurisdiction_code,
 *       current_status, inactive, opencorporates_url, ... }
 *   - Officers/directors live on the per-company record, not the search
 *     response, so a second call fetches them:
 *     GET /v0.4/companies/<jurisdiction>/<company_number>?api_token=<tok>
 *     → company.officers[].officer { name, position, start_date, end_date }
 *
 * Free tier: 200 req/month, 50 req/day, requires a free `api_token`
 * (https://opencorporates.com/api accounts). The token is read from
 * `SHIELD_OPENCORPORATES_TOKEN`. When it is absent the provider is NOT
 * configured → tender-risk honestly marks director linkage NOT assessed
 * (never a fake "no conflict"). `SHIELD_CORPORATE_REGISTRY_ENABLE=0` forces it
 * off even when a token is set (bench/CI determinism).
 *
 * Design rules (mirror url-risk/rdap.ts):
 *   - Injectable `fetch` (defaults to global fetch) so tests run no network.
 *   - Bounded timeout (default 4 s) + in-memory cache (24 h TTL) keyed by
 *     normalized name so repeat scans don't burn the small free quota.
 *   - Name-match verification: Open Corporates search is loose (matches
 *     previous names, any word order). The top hit is only accepted when its
 *     name shares ≥50% tokens with the query — otherwise return null rather
 *     than attach the wrong company's directors to the bidder.
 *   - Offline-fail-honest: any fetch/parse/rate-limit failure returns null;
 *     detectors record "registry unavailable", never "verified clean".
 *   - Never raises signals itself; it only resolves a `CorporateRecord`. The
 *     vendor-graph engine turns the record into honest `RiskSignal`s.
 */
import type { CorporateRecord, CorporateRegistryProvider } from '../shared/types.js';

export interface OpenCorporatesOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 4000 ms. */
  timeoutMs?: number;
  /** API base URL. Default `https://api.opencorporates.com`. */
  baseUrl?: string;
  /** Cache TTL. Default 86_400_000 ms (24 h) — the free quota is small. */
  cacheTtlMs?: number;
  /** Override the token (else read from SHIELD_OPENCORPORATES_TOKEN). */
  apiToken?: string;
  /** Restrict to a jurisdiction code (e.g. `gb`, `us_de`, `in`). Optional. */
  jurisdictionCode?: string;
}

interface CacheEntry {
  at: number;
  rec: CorporateRecord | null;
}

const NOISE = new Set(['pvt', 'private', 'ltd', 'limited', 'inc', 'corp', 'llp', 'llc', 'company', 'co', 'the', 'and', 'of']);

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

/** Project an Open Corporates `company` search hit into a `CorporateRecord`
 *  WITHOUT directors (officers require the per-company call). */
function recordFromSearchHit(c: any): CorporateRecord {
  const status: string =
    (typeof c?.current_status === 'string' && c.current_status) ||
    (c?.inactive === true ? 'inactive' : 'active');
  return {
    name: typeof c?.name === 'string' ? c.name : '',
    available: true,
    directors: [],
    status,
    source: c?.jurisdiction_code ? `opencorporates:${c.jurisdiction_code}` : 'opencorporates',
    companyNumber: typeof c?.company_number === 'string' ? c.company_number : undefined,
    jurisdiction: typeof c?.jurisdiction_code === 'string' ? c.jurisdiction_code : undefined,
  };
}

/** Parse the officers array of a per-company response into director names.
 *  Only officers whose position looks like a director role are kept, so a
 *  secretary/agent doesn't create false director-overlap signals. */
function directorNames(officers: any): string[] {
  if (!Array.isArray(officers)) return [];
  const out: string[] = [];
  for (const o of officers) {
    const name = o?.officer?.name;
    const position = String(o?.officer?.position ?? '').toLowerCase();
    if (typeof name !== 'string' || !name.trim()) continue;
    // Active directors matter most; an ended_date means they resigned. Include
    // both but the vendor-graph overlap engine treats any shared director as a
    // linkage signal — a resigned director is still a historical linkage.
    if (/director/.test(position) || position === '') out.push(name.trim());
  }
  return out;
}

/** Create an Open Corporates `CorporateRegistryProvider`. Returns a provider
 *  whose lookups fail honest (null) until a token is available. */
export function createOpenCorporatesProvider(opts: OpenCorporatesOptions = {}): CorporateRegistryProvider {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 4000;
  const baseUrl = opts.baseUrl ?? 'https://api.opencorporates.com';
  const cacheTtlMs = opts.cacheTtlMs ?? 86_400_000;
  const token = opts.apiToken ?? process.env.SHIELD_OPENCORPORATES_TOKEN;
  const jurisdictionCode = opts.jurisdictionCode;
  const cache = new Map<string, CacheEntry>();

  return {
    name: 'opencorporates',
    async lookupCompany(name: string): Promise<CorporateRecord | null> {
      if (!name?.trim()) return null;
      const key = normalize(name);
      if (!key) return null;
      const cached = cache.get(key);
      if (cached && Date.now() - cached.at < cacheTtlMs) return cached.rec;

      if (!fetchImpl || !token) {
        cache.set(key, { at: Date.now(), rec: null });
        return null;
      }

      try {
        // 1) Search by name.
        const searchUrl = new URL(baseUrl + '/v0.4/companies/search');
        searchUrl.searchParams.set('q', name);
        searchUrl.searchParams.set('api_token', token);
        searchUrl.searchParams.set('per_page', '5');
        if (jurisdictionCode) searchUrl.searchParams.set('jurisdiction_code', jurisdictionCode);
        const searchJson = await getJson(fetchImpl, searchUrl.toString(), timeoutMs);
        const hits: any[] = searchJson?.results?.companies ?? [];
        if (!hits.length) {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        // 2) Pick the best name match among the top hits — loose search can
        //    return previous-name or other-jurisdiction matches; only accept a
        //    hit whose name shares enough tokens with the query.
        const qTokens = tokens(name);
        let chosen: any | null = null;
        let bestScore = 0;
        for (const h of hits) {
          const c = h?.company;
          if (!c?.name) continue;
          const sc = jaccard(qTokens, tokens(c.name));
          if (sc > bestScore) {
            bestScore = sc;
            chosen = c;
          }
        }
        if (!chosen || bestScore < 0.5) {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        const rec = recordFromSearchHit(chosen);

        // 3) Fetch the per-company record for officers/directors. If this fails
        //    we still return the search hit (status + identity), just without
        //    directors — director-overlap then can't fire, which is honest.
        if (chosen.jurisdiction_code && chosen.company_number) {
          const detailUrl = new URL(
            baseUrl + '/v0.4/companies/' + encodeURIComponent(chosen.jurisdiction_code) + '/' + encodeURIComponent(chosen.company_number),
          );
          detailUrl.searchParams.set('api_token', token);
          const detailJson = await getJson(fetchImpl, detailUrl.toString(), timeoutMs);
          const dirs = directorNames(detailJson?.results?.company?.officers);
          if (dirs.length) rec.directors = dirs;
        }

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

/** Shared singleton Open Corporates provider (used by the MCP/API layer when a
 *  token is configured + the provider is enabled). */
let shared: CorporateRegistryProvider | null = null;
export function getCorporateRegistryProvider(): CorporateRegistryProvider {
  if (!shared) shared = createOpenCorporatesProvider();
  return shared;
}

/** Whether corporate-registry lookups are active for the process. Requires a
 *  token AND not disabled. ON only when SHIELD_OPENCORPORATES_TOKEN is set and
 *  SHIELD_CORPORATE_REGISTRY_ENABLE !== '0'; otherwise tender-risk honestly
 *  marks director linkage NOT assessed. */
export function corporateRegistryEnabled(): boolean {
  return (
    process.env.SHIELD_CORPORATE_REGISTRY_ENABLE !== '0' &&
    Boolean((process.env.SHIELD_OPENCORPORATES_TOKEN ?? '').trim())
  );
}