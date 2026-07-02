/**
 * UK Companies House corporate-registry provider — a per-jurisdiction (gb)
 * real integration consulted IN ADDITION to the Open Corporates universal
 * fallback behind tender-risk's director-linkage / dormant-status signals.
 *
 * Companies House (https://www.gov.uk/government/organisations/companies-house)
 * is the official UK statutory registrar. Its REST API
 * (https://developer.company-information.service.gov.uk/) is the real,
 * documented, free-tier path — no scraping, no mocks.
 *
 *   - Search by name:  GET /search/companies?q=<name>&items_per_page=5
 *     with `accept: application/json` + HTTP Basic auth (api key as username,
 *     empty password).
 *     → items[] { company_number, title, company_status, ... }
 *   - Officers/directors live on a per-company endpoint, not the search
 *     response, so a second call fetches them:
 *     GET /company/<company_number>/officers
 *     → items[] { name, officer_role, resigned_on?, ... }
 *
 * Free tier: register at
 * https://developer.company-information.service.gov.uk/ for an API key. The
 * key is read from `SHIELD_COMPANIES_HOUSE_TOKEN`. When it is absent the
 * provider is NOT configured → tender-risk honestly marks director linkage
 * NOT assessed (never a fake "no conflict"). `SHIELD_COMPANIES_HOUSE_ENABLE=0`
 * forces it off even when a token is set (bench/CI determinism).
 *
 * Design rules (mirror open-corporates.ts / url-risk/rdap.ts):
 *   - Injectable `fetch` (defaults to global fetch) so tests run no network.
 *   - Bounded timeout (default 4 s) + in-memory cache (24 h TTL) keyed by
 *     normalized name so repeat scans don't burn the small free quota.
 *   - Name-match verification: Companies House search is loose (matches
 *     previous names, any word order). The top hit is only accepted when its
 *     title shares ≥50% tokens with the query — otherwise return null rather
 *     than attach the wrong company's directors to the bidder.
 *   - Offline-fail-honest: any fetch/parse/rate-limit failure returns null;
 *     detectors record "registry unavailable", never "verified clean".
 *   - Never raises signals itself; it only resolves a `CorporateRecord`. The
 *     vendor-graph engine turns the record into honest `RiskSignal`s.
 */
import type { CorporateRecord, CorporateRegistryProvider } from '../shared/types.js';

export interface CompaniesHouseOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 4000 ms. */
  timeoutMs?: number;
  /** API base URL. Default `https://api.company-information.service.gov.uk`.
   *  Also readable from `SHIELD_COMPANIES_HOUSE_BASE_URL`. */
  baseUrl?: string;
  /** Cache TTL. Default 86_400_000 ms (24 h) — the free quota is small. */
  cacheTtlMs?: number;
  /** Override the API key (else read from SHIELD_COMPANIES_HOUSE_TOKEN). */
  apiToken?: string;
}

interface CacheEntry {
  at: number;
  rec: CorporateRecord | null;
}

const NOISE = new Set([
  'ltd', 'limited', 'plc', 'llp', 'group', 'the', 'and', 'of', 'co', 'company',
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

/** Build the HTTP Basic auth header value for Companies House: the API key as
 *  username with an empty password, base64-encoded as `<token>:`. */
function basicAuthHeader(token: string): string {
  return 'Basic ' + Buffer.from(token + ':', 'utf-8').toString('base64');
}

/** Parse the officers array of a per-company response into director names.
 *  Only officers whose `officer_role` looks like a director role are kept, so
 *  a secretary/agent doesn't create false director-overlap signals. Entries
 *  with an empty `officer_role` are also kept (Companies House sometimes omits
 *  the role for historical records). */
function directorNames(items: any): string[] {
  if (!Array.isArray(items)) return [];
  const out: string[] = [];
  for (const o of items) {
    const name = o?.name;
    const role = String(o?.officer_role ?? '').toLowerCase();
    if (typeof name !== 'string' || !name.trim()) continue;
    if (/director/.test(role) || role === '') out.push(name.trim());
  }
  return out;
}

/** Create a UK Companies House `CorporateRegistryProvider`. Returns a provider
 *  whose lookups fail honest (null) until a token is available. */
export function createCompaniesHouseProvider(opts: CompaniesHouseOptions = {}): CorporateRegistryProvider {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 4000;
  const baseUrl =
    opts.baseUrl ??
    process.env.SHIELD_COMPANIES_HOUSE_BASE_URL ??
    'https://api.company-information.service.gov.uk';
  const cacheTtlMs = opts.cacheTtlMs ?? 86_400_000;
  const token = opts.apiToken ?? process.env.SHIELD_COMPANIES_HOUSE_TOKEN;
  const cache = new Map<string, CacheEntry>();

  return {
    name: 'companies-house',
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
        const searchUrl = new URL(baseUrl + '/search/companies');
        searchUrl.searchParams.set('q', name);
        searchUrl.searchParams.set('items_per_page', '5');
        const searchJson = await getJson(
          fetchImpl,
          searchUrl.toString(),
          timeoutMs,
          basicAuthHeader(token),
        );
        const hits: any[] = searchJson?.items ?? [];
        if (!hits.length) {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        // 2) Pick the best name match among the top hits — loose search can
        //    return previous-name or other-jurisdiction matches; only accept a
        //    hit whose title shares enough tokens with the query.
        const qTokens = tokens(name);
        let chosen: any | null = null;
        let bestScore = 0;
        for (const h of hits) {
          if (!h?.title) continue;
          const sc = jaccard(qTokens, tokens(h.title));
          if (sc > bestScore) {
            bestScore = sc;
            chosen = h;
          }
        }
        if (!chosen || bestScore < 0.5) {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        const companyNumber =
          typeof chosen.company_number === 'string' ? chosen.company_number : undefined;
        const rec: CorporateRecord = {
          name: typeof chosen.title === 'string' ? chosen.title : '',
          available: true,
          directors: [],
          companyNumber,
          jurisdiction: 'gb',
          status: typeof chosen.company_status === 'string' ? chosen.company_status : undefined,
          source: 'companies-house',
        };

        // 3) Fetch officers/directors. If this fails we still return the
        //    search hit (status + identity), just without directors —
        //    director-overlap then can't fire, which is honest.
        if (companyNumber) {
          const officersUrl = new URL(
            baseUrl + '/company/' + encodeURIComponent(companyNumber) + '/officers',
          );
          const officersJson = await getJson(
            fetchImpl,
            officersUrl.toString(),
            timeoutMs,
            basicAuthHeader(token),
          );
          const dirs = directorNames(officersJson?.items);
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

async function getJson(
  fetchImpl: typeof globalThis.fetch,
  url: string,
  timeoutMs: number,
  authHeader: string,
): Promise<any> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      signal: ctrl.signal,
      headers: { accept: 'application/json', authorization: authHeader },
      redirect: 'follow',
    });
    if (!res.ok) return null; // 401/403/404/503 → honest null
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/** Shared singleton Companies House provider (used by the MCP/API layer when a
 *  token is configured + the provider is enabled). */
let shared: CorporateRegistryProvider | null = null;
export function getCompaniesHouseProvider(): CorporateRegistryProvider {
  if (!shared) shared = createCompaniesHouseProvider();
  return shared;
}

/** Whether UK Companies House lookups are active for the process. Requires a
 *  token AND not disabled. ON only when SHIELD_COMPANIES_HOUSE_TOKEN is set and
 *  SHIELD_COMPANIES_HOUSE_ENABLE !== '0'; otherwise tender-risk honestly marks
 *  director linkage NOT assessed for the gb jurisdiction. */
export function companiesHouseEnabled(): boolean {
  return (
    process.env.SHIELD_COMPANIES_HOUSE_ENABLE !== '0' &&
    Boolean((process.env.SHIELD_COMPANIES_HOUSE_TOKEN ?? '').trim())
  );
}