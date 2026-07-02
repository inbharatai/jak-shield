/**
 * India MCA (Ministry of Corporate Affairs) corporate-registry provider — a
 * Phase 3 *pluggable slot* for tender-risk's India director-linkage signal.
 *
 * HONESTY NOTE — READ THIS:
 * India's MCA registry (https://www.mca.gov.in) has NO official free JSON API.
 * The public MCA21 portal is an authenticated, CAPTCHA-gated HTML surface; no
 * documented REST endpoint returns company/officer JSON without a paid data
 * partner or a self-hosted scraper/proxy. This provider therefore does NOT
 * ship a default endpoint and does NOT fake a response. It is a PLUGGABLE
 * SLOT: point `SHIELD_MCA_REGISTRY_URL` (or `opts.baseUrl`) at YOUR OWN MCA
 * aggregator/proxy — many teams run a thin proxy over the MCA portal, or a
 * paid data provider (e.g. Tofler, Zauba, Perfios) — that accepts
 * `?company=<name>` and returns the JSON shape documented below.
 *
 * Expected aggregator response (all fields optional; parsed defensively):
 *   { name?, cin?, status?, directors?: string[] | {name:string}[],
 *     directorsList?: string[], error? }
 *
 * With no URL configured (the default), every `lookupCompany` returns null
 * (honest, cached) and tender scans honestly mark India director linkage
 * NOT ASSESSED — never a fake "no conflict". This is the honest alternative
 * to a mock. `SHIELD_MCA_ENABLE=0` forces the slot off even when a URL is
 * set (bench/CI determinism).
 *
 * Per-jurisdiction provider consulted IN ADDITION to the Open Corporates
 * universal fallback (https://opencorporates.com), which covers India via
 * `jurisdiction_code=in`. The two providers are complementary: Open
 * Corporates is the real, documented free-tier universal path; this slot is
 * the richer India-specific path for teams that have wired their own MCA
 * access. Neither ever raises signals itself — they only resolve a
 * `CorporateRecord`; the vendor-graph engine turns the record into honest
 * `RiskSignal`s.
 *
 * Design rules (mirror open-corporates.ts / url-risk/rdap.ts):
 *   - Injectable `fetch` (defaults to global fetch) so tests run no network.
 *   - Bounded timeout (default 4 s) + in-memory cache (24 h TTL) keyed by
 *     normalized name so repeat scans don't hammer the aggregator.
 *   - Offline-fail-honest: any fetch/parse/timeout failure returns null;
 *     detectors record "registry unavailable", never "verified clean".
 */
import type { CorporateRecord, CorporateRegistryProvider } from '../shared/types.js';

export interface McaIndiaOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 4000 ms. */
  timeoutMs?: number;
  /** Aggregator base URL. Else read from `SHIELD_MCA_REGISTRY_URL`.
   *  No default — if unset, the provider is not configured. */
  baseUrl?: string;
  /** Cache TTL. Default 86_400_000 ms (24 h). */
  cacheTtlMs?: number;
  /** Query parameter name the aggregator expects for the company name.
   *  Default `'company'`. */
  queryParam?: string;
}

interface CacheEntry {
  at: number;
  rec: CorporateRecord | null;
}

function normalize(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9\s]/g, '').trim();
}

/** Normalize the `directors` field of an aggregator response into a flat
 *  list of director name strings. Accepts:
 *    - string[]                       → trimmed as-is
 *    - { name: string }[]             → names extracted
 *    - directorsList: string[]        → fallback alternative key
 *  Anything else → []. Defensive: never throws. */
function normalizeDirectors(resp: any): string[] {
  const out: string[] = [];
  const candidates: any[] = [];
  if (Array.isArray(resp?.directors)) candidates.push(...resp.directors);
  else if (Array.isArray(resp?.directorsList)) candidates.push(...resp.directorsList);

  for (const d of candidates) {
    if (typeof d === 'string') {
      const v = d.trim();
      if (v) out.push(v);
    } else if (d && typeof d === 'object' && typeof d.name === 'string') {
      const v = d.name.trim();
      if (v) out.push(v);
    }
  }
  return out;
}

/** Create an India MCA `CorporateRegistryProvider`. Returns a provider whose
 *  lookups fail honest (null) until an aggregator URL is configured. */
export function createMcaIndiaProvider(opts: McaIndiaOptions = {}): CorporateRegistryProvider {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 4000;
  const cacheTtlMs = opts.cacheTtlMs ?? 86_400_000;
  const baseUrl =
    opts.baseUrl ??
    (typeof process.env.SHIELD_MCA_REGISTRY_URL === 'string' ? process.env.SHIELD_MCA_REGISTRY_URL : '');
  const queryParam = opts.queryParam ?? 'company';
  const cache = new Map<string, CacheEntry>();

  return {
    name: 'mca-india',
    async lookupCompany(name: string): Promise<CorporateRecord | null> {
      if (!name?.trim()) return null;
      const key = normalize(name);
      if (!key) return null;
      const cached = cache.get(key);
      if (cached && Date.now() - cached.at < cacheTtlMs) return cached.rec;

      // No aggregator URL → not configured → honest null (cached).
      if (!fetchImpl || !baseUrl.trim()) {
        cache.set(key, { at: Date.now(), rec: null });
        return null;
      }

      try {
        const url = new URL(baseUrl);
        url.searchParams.set(queryParam, name);
        const json = await getJson(fetchImpl, url.toString(), timeoutMs);
        if (!json || typeof json !== 'object') {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        // Error field or no identity → honest null.
        const hasError = typeof json.error === 'string' && json.error.trim();
        const respName = typeof json.name === 'string' ? json.name.trim() : '';
        const cin = typeof json.cin === 'string' ? json.cin.trim() : '';
        if (hasError || (!respName && !cin)) {
          cache.set(key, { at: Date.now(), rec: null });
          return null;
        }

        const directors = normalizeDirectors(json);
        const status = typeof json.status === 'string' ? json.status : undefined;

        const rec: CorporateRecord = {
          name: respName || '',
          available: Boolean(respName || cin),
          directors,
          cin: cin || undefined,
          companyNumber: cin || undefined,
          jurisdiction: 'in',
          status,
          source: 'mca-india',
        };
        cache.set(key, { at: Date.now(), rec });
        return rec;
      } catch {
        // Network/timeout/parse → honest null.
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
    if (!res.ok) return null; // 401/403/404/500/503 → honest null
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/** Shared singleton India MCA provider (used by the MCP/API layer when an
 *  aggregator URL is configured + the provider is enabled). */
let shared: CorporateRegistryProvider | null = null;
export function getMcaIndiaProvider(): CorporateRegistryProvider {
  if (!shared) shared = createMcaIndiaProvider();
  return shared;
}

/** Whether India MCA lookups are active for the process. ON only when
 *  `SHIELD_MCA_ENABLE !== '0'` AND a `SHIELD_MCA_REGISTRY_URL` is set;
 *  otherwise tender-risk honestly marks India director linkage NOT assessed. */
export function mcaIndiaEnabled(): boolean {
  return (
    process.env.SHIELD_MCA_ENABLE !== '0' &&
    Boolean((process.env.SHIELD_MCA_REGISTRY_URL ?? '').trim())
  );
}