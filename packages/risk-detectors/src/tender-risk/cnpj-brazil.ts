/**
 * Brazil CNPJ corporate-registry provider — a per-jurisdiction real integration
 * behind tender-risk's director-linkage / dormant-status signals, consulted IN
 * ADDITION to Open Corporates for Brazilian bidders.
 *
 * BrasilAPI (https://brasilapi.com.br) is a free, open, unauthenticated
 * community API that wraps official Brazilian government datasets. Its CNPJ
 * endpoint returns the Receita Federal company record plus the quadro
 * societário (partners/directors):
 *
 *   GET {base}/api/cnpj/v1/{cnpj}   (no api key, accept: application/json)
 *   → { cnpj, nome | razao_social, situacao_cadastral ('ATIVA','INATIVA',
 *        'BAIXADA',...), qsa: [{ nome, qual, ... }], porte, natureza_juridica,
 *        capital_social, ... }
 *
 * LIMITATION — CNPJ-only, not name-search. BrasilAPI exposes no free
 * name-search endpoint, so `lookupCompany(name)` can only resolve when the
 * `name` string carries a CNPJ. Brazilian tender documents routinely print a
 * bidder's CNPJ alongside its trade name, so callers should pass that combined
 * string (e.g. "Acme Ltda — 11.222.333/0001-42") for real director/status
 * signals. A name with no extractable 14-digit CNPJ returns `null` honestly —
 * never a fabricated match.
 *
 * The 14-digit CNPJ is validated with the standard two-check-digit mod-11
 * algorithm (implemented inline below — this file is self-contained, no
 * `@jak-shield/dlp` import) before any network call, so malformed input never
 * burns a request.
 *
 * Design rules (mirror open-corporates.ts):
 *   - Injectable `fetch` (defaults to global fetch) so tests run no network.
 *   - Bounded timeout (default 4 s) + in-memory cache (24 h TTL) keyed by the
 *     normalized 14-digit CNPJ so repeat scans don't re-hit the API.
 *   - Offline-fail-honest: any fetch/parse/non-ok failure returns null;
 *     detectors record "registry unavailable", never "verified clean".
 *   - Never raises signals itself; only resolves a `CorporateRecord`. The
 *     vendor-graph engine turns the record into honest `RiskSignal`s.
 *
 * Gating: free + no token, so default ON. `SHIELD_CNPJ_ENABLE=0` forces it off
 * (bench/CI determinism). The master `SHIELD_CORPORATE_REGISTRY_ENABLE` switch
 * is NOT checked here — the active-provider helper applies it.
 */
import type { CorporateRecord, CorporateRegistryProvider } from '../shared/types.js';

export interface CnpjBrazilOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 4000 ms. */
  timeoutMs?: number;
  /** API base URL. Default `https://brasilapi.com.br`
   *  (override via `opts.baseUrl` or `SHIELD_CNPJ_BASE_URL`). */
  baseUrl?: string;
  /** Cache TTL. Default 86_400_000 ms (24 h). */
  cacheTtlMs?: number;
}

interface CacheEntry {
  at: number;
  rec: CorporateRecord | null;
}

/** Extract the first CNPJ-looking substring from `s`, return its 14 digits
 *  (or null if none). Accepts formatted and bare forms. */
function extractCnpj(s: string): string | null {
  const m = s.match(/\b\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}\b/);
  if (!m) return null;
  const digits = m[0].replace(/\D/g, '');
  return digits.length === 14 ? digits : null;
}

/** Standard CNPJ two-check-digit mod-11 validation. Self-contained — no
 *  external import. Returns false for non-14-digit input, all-same-digit
 *  input, or wrong check digits. */
function cnpjValidDigits(cnpj14: string): boolean {
  if (!/^\d{14}$/.test(cnpj14)) return false;
  if (/^(\d)\1{13}$/.test(cnpj14)) return false; // all same digit
  const calc = (slice: string, weights: number[]): number => {
    let sum = 0;
    for (let i = 0; i < slice.length; i++) {
      const w = weights[i];
      if (w === undefined) break;
      sum += (slice.charCodeAt(i) - 48) * w;
    }
    const r = sum % 11;
    return r < 2 ? 0 : 11 - r;
  };
  const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const d1 = calc(cnpj14.slice(0, 12), w1);
  const w2 = [6, ...w1];
  const d2 = calc(cnpj14.slice(0, 13), w2);
  return d1 === cnpj14.charCodeAt(12) - 48 && d2 === cnpj14.charCodeAt(13) - 48;
}

/** Create a BrasilAPI CNPJ `CorporateRegistryProvider`. Returns a provider
 *  whose lookups fail honest (null) for any name without a valid CNPJ. */
export function createCnpjBrazilProvider(opts: CnpjBrazilOptions = {}): CorporateRegistryProvider {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 4000;
  const baseUrl = opts.baseUrl ?? process.env.SHIELD_CNPJ_BASE_URL ?? 'https://brasilapi.com.br';
  const cacheTtlMs = opts.cacheTtlMs ?? 86_400_000;
  const cache = new Map<string, CacheEntry>();

  return {
    name: 'cnpj-brazil',
    async lookupCompany(name: string): Promise<CorporateRecord | null> {
      if (!name?.trim()) return null;
      const cnpj = extractCnpj(name);
      if (!cnpj || !cnpjValidDigits(cnpj)) {
        // No valid CNPJ → honest null. Name-search is not available on the free
        // BrasilAPI; we never fabricate a match from a bare trade name.
        return null;
      }
      const cached = cache.get(cnpj);
      if (cached && Date.now() - cached.at < cacheTtlMs) return cached.rec;

      if (!fetchImpl) {
        cache.set(cnpj, { at: Date.now(), rec: null });
        return null;
      }

      try {
        const url = baseUrl.replace(/\/$/, '') + '/api/cnpj/v1/' + cnpj;
        const json = await getJson(fetchImpl, url, timeoutMs);
        if (!json || typeof json !== 'object') {
          cache.set(cnpj, { at: Date.now(), rec: null });
          return null;
        }
        const j = json as Record<string, unknown>;
        const nome =
          (typeof j.nome === 'string' && j.nome) ||
          (typeof j.razao_social === 'string' && j.razao_social) ||
          '';
        const situacao = typeof j.situacao_cadastral === 'string' ? j.situacao_cadastral : undefined;
        const qsa = Array.isArray(j.qsa) ? j.qsa : [];
        const directors: string[] = [];
        for (const q of qsa) {
          if (q && typeof q === 'object') {
            const qn = (q as Record<string, unknown>).nome;
            if (typeof qn === 'string') {
              const t = qn.trim();
              if (t) directors.push(t);
            }
          }
        }
        const rec: CorporateRecord = {
          name: nome,
          available: true,
          directors,
          companyNumber: typeof j.cnpj === 'string' ? j.cnpj : cnpj,
          jurisdiction: 'br',
          status: situacao,
          source: 'brasilapi-cnpj',
        };
        cache.set(cnpj, { at: Date.now(), rec });
        return rec;
      } catch {
        // Network/timeout/parse/non-ok → honest null.
        cache.set(cnpj, { at: Date.now(), rec: null });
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
    if (!res.ok) return null; // 404/500/503 → honest null
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/** Shared singleton BrasilAPI CNPJ provider. */
let shared: CorporateRegistryProvider | null = null;
export function getCnpjBrazilProvider(): CorporateRegistryProvider {
  if (!shared) shared = createCnpjBrazilProvider();
  return shared;
}

/** Whether the BrasilAPI CNPJ provider is active for the process. Free + no
 *  token, so default ON; `SHIELD_CNPJ_ENABLE=0` forces it off. The master
 *  `SHIELD_CORPORATE_REGISTRY_ENABLE` switch is applied by the active-provider
 *  helper, not here. */
export function cnpjBrazilEnabled(): boolean {
  return process.env.SHIELD_CNPJ_ENABLE !== '0';
}