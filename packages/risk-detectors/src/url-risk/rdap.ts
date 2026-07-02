/**
 * RDAP domain-registry provider — the Phase 2 real integration behind
 * url-risk's "recently-registered" and "suspicious status" signals.
 *
 * RDAP (Registration Data Access Protocol, RFC 7483) is the JSON successor to
 * WHOIS. It is FREE and needs no auth. `https://rdap.org/domain/<domain>` is a
 * public resolver that redirects (302) to the authoritative RDAP server for the
 * TLD, so we don't need the IANA bootstrap table ourselves.
 *
 * Design rules:
 *   - Injectable `fetch` (defaults to global fetch) so tests run no network.
 *   - Bounded timeout (default 2.5 s) + in-memory cache (1 h TTL) so repeat
 *     scans of the same host don't re-hit the network.
 *   - Offline-fail-honest: any fetch/parse failure returns `null` — detectors
 *     record "registry unavailable", never "verified clean".
 *   - ON by default in production (free + unauthenticated). The benchmark, CI,
 *     and the mcp-smoke set `SHIELD_RDAP_ENABLE=0` to stay deterministic.
 *   - Never raises signals itself; it only resolves a `DomainRecord`. The
 *     url-risk pack turns the record into honest `RiskSignal`s.
 */
import type { DomainRecord, RegistryProvider } from '../shared/types.js';

export interface RdapOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 2500 ms. */
  timeoutMs?: number;
  /** RDAP base URL. Default `https://rdap.org/domain/`. */
  baseUrl?: string;
  /** Cache TTL. Default 3_600_000 ms (1 h). */
  cacheTtlMs?: number;
}

interface CacheEntry {
  at: number;
  rec: DomainRecord | null;
}

/** Extract the registrar FN from an RDAP entity's vcardArray. */
function vcardFn(entity: any): string | undefined {
  const vcard = entity?.vcardArray;
  if (!Array.isArray(vcard) || vcard.length < 2 || !Array.isArray(vcard[1])) return undefined;
  for (const item of vcard[1]) {
    if (Array.isArray(item) && item[0] === 'fn' && typeof item[3] === 'string') return item[3];
  }
  return undefined;
}

/**
 * Parse an RDAP JSON object into a `DomainRecord`. Tolerant of missing fields —
 * providers return what they can. Typed as `any` because RDAP JSON is dynamic
 * and we only project a few fields.
 */
export function parseRdap(json: any, domain: string): DomainRecord {
  const rec: DomainRecord = { domain };

  // Registration date: top-level events, eventAction "registration".
  const events: any[] = Array.isArray(json?.events) ? json.events : [];
  const reg = events.find((e) => e?.eventAction === 'registration');
  if (typeof reg?.eventDate === 'string') {
    rec.registeredAtISO = reg.eventDate;
    const t = Date.parse(reg.eventDate);
    if (!Number.isNaN(t)) rec.yearsAgo = (Date.now() - t) / (365.25 * 24 * 3600 * 1000);
  }

  // Registrar: an entity whose roles include "registrar".
  const entities: any[] = Array.isArray(json?.entities) ? json.entities : [];
  const registrarEntity = entities.find((e) => Array.isArray(e?.roles) && e.roles.includes('registrar'));
  const registrar = vcardFn(registrarEntity);
  if (registrar) rec.registrar = registrar;

  if (Array.isArray(json?.status)) rec.statuses = json.status.map((s: any) => String(s));
  if (typeof json?.country === 'string') rec.country = json.country;

  return rec;
}

/** Create an RDAP `RegistryProvider`. */
export function createRdapProvider(opts: RdapOptions = {}): RegistryProvider {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 2500;
  const baseUrl = opts.baseUrl ?? 'https://rdap.org/domain/';
  const cacheTtl = opts.cacheTtlMs ?? 3_600_000;
  const cache = new Map<string, CacheEntry>();

  if (!fetchImpl) {
    // No fetch available (e.g. very old runtime) — always fail honest.
    return { name: 'rdap', async lookupDomain() { return null; } };
  }

  return {
    name: 'rdap',
    async lookupDomain(domain: string): Promise<DomainRecord | null> {
      const key = domain.toLowerCase();
      const cached = cache.get(key);
      if (cached && Date.now() - cached.at < cacheTtl) return cached.rec;
      const url = baseUrl + encodeURIComponent(key);
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeoutMs);
        try {
          const res = await fetchImpl(url, {
            signal: ctrl.signal,
            headers: { accept: 'application/rdap+json' },
            redirect: 'follow',
          });
          if (!res.ok) {
            cache.set(key, { at: Date.now(), rec: null });
            return null;
          }
          const json = await res.json();
          const rec = parseRdap(json, key);
          cache.set(key, { at: Date.now(), rec });
          return rec;
        } finally {
          clearTimeout(timer);
        }
      } catch {
        // Offline / timeout / parse error → honest null.
        return null;
      }
    },
  };
}

/** Shared singleton RDAP provider (used by the MCP/API layer when enabled). */
let sharedRdap: RegistryProvider | null = null;
export function getRdapProvider(): RegistryProvider {
  if (!sharedRdap) sharedRdap = createRdapProvider();
  return sharedRdap;
}

/** Whether RDAP lookups are enabled for the process. ON by default so real
 *  scans are live (RDAP is free + unauthenticated); the benchmark + CI set
 *  `SHIELD_RDAP_ENABLE=0` to keep them deterministic + offline. */
export function rdapEnabled(): boolean {
  return process.env.SHIELD_RDAP_ENABLE !== '0';
}