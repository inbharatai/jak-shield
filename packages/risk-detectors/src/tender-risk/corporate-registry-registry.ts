/**
 * Universal per-jurisdiction corporate-registry registry.
 *
 * `CorporateRegistryProvider` (shared/types.ts) resolves a company name to a
 * `CorporateRecord`. Open Corporates already covers 140+ jurisdictions as a
 * universal fallback; this registry adds FIRST-CLASS per-jurisdiction providers
 * (UK Companies House, US SAM.gov, Brazil CNPJ/Receita, India MCA) that a
 * tender scan consults IN ADDITION to the fallback — so "universal" is real per
 * country rather than a label. Community providers register here the same way.
 *
 * `resolveCorporateRegistries(jurisdiction?)` returns the providers to consult:
 * the matching per-jurisdiction provider(s) plus the universal fallback (when
 * set). `composeCorporateRegistries(providers)` folds them into a single
 * `CorporateRegistryProvider` whose `lookupCompany` fans out and merges
 * directors — preserving the single `corporateRegistry` slot on `ScanContext`
 * while consulting many sources. `vendor-graph.ts` is unchanged: it still calls
 * `ctx.corporateRegistry.lookupCompany(b)`, now backed by the composite.
 *
 * Mirrors the connector / detector-pack registry pattern (a module-level
 * `Map` + register / select / list / clear). No provider is auto-registered
 * here; the built-ins are wired by `getActiveCorporateRegistryProvider()` in
 * `corporate-registry-active.ts`.
 */
import type { CorporateRecord, CorporateRegistryProvider } from '../shared/types.js';

const byJurisdiction = new Map<string, CorporateRegistryProvider>();
let universalFallback: CorporateRegistryProvider | null = null;

/** Register a per-jurisdiction provider (e.g. `registerCorporateRegistryProvider('gb', chProvider)`). */
export function registerCorporateRegistryProvider(jurisdiction: string, provider: CorporateRegistryProvider): void {
  byJurisdiction.set(jurisdiction.toLowerCase(), provider);
}

/** Look up the per-jurisdiction provider registered for a code, or null. */
export function selectCorporateRegistryProvider(jurisdiction: string): CorporateRegistryProvider | null {
  return byJurisdiction.get(jurisdiction.toLowerCase()) ?? null;
}

/** Set the universal fallback provider (typically the Open Corporates provider). */
export function setUniversalCorporateRegistryFallback(provider: CorporateRegistryProvider | null): void {
  universalFallback = provider;
}

export function getUniversalCorporateRegistryFallback(): CorporateRegistryProvider | null {
  return universalFallback;
}

export function listCorporateRegistryJurisdictions(): string[] {
  return [...byJurisdiction.keys()];
}

/** All registered per-jurisdiction providers (excludes the universal fallback). */
export function listCorporateRegistryProviders(): CorporateRegistryProvider[] {
  return [...byJurisdiction.values()];
}

/**
 * Resolve the providers to consult for a lookup. A specific jurisdiction's
 * provider is included first; the universal fallback is appended when set, so
 * both can contribute directors (multi-source coverage). When none are
 * configured, returns [] — the caller honestly marks linkage NOT assessed.
 */
export function resolveCorporateRegistries(jurisdiction?: string): CorporateRegistryProvider[] {
  const out: CorporateRegistryProvider[] = [];
  if (jurisdiction) {
    const p = selectCorporateRegistryProvider(jurisdiction);
    if (p) out.push(p);
  } else {
    out.push(...listCorporateRegistryProviders());
  }
  if (universalFallback) out.push(universalFallback);
  return out;
}

/** A composite provider that fans a lookup out to all given providers and
 *  merges the first available record with directors from every source. Used to
 *  preserve the single `corporateRegistry` slot on `ScanContext` while
 *  consulting many providers. Returns null if `providers` is empty. */
export function composeCorporateRegistries(providers: CorporateRegistryProvider[]): CorporateRegistryProvider | null {
  if (!providers.length) return null;
  return {
    name: 'composite:' + providers.map((p) => p.name).join('+'),
    async lookupCompany(name: string): Promise<CorporateRecord | null> {
      let best: CorporateRecord | null = null;
      for (const p of providers) {
        let rec: CorporateRecord | null = null;
        try {
          rec = await p.lookupCompany(name);
        } catch {
          rec = null;
        }
        if (!rec || !rec.available) continue;
        if (!best) {
          best = rec;
          continue;
        }
        // Merge directors from subsequent providers (deduped, case-insensitive).
        if (rec.directors?.length) {
          const merged = new Map<string, string>();
          for (const d of [...(best.directors ?? []), ...rec.directors]) {
            const key = d.toLowerCase().trim();
            if (key && !merged.has(key)) merged.set(key, d.trim());
          }
          best = { ...best, directors: [...merged.values()] };
        }
        if (!best.status && rec.status) best.status = rec.status;
        if (!best.companyNumber && rec.companyNumber) best.companyNumber = rec.companyNumber;
        if (!best.cin && rec.cin) best.cin = rec.cin;
      }
      return best;
    },
  };
}

export function clearCorporateRegistryRegistry(): void {
  byJurisdiction.clear();
  universalFallback = null;
}