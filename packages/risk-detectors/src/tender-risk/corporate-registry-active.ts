/**
 * Active corporate-registry resolver — composes every ENABLED per-jurisdiction
 * provider plus the Open Corporates universal fallback into a single
 * `CorporateRegistryProvider` for `ScanOptions.corporateRegistry`.
 *
 * Each provider is independently env-gated (token / URL + its own `*_ENABLE`).
 * The master kill-switch `SHIELD_CORPORATE_REGISTRY_ENABLE=0` disables the lot
 * (bench/CI determinism — no network, vendor-graph honestly marks linkage NOT
 * ASSESSED). When at least one provider is enabled, `lookupCompany` fans out to
 * all of them and merges directors (see `composeCorporateRegistries`).
 *
 * Universality is real, not a label: a tender scan with a UK token + an Open
 * Corporates token consults BOTH Companies House (gb, first-class) and Open
 * Corporates (140+ jurisdictions fallback). Add a SAM.gov key → US entities
 * join the fan-out. Point `SHIELD_MCA_REGISTRY_URL` at your India MCA proxy →
 * India joins. Community providers registered via
 * `registerCorporateRegistryProvider(jurisdiction, p)` are included too.
 */
import type { CorporateRegistryProvider } from '../shared/types.js';
import {
  composeCorporateRegistries,
  listCorporateRegistryProviders,
  getUniversalCorporateRegistryFallback,
} from './corporate-registry-registry.js';
import { corporateRegistryEnabled, getCorporateRegistryProvider } from './open-corporates.js';
import { companiesHouseEnabled, getCompaniesHouseProvider } from './companies-house.js';
import { samGovEnabled, getSamGovProvider } from './sam-gov.js';
import { cnpjBrazilEnabled, getCnpjBrazilProvider } from './cnpj-brazil.js';
import { mcaIndiaEnabled, getMcaIndiaProvider } from './mca-india.js';

/**
 * Build the composite corporate-registry provider from every enabled source.
 * Returns null when the master kill-switch is off OR no provider is enabled —
 * in which case `vendor-graph.ts` honestly emits `director-linkage-not-assessed`.
 */
export function getActiveCorporateRegistryProvider(): CorporateRegistryProvider | null {
  if (process.env.SHIELD_CORPORATE_REGISTRY_ENABLE === '0') return null;

  const providers: CorporateRegistryProvider[] = [];
  if (companiesHouseEnabled()) providers.push(getCompaniesHouseProvider());
  if (samGovEnabled()) providers.push(getSamGovProvider());
  if (cnpjBrazilEnabled()) providers.push(getCnpjBrazilProvider());
  if (mcaIndiaEnabled()) providers.push(getMcaIndiaProvider());
  // Open Corporates universal fallback (140+ jurisdictions).
  if (corporateRegistryEnabled()) providers.push(getCorporateRegistryProvider());
  // Community-registered per-jurisdiction providers + explicit universal fallback.
  providers.push(...listCorporateRegistryProviders());
  const fb = getUniversalCorporateRegistryFallback();
  if (fb && !providers.includes(fb)) providers.push(fb);

  return composeCorporateRegistries(providers);
}

/** Whether ANY corporate-registry source is active (convenience for UIs/logs).
 *  Mirrors the master + per-provider gates used above. */
export function anyCorporateRegistryEnabled(): boolean {
  if (process.env.SHIELD_CORPORATE_REGISTRY_ENABLE === '0') return false;
  return (
    companiesHouseEnabled() ||
    samGovEnabled() ||
    cnpjBrazilEnabled() ||
    mcaIndiaEnabled() ||
    corporateRegistryEnabled() ||
    listCorporateRegistryProviders().length > 0 ||
    getUniversalCorporateRegistryFallback() !== null
  );
}

/** Human-readable list of the active corporate-registry sources (for the
 *  `shield.explain_risk` / dashboard "what was consulted" surface). */
export function activeCorporateRegistrySources(): string[] {
  if (process.env.SHIELD_CORPORATE_REGISTRY_ENABLE === '0') return [];
  const out: string[] = [];
  if (companiesHouseEnabled()) out.push('companies-house:gb');
  if (samGovEnabled()) out.push('sam-gov:us');
  if (cnpjBrazilEnabled()) out.push('brasilapi-cnpj:br');
  if (mcaIndiaEnabled()) out.push('mca-india:in');
  if (corporateRegistryEnabled()) out.push('opencorporates:world');
  for (const p of listCorporateRegistryProviders()) out.push(`${p.name}:community`);
  if (getUniversalCorporateRegistryFallback()) out.push('universal-fallback');
  return out;
}