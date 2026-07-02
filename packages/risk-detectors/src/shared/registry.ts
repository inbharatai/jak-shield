/**
 * Detector-pack registry — mirrors the connector registry pattern
 * (`packages/connectors/registry/src/index.ts`). Each pack self-registers in
 * its `index.ts`; the root `packages/risk-detectors/src/index.ts` imports them
 * for side effects so a single import of `@jak-shield/risk-detectors` wires all
 * packs.
 */
import type { ArtifactKind, ArtifactRef, CorporateRegistryProvider, DetectorPackName, RiskFinding, RegistryProvider, Watchlists } from './types.js';
import type { BidHistoryStore } from '../tender-risk/bid-history.js';

export interface ScanContext {
  watchlists: Watchlists;
  /** Tenant id for tenant-scoped watchlist lookups (future). */
  tenantId?: string;
  /** Optional domain-registry provider (RDAP/WHOIS) for url-risk. */
  registry?: RegistryProvider;
  /** Optional corporate-registry provider (MCA/GST) for tender-risk vendor-graph. */
  corporateRegistry?: CorporateRegistryProvider;
  /** Optional bid-history store for tender-risk cross-tender collusion analysis.
   *  When absent, the process singleton (env-gated JSON-file / in-memory) is
   *  used; tests inject an in-memory store for isolation. */
  bidHistory?: BidHistoryStore;
}

export interface DetectorPack {
  name: DetectorPackName;
  /** Which artifact kinds this pack handles. */
  matches: (kind: ArtifactKind) => boolean;
  /** Run the pack against an artifact. Sync or async. */
  run: (artifact: ArtifactRef, ctx: ScanContext) => Promise<RiskFinding> | RiskFinding;
}

const packs = new Map<DetectorPackName, DetectorPack>();

export function registerDetectorPack(pack: DetectorPack): void {
  packs.set(pack.name, pack);
}

export function getDetectorPack(name: DetectorPackName): DetectorPack | undefined {
  return packs.get(name);
}

/** Select packs that match a kind, optionally restricted to an explicit allow-list. */
export function selectDetectors(kind: ArtifactKind, allow?: DetectorPackName[]): DetectorPack[] {
  const all = [...packs.values()];
  return all.filter((p) => (allow ? allow.includes(p.name) : true) && p.matches(kind));
}

export function listDetectorPacks(): DetectorPackName[] {
  return [...packs.keys()];
}

export function clearDetectorRegistry(): void {
  packs.clear();
}