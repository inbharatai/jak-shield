/**
 * @jak-shield/risk-detectors — universal risk detection layer.
 *
 * Importing this package registers every detector pack (side-effect imports
 * below) so a single `import '@jak-shield/risk-detectors'` wires the registry,
 * and exports the standard types + `scan()` orchestrator. Detector packs stay
 * decoupled from `policy-engine`; the one-directional bridge is `policy-engine`
 * importing the `RiskFinding` *type* only (see `decide()` stage 5.5).
 */
export * from './shared/index.js';

// Deepfake provider pluggability (Phase 2): local forensics is the default; a
// hosted neural provider can be swapped in via `setDefaultDeepfakeProvider`.
export {
  registerDeepfakeProvider,
  setDefaultDeepfakeProvider,
  getDeepfakeProvider,
  listDeepfakeProviders,
  type DeepfakeProvider,
  type DeepfakeProviderInput,
} from './deepfake/provider.js';
export { setKnownDeepfakeBank, LOCAL_FORENSICS_DISCLAIMER } from './deepfake/local-forensics.js';
export { perceptualHash, hammingDistanceHex } from './deepfake/forensics.js';
// url-risk RDAP registry provider (Phase 2): real registration-age + status signals.
export { createRdapProvider, parseRdap, getRdapProvider, rdapEnabled } from './url-risk/rdap.js';
// tender-risk Open Corporates corporate-registry provider (Phase 3): real
// director / common-ownership linkage via the free-tier Open Corporates API
// (token via SHIELD_OPENCORPORATES_TOKEN). Honest "not assessed" when no token.
export {
  createOpenCorporatesProvider,
  getCorporateRegistryProvider,
  corporateRegistryEnabled,
} from './tender-risk/open-corporates.js';
// Universal per-jurisdiction corporate-registry providers (v0.4): real, env-gated
// first-class providers consulted IN ADDITION to the Open Corporates universal
// fallback. Each is independent + honest-null when its token/URL is absent.
export {
  createCompaniesHouseProvider,
  getCompaniesHouseProvider,
  companiesHouseEnabled,
} from './tender-risk/companies-house.js';
export {
  createSamGovProvider,
  getSamGovProvider,
  samGovEnabled,
} from './tender-risk/sam-gov.js';
export {
  createCnpjBrazilProvider,
  getCnpjBrazilProvider,
  cnpjBrazilEnabled,
} from './tender-risk/cnpj-brazil.js';
export {
  createMcaIndiaProvider,
  getMcaIndiaProvider,
  mcaIndiaEnabled,
} from './tender-risk/mca-india.js';
// Jurisdiction-keyed registry + composite resolver + active-source helpers.
// `getActiveCorporateRegistryProvider()` composes every enabled provider into
// the single `ScanOptions.corporateRegistry` slot; community providers register
// via `registerCorporateRegistryProvider(jurisdiction, provider)`.
export {
  registerCorporateRegistryProvider,
  selectCorporateRegistryProvider,
  setUniversalCorporateRegistryFallback,
  getUniversalCorporateRegistryFallback,
  listCorporateRegistryJurisdictions,
  listCorporateRegistryProviders,
  resolveCorporateRegistries,
  composeCorporateRegistries,
  clearCorporateRegistryRegistry,
} from './tender-risk/corporate-registry-registry.js';
export {
  getActiveCorporateRegistryProvider,
  anyCorporateRegistryEnabled,
  activeCorporateRegistrySources,
} from './tender-risk/corporate-registry-active.js';
// Sector presets (Phase 3): a higher-level deployment context (government /
// healthcare / education / finance) that selects a base policy mode, tightens
// thresholds + sensitivity, and stamps cases with the sector's compliance tags.
export {
  resolveSectorPreset,
  setCurrentSector,
  getCurrentSector,
  effectiveSector,
  SECTORS,
  loadTenantSectorOpt,
  saveTenantSectorOpt,
  type Sector,
  type SectorPreset,
} from './shared/sector.js';
// Risk-case evidence report builder (Phase 2): pure JSON/text export feeding the
// REST /api/risk/report (JSON/PDF/text) surface + shield.export_report MCP tool.
export {
  buildRiskReport,
  riskReportToJson,
  riskReportToText,
  type RiskReport,
  type RiskReportFinding,
  type RiskReportSignal,
} from './report/report.js';
// Pull-request diff parser (Phase 2): per-file added-text extraction for the
// GitHub PR risk-review CLI + Action.
export { parsePullDiff, scannableFiles, type ParsedDiffFile } from './code-risk/diff-parser.js';
// Tender bid-history store (Phase 3): the per-tenant offline memory the
// bid-pattern collusion engine learns from. Inject a durable sink (e.g. a
// Prisma-backed store from approval-gateway) via `setBidHistoryStore`, or let
// the env-gated JSON-file / in-memory default resolve.
export {
  setBidHistoryStore,
  getBidHistoryStore,
  resolveBidHistoryStore,
  bidHistoryEnabled,
  normalizeBidderName,
  tenderFingerprint,
  bidIdFor,
  InMemoryBidHistoryStore,
  JsonFileBidHistoryStore,
  __resetBidHistoryForTests,
  type Bidder,
  type BidRecord,
  type BidHistoryStore,
} from './tender-risk/bid-history.js';

// Side-effect: self-register each detector pack with the registry.
import './url-risk/index.js';
import './code-risk/index.js';
import './scam/index.js';
import './tender-risk/index.js';
import './deepfake/index.js';
// Side-effect: register the default local-forensics deepfake provider so the
// deepfake pack runs real on-device forensics out of the box (Phase 2).
import './deepfake/local-forensics.js';