/**
 * Universal risk-detector evidence format.
 *
 * A `RiskCase` is the artifact-scan analogue of a `PolicyDecision`: it carries
 * a cumulative risk score, a recommended action, compliance tags, a full
 * evidence/provenance tree, and a tamper-evident HMAC signature. It is a
 * SIBLING of `PolicyDecision` (not a container) because the two have different
 * load-bearing fields — a RiskCase has `artifactId`/`findings`/`caseId`, a
 * decision has `override`/`heightenedScrutiny`. Sharing the signing primitive
 * (`signRiskCase`) + the `Evidence`/`ComplianceTag`/`DecisionProvenance` types
 * keeps one evidence spine across both surfaces.
 *
 * Honesty pattern (mirrors `packages/policy-engine/src/compliance.ts`): every
 * `RiskSignal` carries a REQUIRED `confidence` (0..1) and a `citation`, and
 * every `RiskFinding` carries a `disclaimer`. Detectors emit *signals*, not
 * authoritative verdicts — the same posture as the regulatory-hint detector.
 */
import type { ComplianceTag, DecisionProvenance, Evidence } from '@jak-shield/shared';
import { DecisionAction, RiskLevel } from '@jak-shield/shared';

/** Kind of artifact a detector pack can assess. */
export type ArtifactKind = 'tender' | 'code' | 'url' | 'email' | 'document' | 'image' | 'deepfake';

/**
 * A reference to the artifact under scan. `content` holds inline text/small
 * files; `contentRefId` references content already staged with the server
 * (large PDFs). `name`/`sizeBytes` are metadata, redacted of PII before
 * signing into the canonical form.
 */
export interface ArtifactRef {
  kind: ArtifactKind;
  mimeType?: string;
  content?: string;
  contentRefId?: string;
  name?: string;
  url?: string;
  sizeBytes?: number;
}

/** A single signal raised by a detector — the atomic unit of evidence. */
export interface RiskSignal {
  /** Emitting detector + signal id, e.g. `tender-signals:short-deadline`. */
  source: string;
  /** Severity contribution to the finding's score (0..1). */
  weight: number;
  /** Short human-readable description. */
  detail: string;
  /** Input field/region that triggered it, if applicable. */
  field?: string;
  /** REQUIRED. Detector's confidence in this signal (0..1), distinct from weight. */
  confidence: number;
  /** Validators that confirmed the finding, e.g. `['regex','amount-threshold']`. */
  validators: string[];
  /** Authority/basis for the signal — mirrors `ComplianceHint.citation`. */
  citation?: string;
  /** Already-redacted snippet of the matched value. */
  sample?: string;
}

/** One detector pack's verdict on one artifact. */
export interface RiskFinding {
  detectorPack: DetectorPackName;
  /** Stable hash of the ArtifactRef (so findings across packs join on one case). */
  artifactId: string;
  signals: RiskSignal[];
  /** Aggregate 0..1 for THIS pack. */
  score: number;
  recommendedAction: DecisionAction;
  safeAlternative?: string;
  compliance: ComplianceTag[];
  /** Honesty disclaimer — what this finding does NOT establish. */
  disclaimer: string;
}

/** Names of the built-in detector packs. */
export type DetectorPackName = 'scam' | 'tender-risk' | 'code-risk' | 'url-risk' | 'deepfake';

/** The signed, aggregate verdict over an artifact — produced by `scan()`. */
export interface RiskCase {
  artifactId: string;
  artifact: ArtifactRef;
  findings: RiskFinding[];
  /** Cumulative risk 0..1 — see aggregation in `scan.ts`. */
  score: number;
  recommendedAction: DecisionAction;
  risk: RiskLevel;
  safeAlternative?: string;
  compliance: ComplianceTag[];
  provenance: DecisionProvenance;
  caseId: string;
  /** Tamper-evident HMAC — sibling of `PolicyDecision.signature`. */
  signature?: string;
}

/**
 * Watchlists injected by the control layer. Detectors read these to whitelist
 * known-good parties and flag known-bad ones. Lives behind `ScanOptions` so the
 * detector packs stay pure functions of (artifact, watchlists).
 */
export interface Watchlists {
  trustedVendors: string[];
  blockedDomains: string[];
  suspiciousPaymentAccounts: string[];
}

/** Policy mode tunes detector sensitivity + thresholds per sector. */
export type PolicyMode = 'general' | 'procurement' | 'regulated' | 'strict';

export interface PolicyModeConfig {
  mode: PolicyMode;
  /** Findings at/above this score trigger REQUIRES_APPROVAL (else just evidence). */
  approvalThreshold: number;
  /** Findings at/above this score trigger a veto BLOCK. */
  blockThreshold: number;
  /** Multiplier applied to each signal's weight before aggregation. */
  sensitivity: number;
}

/**
 * Sector preset (Phase 3). A sector is a higher-level deployment context
 * (government / healthcare / education / finance) that selects a base policy
 * mode, tightens thresholds + sensitivity for that regulatory frame, and stamps
 * every case in the tenant with the applicable compliance tags. `general` is the
 * no-sector default (no extra compliance, balanced thresholds).
 */
export type Sector = 'general' | 'government' | 'healthcare' | 'education' | 'finance';

export interface SectorPreset extends PolicyModeConfig {
  sector: Sector;
  /** Compliance tags stamped on every case in this sector (the applicable
   *  regulatory frame — e.g. HIPAA for healthcare). `general` stamps none. */
  compliance: ComplianceTag[];
  /** Human-readable note for the control-center UI. */
  description: string;
}

/**
 * A resolved domain-registration record from a registry provider (RDAP/WHOIS).
 * All fields optional — providers return what they can; `null` means the lookup
 * itself failed (offline/timeout), which detectors record honestly rather than
 * treating as "clean".
 */
export interface DomainRecord {
  domain: string;
  registrar?: string;
  /** ISO date of first registration, if known. */
  registeredAtISO?: string;
  /** Years since registration (computed). */
  yearsAgo?: number;
  /** RDAP status values, e.g. `clientHold`, `serverHold`, `redemptionPeriod`. */
  statuses?: string[];
  country?: string;
}

/**
 * Pluggable registry provider — resolves a domain to a `DomainRecord`. The
 * built-in RDAP provider (`createRdapProvider`) is free + needs no auth; a
 * hosted reputation provider can be swapped in the same way. Injected via
 * `ScanOptions.registry` so `scan()` stays a pure function of its inputs (no
 * hidden network) and benchmarks stay deterministic.
 */
export interface RegistryProvider {
  name: string;
  lookupDomain(domain: string): Promise<DomainRecord | null>;
}

/**
 * A resolved corporate-registry record (Open Corporates / MCA / GST / sanctions
 * / corporate ownership). `available: false` means the registry was not
 * configured or had no data — detectors record this honestly rather than
 * inferring "no conflict".
 */
export interface CorporateRecord {
  name: string;
  available: boolean;
  directors?: string[];
  gstin?: string;
  cin?: string;
  /** Official company number at the registry (e.g. Open Corporates
   *  company_number, UK CRN, US state ID). Distinct from India's CIN. */
  companyNumber?: string;
  /** Registry jurisdiction code (e.g. `gb`, `us_de`, `in`). */
  jurisdiction?: string;
  status?: string;
  source?: string;
  error?: string;
}

/**
 * Pluggable corporate-registry provider — resolves a vendor/company name to a
 * `CorporateRecord` (directors, company number, status). The built-in
 * `createOpenCorporatesProvider` is the real, documented free-tier integration
 * (token via `SHIELD_OPENCORPORATES_TOKEN`); India's GST/MCA registries still
 * need authenticated access and can be swapped in the same way. When no
 * provider is configured, tender-risk honestly marks director linkage NOT
 * assessed. Injected via `ScanOptions.corporateRegistry`.
 */
export interface CorporateRegistryProvider {
  name: string;
  lookupCompany(name: string): Promise<CorporateRecord | null>;
}

/** Re-export the enums detector packs use to build decisions. */
export { DecisionAction, RiskLevel };
/** Re-export Evidence so packs can construct provenance evidence directly. */
export type { Evidence, ComplianceTag, DecisionProvenance };