/**
 * `scan()` — the artifact-scan orchestrator, analogue of `decide()` for tool
 * calls. ASYNC (it may parse PDFs / do I/O) and lives behind the `shield.scan_*`
 * MCP tools. It is deliberately NOT called inside `decide()`: the `decide()`
 * bridge consumes a pre-computed `RiskFinding[]` (sync, O(n)) to keep the p95
 * decision path intact.
 *
 * Aggregation follows the same `Math.max` precedent `decide.ts` uses everywhere
 * (a single strong signal must not be averaged away), plus a veto rule: a
 * finding at/above the block threshold that recommends BLOCK forces a case-level
 * BLOCK. Otherwise the precedence is BLOCK > REQUIRES_APPROVAL > REDACT > ALLOW.
 */
import { createHash } from 'node:crypto';
import { newId, signRiskCase } from '@jak-shield/core';
import type { ComplianceTag, DecisionProvenance, Evidence } from '@jak-shield/shared';
import { DecisionAction, RiskLevel } from '@jak-shield/shared';
import { selectDetectors } from './registry.js';
import type {
  ArtifactKind,
  ArtifactRef,
  CorporateRegistryProvider,
  DetectorPackName,
  PolicyModeConfig,
  RegistryProvider,
  RiskCase,
  RiskFinding,
  RiskSignal,
  Sector,
  Watchlists,
} from './types.js';
import type { BidHistoryStore } from '../tender-risk/bid-history.js';
import { resolvePolicyMode } from './policy-mode.js';
import { resolveSectorPreset, getCurrentSector } from './sector.js';

export interface ScanOptions {
  /** Restrict to specific packs; default = infer from artifact.kind. */
  packs?: DetectorPackName[];
  tenantId?: string;
  /** Watchlists injected by the control layer. */
  watchlists?: Watchlists;
  /** Policy mode tunes sensitivity + thresholds. Default `general`. */
  policyMode?: PolicyModeConfig['mode'];
  /** Sector preset overrides policy mode when set (a sector selects a base mode
   *  + tightens thresholds + stamps the case with the sector's compliance tags).
   *  When absent, the process-wide cached sector is used (set via
   *  `shield.set_sector`); failing that, the policy mode is used. */
  sector?: Sector;
  /** Override the resolved policy config (advanced). */
  policyConfig?: PolicyModeConfig;
  /** Optional domain-registry provider (RDAP/WHOIS) for real registration-age signals. */
  registry?: RegistryProvider;
  /** Optional corporate-registry provider (MCA/GST) for tender vendor-graph signals. */
  corporateRegistry?: CorporateRegistryProvider;
  /** Optional bid-history store for tender cross-tender collusion analysis.
   *  Falls back to the process singleton (env-gated) when absent. */
  bidHistory?: BidHistoryStore;
}

const EMPTY_WATCHLISTS: Watchlists = {
  trustedVendors: [],
  blockedDomains: [],
  suspiciousPaymentAccounts: [],
};

/** Stable hash of an artifact so findings across packs join on one case id. */
export function artifactIdFor(artifact: ArtifactRef): string {
  const canon = [
    artifact.kind,
    artifact.mimeType ?? '',
    artifact.content ?? '',
    artifact.contentRefId ?? '',
    artifact.url ?? '',
    artifact.name ?? '',
    String(artifact.sizeBytes ?? ''),
  ].join('|');
  return `art_${createHash('sha256').update(canon).digest('hex').slice(0, 24)}`;
}

function scoreToRiskLevel(score: number): RiskLevel {
  if (score >= 0.9) return RiskLevel.CRITICAL;
  if (score >= 0.7) return RiskLevel.HIGH;
  if (score >= 0.4) return RiskLevel.MEDIUM;
  return RiskLevel.LOW;
}

function signalToEvidence(sig: RiskSignal): Evidence {
  return {
    source: sig.source,
    weight: sig.weight,
    detail: sig.detail,
    field: sig.field,
    confidence: sig.confidence,
    validators: sig.validators,
    sample: sig.sample,
  };
}

/**
 * Aggregate findings into a case verdict. Veto-by-pack: any finding at/above
 * the block threshold recommending BLOCK forces BLOCK. Otherwise take the max
 * score and the strongest action by precedence.
 */
function aggregate(findings: RiskFinding[], cfg: PolicyModeConfig): {
  score: number;
  recommendedAction: DecisionAction;
  compliance: ComplianceTag[];
  safeAlternative?: string;
} {
  let maxScore = 0;
  let veto: RiskFinding | null = null;
  let top: RiskFinding | null = null;
  for (const f of findings) {
    if (f.score > maxScore) {
      maxScore = f.score;
      top = f;
    }
    if (f.score >= cfg.blockThreshold && f.recommendedAction === DecisionAction.BLOCK) veto = f;
  }
  const compliance = [...new Set(findings.flatMap((f) => f.compliance))];
  const safeAlternative = (veto ?? top)?.safeAlternative;

  if (veto) return { score: maxScore, recommendedAction: DecisionAction.BLOCK, compliance, safeAlternative };

  // Precedence among non-veto findings: BLOCK > REQUIRES_APPROVAL > REDACT > ALLOW.
  const actionRank: Record<DecisionAction, number> = {
    [DecisionAction.BLOCK]: 4,
    [DecisionAction.REQUIRES_APPROVAL]: 3,
    [DecisionAction.REDACT]: 2,
    [DecisionAction.REWRITE]: 1,
    [DecisionAction.ALLOW]: 0,
  };
  let bestAction = DecisionAction.ALLOW;
  let bestRank = -1;
  for (const f of findings) {
    const r = actionRank[f.recommendedAction] ?? 0;
    if (r > bestRank) {
      bestRank = r;
      bestAction = f.recommendedAction;
    }
  }
  // Threshold gating: a finding below the approval threshold should not on its
  // own escalate beyond ALLOW — its signals are still recorded as evidence.
  if (maxScore < cfg.approvalThreshold && bestAction !== DecisionAction.BLOCK) {
    bestAction = DecisionAction.ALLOW;
  }
  return { score: maxScore, recommendedAction: bestAction, compliance, safeAlternative };
}

export async function scan(artifact: ArtifactRef, options: ScanOptions = {}): Promise<RiskCase> {
  // Sector resolution: an explicit `options.sector` wins; else the process-wide
  // cached sector (set via `shield.set_sector`) applies when it is not
  // `general`; else fall back to the policy mode. A sector preset IS a
  // `PolicyModeConfig` (it extends one), so it drives aggregation directly. An
  // advanced `policyConfig` override still wins over everything.
  //
  // P1-20: in multi-tenant mode (a `tenantId` is present) the process-wide
  // cached sector is NOT consulted — it is a single-tenant (stdio / CLI)
  // convenience, and falling back to it would leak one tenant's sector to
  // another. Per-tenant sector must arrive via `options.sector` (the MCP scan
  // handlers load it per tenant); with no tenant it behaves exactly as before.
  const cachedSector = options.tenantId ? undefined : getCurrentSector();
  const sector: Sector | undefined =
    options.sector ?? (cachedSector !== 'general' ? cachedSector : undefined);
  const sectorPreset = sector ? resolveSectorPreset(sector) : null;
  const cfg: PolicyModeConfig =
    options.policyConfig ??
    (sectorPreset ?? resolvePolicyMode(options.policyMode ?? 'general'));
  const watchlists = options.watchlists ?? EMPTY_WATCHLISTS;
  const artifactId = artifactIdFor(artifact);

  const packs = selectDetectors(artifact.kind as ArtifactKind, options.packs);
  const findings: RiskFinding[] = [];
  const packErrors: Array<{ pack: string; error: string }> = [];
  for (const pack of packs) {
    try {
      const finding = await pack.run(artifact, { watchlists, tenantId: options.tenantId, registry: options.registry, corporateRegistry: options.corporateRegistry, bidHistory: options.bidHistory });
      // Sensitivity multiplier: scale every signal's weight contribution to the
      // pack score, then re-clamp. Applied here so packs stay mode-agnostic.
      if (cfg.sensitivity !== 1) {
        finding.score = Math.min(1, finding.score * cfg.sensitivity);
        for (const sig of finding.signals) sig.weight = Math.min(1, sig.weight * cfg.sensitivity);
      }
      finding.artifactId = artifactId;
      findings.push(finding);
    } catch (err) {
      // P1-9: a single failing pack must not sink the whole scan (fail OPEN for
      // availability), but its failure is now RECORDED on the case instead of
      // being swallowed by an empty catch. The gap is auditable: a reader of
      // the case can see which pack produced no finding and why.
      packErrors.push({ pack: pack.name, error: (err as Error).message ?? String(err) });
    }
  }

  const { score, recommendedAction, compliance, safeAlternative } = aggregate(findings, cfg);
  // Stamp the case with the sector's applicable compliance tags (the regulatory
  // frame for this tenant), unioned with the content-derived tags from findings.
  const caseCompliance = sectorPreset && sectorPreset.compliance.length
    ? [...new Set([...compliance, ...sectorPreset.compliance])]
    : compliance;
  const evidence: Evidence[] = findings.flatMap((f) => f.signals.map(signalToEvidence));
  const provenance: DecisionProvenance = {
    evidence,
    decidedBy: `scan:${packs.map((p) => p.name).join(',') || 'none'}`,
    aggregateRiskScore: Math.min(1, score),
    ...(packErrors.length ? { packErrors } : {}),
  };

  const caseId = newId('case');
  const draft: Omit<RiskCase, 'signature'> = {
    artifactId,
    artifact,
    findings,
    score,
    recommendedAction,
    risk: scoreToRiskLevel(score),
    safeAlternative,
    compliance: caseCompliance,
    provenance,
    caseId,
  };
  return signRiskCase<RiskCase>(draft as RiskCase);
}

/** Re-export for callers that want to verify a case signature. */
export { signRiskCase } from '@jak-shield/core';