/**
 * Security-level gate — the decision-layer hardening that `applyTracking` in
 * `decide.ts` applies BEFORE pause/override/scrutiny. This is the one chokepoint
 * where the active `SecurityLevel` (normal / strict / paranoid / floodgate)
 * tightens a `PolicyDecision`.
 *
 * Purity: this function is PURE — it transforms + returns the decision and
 * reports whether it produced a floodgate block. The caller (`decide.ts`)
 * records the block (counter + signed audit) so the gate stays trivially
 * testable and the audit side-effect stays out of the hot path.
 *
 * Ordering in `applyTracking`:
 *   1. security gate (this)   — applied first, so a lockdown block stands
 *   2. pause-yield            — never lifts a floodgate/critical block
 *                               (floodgate-blocked-call / security-level-* are
 *                               in NEVER_PAUSABLE_RULES)
 *   3. override offer         — never offered on a lockdown block
 *                               (floodgate-blocked-call / security-level-* are
 *                               in NEVER_OVERRIDABLE_RULES + the block is
 *                               CRITICAL, which is also never overridable)
 *
 * `normal` is byte-identical to the un-gated engine — the gate returns the
 * decision untouched (no metadata annotation) so bench + existing tests are
 * not perturbed.
 */
import { DecisionAction, RiskLevel, ToolRiskClass } from '@jak-shield/shared';
import type { PolicyDecision, ToolCallRequest } from '@jak-shield/shared';
import { classifyToolRisk } from './risk-classifier.js';
import {
  getSecurityLevel,
  getSecurityLevelConfig,
  type SecurityLevelConfig,
} from '@jak-shield/risk-detectors';
import type { FloodgateBlockedCall } from '@jak-shield/risk-detectors';

export interface SecurityGateResult {
  decision: PolicyDecision;
  /** True iff the gate flipped a non-read decision to BLOCK under floodgate. */
  floodgateBlocked: boolean;
  /** Block info to record (when `floodgateBlocked`), excluding the timestamp. */
  blockInfo?: Omit<FloodgateBlockedCall, 'at'>;
}

/** Rule IDs the gate emits. */
export const FLOODGATE_BLOCK_RULE = 'floodgate-blocked-call';
export const SECURITY_LEVEL_BLOCK_RULE = 'security-level-blocked';
export const SECURITY_LEVEL_APPROVAL_RULE = 'security-level-approval';

function describeRiskClass(c: ToolRiskClass): string {
  switch (c) {
    case ToolRiskClass.READ_ONLY: return 'read-only';
    case ToolRiskClass.WRITE: return 'write';
    case ToolRiskClass.EXTERNAL_SIDE_EFFECT: return 'external-side-effect';
    case ToolRiskClass.DESTRUCTIVE: return 'destructive';
  }
}

/**
 * Apply the active security level to a decision. Called from `applyTracking`
 * on every decide() exit path. `normal` → no-op.
 */
export function applySecurityLevelGate(decision: PolicyDecision, req: ToolCallRequest): SecurityGateResult {
  // P0-7: resolve the level per-tenant so one tenant's floodgate/lockdown does
  // not affect another. Base tenants + tenants without an override inherit the
  // base posture (unchanged for local / single-tenant mode).
  const tenantId = req.context.tenantId;
  const level = getSecurityLevel(tenantId);
  if (level === 'normal') return { decision, floodgateBlocked: false };

  const cfg: SecurityLevelConfig = getSecurityLevelConfig(tenantId);
  const riskClass = classifyToolRisk(req.toolName);

  // FLOODGATE: every non-read-only path is closed. Flip ALLOW / REDACT /
  // REWRITE / REQUIRES_APPROVAL on non-reads to a hard BLOCK. Reads pass.
  if (level === 'floodgate') {
    if (riskClass !== ToolRiskClass.READ_ONLY && decision.action !== DecisionAction.BLOCK) {
      const originalAction = decision.action;
      const blocked: PolicyDecision = {
        ...decision,
        action: DecisionAction.BLOCK,
        risk: RiskLevel.CRITICAL,
        rule: FLOODGATE_BLOCK_RULE,
        reason: `Floodgate active — ${describeRiskClass(riskClass)} path "${req.toolName}" is closed. Reopen the floodgate (admin) to resume.`,
        safeAlternative: 'Reopen the floodgate (admin-only, with reason) or switch to a read-only call.',
        override: undefined,
        metadata: {
          ...(decision.metadata ?? {}),
          securityLevel: 'floodgate',
          floodgate: { blocked: true, riskClass, originalAction },
        },
      };
      return {
        decision: blocked,
        floodgateBlocked: true,
        blockInfo: {
          toolName: req.toolName,
          riskClass,
          rule: FLOODGATE_BLOCK_RULE,
          tenantId,
          reason: 'floodgate closed',
        },
      };
    }
    // Already BLOCK, or a read-only call — annotate the level only.
    return {
      decision: { ...decision, metadata: { ...(decision.metadata ?? {}), securityLevel: 'floodgate' } },
      floodgateBlocked: false,
    };
  }

  // PARANOID: hard-block DESTRUCTIVE; escalate WRITE / EXTERNAL_SIDE_EFFECT
  // ALLOWs to REQUIRES_APPROVAL. Leave existing BLOCKs alone.
  if (level === 'paranoid') {
    if (cfg.blockedRiskClasses.has(riskClass) && decision.action !== DecisionAction.BLOCK) {
      return {
        decision: {
          ...decision,
          action: DecisionAction.BLOCK,
          risk: RiskLevel.CRITICAL,
          rule: SECURITY_LEVEL_BLOCK_RULE,
          reason: `Paranoid mode — ${describeRiskClass(riskClass)} path "${req.toolName}" is hard-blocked.`,
          safeAlternative: 'Lower the security level to normal/strict, or use a non-destructive alternative.',
          override: undefined,
          metadata: { ...(decision.metadata ?? {}), securityLevel: 'paranoid' },
        },
        floodgateBlocked: false,
      };
    }
    if (cfg.approvalRiskClasses.has(riskClass) && decision.action === DecisionAction.ALLOW) {
      return {
        decision: {
          ...decision,
          action: DecisionAction.REQUIRES_APPROVAL,
          rule: SECURITY_LEVEL_APPROVAL_RULE,
          reason: `Paranoid mode — ${describeRiskClass(riskClass)} path "${req.toolName}" requires approval.`,
          metadata: { ...(decision.metadata ?? {}), securityLevel: 'paranoid' },
        },
        floodgateBlocked: false,
      };
    }
    return {
      decision: { ...decision, metadata: { ...(decision.metadata ?? {}), securityLevel: 'paranoid' } },
      floodgateBlocked: false,
    };
  }

  // STRICT: escalate HIGH-risk ALLOWs to REQUIRES_APPROVAL.
  if (level === 'strict') {
    if (decision.action === DecisionAction.ALLOW && (decision.risk === RiskLevel.HIGH || decision.risk === RiskLevel.CRITICAL)) {
      return {
        decision: {
          ...decision,
          action: DecisionAction.REQUIRES_APPROVAL,
          rule: SECURITY_LEVEL_APPROVAL_RULE,
          reason: `Strict mode — ${decision.risk}-risk call "${req.toolName}" requires approval.`,
          metadata: { ...(decision.metadata ?? {}), securityLevel: 'strict' },
        },
        floodgateBlocked: false,
      };
    }
    return {
      decision: { ...decision, metadata: { ...(decision.metadata ?? {}), securityLevel: 'strict' } },
      floodgateBlocked: false,
    };
  }

  return { decision, floodgateBlocked: false };
}