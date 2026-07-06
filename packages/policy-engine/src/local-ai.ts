/**
 * Optional local-AI risk booster — a FUTURE-READY interface only.
 *
 * Hard rules (the user's spec):
 *   1. Disabled by default. Off unless `JAK_LOCAL_AI_ENABLED=true` AND
 *      `SHIELD_LOCAL_AI_URL` is set. No env var → no booster, full stop.
 *   2. No model is downloaded. No local-AI runtime is installed. This module
 *      ships ZERO new dependencies — it uses the platform `fetch` already
 *      present in Node 18+. Nothing to npm-install, nothing to download.
 *   3. The booster is ASYNC and lives in the evaluate layer only. It is NEVER
 *      called from the sync `decide()` pipeline, so the deterministic engine
 *      stays deterministic and bench-able regardless of this feature.
 *   4. The booster can ONLY ESCALATE risk. It may raise the risk level on a
 *      non-block decision and may convert an ALLOW into a REQUIRES_APPROVAL.
 *      It can NEVER lower risk, NEVER un-block, NEVER convert a block into an
 *      allow, and it is NEVER consulted on a decision that is already a BLOCK
 *      (so it cannot "allow a blocked action" by construction).
 *
 * Why an interface and not an integration: this is a seam. Operators who later
 * stand up a local model (Ollama, vLLM, an on-prem gateway) point `SHIELD_LOCAL_AI_URL`
 * at it and flip the flag. Until then `getLocalAiBooster()` returns `null` and
 * the evaluate layer short-circuits — zero cost, zero behaviour change.
 */
import { DecisionAction, RiskLevel } from '@jak-shield/shared';
import type { PolicyDecision, ToolCallRequest } from '@jak-shield/shared';

/** Advisory returned by a local-AI booster. All fields optional + escalate-only. */
export interface LocalAiAdvice {
  /** Raise the decision's risk to at least this level (never lowers). */
  escalateToRisk?: RiskLevel;
  /** Force an ALLOW to become REQUIRES_APPROVAL. Ignored on non-ALLOW decisions. */
  requireApproval?: boolean;
  /** Human-readable reason for the escalation (audit-logged). */
  reason?: string;
}

/** A pluggable local-AI booster. Implementations MUST be escalate-only. */
export interface LocalAiBooster {
  /** Consult the booster. Returns null/undefined to leave the decision as-is. */
  advise(req: ToolCallRequest, decision: PolicyDecision): Promise<LocalAiAdvice | null>;
}

const RISK_RANK: Record<RiskLevel, number> = {
  [RiskLevel.LOW]: 1,
  [RiskLevel.MEDIUM]: 2,
  [RiskLevel.HIGH]: 3,
  [RiskLevel.CRITICAL]: 4,
};

/**
 * Apply a booster's advice to a decision. Escalate-only, by construction:
 *   - BLOCK decisions are returned UNCHANGED (booster is never consulted on
 *     blocks, and even if advice is passed it cannot modify a block).
 *   - risk is only ever raised, never lowered.
 *   - ALLOW may become REQUIRES_APPROVAL; never the reverse.
 *   - No new action can become ALLOW, REDACT, REWRITE, or BLOCK from here.
 *
 * This function is pure — no I/O, no audit side-effect. The caller logs.
 */
export function applyLocalAiAdvice(decision: PolicyDecision, advice: LocalAiAdvice | null | undefined): PolicyDecision {
  if (!advice) return decision;
  // A block is final. The booster never touches it.
  if (decision.action === DecisionAction.BLOCK) return decision;

  let { action, risk } = decision;
  const notes: string[] = [];

  if (advice.escalateToRisk && RISK_RANK[advice.escalateToRisk] > RISK_RANK[risk]) {
    risk = advice.escalateToRisk;
    notes.push(`local-ai raised risk to ${advice.escalateToRisk}`);
  }
  if (advice.requireApproval && action === DecisionAction.ALLOW) {
    action = DecisionAction.REQUIRES_APPROVAL;
    notes.push('local-ai converted ALLOW to REQUIRES_APPROVAL');
  }
  if (notes.length === 0) return decision;

  return {
    ...decision,
    action,
    risk,
    rule: action === DecisionAction.REQUIRES_APPROVAL && decision.action === DecisionAction.ALLOW
      ? 'local-ai-escalation'
      : decision.rule,
    reason: advice.reason ? `${decision.reason} | local-ai: ${advice.reason}` : decision.reason,
    metadata: {
      ...(decision.metadata ?? {}),
      localAi: { escalated: true, notes, originalAction: decision.action, originalRisk: decision.risk },
    },
  };
}

let cachedBooster: LocalAiBooster | null | undefined;

/**
 * Resolve the active booster. Returns `null` when the feature is off (the
 * default). Pure env-gating, no install, no download, no network on hot path.
 */
export function getLocalAiBooster(): LocalAiBooster | null {
  if (cachedBooster !== undefined) return cachedBooster;
  const enabled = process.env.JAK_LOCAL_AI_ENABLED === 'true';
  const url = process.env.SHIELD_LOCAL_AI_URL?.trim();
  if (!enabled || !url) {
    cachedBooster = null;
    return null;
  }
  cachedBooster = new HttpLocalAiBooster(url);
  return cachedBooster;
}

/**
 * Reference implementation: POSTs the (redacted) request + current decision to
 * an operator-supplied endpoint and expects `{ escalateToRisk?, requireApproval?, reason? }`
 * back. Uses platform `fetch` only — no new dependency. Failures are swallowed
 * and treated as "no advice" so a flaky local model never breaks the gateway.
 */
export class HttpLocalAiBooster implements LocalAiBooster {
  constructor(private readonly url: string) {}

  async advise(req: ToolCallRequest, decision: PolicyDecision): Promise<LocalAiAdvice | null> {
    try {
      const ctrl = new AbortController();
      const timeout = setTimeout(() => ctrl.abort(), 1500);
      const res = await fetch(this.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          toolName: req.toolName,
          // Send only the decision verdict, never raw args — the booster is
          // advisory and the gateway has already redacted args upstream.
          decision: { action: decision.action, risk: decision.risk, rule: decision.rule },
          tenantId: req.context.tenantId,
        }),
        signal: ctrl.signal,
      });
      clearTimeout(timeout);
      if (!res.ok) return null;
      const data = (await res.json()) as Partial<LocalAiAdvice>;
      // Sanitize: only accept escalate-only fields, drop anything else.
      const advice: LocalAiAdvice = {};
      if (data.escalateToRisk && typeof data.escalateToRisk === 'string' && RISK_RANK[data.escalateToRisk as RiskLevel] !== undefined) {
        advice.escalateToRisk = data.escalateToRisk as RiskLevel;
      }
      if (typeof data.requireApproval === 'boolean') advice.requireApproval = data.requireApproval;
      if (typeof data.reason === 'string') advice.reason = data.reason;
      return advice;
    } catch {
      // Network error / timeout / bad JSON — never break the gateway.
      return null;
    }
  }
}

/** Test-only: reset the cached booster so env changes take effect. */
export function __resetLocalAiBoosterForTests(): void {
  cachedBooster = undefined;
}