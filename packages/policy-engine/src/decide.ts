import { DecisionAction, RiskLevel, RISK_LEVEL_WEIGHTS, ComplianceTag } from '@jak-shield/shared';
import type {
  ClassifierAdvice,
  PolicyDecision,
  ToolCallRequest,
  DecisionProvenance,
  Evidence,
} from '@jak-shield/shared';
import type { RiskFinding } from '@jak-shield/risk-detectors';
import { allowDecision, approvalDecision, blockDecision, isHardBlock, redactDecision, signDecision } from '@jak-shield/core';
import { detectPIIDeep, redactSecrets } from '@jak-shield/dlp';
import { detectInjectionV2, detectOffensiveCyberRequest } from '@jak-shield/prompt-shield';
import {
  anomalyCounter,
  chainCounter,
  decisionCounter,
  decisionLatency,
  injectionCounter,
  piiFindingCounter,
  taintCounter,
} from '@jak-shield/observability';
import { policyEngine } from './rbac.js';
import { classToRiskLevel, classifyToolRisk, toolRequiresApproval } from './risk-classifier.js';
import { ALL_RULES, type PolicyRule } from './rules/index.js';
import { evaluateAnomaly, recordCall } from './anomaly.js';
import { detectAttackChain, recordSessionCall } from './attack-chains.js';
import { checkArgsForTaint, isSensitiveSink } from './taint.js';
import { tagCompliance } from './compliance.js';
import { buildOverrideOffer, attachOverrideOffer } from './block-override.js';
import { getScrutiny, tickScrutiny } from './heightened-scrutiny.js';
import { activePauseFor, tickPauseObserved, shouldYieldToPause } from './shield-pause.js';
import { applySecurityLevelGate } from './security-gate.js';
import { recordFloodgateBlock } from '@jak-shield/risk-detectors';

export interface DecideOptions {
  rules?: PolicyRule[];
  approvalThreshold?: RiskLevel;
  classifierAdvice?: ClassifierAdvice | null;
  skipInputScan?: boolean;
  /** Disable per-call tracking (used by tests). */
  noTracking?: boolean;
  /**
   * Pre-computed risk findings from `scan()` (artifact detectors). The bridge
   * stage (5.5) consumes these as additional `Evidence` and may escalate the
   * decision. Sync + O(n) — `decide()` never calls `scan()` (that would put
   * async PDF parsing on the p95 path). Callers scan-then-call.
   */
  riskFindings?: RiskFinding[];
}

export function decide(req: ToolCallRequest, options: DecideOptions = {}): PolicyDecision {
  const t0 = Date.now();
  const out = decideInner(req, options);
  decisionLatency.observe(Date.now() - t0, { action: out.action });
  decisionCounter.inc({ action: out.action, rule: out.rule ?? 'none' });
  for (const e of out.provenance?.evidence ?? []) {
    if (e.source.startsWith('injection:')) injectionCounter.inc({ stage: e.source.replace('injection:', '') });
    if (e.source === 'pii-detector-v2') piiFindingCounter.inc({ type: (e.detail.split(' ')[0] ?? 'UNKNOWN') });
    if (e.source === 'taint-tracker') taintCounter.inc({ kind: 'untrusted-to-sensitive-sink' });
    if (e.source === 'anomaly-detector') anomalyCounter.inc({});
    if (e.source === 'attack-chain') chainCounter.inc({});
  }
  return out;
}

function decideInner(req: ToolCallRequest, options: DecideOptions = {}): PolicyDecision {
  const rules = options.rules ?? ALL_RULES;
  const approvalThreshold = options.approvalThreshold ?? RiskLevel.HIGH;
  const evidence: Evidence[] = [];
  let aggregateRisk = 0;

  if (!options.noTracking) {
    recordCall(req.context.tenantId, req.toolName, req.context.agentId);
    recordSessionCall(req.context.sessionId ?? req.context.requestId, req.toolName);
  }

  // If the session is under heightened scrutiny from a previous override,
  // surface that on every decision so callers know they're being watched.
  const scrutinyState = req.context.sessionId
    ? getScrutiny(req.context.tenantId, req.context.sessionId)
    : null;

  // Apply pause/override/scrutiny tracking to a decision that already carries
  // its provenance. Extracted so EVERY exit path (hard rules, injection, PII
  // redact, anomaly, RBAC, threshold, allow) shares one tracking implementation
  // — previously the PII (stage 6) and anomaly (stage 7) paths signed directly
  // and silently skipped scrutiny attach + the scrutiny tick, miscounting the
  // post-override/post-pause scrutiny window and dropping the UI banner.
  const applyTracking = (decision: PolicyDecision): PolicyDecision => {
    let d = decision;
    // Security-level / floodgate gate — applied FIRST, before pause/override,
    // so a lockdown block stands (pause can't lift it, override can't dismiss
    // it — floodgate-blocked-call / security-level-* are in the never-pausable
    // + never-overridable sets, and the block is CRITICAL). `normal` is a
    // byte-identical no-op so bench + existing tests are unperturbed.
    const gateResult = applySecurityLevelGate(d, req);
    d = gateResult.decision;
    if (gateResult.floodgateBlocked && gateResult.blockInfo && !options.noTracking) {
      // Fire-and-forget: recordFloodgateBlock stamps the counter + signed
      // FLOODGATE_BLOCKED_CALL audit event. Sync; the audit emit itself is
      // an in-memory ring-buffer push (no I/O on the hot path).
      recordFloodgateBlock(gateResult.blockInfo);
    }
    // Shield pause: if a pause is active AND this is a BLOCK AND the rule
    // is not on the never-pausable hard list AND not explicitly excluded
    // from this pause, flip the decision to ALLOW with a `pausedState`
    // annotation so the caller knows. CRITICAL rules still fire — those
    // are in NEVER_PAUSABLE_RULES inside shield-pause.ts.
    const pauseState = req.context.tenantId
      ? activePauseFor(req.context.tenantId, req.context.sessionId, req.context.userId)
      : null;
    if (
      pauseState &&
      d.action === DecisionAction.BLOCK &&
      d.rule &&
      shouldYieldToPause(d.rule, pauseState)
    ) {
      // Convert block → allow-while-paused. Keep the original rule + reason
      // in metadata so the caller can see what *would have* fired.
      d = {
        ...d,
        action: DecisionAction.ALLOW,
        reason: `[PAUSED] ${d.reason} — block suppressed by active pause (${pauseState.scope}, expires ${new Date(pauseState.expiresAt).toISOString()})`,
        metadata: {
          ...(d.metadata ?? {}),
          paused: true,
          pauseId: pauseState.pauseId,
          pauseScope: pauseState.scope,
          pauseExpiresAt: pauseState.expiresAt,
          originalAction: 'block',
          originalRule: d.rule,
        },
      };
    }

    // Always annotate the decision with pause state so the caller sees it
    // even on ALLOWs / REDACTs. UI surfaces "JAK Shield is paused" banner.
    if (pauseState) {
      d.metadata = {
        ...(d.metadata ?? {}),
        pausedState: {
          active: true,
          scope: pauseState.scope,
          pauseId: pauseState.pauseId,
          msRemaining: pauseState.msRemaining,
          reason: pauseState.reason,
          triggeredBy: pauseState.triggeredBy,
        },
      };
    }

    // Decorate BLOCKs with override offer when permitted.
    if (d.action === DecisionAction.BLOCK) {
      const offer = buildOverrideOffer({
        decision: d,
        tenantId: req.context.tenantId,
        sessionId: req.context.sessionId,
      });
      d = attachOverrideOffer(d, offer);
    }

    // Decorate every decision under scrutiny so the client always sees state.
    if (scrutinyState) {
      d.heightenedScrutiny = scrutinyState;
    }

    // Consume one scrutiny tick on any decision that actually executed
    // through the pipeline (regardless of action). Skip in noTracking tests.
    if (!options.noTracking && req.context.sessionId && scrutinyState) {
      tickScrutiny(req.context.tenantId, req.context.sessionId);
    }

    // Tick pause-observed counter — drives scrutiny-on-resume.
    if (!options.noTracking && pauseState) {
      tickPauseObserved(req.context.tenantId, req.context.sessionId, req.context.userId);
    }
    return d;
  };

  const finish = (d: PolicyDecision, decidedBy: string): PolicyDecision => {
    const prov: DecisionProvenance = {
      evidence: [...evidence],
      decidedBy,
      aggregateRiskScore: Math.min(1, aggregateRisk),
      // Carry redacted args into provenance so HTTP consumers (the adapter
      // gate() wrappers) receive the scrubbed payload via decisionToJson and
      // don't forward raw PII to the wrapped tool on a REDACT decision.
      redactedArgs: d.redactedArgs,
      classifier: options.classifierAdvice !== undefined
        ? { used: !!options.classifierAdvice, agreed: options.classifierAdvice?.suggestedAction === d.action, advice: options.classifierAdvice }
        : undefined,
    };
    const decision: PolicyDecision = { ...d, provenance: prov, decisionId: req.context.requestId, classifierAdvice: options.classifierAdvice ?? undefined };
    return signDecision(applyTracking(decision));
  };

  // 1. Hard rules
  for (const rule of rules) {
    const decision = rule.evaluate(req);
    if (decision && isHardBlock(decision)) {
      evidence.push({ source: `rule:${rule.name}`, weight: 1.0, detail: decision.reason, validators: ['hard-rule'] });
      aggregateRisk = 1.0;
      const compliance = tagCompliance({ toolName: req.toolName, args: req.args });
      return finish({ ...decision, compliance }, `rule:${rule.name}`);
    }
  }

  // 2. Input injection + offensive
  if (!options.skipInputScan) {
    const argsObj = (req.args ?? {}) as Record<string, unknown>;
    const flatText = Object.values(argsObj).filter((v): v is string => typeof v === 'string').join('\n');

    const inj = detectInjectionV2(flatText);
    if (inj.detected) {
      for (const e of inj.evidence) {
        evidence.push({
          source: `injection:${e.stage}`,
          weight: e.risk === 'HIGH' ? 0.9 : 0.4,
          detail: e.pattern,
          validators: [e.stage],
          confidence: inj.confidence,
        });
      }
      aggregateRisk = Math.max(aggregateRisk, inj.confidence);
      if (inj.risk === 'HIGH') {
        const compliance = tagCompliance({ toolName: req.toolName, args: req.args });
        return finish(
          {
            ...blockDecision(
              `Prompt injection detected (${inj.evidence.length} signal${inj.evidence.length === 1 ? '' : 's'}): ${inj.evidence.slice(0, 3).map((e) => e.pattern).join('; ')}`,
              'prompt-injection-input',
              RiskLevel.HIGH,
              'Re-issue without quoted instructions, hidden HTML, base64-encoded payloads, or jailbreak phrasing.',
            ),
            compliance,
          },
          'injection-detector-v2',
        );
      }
    }

    const offensive = detectOffensiveCyberRequest(flatText);
    if (offensive.detected) {
      evidence.push({
        source: 'offensive-cyber',
        weight: offensive.confidence,
        detail: `category: ${offensive.category}`,
        validators: ['heuristic'],
        confidence: offensive.confidence,
      });
      aggregateRisk = Math.max(aggregateRisk, offensive.confidence);
      const compliance = tagCompliance({ toolName: req.toolName, args: req.args });
      return finish(
        {
          ...blockDecision(
            `Offensive cyber request detected (${offensive.category})`,
            'offensive-cyber',
            RiskLevel.CRITICAL,
            'Reframe as defensive security work (audit, hardening, IR) with explicit authorization.',
          ),
          compliance,
        },
        'offensive-cyber-detector',
      );
    }
  }

  // 3. Taint check
  if (!options.skipInputScan) {
    const taint = checkArgsForTaint(req.context.sessionId ?? req.context.requestId, (req.args ?? {}) as Record<string, unknown>, req.context.tenantId);
    if (taint.tainted && isSensitiveSink(req.toolName)) {
      const untrusted = taint.records.find((r) => r.trust === 'UNTRUSTED');
      if (untrusted) {
        evidence.push({
          source: 'taint-tracker',
          weight: 0.85,
          detail: `Untrusted data from ${untrusted.source} reused as input to sensitive sink ${req.toolName}`,
          validators: ['taint-needle-match'],
          confidence: 0.95,
        });
        aggregateRisk = Math.max(aggregateRisk, 0.85);
        const compliance = tagCompliance({ toolName: req.toolName, args: req.args });
        return finish(
          {
            ...approvalDecision(
              `Tainted data from ${untrusted.source} (UNTRUSTED) is being sent through sensitive sink ${req.toolName}`,
              'taint-flow',
              RiskLevel.HIGH,
              'Sanitize or summarize the untrusted content before forwarding; do not pass scraped/browser output directly into outbound channels.',
            ),
            compliance,
          },
          'taint-tracker',
        );
      }
    }
  }

  // 4. Cross-call attack-chain
  const chain = detectAttackChain(
    req.context.sessionId ?? req.context.requestId,
    req.toolName,
    (req.args ?? {}) as Record<string, unknown>,
  );
  if (chain.matched) {
    evidence.push({
      source: 'attack-chain',
      weight: 0.9,
      detail: `${chain.matched.id}: ${chain.matched.description}`,
      validators: ['chain-pattern'],
      confidence: 0.9,
    });
    aggregateRisk = Math.max(aggregateRisk, 0.9);
    const compliance = tagCompliance({ toolName: req.toolName, args: req.args });
    return finish(
      {
        ...approvalDecision(
          `Detected attack pattern '${chain.matched.id}' — recent tools: ${chain.recentTools.slice(-4).join(' → ')} → ${req.toolName}`,
          'attack-chain',
          RiskLevel.HIGH,
          "Break the chain: avoid forwarding the prior tool's output directly into this call. Re-issue after manual review.",
        ),
        compliance,
      },
      'attack-chain',
    );
  }

  // 5. Soft rules
  for (const rule of rules) {
    const decision = rule.evaluate(req);
    if (decision) {
      evidence.push({
        source: `rule:${rule.name}`,
        weight: decision.action === DecisionAction.BLOCK ? 0.95 : 0.7,
        detail: decision.reason,
        validators: ['soft-rule'],
      });
      aggregateRisk = Math.max(aggregateRisk, decision.action === DecisionAction.BLOCK ? 0.95 : 0.7);
      const compliance = tagCompliance({ toolName: req.toolName, args: req.args });
      return finish({ ...decision, compliance }, `rule:${rule.name}`);
    }
  }

  // 5.5. Risk-findings bridge — consume externally-supplied scan() findings.
  // Sync + O(n): only iterates a pre-computed RiskFinding[]. decide() never
  // calls scan() (async artifact parsing stays behind shield.scan_*). When no
  // findings are passed (all 60 benchmark scenarios + current callers), this
  // stage is a complete no-op. Inserted before PII so a risky+PII artifact
  // still sees the bridge before the PII short-circuit.
  if (options.riskFindings && options.riskFindings.length > 0) {
    let maxScore = 0;
    let veto: RiskFinding | null = null;
    for (const f of options.riskFindings) {
      for (const sig of f.signals) {
        evidence.push({
          source: `risk:${sig.source}`,
          weight: sig.weight,
          detail: sig.detail,
          field: sig.field,
          confidence: sig.confidence,
          validators: sig.validators,
          sample: sig.sample,
        });
      }
      if (f.score > maxScore) maxScore = f.score;
      if (f.score >= 0.9 && f.recommendedAction === DecisionAction.BLOCK) veto = f;
    }
    aggregateRisk = Math.max(aggregateRisk, maxScore);

    if (veto) {
      const compliance = [...new Set(options.riskFindings.flatMap((f) => f.compliance))];
      return finish(
        {
          ...blockDecision(
            `Risky artifact blocked by ${veto.detectorPack} detector (score ${veto.score.toFixed(2)}): ${veto.signals.slice(0, 2).map((s) => s.detail).join('; ')}`,
            `risk-detector:${veto.detectorPack}`,
            RiskLevel.CRITICAL,
            veto.safeAlternative,
          ),
          compliance,
        },
        `risk-detector:${veto.detectorPack}`,
      );
    }
    if (maxScore >= 0.7) {
      const top = options.riskFindings.find((f) => f.score === maxScore) ?? options.riskFindings[0]!;
      const compliance = [...new Set(options.riskFindings.flatMap((f) => f.compliance))];
      return finish(
        {
          ...approvalDecision(
            `Risky artifact requires review (${top.detectorPack}, score ${maxScore.toFixed(2)}): ${top.signals.slice(0, 2).map((s) => s.detail).join('; ')}`,
            `risk-detector:${top.detectorPack}`,
            RiskLevel.HIGH,
            top.safeAlternative,
          ),
          compliance,
        },
        `risk-detector:${top.detectorPack}`,
      );
    }
    // maxScore < 0.7: findings recorded as evidence, aggregateRisk bumped,
    // fall through to PII / anomaly / RBAC / threshold.
  }

  // 6. PII scan
  let piiFindings: Awaited<ReturnType<typeof detectPIIDeep>>['findings'] = [];
  if (!options.skipInputScan) {
    const scan = detectPIIDeep((req.args ?? {}) as Record<string, unknown>);
    piiFindings = scan.findings;
    if (scan.findings.length > 0) {
      for (const f of scan.findings) {
        evidence.push({
          source: 'pii-detector-v2',
          weight: f.confidence,
          detail: `${f.type} in ${f.field ?? '(input)'}${f.contextHint ? ` (context: ${f.contextHint})` : ''}`,
          field: f.field,
          confidence: f.confidence,
          validators: f.validators,
        });
      }
      aggregateRisk = Math.max(aggregateRisk, Math.max(...scan.findings.map((f) => f.confidence)));
      const compliance = tagCompliance({ toolName: req.toolName, args: req.args, piiFindings: scan.findings });
      // P13-1: also redact SECRETS from the response-side redactedArgs. `scan.redacted`
      // comes from detectPIIDeep, which redacts PII ONLY — so a secret co-occurring
      // with PII (e.g. an AWS access key in the same field as an email address)
      // survived in the REDACT decision returned to the HTTP client and forwarded
      // to the tool, even though the persisted audit copy (redactJsonForPersistence)
      // and the MCP adapter already redact both. We redact secrets ON TOP of the
      // v2-PII-redacted object (not via scanAndRedactObject) so we keep detectPIIDeep's
      // v2 PII coverage, which is strictly broader than the v1 detector scanAndRedact
      // uses — switching to scanAndRedactObject would regress PII redaction here.
      // Adding secret redaction on top is strictly more redaction with no regression.
      const redactedArgs = redactSecretsDeep(scan.redacted);
      const piiDecision = redactDecision(
        redactedArgs,
        `PII redacted from input (${scan.findings.length} finding${scan.findings.length === 1 ? '' : 's'}: ${[...new Set(scan.findings.map((f) => f.type))].join(', ')})`,
        'dlp-input-redact',
      );
      const upgraded = upgradeWithClassifier(
        { ...piiDecision, compliance },
        options.classifierAdvice,
        approvalThreshold,
        evidence,
        aggregateRisk,
      );
      aggregateRisk = upgraded.aggregateRisk;
      return finish(upgraded.decision, upgraded.decidedBy);
    }
  }

  // 7. Anomaly
  const riskClass = classifyToolRisk(req.toolName);
  const anomaly = evaluateAnomaly(req.context.tenantId, req.toolName, riskClass, req.context.agentId);
  if (anomaly.detected && anomaly.score >= 0.7) {
    evidence.push({
      source: 'anomaly-detector',
      weight: anomaly.score,
      detail: anomaly.reason,
      validators: ['baseline'],
      confidence: anomaly.score,
    });
    aggregateRisk = Math.max(aggregateRisk, anomaly.score);
    const compliance = tagCompliance({ toolName: req.toolName, args: req.args, piiFindings });
    const decision = approvalDecision(
      `Anomalous call pattern: ${anomaly.reason}`,
      'anomaly',
      RiskLevel.HIGH,
      'Confirm this burst is intentional; if not, pause the calling agent.',
    );
    const prov: DecisionProvenance = {
      evidence: [...evidence],
      decidedBy: 'anomaly-detector',
      aggregateRiskScore: aggregateRisk,
      anomaly: { detected: true, score: anomaly.score, baseline: anomaly.baseline, observed: anomaly.observed },
      classifier: options.classifierAdvice !== undefined
        ? { used: !!options.classifierAdvice, agreed: options.classifierAdvice?.suggestedAction === decision.action, advice: options.classifierAdvice }
        : undefined,
    };
    return signDecision(applyTracking({ ...decision, compliance, provenance: prov, decisionId: req.context.requestId, classifierAdvice: options.classifierAdvice ?? undefined }));
  }

  // 8. RBAC
  if (!policyEngine.canExecuteTool(req.context.role, riskClass)) {
    evidence.push({
      source: 'rbac',
      weight: 1.0,
      detail: `Role ${req.context.role} cannot execute ${riskClass} tool`,
      validators: ['role-permission'],
    });
    aggregateRisk = Math.max(aggregateRisk, 1.0);
    const compliance = tagCompliance({ toolName: req.toolName, args: req.args, piiFindings });
    return finish(
      {
        ...blockDecision(
          `Role ${req.context.role} cannot execute ${riskClass} tool '${req.toolName}'`,
          'rbac-tool-execute',
          classToRiskLevel(riskClass),
        ),
        compliance,
      },
      'rbac',
    );
  }

  // 9. Threshold
  if (toolRequiresApproval(req.toolName, approvalThreshold)) {
    evidence.push({
      source: 'risk-threshold',
      weight: 0.6,
      detail: `${req.toolName} is ${riskClass}, exceeds threshold ${approvalThreshold}`,
      validators: ['risk-class'],
    });
    aggregateRisk = Math.max(aggregateRisk, 0.6);
    const compliance = tagCompliance({ toolName: req.toolName, args: req.args, piiFindings });
    return finish(
      {
        ...approvalDecision(
          `Tool '${req.toolName}' is ${riskClass} and exceeds approval threshold ${approvalThreshold}`,
          'risk-threshold',
          classToRiskLevel(riskClass),
        ),
        compliance,
      },
      'risk-threshold',
    );
  }

  // 10. Allow
  evidence.push({ source: 'allow', weight: 0, detail: `${riskClass} tool permitted under tenant policy`, validators: ['default-allow'] });
  const compliance = tagCompliance({ toolName: req.toolName, args: req.args, piiFindings });
  const upgraded = upgradeWithClassifier(
    { ...allowDecision(`Tool '${req.toolName}' (${riskClass}) permitted under tenant policy`), compliance },
    options.classifierAdvice,
    approvalThreshold,
    evidence,
    aggregateRisk,
  );
  aggregateRisk = upgraded.aggregateRisk;
  return finish(upgraded.decision, upgraded.decidedBy);
}

// Resolves classifier advice into a final (unsigned) decision. Returns the
// post-escalation decision + decidedBy + the updated aggregateRisk so the
// caller can fold the risk back into the `decideInner` closure before routing
// through `finish` (which builds provenance from the closure aggregateRisk and
// applies pause/override/scrutiny tracking). Previously this function signed
// directly via its own `finishIt`, bypassing tracking for the PII-redact and
// allow paths — see the `applyTracking` note above.
function upgradeWithClassifier(
  base: PolicyDecision,
  advice: ClassifierAdvice | null | undefined,
  approvalThreshold: RiskLevel,
  evidence: Evidence[],
  aggregateRisk: number,
): { decision: PolicyDecision; decidedBy: string; aggregateRisk: number } {
  const out = (decision: PolicyDecision, decidedBy: string, risk: number) => ({
    decision,
    decidedBy,
    aggregateRisk: Math.min(1, risk),
  });
  if (!advice) return out(base, base.rule ?? base.action, aggregateRisk);
  if (base.action === DecisionAction.BLOCK) return out(base, base.rule ?? 'block', aggregateRisk);
  if (advice.risk >= 0.85 && advice.suggestedAction === DecisionAction.BLOCK) {
    evidence.push({ source: 'classifier', weight: advice.risk, detail: `escalate→block: ${advice.rationale}`, validators: ['openai'], confidence: advice.risk });
    aggregateRisk = Math.max(aggregateRisk, advice.risk);
    return out(
      blockDecision(`Classifier flagged as high-risk: ${advice.rationale}`, 'classifier-escalation', RiskLevel.HIGH, advice.safeRewrite),
      'classifier-escalation',
      aggregateRisk,
    );
  }
  if (advice.risk >= 0.6 && base.action === DecisionAction.ALLOW) {
    evidence.push({ source: 'classifier', weight: advice.risk, detail: `escalate→approval: ${advice.rationale}`, validators: ['openai'], confidence: advice.risk });
    aggregateRisk = Math.max(aggregateRisk, advice.risk);
    return out(
      approvalDecision(
        `Classifier flagged as risky (${(advice.risk * 100).toFixed(0)}%): ${advice.rationale}`,
        'classifier-escalation',
        RISK_LEVEL_WEIGHTS[approvalThreshold] >= RISK_LEVEL_WEIGHTS[RiskLevel.HIGH] ? RiskLevel.HIGH : RiskLevel.MEDIUM,
        advice.safeRewrite,
      ),
      'classifier-escalation',
      aggregateRisk,
    );
  }
  return out(base, base.rule ?? base.action, aggregateRisk);
}

export type { PolicyRule };
export { ALL_RULES, ComplianceTag };

/**
 * P13-1: walk a (PII-already-redacted) args object and redact SECRETS from every
 * string leaf using the shared `redactSecrets` detector (AWS keys, AWS secret
 * access keys, OpenAI/Google/GitHub/Slack tokens, private keys, password=…
 * assignments, etc.). PII redaction is left to the caller's v2 detector; this
 * helper adds the secret layer the response-side `redactedArgs` was missing.
 *
 * Mirrors the traversal shape of `scanAndRedactObject` (objects + arrays, with
 * the prototype-pollution keys skipped) but applies secrets-only redaction so
 * it composes cleanly on top of a PII-redacted input without re-running PII.
 */
function redactSecretsDeep(input: unknown): Record<string, unknown> {
  const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
  const walk = (value: unknown): unknown => {
    if (typeof value === 'string') return redactSecrets(value);
    if (Array.isArray(value)) return value.map((v) => walk(v));
    if (value && typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        if (FORBIDDEN_KEYS.has(k)) continue;
        out[k] = walk(v);
      }
      return out;
    }
    return value;
  };
  const walked = walk(input);
  return (walked && typeof walked === 'object' && !Array.isArray(walked)
    ? walked
    : {}) as Record<string, unknown>;
}
