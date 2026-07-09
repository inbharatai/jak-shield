import { AuditAction, AuditSeverity, DecisionAction, RiskLevel, ToolRiskClass, UserRole } from '@jak-shield/shared';
import type { PolicyDecision, ToolCallContext, ToolCallRequest, ToolExecutionResult } from '@jak-shield/shared';
import { decide } from '@jak-shield/policy-engine';
import { getLocalAiBooster, applyLocalAiAdvice, verifyCapability, decideCapTokenEnforcement } from '@jak-shield/policy-engine';
import { classify, isClassifierConfigured } from '@jak-shield/openai-classifier';
import { getAuditLogger } from '@jak-shield/audit-log';
import { getApprovalQueue, ApprovalAlreadyConsumedError } from '@jak-shield/approval-gateway';
import { getConnectorTool, runConnectorWithSanitization } from '@jak-shield/connectors-registry';
import { newRequestId, signDecision, hashArgs, verifyApprovalGrant, type ApprovalGrant } from '@jak-shield/core';
import { scanAndRedactObject } from '@jak-shield/dlp';
import { withTenantCredentials } from '@jak-shield/auth';
import { getTenantContext } from './tenant-context.js';

export interface EvaluateOptions {
  enableClassifier?: boolean;
  approvalThreshold?: RiskLevel;
  /** Env-var names this tool needs from the per-tenant credential vault. */
  requiredCredentials?: string[];
  /**
   * Whether to execute the registered connector when the decision is ALLOW or
   * REDACT. Default `true` (the proxy path: evaluate-then-execute, return
   * `{ decision, result }`).
   *
   * Set `false` for read-only callers — `shield.evaluate_tool_call`,
   * `shield.explain_decision`, `shield.rewrite_safe_action`, and `apps/api
   * /evaluate` when `execute` is false — so evaluating/explaining a planned
   * call returns the decision WITHOUT triggering the real tool's side effects
   * (filesystem writes, DB calls, sent emails). Returns `{ decision }` only.
   *
   * This is distinct from the REQUIRES_APPROVAL path, which always enqueues
   * the approval record (part of the verdict semantics) regardless of this
   * flag.
   */
  enableExecution?: boolean;
  /**
   * A signed approval grant authorizing execution of a call whose fresh decision
   * is REQUIRES_APPROVAL. Issued by the approvals `/:id/decide` endpoint when a
   * human APPROVES the request. The grant is verified (HMAC + tenant + tool +
   * argsHash + expiry) and the approval is consumed (single-use) before the
   * connector runs. Ignored for ALLOW/REDACT decisions (low-risk calls don't
   * need approval). A presented-but-invalid grant causes a BLOCK — it does NOT
   * silently re-enqueue.
   */
  approvalGrant?: ApprovalGrant;
  /**
   * A signed override token returned by `shield.override_block` when a human
   * accepted the risk on an overridable BLOCK. The engine verifies it (HMAC +
   * tenant + `override:<rule>` + argsHash + expiry) and burns it (single-use)
   * before lifting the block and executing. A presented-but-invalid token does
   * NOT lift the block — the block stands and the rejection is audited. Ignored
   * for non-BLOCK decisions. The token is rule- and args-scoped, so it cannot
   * lift a block for a different rule or different call args.
   */
  overrideToken?: string;
  /**
   * P1-18: a scoped, single-use capability token authorizing execution of ONE
   * exact (tenant, toolName, args) high-risk connector call. When capability-
   * token enforcement is enabled, DESTRUCTIVE / EXTERNAL_SIDE_EFFECT connectors
   * verify+burn this token before running; absent/invalid → BLOCK (the call is
   * NOT executed). The token is bound to the tool name + args hash, so it
   * cannot authorize a different call, and single-use so an intercepted token
   * cannot be replayed. Ignored for low-risk (READ_ONLY / WRITE) tools and for
   * the override/approval-grant paths, which carry their own stronger
   * authorization.
   */
  capabilityToken?: string;
  /**
   * P1-18: opt in to capability-token enforcement for high-risk connectors.
   * When true (or when `JAK_SHIELD_ENFORCE_CAP_TOKENS=1` is set), an
   * ALLOW/REDACT path that reaches a DESTRUCTIVE / EXTERNAL_SIDE_EFFECT
   * connector without a valid `capabilityToken` is BLOCKED before execution.
   * Default false (back-compat: the execute path is unchanged).
   */
  enforceCapabilityTokens?: boolean;
}

const DEFAULT_TENANT_ID = process.env.SHIELD_DEFAULT_TENANT_ID ?? 'local';
const DEFAULT_USER_ID = process.env.SHIELD_DEFAULT_USER_ID ?? 'local-user';
const DEFAULT_ROLE = (process.env.SHIELD_DEFAULT_USER_ROLE as UserRole) ?? UserRole.TENANT_ADMIN;

export function makeContext(partial: Partial<ToolCallContext> = {}): ToolCallContext {
  // Honor the per-tenant context propagated via AsyncLocalStorage when present
  // (set by the HTTP MCP transport on each request). Falls back to env defaults.
  const ambient = getTenantContext();
  return {
    tenantId: partial.tenantId ?? ambient?.tenantId ?? DEFAULT_TENANT_ID,
    userId: partial.userId ?? ambient?.userId ?? DEFAULT_USER_ID,
    role: partial.role ?? ambient?.role ?? DEFAULT_ROLE,
    agentId: partial.agentId,
    sessionId: partial.sessionId,
    clientName: partial.clientName,
    requestId: partial.requestId ?? newRequestId(),
    timestamp: partial.timestamp ?? new Date().toISOString(),
  };
}

const CONNECTOR_REQUIRED_ENV: Record<string, string[]> = {
  'gmail.send_email': ['GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GMAIL_REFRESH_TOKEN'],
  'gmail.list_messages': ['GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GMAIL_REFRESH_TOKEN'],
  'gmail.read_email': ['GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GMAIL_REFRESH_TOKEN'],
  'github.create_issue': ['GITHUB_TOKEN'],
  'github.create_pr_comment': ['GITHUB_TOKEN'],
  'github.list_repos': ['GITHUB_TOKEN'],
  'supabase.query': ['SUPABASE_URL', 'SUPABASE_SERVICE_KEY'],
  'supabase.select': ['SUPABASE_URL', 'SUPABASE_SERVICE_KEY'],
  'postgres.query': ['PG_QUERY_URL'],
  'slack.send_message': ['SLACK_BOT_TOKEN'],
  'sms.send': ['TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN', 'TWILIO_FROM_NUMBER'],
  'gdrive.list': ['GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GDRIVE_REFRESH_TOKEN'],
  // Social publishing (review item 3): all networks the draft can target, so
  // withTenantCredentials loads whichever the tenant has stored. The publisher
  // resolves each per-tenant via getConnectorCredential — never process.env —
  // so a hosted tenant publishes with ITS OWN credentials.
  'social.publish_with_approval': [
    'SOCIAL_TWITTER_ACCESS_TOKEN',
    'SOCIAL_LINKEDIN_ACCESS_TOKEN',
    'SOCIAL_LINKEDIN_AUTHOR_URN',
    'SOCIAL_FACEBOOK_PAGE_ID',
    'SOCIAL_FACEBOOK_PAGE_ACCESS_TOKEN',
  ],
};

function envFor(toolName: string): string[] {
  return CONNECTOR_REQUIRED_ENV[toolName] ?? [];
}

/**
 * Evaluate a tool call: returns the policy decision and (if appropriate) the
 * tool execution result. Handles approval enqueueing and audit logging.
 */
export async function evaluateAndMaybeExecute(
  req: ToolCallRequest,
  options: EvaluateOptions = {},
): Promise<{ decision: PolicyDecision; result?: ToolExecutionResult }> {
  const audit = getAuditLogger();
  const { redacted: redactedArgs } = scanAndRedactObject(req.args ?? {});

  await audit.log({
    tenantId: req.context.tenantId,
    userId: req.context.userId,
    agentId: req.context.agentId,
    action: AuditAction.TOOL_CALL_RECEIVED,
    severity: AuditSeverity.INFO,
    resource: req.toolName,
    details: { args: redactedArgs, requestId: req.context.requestId, client: req.context.clientName },
  });

  // Run classifier in parallel with deterministic engine.
  const classifierEnabled = options.enableClassifier !== false && isClassifierConfigured();
  const classifierP = classifierEnabled
    ? classify({ toolName: req.toolName, redactedArgs, agentContext: { agentId: req.context.agentId, role: req.context.role } })
    : Promise.resolve(null);

  const advice = await classifierP;
  if (advice) {
    await audit.log({
      tenantId: req.context.tenantId,
      action: AuditAction.CLASSIFIER_INVOKED,
      severity: AuditSeverity.INFO,
      resource: req.toolName,
      details: { risk: advice.risk, intent: advice.intentClass, latencyMs: advice.latencyMs, cached: advice.cached === true },
    });
  }

  const decision = decide(req, { classifierAdvice: advice, approvalThreshold: options.approvalThreshold });

  // Optional local-AI risk booster — escalate-only, off by default. Never
  // consulted on a BLOCK (so it cannot allow a blocked action); never lowers
  // risk; may raise risk or convert an ALLOW to REQUIRES_APPROVAL. Disabled
  // unless JAK_LOCAL_AI_ENABLED=true + SHIELD_LOCAL_AI_URL. See local-ai.ts.
  const booster = getLocalAiBooster();
  let finalDecision = decision;
  if (booster && decision.action !== DecisionAction.BLOCK) {
    const localAdvice = await booster.advise(req, decision);
    const escalated = applyLocalAiAdvice(decision, localAdvice);
    if (escalated !== decision) {
      const localAiMeta = (escalated.metadata?.localAi ?? undefined) as { notes?: string[] } | undefined;
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.POLICY_DECISION,
        severity: AuditSeverity.INFO,
        resource: req.toolName,
        details: {
          requestId: req.context.requestId,
          localAi: true,
          notes: localAiMeta?.notes,
          fromAction: decision.action,
          fromRisk: decision.risk,
          toAction: escalated.action,
          toRisk: escalated.risk,
        },
      });
    }
    finalDecision = escalated;
  }

  await audit.log({
    tenantId: req.context.tenantId,
    userId: req.context.userId,
    action: AuditAction.POLICY_DECISION,
    severity: severityFor(finalDecision.action),
    resource: req.toolName,
    details: {
      action: finalDecision.action,
      rule: finalDecision.rule,
      risk: finalDecision.risk,
      reason: finalDecision.reason,
      requestId: req.context.requestId,
    },
  });

  switch (finalDecision.action) {
    case DecisionAction.BLOCK: {
      // P0-4: if the caller presented a signed override token from
      // `shield.override_block`, verify it and — if it binds to this exact
      // (tenant, rule, args) — burn it (single-use) and lift the block. The
      // scrutiny window was already opened by acceptOverride at override time,
      // so the next calls run tightened. A presented-but-invalid token does NOT
      // lift the block; the block stands and the rejection is audited.
      if (options.overrideToken) {
        const v = await verifyCapability(options.overrideToken, {
          tenantId: req.context.tenantId,
          toolName: `override:${finalDecision.rule ?? 'unknown'}`,
          args: req.args ?? {},
        });
        if (v.ok) {
          await audit.log({
            tenantId: req.context.tenantId,
            action: AuditAction.OVERRIDE_TOKEN_HONORED,
            severity: AuditSeverity.WARN,
            resource: req.toolName,
            details: { rule: finalDecision.rule, requestId: req.context.requestId, jti: v.claims?.jti },
          });
          // alreadyAuthorized=true: the override token already bound+burned a
          // capability for this exact call, so the P1-18 cap-token gate is skipped.
          const executed = await executeConnector(req, finalDecision, redactedArgs, options, true);
          // Re-sign as ALLOW so the returned decision is truthful: the block was
          // override-lifted and the call executed under heightened scrutiny.
          return {
            decision: signDecision({
              ...executed.decision,
              action: DecisionAction.ALLOW,
              reason: 'block override accepted — running under heightened scrutiny',
              rule: finalDecision.rule,
            }),
            result: executed.result,
          };
        }
        await audit.log({
          tenantId: req.context.tenantId,
          action: AuditAction.OVERRIDE_TOKEN_REJECTED,
          severity: AuditSeverity.WARN,
          resource: req.toolName,
          details: { reason: v.reason, rule: finalDecision.rule, requestId: req.context.requestId },
        });
      }
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.TOOL_CALL_BLOCKED,
        severity: AuditSeverity.WARN,
        resource: req.toolName,
        details: { reason: finalDecision.reason, rule: finalDecision.rule, requestId: req.context.requestId },
      });
      return { decision: finalDecision };
    }
    case DecisionAction.REQUIRES_APPROVAL: {
      // If the caller presented a signed approval grant, verify it and — if it
      // binds to a live, unconsumed, same-tenant APPROVED request for this exact
      // call — consume it and execute. This is the join between "human approved"
      // and "the engine executes". A presented-but-invalid grant BLOCKS (it does
      // NOT silently re-enqueue) so a caller can't brute-force or replay grants.
      if (options.approvalGrant) {
        const granted = await tryHonorApprovalGrant(req, finalDecision, options.approvalGrant, audit);
        if (granted.outcome === 'execute') {
          // alreadyAuthorized=true: the signed approval grant already authorized
          // this exact call, so the P1-18 cap-token gate is skipped.
          const executed = await executeConnector(req, finalDecision, redactedArgs, options, true);
          // Re-sign as ALLOW so the returned decision is truthful: the call was
          // grant-authorized and executed, not still pending approval. Without
          // this, callers checking `action === REQUIRES_APPROVAL` would believe
          // the call still needs approval even though it already ran.
          return {
            decision: signDecision({
              ...executed.decision,
              action: DecisionAction.ALLOW,
              reason: 'approved via signed approval grant',
              rule: 'approval-grant',
            }),
            result: executed.result,
          };
        }
        if (granted.outcome === 'block') {
          await audit.log({
            tenantId: req.context.tenantId,
            action: AuditAction.TOOL_CALL_BLOCKED,
            severity: AuditSeverity.WARN,
            resource: req.toolName,
            details: { reason: granted.reason, rule: 'approval-grant', requestId: req.context.requestId, approvalId: options.approvalGrant.approvalId },
          });
          return { decision: signDecision({ ...finalDecision, action: DecisionAction.BLOCK, reason: granted.reason ?? 'approval grant rejected', rule: 'approval-grant' }) };
        }
        // tryHonorApprovalGrant only returns 'execute' or 'block' now — a
        // presented grant is never silently dropped. This fall-through is
        // unreachable but kept defensively; if reached, it enqueues normally.
      }

      const queue = getApprovalQueue();
      const created = await queue.create({
        tenantId: req.context.tenantId,
        userId: req.context.userId,
        agentId: req.context.agentId,
        toolName: req.toolName,
        argsRedacted: finalDecision.redactedArgs ?? redactedArgs,
        reason: finalDecision.reason,
        rule: finalDecision.rule,
        risk: finalDecision.risk,
        // Bind future approval grants to the exact args of this request.
        argsHash: hashArgs(req.args ?? {}),
      });
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.APPROVAL_REQUESTED,
        severity: AuditSeverity.WARN,
        resource: req.toolName,
        details: { approvalId: created.id, reason: finalDecision.reason },
      });
      // Re-sign so the approvalId mutation is covered by the signature.
      // Without this, downstream verifyDecisionSignature() sees a canonical
      // form that includes approvalId but a signature computed without it.
      const withApproval = signDecision({ ...finalDecision, approvalId: created.id });
      return { decision: withApproval };
    }
    case DecisionAction.REWRITE: {
      // The agent should re-issue the safe alternative; we don't auto-execute.
      return { decision: finalDecision };
    }
    case DecisionAction.REDACT:
    case DecisionAction.ALLOW: {
      // Decision-only mode: return the verdict without running the connector,
      // so read-only tools (evaluate_tool_call / explain_decision /
      // rewrite_safe_action) and apps/api /evaluate with execute:false never
      // trigger the real tool's side effects (file writes, DB calls, emails).
      if (options.enableExecution === false) {
        return { decision: finalDecision };
      }
      // alreadyAuthorized=false: a plain ALLOW/REDACT carries no override /
      // approval grant, so the P1-18 cap-token gate applies when enforcement
      // is on and the connector is high-risk.
      return executeConnector(req, finalDecision, redactedArgs, options, false);
    }
  }
}

/**
 * Verify a presented approval grant against the live approval queue. Returns:
 *   - 'execute'   : grant valid + approval APPROVED + unconsumed + same tenant →
 *                   the approval has been consumed (single-use); caller may run
 *                   the connector.
 *   - 'block'     : a grant was presented but is invalid/replay/mismatch → the
 *                   call must be blocked, not re-enqueued.
 *   - 'enqueue'   : grant verification failed only because the approval record
 *                   is missing the `argsHash` legacy field; treat as if no
 *                   grant was presented so the normal approval flow runs.
 */
async function tryHonorApprovalGrant(
  req: ToolCallRequest,
  decision: PolicyDecision,
  grant: ApprovalGrant,
  audit: ReturnType<typeof getAuditLogger>,
): Promise<{ outcome: 'execute' | 'block' | 'enqueue'; reason?: string }> {
  const v = verifyApprovalGrant(grant, {
    toolName: req.toolName,
    args: req.args ?? {},
    tenantId: req.context.tenantId,
  });
  if (!v.ok) {
    await audit.log({
      tenantId: req.context.tenantId,
      action: AuditAction.APPROVAL_GRANT_REJECTED,
      severity: AuditSeverity.WARN,
      resource: req.toolName,
      details: { approvalId: grant.approvalId, reason: v.reason, requestId: req.context.requestId },
    });
    // A grant was PRESENTED but failed verification. Per the enforcement-chain
    // design, any presented-but-invalid grant BLOCKS — it never silently
    // re-enqueues. args_mismatch in particular means the caller submitted
    // different args than the (validly signed) grant was minted for — a
    // replay-for-different-args attack — and must be blocked, not re-queued.
    return { outcome: 'block', reason: `approval grant rejected: ${v.reason}` };
  }
  const queue = getApprovalQueue();
  const approval = await queue.get(grant.approvalId);
  if (!approval) {
    await audit.log({
      tenantId: req.context.tenantId,
      action: AuditAction.APPROVAL_GRANT_REJECTED,
      severity: AuditSeverity.WARN,
      resource: req.toolName,
      details: { approvalId: grant.approvalId, reason: 'approval_not_found', requestId: req.context.requestId },
    });
    return { outcome: 'block', reason: 'approval grant rejected: approval_not_found' };
  }
  if (approval.tenantId !== req.context.tenantId) {
    await audit.log({
      tenantId: req.context.tenantId,
      action: AuditAction.APPROVAL_GRANT_REJECTED,
      severity: AuditSeverity.WARN,
      resource: req.toolName,
      details: { approvalId: grant.approvalId, reason: 'approval_tenant_mismatch', requestId: req.context.requestId },
    });
    return { outcome: 'block', reason: 'approval grant rejected: approval_tenant_mismatch' };
  }
  if (approval.status !== 'APPROVED') {
    await audit.log({
      tenantId: req.context.tenantId,
      action: AuditAction.APPROVAL_GRANT_REJECTED,
      severity: AuditSeverity.WARN,
      resource: req.toolName,
      details: { approvalId: grant.approvalId, reason: `approval_status_${approval.status}`, requestId: req.context.requestId },
    });
    return { outcome: 'block', reason: `approval grant rejected: approval is ${approval.status}, not APPROVED` };
  }
  if (approval.consumedAt) {
    await audit.log({
      tenantId: req.context.tenantId,
      action: AuditAction.APPROVAL_GRANT_REJECTED,
      severity: AuditSeverity.WARN,
      resource: req.toolName,
      details: { approvalId: grant.approvalId, reason: 'grant_already_consumed', requestId: req.context.requestId },
    });
    return { outcome: 'block', reason: 'approval grant rejected: grant_already_consumed (single-use replay)' };
  }
  // All checks passed — consume the grant (single-use) and authorize execution.
  // Review item 7: the consume is the atomic single-use guard. The pre-check
  // above is an optimization for the common replay case; the queue's atomic
  // conditional update is the real TOCTOU-closing control. A concurrent loser
  // of the race throws ApprovalAlreadyConsumedError — translate that to a clean
  // block + audit (not a 500), matching the existing grant-rejected pattern.
  try {
    await queue.consume(grant.approvalId, req.context.tenantId);
  } catch (err) {
    if (err instanceof ApprovalAlreadyConsumedError) {
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.APPROVAL_GRANT_REJECTED,
        severity: AuditSeverity.WARN,
        resource: req.toolName,
        details: { approvalId: grant.approvalId, reason: 'grant_already_consumed', requestId: req.context.requestId },
      });
      return { outcome: 'block', reason: 'approval grant rejected: grant_already_consumed (single-use replay)' };
    }
    throw err;
  }
  await audit.log({
    tenantId: req.context.tenantId,
    action: AuditAction.APPROVAL_GRANT_HONORED,
    severity: AuditSeverity.WARN,
    resource: req.toolName,
    details: { approvalId: grant.approvalId, decisionId: decision.decisionId, requestId: req.context.requestId },
  });
  return { outcome: 'execute' };
}

/**
 * Run the registered connector for an ALLOW/REDACT (or grant-unlocked) decision.
 * Handles credential injection for hosted tenants and emits the
 * TOOL_CALL_EXECUTED / TOOL_CALL_FAILED audit events.
 */
async function executeConnector(
  req: ToolCallRequest,
  finalDecision: PolicyDecision,
  redactedArgs: Record<string, unknown>,
  options: EvaluateOptions,
  alreadyAuthorized = false,
): Promise<{ decision: PolicyDecision; result?: ToolExecutionResult }> {
  const audit = getAuditLogger();
  const tool = getConnectorTool(req.toolName);
  if (!tool) {
    return {
      decision: { ...finalDecision },
      result: { success: false, error: `Tool '${req.toolName}' is not a registered connector. Use shield.evaluate_tool_call only.` },
    };
  }
  // P1-18: a high-risk connector (DESTRUCTIVE / EXTERNAL_SIDE_EFFECT) reached
  // via a plain ALLOW/REDACT — i.e. NOT already authorized by a signed override
  // token or approval grant — must present a scoped, single-use capability token
  // bound to this exact (tenant, toolName, args). verifyCapability burns the
  // token on success, so an intercepted token cannot be replayed and a token
  // minted for one call cannot authorize another. A missing/invalid token
  // BLOCKS before execution.
  //
  // Default posture (P1-18 hostile re-verification): enforcement is DEFAULT-ON
  // in production/hosted mode so a deployed Shield cannot silently execute a
  // destructive connector with no token. The local single-tenant CLI / tests
  // (NODE_ENV != 'production') keep the opt-IN behavior (set
  // JAK_SHIELD_ENFORCE_CAP_TOKENS=1) so existing flows that execute high-risk
  // connectors without a token are unaffected unless they explicitly opt in.
  // An explicit JAK_SHIELD_ENFORCE_CAP_TOKENS=0 opts OUT even in production
  // (escape hatch for a controlled local-style deploy). A caller may always
  // override per-call via options.enforceCapabilityTokens.
  const enforce = decideCapTokenEnforcement(options.enforceCapabilityTokens);
  const highRisk =
    tool.metadata.riskClass === ToolRiskClass.DESTRUCTIVE ||
    tool.metadata.riskClass === ToolRiskClass.EXTERNAL_SIDE_EFFECT;
  if (enforce && highRisk && !alreadyAuthorized) {
    const token = options.capabilityToken;
    if (!token) {
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.CAP_TOKEN_REJECTED,
        severity: AuditSeverity.WARN,
        resource: req.toolName,
        details: { reason: 'missing capability token for high-risk connector', requestId: req.context.requestId, riskClass: tool.metadata.riskClass },
      });
      const blocked = signDecision({
        ...finalDecision,
        action: DecisionAction.BLOCK,
        reason: 'high-risk connector requires a scoped capability token (enforcement enabled)',
        rule: 'capability-token',
      });
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.TOOL_CALL_BLOCKED,
        severity: AuditSeverity.WARN,
        resource: req.toolName,
        details: { reason: blocked.reason, rule: 'capability-token', requestId: req.context.requestId },
      });
      return { decision: blocked };
    }
    const v = await verifyCapability(token, {
      tenantId: req.context.tenantId,
      toolName: req.toolName,
      args: req.args ?? {},
    });
    if (!v.ok) {
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.CAP_TOKEN_REJECTED,
        severity: AuditSeverity.WARN,
        resource: req.toolName,
        details: { reason: v.reason ?? 'invalid', requestId: req.context.requestId, jti: v.claims?.jti, riskClass: tool.metadata.riskClass },
      });
      const blocked = signDecision({
        ...finalDecision,
        action: DecisionAction.BLOCK,
        reason: `capability token rejected: ${v.reason ?? 'invalid'}`,
        rule: 'capability-token',
      });
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.TOOL_CALL_BLOCKED,
        severity: AuditSeverity.WARN,
        resource: req.toolName,
        details: { reason: blocked.reason, rule: 'capability-token', requestId: req.context.requestId },
      });
      return { decision: blocked };
    }
    await audit.log({
      tenantId: req.context.tenantId,
      action: AuditAction.CAP_TOKEN_HONORED,
      severity: AuditSeverity.INFO,
      resource: req.toolName,
      details: { requestId: req.context.requestId, jti: v.claims?.jti, riskClass: tool.metadata.riskClass },
    });
  }
  // Review item 12 — fail-closed durable audit ack BEFORE executing a high-risk
  // (DESTRUCTIVE / EXTERNAL_SIDE_EFFECT) connector. The audit sink is the durable
  // record that the action was authorized; if it is unavailable the connector
  // MUST NOT execute unaudited — abort with a block. Only the high-risk
  // pre-execute ack is fail-closed: operational + control-plane logs (including a
  // floodgate close during an audit-store outage) stay fail-open so an audit
  // outage does not block an emergency lockdown.
  if (highRisk) {
    try {
      await audit.log(
        {
          tenantId: req.context.tenantId,
          userId: req.context.userId,
          action: AuditAction.TOOL_CALL_ALLOWED,
          severity: AuditSeverity.INFO,
          resource: req.toolName,
          details: { phase: 'pre-execute-highrisk', requestId: req.context.requestId, riskClass: tool.metadata.riskClass },
        },
        { failClosed: true },
      );
    } catch (err) {
      const blocked = signDecision({
        ...finalDecision,
        action: DecisionAction.BLOCK,
        reason: `audit chain unavailable; cannot execute high-risk connector unaudited: ${(err as Error).message}`,
        rule: 'audit-fail-closed',
      });
      // Best-effort fail-open record of the abort — the sink is already down,
      // so this must not throw.
      try {
        await audit.log({
          tenantId: req.context.tenantId,
          action: AuditAction.TOOL_CALL_BLOCKED,
          severity: AuditSeverity.ERROR,
          resource: req.toolName,
          details: { reason: blocked.reason, rule: 'audit-fail-closed', requestId: req.context.requestId },
        });
      } catch { /* sink still unavailable — nothing more we can record */ }
      return { decision: blocked };
    }
  }
  const argsToUse = finalDecision.redactedArgs ?? req.args ?? {};
  const requiredEnv = options.requiredCredentials ?? envFor(req.toolName);

  const runner = async () => {
    try {
      tool.checkConfig?.();
    } catch (err) {
      await audit.log({
        tenantId: req.context.tenantId,
        action: AuditAction.CONNECTOR_AUTH_FAILURE,
        severity: AuditSeverity.ERROR,
        resource: req.toolName,
        details: { message: (err as Error).message },
      });
      return { success: false, error: (err as Error).message };
    }
    return runConnectorWithSanitization(tool, argsToUse, req.context, finalDecision);
  };

  const result = requiredEnv.length > 0 && process.env.DATABASE_URL
    ? await withTenantCredentials(req.context.tenantId, requiredEnv, runner)
    : await runner();

  await audit.log({
    tenantId: req.context.tenantId,
    userId: req.context.userId,
    action: result.success ? AuditAction.TOOL_CALL_EXECUTED : AuditAction.TOOL_CALL_FAILED,
    severity: result.success ? AuditSeverity.INFO : AuditSeverity.ERROR,
    resource: req.toolName,
    details: {
      requestId: req.context.requestId,
      injectionDetectedInOutput: result.injectionDetectedInOutput === true,
      error: result.error,
    },
  });
  return { decision: finalDecision, result };
}

function severityFor(action: DecisionAction): AuditSeverity {
  switch (action) {
    case DecisionAction.BLOCK:
      return AuditSeverity.WARN;
    case DecisionAction.REQUIRES_APPROVAL:
      return AuditSeverity.WARN;
    case DecisionAction.ALLOW:
    case DecisionAction.REDACT:
    case DecisionAction.REWRITE:
      return AuditSeverity.INFO;
  }
}
