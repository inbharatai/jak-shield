import { z } from 'zod';
import { ApprovalStatus, AuditAction, AuditSeverity, RiskLevel, UserRole, type PolicyDecision } from '@jak-shield/shared';

/**
 * Convert a JSON-RPC supplied context (plain string fields) into the partial
 * ToolCallContext shape that makeContext() accepts.
 *
 * P0-5: identity fields (tenantId / userId) are deliberately NOT pulled from
 * the client-supplied context — an MCP client (agent) must not be able to
 * self-assert a different tenant or user. Identity comes from the authenticated
 * ambient context (set by the HTTP transport from the API key) or the env
 * defaults (stdio local mode), both inside `makeContext()`. Only non-identity
 * metadata (agentId / sessionId / clientName) is honored from the call.
 *
 * `role`: when an authenticated ambient role exists (HTTP), it wins ABSOLUTELY
 * — the client's asserted role is ignored entirely (no escalation, no down-
 * grade). In stdio local mode (no ambient role) the asserted role is honored
 * ONLY as a DOWNGRADE relative to the env-default role, so a local agent may
 * simulate a lower-privilege caller — e.g. END_USER, which the RBAC bench
 * relies on — but can NEVER escalate above the local default. See `clampRole`.
 */
function ctxFrom(raw: Record<string, string> | undefined): Parameters<typeof makeContext>[0] {
  if (!raw) return {};
  return {
    agentId: raw.agentId,
    sessionId: raw.sessionId,
    clientName: raw.clientName,
    role: clampRole(raw.role),
  };
}

/**
 * P0-5 role resolution for an UNTRUSTED client-supplied role string.
 *
 * When an authenticated ambient role is present (the HTTP transport sets it from
 * the API key), that role wins ABSOLUTELY: a client can neither escalate nor
 * downgrade past its authenticated role (P0-5C). We return `undefined` so
 * `makeContext` applies the ambient role.
 *
 * In stdio local mode there is NO authenticated ambient role. There the client-
 * asserted role is honored ONLY as a DOWNGRADE relative to the env-default role
 * (the max local privilege): a local agent may simulate a lower-privilege
 * caller (the RBAC bench's END_USER case) but can never escalate above the
 * local default. An unrecognized role string is dropped (the caller gets the
 * ambient/default role, never an invented one).
 */
function clampRole(asserted: string | undefined): UserRole | undefined {
  if (!asserted) return undefined;
  const ambient = getTenantContext();
  if (ambient?.role) return undefined; // authenticated role wins (P0-5C)
  const floor: UserRole =
    (process.env.SHIELD_DEFAULT_USER_ROLE as UserRole | undefined) ??
    UserRole.TENANT_ADMIN;
  const valid = (Object.keys(ROLE_RANK) as UserRole[]).find((r) => r === asserted);
  if (!valid) return undefined;
  return ROLE_RANK[valid] <= ROLE_RANK[floor] ? valid : floor;
}

/**
 * P1-20: resolve the tenant id to key MCP policy/sector/watchlist reads+writes
 * against. Returns `undefined` for the base / single-tenant case (local CLI,
 * MCP stdio, the `local`/`default` tenants) so the per-tenant store helpers
 * fall back to the sync cache — byte-identical to the pre-P1-20 single-tenant
 * behavior and every existing test. For a real (non-base) tenant it returns the
 * tenant id so the durable store is read/written scoped to that tenant (the
 * HTTP MCP transport sets the ambient tenant from the authenticated API key).
 * Without this, every MCP tenant shared one global policy/sector/watchlist.
 */
function storeTenant(ctx: ReturnType<typeof makeContext>): string | undefined {
  const t = ctx.tenantId;
  if (!t || t === 'local' || t === 'default') return undefined;
  return t;
}

/**
 * Role privilege order (mirrors apps/api auth middleware). Higher index = more
 * privileged. Used to gate control-plane shield.* tools by `minRole`.
 */
const ROLE_RANK: Record<UserRole, number> = {
  [UserRole.EXTERNAL_AUDITOR]: 0,
  [UserRole.END_USER]: 1,
  [UserRole.REVIEWER]: 2,
  [UserRole.OPERATOR]: 3,
  [UserRole.TENANT_ADMIN]: 4,
};

/**
 * P0-5 control-plane RBAC gate. Returns ok when the caller's role is at least
 * `def.minRole` (or the tool declares no minimum). Used by the MCP dispatch
 * before invoking a shield.* handler so an END_USER agent cannot call admin
 * tools (set_security_level, override_block, reopen_floodgate, …).
 */
export function enforceToolRole(
  def: ShieldToolDefinition,
  role: UserRole,
): { ok: true } | { ok: false; error: 'forbidden'; requiredRole: UserRole; role: UserRole } {
  if (!def.minRole) return { ok: true };
  if (ROLE_RANK[role] < ROLE_RANK[def.minRole]) {
    return { ok: false, error: 'forbidden', requiredRole: def.minRole, role };
  }
  return { ok: true };
}
import { detectInjection, detectInjectionV2, detectInjectionV2WithBooster, getProtectAiBooster, injectionBoosterEnabled, sanitizeToolOutput } from '@jak-shield/prompt-shield';
import { detectPII, detectPIIv2, detectPIIv2WithNer, getPresidioNerProvider, piiNerEnabled, redactPII, scanAndRedact, scanAndRedactObject } from '@jak-shield/dlp';
import { detectSecrets } from '@jak-shield/dlp';
import { getApprovalQueue } from '@jak-shield/approval-gateway';
import { getAuditLogger } from '@jak-shield/audit-log';
import { listConnectorTools } from '@jak-shield/connectors-registry';
import { decisionToJson, verifyDecisionSignature, verifyRiskCaseSignature, newId, type ApprovalGrant } from '@jak-shield/core';
import {
  scan,
  addToWatchlist,
  POLICY_MODES,
  resolvePolicyMode,
  getRdapProvider,
  rdapEnabled,
  getActiveCorporateRegistryProvider,
  resolveSectorPreset,
  SECTORS,
  flushSettings,
  loadTenantWatchlists,
  loadTenantPolicyMode,
  loadTenantSector,
  saveTenantWatchlists,
  saveTenantPolicyMode,
  saveTenantSector,
  saveTenantReview,
  loadTenantReviews,
  buildRiskReport,
  riskReportToJson,
  riskReportToText,
  setSecurityLevel,
  getFloodgateStatus,
  closeFloodgate,
  reopenFloodgate,
  getRecentBlockedCalls,
  getFloodgateAuditTrail,
  verifyFloodgateAuditTrail,
  SECURITY_LEVELS,
  type RiskCaseReview,
  type Sector,
} from '@jak-shield/risk-detectors';
import type { ArtifactKind, ArtifactRef, PolicyMode, RiskCase, Watchlists } from '@jak-shield/risk-detectors';
import type { SecurityLevel } from '@jak-shield/risk-detectors';
import {
  acceptOverride,
  activePauseFor,
  anomalySnapshot,
  beginPause,
  endScrutiny,
  getScrutiny,
  issueCapability,
  resumeShield,
  taintSessionSnapshot,
  tagCompliance,
  verifyCapability,
  type PauseScope,
} from '@jak-shield/policy-engine';
import { evaluateAndMaybeExecute, makeContext } from './evaluate.js';
import { getTenantContext } from './tenant-context.js';

export interface ShieldToolDefinition {
  name: string;
  description: string;
  inputSchema: z.ZodType<unknown>;
  handler: (args: unknown) => Promise<unknown>;
  /**
   * Minimum role required to invoke this tool via the MCP dispatch (P0-5 RBAC).
   * Omit for agent-facing / read-only tools (available to END_USER). Set to
   * OPERATOR for control-plane mutations (set_security_level, override_block,
   * pause/resume, policy/sector/watchlist changes, close_floodgate, audit_event)
   * and TENANT_ADMIN for the most privileged (issue_capability_token,
   * reopen_floodgate). The gate uses the AUTHENTICATED ambient role, not the
   * client-supplied context role.
   */
  minRole?: UserRole;
}

const ContextSchema = z.object({
  tenantId: z.string().optional(),
  userId: z.string().optional(),
  role: z.string().optional(),
  agentId: z.string().optional(),
  sessionId: z.string().optional(),
  clientName: z.string().optional(),
}).optional();

/** Reusable artifact descriptor for the shield.scan_* tools. */
const ArtifactSchema = z.object({
  kind: z.enum(['tender', 'code', 'url', 'email', 'document', 'image', 'deepfake']),
  content: z.string().optional().describe('Inline text content (tender text, source code, email body, raw URL).'),
  url: z.string().optional().describe('URL for url-kind artifacts (also accepted as content).'),
  name: z.string().optional(),
  mimeType: z.string().optional(),
  sizeBytes: z.number().optional(),
  contentRefId: z.string().optional().describe('Reference id for large content already staged with the server.'),
});

function artifactFrom(raw: { kind: ArtifactKind; content?: string; url?: string; name?: string; mimeType?: string; sizeBytes?: number; contentRefId?: string }): ArtifactRef {
  return { kind: raw.kind, content: raw.content, url: raw.url, name: raw.name, mimeType: raw.mimeType, sizeBytes: raw.sizeBytes, contentRefId: raw.contentRefId };
}

/**
 * Zod shape for a signed approval grant (P0-3). The engine verifies the HMAC
 * signature + tenant/tool/argsHash/expiry against the live approval queue, so a
 * caller cannot forge or replay a grant. All fields are required strings.
 */
const ApprovalGrantSchema = z.object({
  approvalId: z.string(),
  toolName: z.string(),
  argsHash: z.string(),
  tenantId: z.string(),
  decisionId: z.string().optional(),
  expiresAt: z.string(),
  nonce: z.string(),
  signature: z.string(),
});

export const SHIELD_TOOLS: ShieldToolDefinition[] = [
  {
    name: 'shield.evaluate_tool_call',
    description: 'Evaluate a planned tool call against JAK Shield policies and return a decision. Does NOT execute the tool.',
    inputSchema: z.object({
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
      context: ContextSchema,
    }),
    async handler(input) {
      const { tool_name, args, context } = input as { tool_name: string; args: Record<string, unknown>; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(context));
      const { decision } = await evaluateAndMaybeExecute({ toolName: tool_name, args: args ?? {}, context: ctx }, { enableExecution: false });
      return decisionToJson(decision);
    },
  },
  {
    name: 'shield.proxy_tool_call',
    description: 'Evaluate AND execute a tool call through JAK Shield. Returns the decision plus the tool result (if allowed).',
    inputSchema: z.object({
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
      context: ContextSchema,
      approval_grant: ApprovalGrantSchema.optional().describe(
        'Signed grant returned by the approvals decide endpoint when a human APPROVED a REQUIRES_APPROVAL call. ' +
        'Authorizes single-use execution of the exact approved call.',
      ),
      override_token: z.string().optional().describe(
        'Signed override token returned by shield.override_block when a human accepted the risk on an overridable BLOCK. ' +
        'Single-use: verified against this exact (tenant, rule, args) and burned on success.',
      ),
      capability_token: z.string().optional().describe(
        'P1-18: scoped, single-use capability token (from shield.issue_capability_token) authorizing one exact ' +
        '(tenant, toolName, args) high-risk connector call. Required to execute DESTRUCTIVE / EXTERNAL_SIDE_EFFECT ' +
        'connectors when capability-token enforcement is enabled (JAK_SHIELD_ENFORCE_CAP_TOKENS=1). Verified + burned on success.',
      ),
    }),
    async handler(input) {
      const { tool_name, args, context, approval_grant, override_token, capability_token } = input as {
        tool_name: string;
        args: Record<string, unknown>;
        context?: Record<string, string>;
        approval_grant?: ApprovalGrant;
        override_token?: string;
        capability_token?: string;
      };
      const ctx = makeContext(ctxFrom(context));
      const { decision, result } = await evaluateAndMaybeExecute(
        { toolName: tool_name, args: args ?? {}, context: ctx },
        {
          ...(approval_grant ? { approvalGrant: approval_grant } : {}),
          ...(override_token ? { overrideToken: override_token } : {}),
          ...(capability_token ? { capabilityToken: capability_token } : {}),
        },
      );
      return { decision: decisionToJson(decision), result };
    },
  },
  {
    name: 'shield.scan_input',
    description: 'Scan a string for PII, secrets, and prompt-injection patterns. Returns findings without acting on them.',
    inputSchema: z.object({ text: z.string() }),
    async handler(input) {
      const { text } = input as { text: string };
      const pii = detectPII(text);
      const secrets = detectSecrets(text);
      const injection = detectInjection(text);
      return {
        pii: { found: pii.found, count: pii.matches.length },
        secrets: { found: secrets.found, count: secrets.matches.length },
        injection,
        redacted_preview: scanAndRedact(text).redacted.slice(0, 1000),
      };
    },
  },
  {
    name: 'shield.scan_output',
    description: 'Scan a tool output and wrap it as untrusted data if injection patterns are detected.',
    inputSchema: z.object({ text: z.string(), source: z.enum(['tool', 'browser', 'file']).default('tool') }),
    async handler(input) {
      const { text, source } = input as { text: string; source: 'tool' | 'browser' | 'file' };
      return sanitizeToolOutput(text, source);
    },
  },
  {
    name: 'shield.redact_sensitive_data',
    description: 'Redact PII and secrets from a string OR a JSON object.',
    inputSchema: z.object({
      text: z.string().optional(),
      object: z.record(z.unknown()).optional(),
    }),
    async handler(input) {
      const i = input as { text?: string; object?: Record<string, unknown> };
      if (i.text != null) return { redacted: redactPII(i.text), kind: 'string' };
      if (i.object != null) return { redacted: scanAndRedactObject(i.object).redacted, kind: 'object' };
      return { error: 'Provide either text or object' };
    },
  },
  {
    name: 'shield.detect_prompt_injection',
    description: 'Detect prompt-injection patterns in a string. Set is_browser_content=true for scraped HTML.',
    inputSchema: z.object({ text: z.string(), is_browser_content: z.boolean().default(false) }),
    async handler(input) {
      const { text, is_browser_content } = input as { text: string; is_browser_content: boolean };
      return detectInjection(text, is_browser_content);
    },
  },
  {
    name: 'shield.require_approval',
    description: 'Manually enqueue an approval request for a planned action.',
    inputSchema: z.object({
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
      reason: z.string(),
      risk: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).default('HIGH'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { tool_name: string; args: Record<string, unknown>; reason: string; risk: 'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const queue = getApprovalQueue();
      const created = await queue.create({
        tenantId: ctx.tenantId,
        userId: ctx.userId,
        agentId: ctx.agentId,
        toolName: i.tool_name,
        argsRedacted: scanAndRedactObject(i.args ?? {}).redacted,
        reason: i.reason,
        risk: RiskLevel[i.risk],
      });
      await getAuditLogger().log({
        tenantId: ctx.tenantId,
        action: AuditAction.APPROVAL_REQUESTED,
        severity: AuditSeverity.WARN,
        resource: i.tool_name,
        details: { approvalId: created.id, reason: i.reason },
      });
      return created;
    },
  },
  {
    name: 'shield.audit_event',
    minRole: UserRole.OPERATOR,
    description: 'Write a custom audit event for an action the agent took or considered.',
    inputSchema: z.object({
      action: z.string(),
      resource: z.string().optional(),
      severity: z.enum(['INFO', 'WARN', 'ERROR', 'CRITICAL']).default('INFO'),
      details: z.record(z.unknown()).default({}),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { action: string; resource?: string; severity: 'INFO'|'WARN'|'ERROR'|'CRITICAL'; details: Record<string, unknown>; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const entry = await getAuditLogger().log({
        tenantId: ctx.tenantId,
        userId: ctx.userId,
        action: i.action as AuditAction,
        severity: i.severity as AuditSeverity,
        resource: i.resource,
        details: i.details,
      });
      return entry;
    },
  },
  {
    name: 'shield.block_action',
    description: 'Explicitly mark an action as blocked and write an audit entry. Use when the agent decides not to proceed.',
    inputSchema: z.object({
      tool_name: z.string(),
      reason: z.string(),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { tool_name: string; reason: string; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      await getAuditLogger().log({
        tenantId: ctx.tenantId,
        action: AuditAction.TOOL_CALL_BLOCKED,
        severity: AuditSeverity.WARN,
        resource: i.tool_name,
        details: { reason: i.reason, blockedByAgent: true },
      });
      return { blocked: true, reason: i.reason };
    },
  },
  {
    name: 'shield.rewrite_safe_action',
    description: 'Suggest a safer rewrite of a tool call (uses the OpenAI classifier if configured, otherwise heuristic).',
    inputSchema: z.object({
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { tool_name: string; args: Record<string, unknown>; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const { decision } = await evaluateAndMaybeExecute({ toolName: i.tool_name, args: i.args ?? {}, context: ctx }, { enableExecution: false });
      return {
        original: { tool_name: i.tool_name, args: scanAndRedactObject(i.args ?? {}).redacted },
        decision: decisionToJson(decision),
        safe_rewrite: decision.safeAlternative ?? decision.classifierAdvice?.safeRewrite ?? null,
      };
    },
  },
  {
    name: 'shield.list_protected_tools',
    description: 'List all tools currently registered behind JAK Shield with their risk class.',
    inputSchema: z.object({}),
    async handler() {
      return listConnectorTools();
    },
  },
  {
    name: 'shield.check_approval',
    description: 'Check the status of a previously-enqueued approval request.',
    inputSchema: z.object({ approval_id: z.string(), context: ContextSchema }),
    async handler(input) {
      const i = input as { approval_id: string; context?: Record<string, string> };
      // P0-7: tenant guard. Previously this handler called queue.get(id) with NO
      // tenant check, so any tenant could read any approval record by id (cross-
      // tenant data leak + existence oracle). The caller's tenant comes from the
      // authenticated ambient context (HTTP transport → API key) or env defaults
      // (stdio local), resolved inside makeContext() — NOT from the client-
      // supplied context (ctxFrom strips identity fields, see P0-5). A record
      // owned by a different tenant returns 'not_found' (no existence leak).
      const ctx = makeContext(ctxFrom(i.context));
      const rec = await getApprovalQueue().get(i.approval_id);
      if (!rec) return { error: 'not_found' };
      if (rec.tenantId !== ctx.tenantId) return { error: 'not_found' };
      return rec;
    },
  },
  {
    name: 'shield.list_pending_approvals',
    description: 'List pending approval requests for the current tenant.',
    inputSchema: z.object({ context: ContextSchema, limit: z.number().default(50) }),
    async handler(input) {
      const i = input as { context?: Record<string, string>; limit: number };
      const ctx = makeContext(ctxFrom(i.context));
      const rows = await getApprovalQueue().list(ctx.tenantId, ApprovalStatus.PENDING, i.limit);
      return rows;
    },
  },

  // ─── v2 capability tools (Phase 4 differentiators) ────────────────────

  {
    name: 'shield.explain_decision',
    description: 'Return the full evidence tree, signature, and compliance tags for a planned tool call. Use this to render "why was this blocked?" UIs.',
    inputSchema: z.object({
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { tool_name: string; args: Record<string, unknown>; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const { decision } = await evaluateAndMaybeExecute({ toolName: i.tool_name, args: i.args ?? {}, context: ctx }, { enableExecution: false });
      return {
        action: decision.action,
        rule: decision.rule,
        risk: decision.risk,
        reason: decision.reason,
        safe_alternative: decision.safeAlternative,
        compliance: decision.compliance ?? [],
        provenance: decision.provenance,
        signature: decision.signature,
        signature_valid: verifyDecisionSignature(decision),
        decision_id: decision.decisionId,
        approval_id: decision.approvalId,
        approval_queued: Boolean(decision.approvalId),
      };
    },
  },

  {
    name: 'shield.issue_capability_token',
    minRole: UserRole.TENANT_ADMIN,
    description: 'Issue a short-lived, single-use, scoped capability token bound to exactly one tool call (tenant + tool name + args hash). Even if intercepted, the token cannot be used for any other call.',
    inputSchema: z.object({
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
      ttl_seconds: z.number().default(60),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { tool_name: string; args: Record<string, unknown>; ttl_seconds: number; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const token = issueCapability({
        tenantId: ctx.tenantId,
        toolName: i.tool_name,
        args: i.args ?? {},
        ttlSeconds: i.ttl_seconds,
      });
      return { token, tool_name: i.tool_name, expires_in_seconds: i.ttl_seconds };
    },
  },

  {
    name: 'shield.verify_capability_token',
    description: 'Verify a capability token. Single-use: if valid, it is burned and cannot be re-used.',
    inputSchema: z.object({
      token: z.string(),
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { token: string; tool_name: string; args: Record<string, unknown>; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      return await verifyCapability(i.token, { tenantId: ctx.tenantId, toolName: i.tool_name, args: i.args ?? {} });
    },
  },

  {
    name: 'shield.taint_snapshot',
    description: 'Return the current taint records for the session — every tool output JAK Shield has tagged as UNTRUSTED / INTERNAL / SENSITIVE.',
    inputSchema: z.object({ context: ContextSchema }),
    async handler(input) {
      const i = input as { context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const records = taintSessionSnapshot(ctx.sessionId ?? ctx.requestId, ctx.tenantId);
      return { session: ctx.sessionId ?? ctx.requestId, records };
    },
  },

  {
    name: 'shield.anomaly_snapshot',
    description: 'Return the per-tool call counts for the tenant over the last 24h — what the anomaly detector compares against.',
    inputSchema: z.object({ context: ContextSchema }),
    async handler(input) {
      const i = input as { context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      return { tenant: ctx.tenantId, counts: anomalySnapshot(ctx.tenantId) };
    },
  },

  {
    name: 'shield.compliance_tag',
    description: 'Auto-tag a planned tool call with regulatory frameworks (PCI/HIPAA/GDPR/SOX/FERPA/DPDP).',
    inputSchema: z.object({
      tool_name: z.string(),
      args: z.record(z.unknown()).default({}),
    }),
    async handler(input) {
      const i = input as { tool_name: string; args: Record<string, unknown> };
      const flat = Object.values(i.args ?? {}).filter((v) => typeof v === 'string').join('\n');
      const piiScan = detectPIIv2(flat);
      const tags = tagCompliance({ toolName: i.tool_name, args: i.args ?? {}, piiFindings: piiScan.findings });
      return { tags, pii_types: [...new Set(piiScan.findings.map((f) => f.type))] };
    },
  },

  {
    name: 'shield.scan_input_v2',
    description: 'Defense-in-depth scan: standard regex + Unicode confusables + base64/hex decode + HTML/JSON structural + multilingual + PII with checksum validators. Returns the full evidence tree. When an ML booster is configured (ProtectAI DeBERTa injection via SHIELD_INJECTION_BOOSTER_TOKEN, Presidio PII NER via SHIELD_PRESIDIO_URL), the booster RAISES accuracy on novel/semantic injections and unstructured PII (names, conditions, addresses) — the deterministic floor is never downgraded. The decide() gateway stays heuristic-only (signed + reproducible).',
    inputSchema: z.object({ text: z.string() }),
    async handler(input) {
      const { text } = input as { text: string };
      // ML boosters are env-gated; when absent, the result is byte-identical to
      // the deterministic floor (detectInjectionV2 / detectPIIv2). The floor is
      // never downgraded — boosters merge with Math.max / capped NER.
      const injection = injectionBoosterEnabled()
        ? await detectInjectionV2WithBooster(text, { provider: getProtectAiBooster() })
        : detectInjectionV2(text);
      const pii = piiNerEnabled()
        ? await detectPIIv2WithNer(text, { ner: getPresidioNerProvider() })
        : detectPIIv2(text);
      const secrets = detectSecrets(text);
      return {
        injection,
        pii: {
          findings: pii.findings.map((f) => ({
            type: f.type,
            confidence: f.confidence,
            validators: f.validators,
            sample: f.sample.slice(0, 6) + '…',
            contextHint: f.contextHint,
          })),
          maxConfidence: pii.maxConfidence,
          redacted: pii.redacted,
        },
        secrets: { found: secrets.found, count: secrets.matches.length },
        // Surface which ML boosters were active so callers see honest coverage.
        ml_boosters: {
          injection: injectionBoosterEnabled() ? 'protectai-deberta' : null,
          pii_ner: piiNerEnabled() ? 'presidio-ner' : null,
        },
      };
    },
  },

  {
    name: 'shield.override_block',
    minRole: UserRole.OPERATOR,
    description:
      'Accept the risk on an overridable BLOCK decision and proceed. Returns a single-use override token AND starts a heightened-scrutiny window — the next ~10 tool calls in this session run with tightened anomaly + taint thresholds, and any further block in that window is NOT overridable. CRITICAL-risk blocks (e.g. rm -rf /, DROP TABLE without WHERE, prod-deploy without ticket) are never overridable; this tool returns an error for them. Audit-logged.',
    inputSchema: z.object({
      blocked_decision: z.record(z.unknown()).describe('The full PolicyDecision the BLOCK tool returned, including its signature and override field. Tampering will fail signature verification.'),
      human_reason: z.string().min(8).describe('Why the human is overriding. Required, at least 8 characters. Logged verbatim.'),
      accepted_by: z.string().describe('User id of the human accepting the risk. Logged.'),
      args: z.record(z.unknown()).default({}).describe(
        'The original call args of the blocked tool call. The override token binds to hashArgs(args) so it can only lift ' +
        'a later block for the EXACT same call. Required for the token to be consumable on the re-call.',
      ),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as {
        blocked_decision: PolicyDecision;
        human_reason: string;
        accepted_by: string;
        args: Record<string, unknown>;
        context?: Record<string, string>;
      };
      const ctx = makeContext(ctxFrom(i.context));
      const sessionId = ctx.sessionId ?? ctx.requestId;
      const result = acceptOverride({
        blockedDecision: i.blocked_decision,
        tenantId: ctx.tenantId,
        sessionId,
        humanReason: i.human_reason,
        acceptedBy: i.accepted_by,
        args: i.args ?? {},
      });

      // Audit every override attempt — accepted or rejected.
      try {
        const auditor = getAuditLogger();
        await auditor.log({
          tenantId: ctx.tenantId,
          userId: i.accepted_by,
          action: AuditAction.POLICY_DECISION_OVERRIDDEN,
          severity: result.ok ? AuditSeverity.WARN : AuditSeverity.INFO,
          resource: i.blocked_decision.rule ?? 'unknown-rule',
          details: result.ok
            ? {
                blockId: i.blocked_decision.decisionId,
                sessionId,
                expiresAt: result.expiresAt,
                scrutinyCalls: result.scrutinyCalls,
                reason: i.human_reason,
              }
            : {
                blockId: i.blocked_decision.decisionId,
                sessionId,
                refusedReason: result.reason,
                code: result.code,
              },
        });
      } catch {
        // Auditor failures shouldn't block the override response itself.
      }

      if (!result.ok) {
        return {
          ok: false,
          code: result.code,
          reason: result.reason,
        };
      }
      return {
        ok: true,
        override_token: result.overrideToken,
        expires_at: result.expiresAt,
        scrutiny_calls: result.scrutinyCalls,
        scrutiny_note:
          'JAK Shield is still watching. Anomaly + taint thresholds are tightened for the next ' +
          result.scrutinyCalls +
          ' calls in this session. Any further block in that window is NOT overridable.',
        audit_note: result.auditNote,
      };
    },
  },

  {
    name: 'shield.scrutiny_status',
    description:
      'Inspect the heightened-scrutiny state for the current session — calls remaining, what triggered scrutiny, and any warnings accumulated since the override.',
    inputSchema: z.object({ context: ContextSchema }),
    async handler(input) {
      const i = input as { context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const sessionId = ctx.sessionId ?? ctx.requestId;
      const state = getScrutiny(ctx.tenantId, sessionId);
      if (!state) {
        return { active: false, session: sessionId };
      }
      return {
        active: true,
        session: sessionId,
        calls_remaining: state.callsRemaining,
        triggered_by: state.triggeredBy,
        original_block_id: state.originalBlockId,
        thresholds: state.thresholds,
        warnings: state.warnings,
      };
    },
  },

  {
    name: 'shield.pause',
    minRole: UserRole.OPERATOR,
    description:
      'Pause JAK Shield for a bounded window. The user explicitly accepts the risk; the gateway will suppress NON-CRITICAL blocks for the duration. CRITICAL rules (rm -rf /, DROP TABLE without WHERE, prod-deploy without ticket, payment without idempotency, offensive-cyber, capability-token replay) STILL fire even during pause. Max duration 60 min, default 15 min. Requires a written reason of at least 20 chars. Audit-logged at start, on each call during the window, and at end. When the pause ends (auto or manual), the next 10 calls in the session run under heightened scrutiny.',
    inputSchema: z.object({
      scope: z.enum(['session', 'tenant', 'user']).default('session').describe('Scope of the pause. session = this session only (recommended). user = all sessions for this user. tenant = entire tenant (broadest, most caution).'),
      reason: z.string().min(20).describe('Why JAK Shield is being paused. At least 20 characters. Logged verbatim.'),
      duration_minutes: z.number().int().min(1).max(60).default(15).describe('Pause duration in minutes. Hard-capped at 60.'),
      also_enforce_rules: z.array(z.string()).default([]).describe('Rules to keep enforcing even during pause (in addition to the hard-coded NEVER_PAUSABLE set). Use this to scope the pause narrowly.'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as {
        scope: PauseScope;
        reason: string;
        duration_minutes: number;
        also_enforce_rules: string[];
        context?: Record<string, string>;
      };
      const ctx = makeContext(ctxFrom(i.context));
      const sessionId = ctx.sessionId ?? ctx.requestId;
      const result = beginPause({
        tenantId: ctx.tenantId,
        sessionId: i.scope === 'session' ? sessionId : undefined,
        userId: ctx.userId,
        scope: i.scope,
        reason: i.reason,
        durationMs: i.duration_minutes * 60 * 1000,
        alsoEnforceRules: i.also_enforce_rules,
      });

      try {
        const auditor = getAuditLogger();
        await auditor.log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.SCRUTINY_STARTED,
          severity: result.ok ? AuditSeverity.WARN : AuditSeverity.INFO,
          resource: `shield-pause:${i.scope}`,
          details: result.ok
            ? { pauseId: result.pauseId, scope: i.scope, durationMs: result.durationMs, reason: i.reason, alsoEnforceRules: i.also_enforce_rules }
            : { refusedReason: result.reason, code: result.code },
        });
      } catch { /* audit failures shouldn't block the response */ }

      if (!result.ok) {
        return { ok: false, code: result.code, reason: result.reason };
      }
      return {
        ok: true,
        pause_id: result.pauseId,
        scope: result.scope,
        expires_at: result.expiresAt,
        duration_minutes: Math.round(result.durationMs / 60000),
        warning: result.warning,
      };
    },
  },

  {
    name: 'shield.resume',
    minRole: UserRole.OPERATOR,
    description:
      'End an active pause early. Triggers heightened scrutiny on the session (next 10 calls run with tightened thresholds). Audit-logged.',
    inputSchema: z.object({
      scope: z.enum(['session', 'tenant', 'user']).default('session'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { scope: PauseScope; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const sessionId = ctx.sessionId ?? ctx.requestId;
      const result = resumeShield({
        tenantId: ctx.tenantId,
        sessionId: i.scope === 'session' ? sessionId : undefined,
        userId: ctx.userId,
        scope: i.scope,
      });

      try {
        const auditor = getAuditLogger();
        await auditor.log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.SCRUTINY_ENDED,
          severity: AuditSeverity.INFO,
          resource: `shield-resume:${i.scope}`,
          details: result.ok
            ? { pauseId: result.pauseId, durationActualMs: result.durationActualMs, callsObserved: result.callsObserved, scrutinyStarted: result.scrutinyStarted }
            : { refusedReason: result.reason, code: result.code },
        });
      } catch { /* audit failures shouldn't block the response */ }

      if (!result.ok) {
        return { ok: false, code: result.code, reason: result.reason };
      }
      return {
        ok: true,
        pause_id: result.pauseId,
        duration_actual_seconds: Math.round(result.durationActualMs / 1000),
        calls_observed: result.callsObserved,
        scrutiny_started: result.scrutinyStarted,
        note: result.scrutinyStarted
          ? 'JAK Shield is back on duty. The next 10 calls in this session run under heightened scrutiny (anomaly + taint thresholds tightened).'
          : 'JAK Shield is back on duty.',
      };
    },
  },

  {
    name: 'shield.pause_status',
    description:
      'Inspect the active pause state for the current scope (session/user/tenant). Returns active=false if not paused. Use this to surface a "JAK Shield is paused" banner in your UI.',
    inputSchema: z.object({ context: ContextSchema }),
    async handler(input) {
      const i = input as { context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const sessionId = ctx.sessionId ?? ctx.requestId;
      const state = activePauseFor(ctx.tenantId, sessionId, ctx.userId);
      if (!state) {
        return { active: false, scope: null };
      }
      return {
        active: true,
        scope: state.scope,
        pause_id: state.pauseId,
        reason: state.reason,
        triggered_by: state.triggeredBy,
        started_at: state.startedAt,
        expires_at: state.expiresAt,
        ms_remaining: state.msRemaining,
        calls_observed: state.callsObserved,
        also_enforce_rules: state.alsoEnforceRules,
      };
    },
  },

  {
    name: 'shield.stand_down',
    minRole: UserRole.OPERATOR,
    description:
      'End the heightened-scrutiny window early for this session. Use when the override is complete and you want normal thresholds restored before the call counter expires. Audit-logged.',
    inputSchema: z.object({ context: ContextSchema }),
    async handler(input) {
      const i = input as { context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const sessionId = ctx.sessionId ?? ctx.requestId;
      const wasActive = !!getScrutiny(ctx.tenantId, sessionId);
      endScrutiny(ctx.tenantId, sessionId);
      try {
        const auditor = getAuditLogger();
        await auditor.log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.SCRUTINY_ENDED,
          severity: AuditSeverity.INFO,
          resource: 'scrutiny:stand_down',
          details: { sessionId, wasActive },
        });
      } catch {
        /* audit failures shouldn't block the response */
      }
      return { ok: true, session: sessionId, was_active: wasActive };
    },
  },

  // ─── Universal risk detectors (v0.4: scan artifacts, not just tool calls) ──

  {
    name: 'shield.scan_risk',
    description: 'Scan ANY artifact (tender, email, code, URL, document, image) for risk using all matching detector packs. Returns a signed RiskCase with score, signals, recommended action, and compliance tags. Packs are auto-selected from artifact.kind.',
    inputSchema: z.object({ artifact: ArtifactSchema, context: ContextSchema }),
    async handler(input) {
      const i = input as { artifact: Parameters<typeof artifactFrom>[0]; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      // P1-20: load watchlists / policy mode / sector scoped to the caller's
      // tenant (base tenant falls back to the sync cache — unchanged for stdio).
      const tid = storeTenant(ctx);
      const [watchlists, policyMode, sector] = await Promise.all([
        loadTenantWatchlists(tid),
        loadTenantPolicyMode(tid),
        loadTenantSector(tid),
      ]);
      const riskCase = await scan(artifactFrom(i.artifact), {
        watchlists,
        policyMode,
        sector: sector !== 'general' ? sector : undefined,
        tenantId: ctx.tenantId,
        registry: rdapEnabled() ? getRdapProvider() : undefined,
        corporateRegistry: getActiveCorporateRegistryProvider() ?? undefined,
      });
      return riskCase;
    },
  },
  {
    name: 'shield.scan_tender',
    description: 'Scan a tender / RFP artifact for procurement fraud signals: short deadline, EMD to a private account, tailored eligibility, department/domain mismatch, recently-edited PDF metadata, single-bidder shape, evaluator/bidder overlap. Returns a signed RiskCase.',
    inputSchema: z.object({ artifact: ArtifactSchema, context: ContextSchema }),
    async handler(input) {
      const i = input as { artifact: Parameters<typeof artifactFrom>[0]; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const tid = storeTenant(ctx);
      const [watchlists, policyMode, sector] = await Promise.all([
        loadTenantWatchlists(tid),
        loadTenantPolicyMode(tid),
        loadTenantSector(tid),
      ]);
      const riskCase = await scan(artifactFrom(i.artifact), {
        packs: ['tender-risk'],
        watchlists,
        policyMode,
        sector: sector !== 'general' ? sector : undefined,
        tenantId: ctx.tenantId,
        registry: rdapEnabled() ? getRdapProvider() : undefined,
        corporateRegistry: getActiveCorporateRegistryProvider() ?? undefined,
      });
      return riskCase;
    },
  },
  {
    name: 'shield.scan_code',
    description: 'Scan source code for risk: hardcoded secrets (reuses the DLP secret detector), dangerous shell/SQL/eval patterns, insecure auth, missing rate limits, destructive migrations, unpinned sensitive deps. Plugs into GitHub PR review, Cursor, VS Code. Returns a signed RiskCase.',
    inputSchema: z.object({ artifact: ArtifactSchema, context: ContextSchema }),
    async handler(input) {
      const i = input as { artifact: Parameters<typeof artifactFrom>[0]; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const tid = storeTenant(ctx);
      const [watchlists, policyMode, sector] = await Promise.all([
        loadTenantWatchlists(tid),
        loadTenantPolicyMode(tid),
        loadTenantSector(tid),
      ]);
      const riskCase = await scan(artifactFrom(i.artifact), {
        packs: ['code-risk'],
        watchlists,
        policyMode,
        sector: sector !== 'general' ? sector : undefined,
        tenantId: ctx.tenantId,
        registry: rdapEnabled() ? getRdapProvider() : undefined,
        corporateRegistry: getActiveCorporateRegistryProvider() ?? undefined,
      });
      return riskCase;
    },
  },
  {
    name: 'shield.scan_url',
    description: 'Scan a URL for phishing/risk signals: disallowed schemes, denylisted hosts, bare-IP hosts, punycode, embedded credentials, suspicious TLDs, insecure login pages, typosquatting of well-known brands. Returns a signed RiskCase.',
    inputSchema: z.object({ artifact: ArtifactSchema, context: ContextSchema }),
    async handler(input) {
      const i = input as { artifact: Parameters<typeof artifactFrom>[0]; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const tid = storeTenant(ctx);
      const [watchlists, policyMode, sector] = await Promise.all([
        loadTenantWatchlists(tid),
        loadTenantPolicyMode(tid),
        loadTenantSector(tid),
      ]);
      const riskCase = await scan(artifactFrom(i.artifact), {
        packs: ['url-risk'],
        watchlists,
        policyMode,
        sector: sector !== 'general' ? sector : undefined,
        tenantId: ctx.tenantId,
        registry: rdapEnabled() ? getRdapProvider() : undefined,
        corporateRegistry: getActiveCorporateRegistryProvider() ?? undefined,
      });
      return riskCase;
    },
  },
  {
    name: 'shield.explain_risk',
    description: 'Run a full risk scan and return the complete evidence tree: every signal, its source, confidence, validators, the aggregate score, recommended action, compliance tags, and signature validity. Use this to render "why was this flagged?" UIs for tenders, emails, code, and URLs.',
    inputSchema: z.object({ artifact: ArtifactSchema, context: ContextSchema }),
    async handler(input) {
      const i = input as { artifact: Parameters<typeof artifactFrom>[0]; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const tid = storeTenant(ctx);
      const [watchlists, policyMode, sector] = await Promise.all([
        loadTenantWatchlists(tid),
        loadTenantPolicyMode(tid),
        loadTenantSector(tid),
      ]);
      const riskCase = await scan(artifactFrom(i.artifact), {
        watchlists,
        policyMode,
        sector: sector !== 'general' ? sector : undefined,
        tenantId: ctx.tenantId,
        registry: rdapEnabled() ? getRdapProvider() : undefined,
        corporateRegistry: getActiveCorporateRegistryProvider() ?? undefined,
      });
      return {
        case_id: riskCase.caseId,
        artifact_id: riskCase.artifactId,
        recommended_action: riskCase.recommendedAction,
        risk: riskCase.risk,
        score: riskCase.score,
        safe_alternative: riskCase.safeAlternative,
        compliance: riskCase.compliance,
        findings: riskCase.findings.map((f) => ({
          detector_pack: f.detectorPack,
          score: f.score,
          recommended_action: f.recommendedAction,
          disclaimer: f.disclaimer,
          signals: f.signals,
        })),
        provenance: riskCase.provenance,
        signature: riskCase.signature,
        signature_valid: verifyRiskCaseSignature(riskCase),
        // P1-19: the findings hash bound into the signature — a reader can
        // recompute it from the findings above and confirm coverage.
        findings_hash: riskCase.findingsHash,
      };
    },
  },
  {
    name: 'shield.set_policy_mode',
    minRole: UserRole.OPERATOR,
    description: 'Set the active risk policy mode. Modes tune detector sensitivity and the approval/block thresholds: general (balanced), procurement (tightened for tender/RFP review), regulated (HIPAA/GDPR/DPDP-style), strict (max sensitivity). Returns the resolved thresholds.',
    inputSchema: z.object({
      mode: z.enum(['general', 'procurement', 'regulated', 'strict']),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { mode: PolicyMode; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const tid = storeTenant(ctx);
      // P1-20: write the active policy mode scoped to the caller's tenant. The
      // base tenant (stdio / local / default) writes the sync cache — unchanged.
      // saveTenantPolicyMode awaits the durable write itself (no separate flush).
      await saveTenantPolicyMode(i.mode, tid);
      const cfg = resolvePolicyMode(i.mode);
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          action: AuditAction.POLICY_DECISION,
          severity: AuditSeverity.INFO,
          resource: `policy-mode:${i.mode}`,
          details: { approvalThreshold: cfg.approvalThreshold, blockThreshold: cfg.blockThreshold, sensitivity: cfg.sensitivity },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, available_modes: POLICY_MODES, ...cfg };
    },
  },
  {
    name: 'shield.set_sector',
    minRole: UserRole.OPERATOR,
    description: 'Set the active sector preset for this tenant. A sector selects a base policy mode, tightens thresholds + sensitivity for the regulatory frame, and stamps every scan case with the sector\'s applicable compliance tags. Sectors: general (none), government (procurement/DPDP/GDPR), healthcare (HIPAA/GDPR/DPDP), education (FERPA/DPDP), finance (SOX/PCI-DSS/GDPR). Returns the resolved preset.',
    inputSchema: z.object({
      sector: z.enum(['general', 'government', 'healthcare', 'education', 'finance']),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { sector: Sector; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const tid = storeTenant(ctx);
      // P1-20: write the active sector scoped to the caller's tenant.
      await saveTenantSector(i.sector, tid);
      const preset = resolveSectorPreset(i.sector);
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          action: AuditAction.POLICY_DECISION,
          severity: AuditSeverity.INFO,
          resource: `sector:${i.sector}`,
          details: {
            baseMode: preset.mode,
            approvalThreshold: preset.approvalThreshold,
            blockThreshold: preset.blockThreshold,
            sensitivity: preset.sensitivity,
            compliance: preset.compliance,
          },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, available_sectors: SECTORS, ...preset };
    },
  },
  {
    name: 'shield.get_sector',
    description: 'Get the active sector preset + the resolved thresholds + compliance tags for this tenant.',
    inputSchema: z.object({ context: ContextSchema }),
    async handler(input) {
      const i = input as { context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      // P1-20: read the active sector scoped to the caller's tenant.
      const sector = await loadTenantSector(storeTenant(ctx));
      return { ok: true, ...resolveSectorPreset(sector), available_sectors: SECTORS };
    },
  },
  {
    name: 'shield.create_watchlist',
    minRole: UserRole.OPERATOR,
    description: 'Add entries to a watchlist that detector packs consult. Lists: trustedVendors (whitelisted partners), blockedDomains (denylisted hosts), suspiciousPaymentAccounts (accounts flagged for scam/payment-fraud signals). Entries are lowercased (except payment accounts). Audit-logged.',
    inputSchema: z.object({
      list: z.enum(['trustedVendors', 'blockedDomains', 'suspiciousPaymentAccounts']),
      values: z.array(z.string()).min(1),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { list: keyof Watchlists; values: string[]; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      // P1-20: add to the watchlist scoped to the caller's tenant. The base
      // tenant uses the global addToWatchlist (sync cache + flush) — unchanged.
      // A real tenant loads its lists, merges, and writes back through the
      // per-tenant helper (which normalizes: lowercase + dedupe, payment
      // accounts kept verbatim — identical to addToWatchlist's normalization).
      const tid = storeTenant(ctx);
      if (tid === undefined) {
        addToWatchlist(i.list, i.values);
        try { await flushSettings(); } catch { /* sink failures are logged in store.ts */ }
      } else {
        const lists = await loadTenantWatchlists(tid);
        const merged: Watchlists = { ...lists, [i.list]: [...lists[i.list], ...i.values] };
        await saveTenantWatchlists(merged, tid);
      }
      const current = (await loadTenantWatchlists(tid))[i.list];
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          action: AuditAction.POLICY_DECISION,
          severity: AuditSeverity.INFO,
          resource: `watchlist:${i.list}`,
          details: { added: i.values.length, values: i.values },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, list: i.list, current };
    },
  },
  {
    name: 'shield.review_case',
    minRole: UserRole.OPERATOR,
    description: 'Open a human-review record for a previously-scanned RiskCase. Returns the case plus a review scaffold (id, status=pending) so a procurement officer / admin / legal can triage flagged tenders, emails, or code. The case signature is verified on intake to detect tampering.',
    inputSchema: z.object({
      risk_case: z.record(z.unknown()).describe('The full signed RiskCase returned by a shield.scan_* tool.'),
      decision: z.enum(['approve', 'block', 'defer']).default('defer').describe('Reviewer verdict. defer leaves the case open.'),
      reviewer: z.string().describe('Id/name of the human reviewer. Logged.'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { risk_case: RiskCase; decision: 'approve' | 'block' | 'defer'; reviewer: string; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const signatureValid = verifyRiskCaseSignature(i.risk_case);
      const reviewId = newId('rev');
      const review: RiskCaseReview = {
        reviewId,
        caseId: i.risk_case.caseId,
        artifactKind: i.risk_case.artifact?.kind ?? 'document',
        decision: i.decision,
        reviewer: i.reviewer,
        signatureValid,
        caseScore: i.risk_case.score,
        caseRecommendedAction: String(i.risk_case.recommendedAction),
        note: signatureValid ? 'Case signature verified.' : 'WARNING: case signature did not verify — artifact may have been tampered with.',
        createdAtISO: new Date().toISOString(),
      };
      // P1-20: persist the review scoped to the caller's tenant (base tenant
      // passes undefined, matching the prior getSettingsStore().saveReview()).
      try { await saveTenantReview(review, storeTenant(ctx)); } catch { /* sink failures are logged in store.ts */ }
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          action: AuditAction.POLICY_DECISION_OVERRIDDEN,
          severity: i.decision === 'block' ? AuditSeverity.WARN : AuditSeverity.INFO,
          resource: 'risk-case:review',
          details: { caseId: i.risk_case.caseId, reviewId, decision: i.decision, reviewer: i.reviewer, signatureValid },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return {
        ok: true,
        review_id: reviewId,
        case_id: i.risk_case.caseId,
        signature_valid: signatureValid,
        decision: i.decision,
        reviewer: i.reviewer,
        note: review.note,
      };
    },
  },
  {
    name: 'shield.export_report',
    description: 'Export a signed RiskCase as a structured evidence report (JSON or plain text). Carries the case header, per-pack findings with every signal (source/weight/confidence/validators/citation), cumulative score, recommended action, compliance tags, provenance, safe-alternative guidance, linked human reviews, signature validity, and the honesty disclaimer. For a printable PDF, POST the risk_case to the REST endpoint POST /api/risk/report with format=pdf.',
    inputSchema: z.object({
      risk_case: z.record(z.unknown()).describe('The full signed RiskCase returned by a shield.scan_* tool.'),
      format: z.enum(['json', 'text']).default('json').describe('json (default) or plain text. PDF is available via the REST /api/risk/report endpoint.'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { risk_case: RiskCase; format: 'json' | 'text'; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      // P1-20: attach persisted human reviews scoped to the caller's tenant.
      let reviews: RiskCaseReview[] = [];
      try {
        const all = await loadTenantReviews(storeTenant(ctx));
        reviews = all.filter((r) => r.caseId === i.risk_case.caseId);
      } catch { /* no durable store — reviews optional */ }
      const report = buildRiskReport(i.risk_case, { reviews });
      const body = i.format === 'text' ? riskReportToText(report) : riskReportToJson(report);
      return {
        ok: true,
        case_id: report.caseId,
        signature_valid: report.signatureValid,
        format: i.format,
        schema_version: report.schemaVersion,
        report: body,
      };
    },
  },

  // ─── Security levels + Floodgate (v0.5: lockdown control plane) ────────

  {
    name: 'shield.get_security_level',
    description:
      'Return the current security level (normal / strict / paranoid / floodgate), the floodgate lock status, the reason + actor for the current level, the recent blocked calls (ring buffer, last 100), and the signed audit trail with signature validity. One call to render the whole control panel.',
    inputSchema: z.object({ context: ContextSchema }),
    async handler(input) {
      const i = input as { context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      // P0-7: read the per-tenant posture (override else inherited base).
      const status = getFloodgateStatus(ctx.tenantId);
      const audit = getFloodgateAuditTrail(ctx.tenantId);
      const verify = verifyFloodgateAuditTrail(ctx.tenantId);
      return {
        level: status.level,
        locked: status.locked,
        entered_at: status.enteredAt,
        floodgate_closed_at: status.floodgateClosedAt,
        reason: status.reason,
        changed_by: status.changedBy,
        blocked_call_count: status.blockedCallCount,
        recent_blocked_calls: getRecentBlockedCalls(ctx.tenantId),
        audit_trail: audit,
        audit_signature_valid: verify.invalid === 0,
        audit_invalid_signatures: verify.invalid,
        available_levels: SECURITY_LEVELS,
      };
    },
  },
  {
    name: 'shield.set_security_level',
    minRole: UserRole.OPERATOR,
    description:
      'Set the active security level. Levels harden the DECISION layer (the deterministic decide() pipeline), independent of policy mode (which tunes the SCAN layer). normal = no hardening; strict = HIGH/CRITICAL ALLOWs escalate to REQUIRES_APPROVAL; paranoid = DESTRUCTIVE hard-blocked, WRITE/EXTERNAL ALLOWs escalate to REQUIRES_APPROVAL; floodgate = every non-read-only path is hard-blocked (shell destructive, DB mutation, payment, prod deploy, credential export, mass email, external write, connector write, social publish, exfiltration). A reason of >=8 chars is REQUIRED to enter floodgate or to leave it. Critical rules are never disableable, pausable, or overridable. Audit-logged with a signed security_level.changed event (and floodgate.entered / floodgate.exited on boundary crossings).',
    inputSchema: z.object({
      level: z.enum(['normal', 'strict', 'paranoid', 'floodgate']),
      reason: z.string().min(8).describe('Why the level is being changed. Required (>=8 chars) for floodgate enter/exit. Logged verbatim.'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { level: SecurityLevel; reason: string; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const result = await setSecurityLevel(i.level, i.reason, ctx.userId, ctx.tenantId);
      if (!result) {
        return { ok: false, code: 'REASON_REQUIRED', reason: 'A reason of at least 8 characters is required to enter or exit floodgate mode.' };
      }
      try { await flushSettings(); } catch { /* sink failures are logged in store.ts */ }
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.SECURITY_LEVEL_CHANGED,
          severity: i.level === 'floodgate' ? AuditSeverity.CRITICAL : AuditSeverity.WARN,
          resource: `security-level:${i.level}`,
          details: { from: result.from, to: result.to, reason: i.reason },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, from: result.from, to: result.to, status: result.status };
    },
  },
  {
    name: 'shield.close_floodgate',
    minRole: UserRole.OPERATOR,
    description:
      'EMERGENCY: close the floodgate. Immediately hard-blocks every non-read-only execution path (shell destructive commands, database mutation, payment, production deploy, credential export, mass email, external write, connector write, social publish, exfiltration-like flows). Reads still pass. The lockdown PERSISTS across restarts (durable settings store) so a process bounce does not lift it. Critical rules remain non-disableable. Requires a reason (>=8 chars). Audit-logged with signed floodgate.entered.',
    inputSchema: z.object({
      reason: z.string().min(8).describe('Why the floodgate is being closed — the incident / signal. >=8 chars. Logged verbatim and shown on the dashboard.'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { reason: string; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const result = await closeFloodgate(i.reason, ctx.userId, ctx.tenantId);
      if (!result) {
        return { ok: false, code: 'REASON_REQUIRED', reason: 'A reason of at least 8 characters is required to close the floodgate.' };
      }
      try { await flushSettings(); } catch { /* sink failures are logged in store.ts */ }
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.FLOODGATE_ENTERED,
          severity: AuditSeverity.CRITICAL,
          resource: 'floodgate',
          details: { from: result.from, reason: i.reason },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, from: result.from, status: result.status };
    },
  },
  {
    name: 'shield.reopen_floodgate',
    minRole: UserRole.TENANT_ADMIN,
    description:
      'ADMIN ONLY: reopen the floodgate and drop to a lower level (default paranoid; set target to normal/strict/paranoid). Requires a reason (>=8 chars) — reopening an emergency lockdown must be justified and is audit-logged with signed floodgate.exited. No-op (returns ok:false) if the floodgate is not currently closed. This is the ONLY way to lift a lockdown besides set_security_level.',
    inputSchema: z.object({
      reason: z.string().min(8).describe('Why the floodgate is being reopened — the all-clear. >=8 chars. Logged verbatim.'),
      target: z.enum(['normal', 'strict', 'paranoid']).default('paranoid').describe('Level to drop to. Default paranoid (stay cautious). Use normal only when fully cleared.'),
      context: ContextSchema,
    }),
    async handler(input) {
      const i = input as { reason: string; target: SecurityLevel; context?: Record<string, string> };
      const ctx = makeContext(ctxFrom(i.context));
      const result = await reopenFloodgate(i.reason, ctx.userId, i.target, ctx.tenantId);
      if (!result) {
        return { ok: false, code: 'NOT_LOCKED', reason: 'The floodgate is not currently closed — nothing to reopen.' };
      }
      try { await flushSettings(); } catch { /* sink failures are logged in store.ts */ }
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.FLOODGATE_EXITED,
          severity: AuditSeverity.WARN,
          resource: 'floodgate',
          details: { from: result.from, to: result.to, reason: i.reason },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, from: result.from, to: result.to, status: result.status };
    },
  },
];
