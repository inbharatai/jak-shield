import type { FastifyPluginAsync } from 'fastify';
import { evaluateAndMaybeExecute, makeContext } from '@jak-shield/mcp-server';
import { decisionToJson, type ApprovalGrant } from '@jak-shield/core';
import { detectInjectionV2, detectInjectionV2WithBooster, getProtectAiBooster, injectionBoosterEnabled, sanitizeToolOutput } from '@jak-shield/prompt-shield';
import { detectPIIv2, detectPIIv2WithNer, detectPIIDeep, detectSecrets, getPresidioNerProvider, piiNerEnabled, redactPII } from '@jak-shield/dlp';
import { evaluateRegulatoryHints } from '@jak-shield/policy-engine';
import { hasScope, type ApiKeyScope } from '@jak-shield/auth';
import { resolveAuth, requireScope } from '../middleware/auth.js';

export const evaluateRoutes: FastifyPluginAsync = async (app) => {
  /**
   * POST /api/evaluate — full policy decision for a planned tool call.
   * Body: { tool_name, args?, context?, execute?, approval_grant?, override_token?, capability_token? }
   *
   * Authenticated (P0-1): tenantId / userId / role are derived from `req.auth`,
   * NOT the body — so a caller cannot self-assert TENANT_ADMIN. In local mode
   * (`SHIELD_AUTH_OPTIONAL=1`) resolveAuth still attaches a default identity,
   * preserving CLI/test/single-user-desktop behaviour.
   *
   * `approval_grant` (P0-3): a signed grant returned by POST /api/approvals/:id/decide
   * when a human APPROVED the request. The engine verifies it and consumes it
   * (single-use) before executing a REQUIRES_APPROVAL call.
   *
   * `override_token` (P0-4): a signed token returned by shield.override_block
   * when a human accepted the risk on an overridable BLOCK. The engine verifies
   * it against this exact (tenant, rule, args) and burns it (single-use) before
   * lifting the block and executing under heightened scrutiny.
   *
   * `capability_token` (P1-18): a scoped, single-use token from
   * shield.issue_capability_token authorizing one exact (tenant, tool, args)
   * high-risk connector call. Required to execute DESTRUCTIVE / EXTERNAL_SIDE_EFFECT
   * connectors when capability-token enforcement is ON (the production default).
   */
  app.post('/', { preHandler: [resolveAuth, requireScope('mcp:invoke')] }, async (req, reply) => {
    const body = req.body as {
      tool_name: string;
      args?: Record<string, unknown>;
      context?: Partial<Parameters<typeof makeContext>[0]>;
      execute?: boolean;
      approval_grant?: ApprovalGrant;
      override_token?: string;
      capability_token?: string;
    };
    // Review item 6: an API key that may EVALUATE (mcp:invoke, enforced above)
    // must additionally hold `tools:execute` to actually RUN a connector
    // (execute:true). This splits evaluation (read-only decision) from
    // execution (side-effecting) at the scope level, so a key scoped to
    // decision-only cannot execute. Sessions are governed by the RBAC role
    // gate downstream, not by API-key scopes (requireScope is a no-op for
    // sessions), so this check applies to API keys only.
    const EXECUTE_SCOPE: ApiKeyScope = 'tools:execute';
    if (body.execute === true && req.auth!.kind === 'apiKey' && !hasScope((req.auth!.scopes ?? []) as ApiKeyScope[], EXECUTE_SCOPE)) {
      return reply.code(403).send({ error: 'forbidden', requiredScope: EXECUTE_SCOPE });
    }
    // Identity comes from auth, not the body. Body context may still supply
    // agentId/sessionId/clientName/requestId — never tenantId/role/userId.
    const ctx = makeContext({
      ...body.context,
      tenantId: req.auth!.tenantId,
      userId: req.auth!.userId,
      role: req.auth!.role,
    });
    const { decision, result } = await evaluateAndMaybeExecute(
      { toolName: body.tool_name, args: body.args ?? {}, context: ctx },
      {
        enableExecution: body.execute === true,
        ...(body.approval_grant ? { approvalGrant: body.approval_grant } : {}),
        ...(body.override_token ? { overrideToken: body.override_token } : {}),
        // P1-18: forward the scoped, single-use capability token so a REST caller
        // can satisfy the cap-token gate for a DESTRUCTIVE / EXTERNAL_SIDE_EFFECT
        // connector when enforcement is on (the production default).
        ...(body.capability_token ? { capabilityToken: body.capability_token } : {}),
      },
    );
    if (!body.execute) return { decision: decisionToJson(decision) };
    return { decision: decisionToJson(decision), result };
  });

  /**
   * POST /api/evaluate/scan — defense-in-depth PII + secrets + injection scan
   * for a string. Mirrors the `shield.scan_input_v2` MCP tool.
   */
  app.post('/scan', async (req, reply) => {
    const { text } = (req.body ?? {}) as { text?: string };
    if (typeof text !== 'string') {
      return reply.code(400).send({ error: 'text (string) required' });
    }
    const injection = injectionBoosterEnabled()
      ? await detectInjectionV2WithBooster(text, { provider: getProtectAiBooster() })
      : detectInjectionV2(text);
    const pii = piiNerEnabled()
      ? await detectPIIv2WithNer(text, { ner: getPresidioNerProvider() })
      : detectPIIv2(text);
    const secrets = detectSecrets(text);
    return {
      injection: {
        detected: injection.detected,
        risk: injection.risk,
        confidence: injection.confidence,
        evidence: injection.evidence,
        canonical: injection.canonical,
      },
      pii: {
        findings: pii.findings.map((f) => ({
          type: f.type,
          confidence: f.confidence,
          validators: f.validators,
          contextHint: f.contextHint,
          field: f.field,
          sample: f.sample.slice(0, 6) + '…',
        })),
        maxConfidence: pii.maxConfidence,
        redacted: pii.redacted,
      },
      secrets: {
        found: secrets.found,
        count: secrets.matches.length,
      },
      ml_boosters: {
        injection: injectionBoosterEnabled() ? 'protectai-deberta' : null,
        pii_ner: piiNerEnabled() ? 'presidio-ner' : null,
      },
    };
  });

  /**
   * POST /api/evaluate/redact — redact PII / secrets from a string OR a JSON
   * object. Body: { text?, object? } — pass exactly one.
   */
  app.post('/redact', async (req, reply) => {
    const body = (req.body ?? {}) as { text?: string; object?: Record<string, unknown> };
    if (typeof body.text === 'string') {
      return { kind: 'string', redacted: redactPII(body.text) };
    }
    if (body.object && typeof body.object === 'object') {
      const result = detectPIIDeep(body.object);
      return {
        kind: 'object',
        redacted: result.redacted,
        findings: result.findings.map((f) => ({
          type: f.type,
          field: f.field,
          confidence: f.confidence,
          validators: f.validators,
        })),
      };
    }
    return reply.code(400).send({ error: 'pass either text (string) or object (record)' });
  });

  /**
   * POST /api/evaluate/compliance-tag — regulatory-hint detector. Emits PCI /
   * HIPAA / GDPR / CCPA / SOX / FERPA / DPDP signals with confidence + citation.
   * Body: { tool_name, args? }
   */
  app.post('/compliance-tag', async (req, reply) => {
    const body = (req.body ?? {}) as { tool_name?: string; args?: Record<string, unknown> };
    if (typeof body.tool_name !== 'string') {
      return reply.code(400).send({ error: 'tool_name (string) required' });
    }
    const args = body.args ?? {};
    // Run the v2 PII detector across all string args to feed compliance.
    const flat = Object.values(args).filter((v): v is string => typeof v === 'string').join('\n');
    const piiScan = detectPIIv2(flat);
    const result = evaluateRegulatoryHints({
      toolName: body.tool_name,
      args,
      piiFindings: piiScan.findings,
    });
    return result;
  });

  /**
   * POST /api/evaluate/sanitize-output — wrap tool output that contains
   * injection patterns as untrusted data so the downstream model treats it
   * as data, not instructions. Body: { text, source? }
   */
  app.post('/sanitize-output', async (req, reply) => {
    const body = (req.body ?? {}) as { text?: string; source?: 'tool' | 'browser' | 'file' };
    if (typeof body.text !== 'string') {
      return reply.code(400).send({ error: 'text (string) required' });
    }
    return sanitizeToolOutput(body.text, body.source ?? 'tool');
  });
};
