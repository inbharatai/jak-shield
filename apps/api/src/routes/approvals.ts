import type { FastifyPluginAsync } from 'fastify';
import { ApprovalStatus, AuditAction, AuditSeverity, UserRole } from '@jak-shield/shared';
import { getApprovalQueue } from '@jak-shield/approval-gateway';
import { getAuditLogger } from '@jak-shield/audit-log';
import { createApprovalGrantFromHash, hashArgs, type ApprovalGrant } from '@jak-shield/core';
import { classifyToolRisk, classToRiskLevel } from '@jak-shield/policy-engine';
import { scanAndRedactObject } from '@jak-shield/dlp';
import { broadcastApprovalEvent } from './sse.js';
import { resolveAuth, requireScope, requireRoleAtLeast } from '../middleware/auth.js';

export const approvalsRoutes: FastifyPluginAsync = async (app) => {
  const queue = getApprovalQueue();
  const audit = getAuditLogger();

  // P0-2 / review item 5: approval reads are authenticated + scope-gated. A
  // signed-in caller is scoped to their OWN tenant — no query/env/default-tenant
  // fallback, so an unauthenticated or cross-tenant caller cannot list another
  // tenant's pending approvals. (Sessions fall through the scope gate to the
  // role check; API keys need `approvals:read`.)
  app.get('/', { preHandler: [resolveAuth, requireScope('approvals:read')] }, async (req) => {
    const q = req.query as { status?: string; limit?: string };
    const tenantId = req.auth!.tenantId;
    const status = q.status ? (q.status.toUpperCase() as ApprovalStatus) : undefined;
    const limit = q.limit ? Number(q.limit) : 50;
    return queue.list(tenantId, status, limit);
  });

  app.get('/:id', { preHandler: [resolveAuth, requireScope('approvals:read')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const rec = await queue.get(id);
    if (!rec) return reply.code(404).send({ error: 'not_found' });
    // Tenant scope is MANDATORY — never leak another tenant's approval.
    if (rec.tenantId !== req.auth!.tenantId) {
      return reply.code(404).send({ error: 'not_found' });
    }
    return rec;
  });

  // P0-2 / review item 4: create requires auth. tenantId/userId come from auth,
  // not the body, so a caller cannot lodge an approval against another tenant.
  // Review item 4: the caller no longer controls `risk` or `rule` — risk is
  // derived server-side from the tool's risk class (a caller cannot lower the
  // scrutiny an approval is lodged under), and `rule` is not caller-supplied.
  // `requestedByApiKeyId` is recorded so a later decider can be blocked from
  // approving their OWN request (separation of duties, enforced on decide).
  //
  // Server-authoritative action binding (P0): the canonical action digest AND
  // the reviewer-visible redacted summary are BOTH derived server-side from the
  // caller's raw `args` — the engine path (evaluate.ts) already does this. The
  // manual lodging route MUST NOT trust a client-supplied `argsHash` or
  // `argsRedacted`: a caller could lodge a benign-looking summary alongside a
  // digest of malicious args, deceive the human reviewer, then execute the
  // malicious args (the signed grant verifies against the malicious digest).
  // `args` is required so the server can bind summary + digest to one payload.
  app.post('/', { preHandler: resolveAuth }, async (req, reply) => {
    const body = req.body as {
      toolName: string;
      args?: Record<string, unknown>;
      reason: string;
      expiresInSeconds?: number;
    };
    if (!body.toolName || typeof body.toolName !== 'string') {
      return reply.code(400).send({ error: 'invalid_tool_name' });
    }
    // `args` must be a plain JSON object. Anything else (array, string, null,
    // omitted) is rejected so the server never silently binds an approval to
    // an empty/ambiguous action.
    if (!body.args || typeof body.args !== 'object' || Array.isArray(body.args)) {
      return reply.code(400).send({ error: 'invalid_args', reason: 'args must be a plain JSON object' });
    }
    const tenantId = req.auth!.tenantId;
    const risk = classToRiskLevel(classifyToolRisk(body.toolName));
    // Derive BOTH the reviewer summary and the canonical digest from the SAME
    // raw args, server-side. Any client-supplied `argsHash`/`argsRedacted` is
    // ignored (they cannot influence what is approved).
    const { redacted: argsRedacted } = scanAndRedactObject(body.args);
    const argsHash = hashArgs(body.args);
    const created = await queue.create({
      tenantId,
      userId: req.auth!.userId,
      toolName: body.toolName,
      argsRedacted,
      reason: body.reason,
      risk,
      argsHash,
      ...(body.expiresInSeconds !== undefined ? { expiresInSeconds: body.expiresInSeconds } : {}),
      ...(req.auth!.apiKeyId !== undefined ? { requestedByApiKeyId: req.auth!.apiKeyId } : {}),
    });
    await audit.log({
      tenantId,
      action: AuditAction.APPROVAL_REQUESTED,
      severity: AuditSeverity.WARN,
      resource: body.toolName,
      details: { approvalId: created.id, source: 'api', decidedBy: req.auth!.userId, riskDerivedServerSide: true, digestDerivedServerSide: true },
    });
    broadcastApprovalEvent({ type: 'created', approval: created });
    return created;
  });

  // P0-2 / review item 4: decide requires auth + the `approvals:decide` scope +
  // at least REVIEWER role, and enforces separation of duties — a principal
  // cannot approve its OWN request. decidedBy comes from auth, not the body.
  // A caller can only decide their own tenant's approvals. On APPROVE, mint a
  // signed, single-use approval grant the caller presents to /api/evaluate
  // (execute:true) to run the approved call (P0-3).
  app.post('/:id/decide', { preHandler: [resolveAuth, requireScope('approvals:decide'), requireRoleAtLeast(UserRole.REVIEWER)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = req.body as { status: 'APPROVED' | 'REJECTED' | 'DEFERRED'; note?: string };
    if (!['APPROVED', 'REJECTED', 'DEFERRED'].includes(body.status)) {
      return reply.code(400).send({ error: 'invalid_status' });
    }
    const existing = await queue.get(id);
    if (!existing) return reply.code(404).send({ error: 'not_found' });
    // Tenant scope is MANDATORY now (no unauthenticated fallback).
    if (existing.tenantId !== req.auth!.tenantId) {
      return reply.code(404).send({ error: 'not_found' });
    }
    // Separation of duties (review item 4): in hosted multi-tenant deployments a
    // principal must not approve its OWN request. Local single-operator desktop
    // mode (no DATABASE_URL) is exempt — there is only one human, who necessarily
    // both requests and approves. The requester principal is identified by
    // userId (session requester) and/or requestedByApiKeyId (API-key requester);
    // the decider by req.auth.userId / req.auth.apiKeyId. A match on EITHER
    // defined axis is a self-approval and is forbidden.
    if (process.env.DATABASE_URL) {
      const sameUser = Boolean(existing.userId) && Boolean(req.auth!.userId) && existing.userId === req.auth!.userId;
      const sameKey = Boolean(existing.requestedByApiKeyId) && Boolean(req.auth!.apiKeyId) && existing.requestedByApiKeyId === req.auth!.apiKeyId;
      if (sameUser || sameKey) {
        await audit.log({
          tenantId: existing.tenantId,
          action: AuditAction.APPROVAL_REJECTED,
          severity: AuditSeverity.WARN,
          resource: existing.toolName,
          details: { approvalId: id, reason: 'self_approval_forbidden', decidedBy: req.auth!.userId ?? req.auth!.apiKeyId },
        });
        return reply.code(403).send({ error: 'self_approval_forbidden' });
      }
    }
    const decidedBy = req.auth!.userId ?? req.auth!.email ?? 'unknown';
    const updated = await queue.decide({
      id,
      decidedBy,
      status: body.status as ApprovalStatus.APPROVED | ApprovalStatus.REJECTED | ApprovalStatus.DEFERRED,
      note: body.note,
    });
    await audit.log({
      tenantId: updated.tenantId,
      action: body.status === 'APPROVED' ? AuditAction.APPROVAL_GRANTED : AuditAction.APPROVAL_REJECTED,
      severity: AuditSeverity.WARN,
      resource: updated.toolName,
      details: { approvalId: id, decidedBy, note: body.note },
    });
    broadcastApprovalEvent({ type: 'decided', approval: updated });

    // Mint the execution grant only when (a) approved and (b) the request stored
    // an argsHash at create time. Legacy approvals without argsHash cannot be
    // executed via the new signed-grant path.
    let approval_grant: ApprovalGrant | undefined;
    if (body.status === 'APPROVED' && updated.argsHash) {
      approval_grant = createApprovalGrantFromHash({
        approvalId: updated.id,
        toolName: updated.toolName,
        argsHash: updated.argsHash,
        tenantId: updated.tenantId,
      });
    }
    return { ...updated, ...(approval_grant ? { approval_grant } : {}) };
  });

  // Review item 5: expire-stale is maintenance that mutates tenant approval
  // state — it must be authenticated and restricted to TENANT_ADMIN (or run by
  // a scheduler). It is no longer an unauthenticated open route.
  app.post('/expire-stale', { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.TENANT_ADMIN)] }, async (req) => {
    // Scope the sweep to the caller's tenant only — a TENANT_ADMIN of tenant A
    // must not expire tenant B's stale pendings (cross-tenant write). resolveAuth
    // guarantees req.auth.tenantId is set (it 401s otherwise).
    const n = await queue.expireStale(req.auth!.tenantId);
    return { expired: n };
  });
};