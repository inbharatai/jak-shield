import type { FastifyPluginAsync } from 'fastify';
import { ApprovalStatus, AuditAction, AuditSeverity, RiskLevel } from '@jak-shield/shared';
import { getApprovalQueue } from '@jak-shield/approval-gateway';
import { getAuditLogger } from '@jak-shield/audit-log';
import { createApprovalGrantFromHash, type ApprovalGrant } from '@jak-shield/core';
import { broadcastApprovalEvent } from './sse.js';
import { optionalAuth, resolveAuth } from '../middleware/auth.js';

export const approvalsRoutes: FastifyPluginAsync = async (app) => {
  const queue = getApprovalQueue();
  const audit = getAuditLogger();

  app.get('/', { preHandler: optionalAuth }, async (req) => {
    const q = req.query as { tenantId?: string; status?: string; limit?: string };
    const tenantId = req.auth?.tenantId ?? q.tenantId ?? process.env.SHIELD_DEFAULT_TENANT_ID ?? 'local';
    const status = q.status ? (q.status.toUpperCase() as ApprovalStatus) : undefined;
    const limit = q.limit ? Number(q.limit) : 50;
    return queue.list(tenantId, status, limit);
  });

  app.get('/:id', { preHandler: optionalAuth }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const rec = await queue.get(id);
    if (!rec) return reply.code(404).send({ error: 'not_found' });
    // Don't leak another tenant's approval to a signed-in user.
    if (req.auth && rec.tenantId !== req.auth.tenantId) {
      return reply.code(404).send({ error: 'not_found' });
    }
    return rec;
  });

  // P0-2: create requires auth. tenantId/userId come from auth, not the body,
  // so a caller cannot lodge an approval against another tenant.
  app.post('/', { preHandler: resolveAuth }, async (req) => {
    const body = req.body as {
      toolName: string;
      argsRedacted: Record<string, unknown>;
      reason: string;
      rule?: string;
      risk: RiskLevel;
      argsHash?: string;
      expiresInSeconds?: number;
    };
    const tenantId = req.auth!.tenantId;
    const created = await queue.create({
      tenantId,
      userId: req.auth!.userId,
      toolName: body.toolName,
      argsRedacted: body.argsRedacted,
      reason: body.reason,
      rule: body.rule,
      risk: body.risk,
      ...(body.argsHash !== undefined ? { argsHash: body.argsHash } : {}),
      ...(body.expiresInSeconds !== undefined ? { expiresInSeconds: body.expiresInSeconds } : {}),
    });
    await audit.log({
      tenantId,
      action: AuditAction.APPROVAL_REQUESTED,
      severity: AuditSeverity.WARN,
      resource: body.toolName,
      details: { approvalId: created.id, source: 'api', decidedBy: req.auth!.userId },
    });
    broadcastApprovalEvent({ type: 'created', approval: created });
    return created;
  });

  // P0-2: decide requires auth (not optional). decidedBy comes from auth, not
  // the body. A caller can only decide their own tenant's approvals. On APPROVE,
  // mint a signed, single-use approval grant the caller presents to /api/evaluate
  // (execute:true) to run the approved call (P0-3).
  app.post('/:id/decide', { preHandler: resolveAuth }, async (req, reply) => {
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

  app.post('/expire-stale', async () => {
    const n = await queue.expireStale();
    return { expired: n };
  });
};
