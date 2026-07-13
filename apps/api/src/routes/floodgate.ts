import type { FastifyPluginAsync } from 'fastify';
import { AuditAction, AuditSeverity, UserRole } from '@jak-shield/shared';
import {
  setSecurityLevel,
  getFloodgateStatus,
  closeFloodgate,
  reopenFloodgate,
  getRecentBlockedCalls,
  getFloodgateAuditTrail,
  verifyFloodgateAuditTrail,
  SECURITY_LEVELS,
  flushSettings,
  type SecurityLevel,
} from '@jak-shield/risk-detectors';
import { resolveAuth, requireRoleAtLeast } from '../middleware/auth.js';
import { getAuditLogger } from '@jak-shield/audit-log';

/**
 * Floodgate / security-level control plane.
 *
 *   GET  /status   — current level, lock status, reason, recent blocked calls,
 *                    signed audit trail + signature validity. Authentication is
 *                    required; desktop-local keeps working through the explicit
 *                    SHIELD_AUTH_OPTIONAL local identity.
 *   POST /level    — set the security level (any authenticated operator+).
 *                    Reason >=8 chars required to enter/exit floodgate.
 *   POST /close    — EMERGENCY close the floodgate (any authenticated user —
 *                    an emergency must not wait on admin role resolution).
 *   POST /reopen   — ADMIN ONLY (TENANT_ADMIN+). Drop the lockdown to a lower
 *                    level. Reason required.
 *   GET  /blocked  — recent blocked calls (ring buffer, last 100).
 *   GET  /audit    — signed floodgate audit trail + signature validity.
 */
export const floodgateRoutes: FastifyPluginAsync = async (app) => {
  app.get('/status', { preHandler: [resolveAuth] }, async (req) => {
    const tenantId = req.auth!.tenantId;
    // P0-7: read the per-tenant posture (override else inherited base) so a
    // tenant that closed ITS floodgate sees ITS lock status, not the base's.
    const status = getFloodgateStatus(tenantId);
    const verify = verifyFloodgateAuditTrail(tenantId);
    return {
      level: status.level,
      locked: status.locked,
      entered_at: status.enteredAt,
      floodgate_closed_at: status.floodgateClosedAt,
      reason: status.reason,
      changed_by: status.changedBy,
      tenant_id: tenantId,
      blocked_call_count: status.blockedCallCount,
      recent_blocked_calls: getRecentBlockedCalls(tenantId),
      audit_trail: getFloodgateAuditTrail(tenantId),
      audit_signature_valid: verify.invalid === 0,
      audit_invalid_signatures: verify.invalid,
      available_levels: SECURITY_LEVELS,
    };
  });

  app.post(
    '/level',
    { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.OPERATOR)] },
    async (req, reply) => {
      const body = req.body as { level: SecurityLevel; reason?: string };
      if (!body?.level || !SECURITY_LEVELS.includes(body.level)) {
        return reply.code(400).send({ error: 'bad_request', message: 'level must be one of: ' + SECURITY_LEVELS.join(', ') });
      }
      const ctx = req.auth!;
      const result = await setSecurityLevel(body.level, body.reason ?? null, ctx.userId ?? 'unknown', ctx.tenantId);
      if (!result) {
        return reply.code(400).send({
          error: 'reason_required',
          message: 'A reason of at least 8 characters is required to enter or exit floodgate mode.',
        });
      }
      try {
      await flushSettings();
    } catch (err) {
      // D5 fail-closed: a security-state change that could not be durably
      // flushed must NOT report success (the lockdown could silently revert on
      // restart). Surface 500 so the operator retries / investigates the sink.
      req.log.error({ err }, 'security-state durable flush failed (fail-closed)');
      return reply.code(500).send({ error: 'persist_failed', message: 'Security state could not be durably persisted.' });
    }
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.SECURITY_LEVEL_CHANGED,
          severity: body.level === 'floodgate' ? AuditSeverity.CRITICAL : AuditSeverity.WARN,
          resource: `security-level:${body.level}`,
          details: { from: result.from, to: result.to, reason: body.reason },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, from: result.from, to: result.to, status: result.status };
    },
  );

  app.post('/close', { preHandler: [resolveAuth] }, async (req, reply) => {
    const body = req.body as { reason?: string };
    if (!body?.reason || body.reason.trim().length < 8) {
      return reply.code(400).send({
        error: 'reason_required',
        message: 'A reason of at least 8 characters is required to close the floodgate.',
      });
    }
    const ctx = req.auth!;
    const result = await closeFloodgate(body.reason, ctx.userId ?? 'unknown', ctx.tenantId);
    if (!result) {
      return reply.code(400).send({ error: 'reason_required', message: 'A reason of at least 8 characters is required to close the floodgate.' });
    }
    try {
      await flushSettings();
    } catch (err) {
      // D5 fail-closed: a security-state change that could not be durably
      // flushed must NOT report success (the lockdown could silently revert on
      // restart). Surface 500 so the operator retries / investigates the sink.
      req.log.error({ err }, 'security-state durable flush failed (fail-closed)');
      return reply.code(500).send({ error: 'persist_failed', message: 'Security state could not be durably persisted.' });
    }
    try {
      await getAuditLogger().log({
        tenantId: ctx.tenantId,
        userId: ctx.userId,
        action: AuditAction.FLOODGATE_ENTERED,
        severity: AuditSeverity.CRITICAL,
        resource: 'floodgate',
        details: { from: result.from, reason: body.reason },
      });
    } catch { /* audit failures shouldn't block the response */ }
    return { ok: true, from: result.from, status: result.status };
  });

  app.post(
    '/reopen',
    { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.TENANT_ADMIN)] },
    async (req, reply) => {
      const body = req.body as { reason?: string; target?: SecurityLevel };
      if (!body?.reason || body.reason.trim().length < 8) {
        return reply.code(400).send({
          error: 'reason_required',
          message: 'A reason of at least 8 characters is required to reopen the floodgate.',
        });
      }
      const target: SecurityLevel = body.target ?? 'paranoid';
      if (target === 'floodgate' || !SECURITY_LEVELS.includes(target)) {
        return reply.code(400).send({ error: 'bad_request', message: 'target must be normal, strict, or paranoid.' });
      }
      const ctx = req.auth!;
      const result = await reopenFloodgate(body.reason, ctx.userId ?? 'unknown', target, ctx.tenantId);
      if (!result) {
        return reply.code(409).send({ error: 'not_locked', message: 'The floodgate is not currently closed — nothing to reopen.' });
      }
      try {
      await flushSettings();
    } catch (err) {
      // D5 fail-closed: a security-state change that could not be durably
      // flushed must NOT report success (the lockdown could silently revert on
      // restart). Surface 500 so the operator retries / investigates the sink.
      req.log.error({ err }, 'security-state durable flush failed (fail-closed)');
      return reply.code(500).send({ error: 'persist_failed', message: 'Security state could not be durably persisted.' });
    }
      try {
        await getAuditLogger().log({
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          action: AuditAction.FLOODGATE_EXITED,
          severity: AuditSeverity.WARN,
          resource: 'floodgate',
          details: { from: result.from, to: result.to, reason: body.reason },
        });
      } catch { /* audit failures shouldn't block the response */ }
      return { ok: true, from: result.from, to: result.to, status: result.status };
    },
  );

  app.get('/blocked', { preHandler: [resolveAuth] }, async (req) => {
    const tenantId = req.auth!.tenantId;
    return { blocked_calls: getRecentBlockedCalls(tenantId), count: getFloodgateStatus(tenantId).blockedCallCount };
  });

  app.get('/audit', { preHandler: [resolveAuth] }, async (req) => {
    const tenantId = req.auth!.tenantId;
    const verify = verifyFloodgateAuditTrail(tenantId);
    return {
      audit_trail: getFloodgateAuditTrail(tenantId),
      signature_valid: verify.invalid === 0,
      invalid_signatures: verify.invalid,
      total: verify.total,
    };
  });
};