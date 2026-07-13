import type { FastifyPluginAsync } from 'fastify';
import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { getAuditLogger } from '@jak-shield/audit-log';
import { resolveAuth } from '../middleware/auth.js';

export const auditRoutes: FastifyPluginAsync = async (app) => {
  const audit = getAuditLogger();

  app.get('/', { preHandler: resolveAuth }, async (req) => {
    const q = req.query as { action?: string; severity?: string; limit?: string };
    // resolveAuth is fail-closed: it sets req.auth (with the caller's bound
    // tenantId) or returns 401. The caller's tenantId is therefore ALWAYS
    // defined when this handler runs. A `?tenantId=` query param must NEVER be
    // able to override it — that would be a cross-tenant audit-read vector
    // (an authenticated user in tenant A reading tenant B's audit log). The
    // old `?? q.tenantId ?? SHIELD_DEFAULT_TENANT_ID ?? 'local'` chain was
    // dead under fail-closed auth (req.auth?.tenantId short-circuits it) but
    // defense-in-depth: remove the override path entirely so a future
    // reordering can never resurrect it. Desktop-local keeps working through
    // the explicit SHIELD_AUTH_OPTIONAL local identity, which already carries
    // its own tenantId.
    const tenantId = req.auth!.tenantId;
    return audit.query({
      tenantId,
      action: q.action as AuditAction | undefined,
      severity: q.severity as AuditSeverity | undefined,
      limit: q.limit ? Number(q.limit) : 200,
    });
  });
};
