import type { FastifyPluginAsync } from 'fastify';
import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { getAuditLogger } from '@jak-shield/audit-log';
import { optionalAuth } from '../middleware/auth.js';

export const auditRoutes: FastifyPluginAsync = async (app) => {
  const audit = getAuditLogger();

  app.get('/', { preHandler: optionalAuth }, async (req) => {
    const q = req.query as { tenantId?: string; action?: string; severity?: string; limit?: string };
    // A signed-in dashboard user is scoped to their own tenant; an explicit
    // tenantId query param is honored only for unauthenticated callers (CLI,
    // tests, MCP server) to preserve existing behavior.
    const tenantId = req.auth?.tenantId ?? q.tenantId ?? process.env.SHIELD_DEFAULT_TENANT_ID ?? 'local';
    return audit.query({
      tenantId,
      action: q.action as AuditAction | undefined,
      severity: q.severity as AuditSeverity | undefined,
      limit: q.limit ? Number(q.limit) : 200,
    });
  });
};
