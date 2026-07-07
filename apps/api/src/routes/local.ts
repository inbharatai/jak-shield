import type { FastifyPluginAsync } from 'fastify';
import { optionalAuth } from '../middleware/auth.js';
import { getAuditLogger } from '@jak-shield/audit-log';
import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import {
  readStatus,
  connectClaudeDesktop,
  disconnectClaudeDesktop,
  defaultStdioPath,
  stdioEntryExists,
} from '../lib/claude-desktop-config.js';

/**
 * Local desktop integration routes for the local dashboard (`/app/*`).
 *
 *   GET    /api/local/connections           — real Claude Desktop detection +
 *                                             JAK Shield connection status.
 *   POST   /api/local/claude-desktop/connect    — back up + write the MCP entry.
 *   DELETE /api/local/claude-desktop            — restore the pre-install config.
 *
 * All auth-optional (local mode has no login / no Postgres). These endpoints
 * only touch files in the user's Claude config directory and report real
 * state — they never fabricate a connection.
 */
export const localRoutes: FastifyPluginAsync = async (app) => {
  app.addHook('preHandler', optionalAuth);

  app.get('/connections', async () => {
    const status = readStatus();
    return {
      claudeDesktop: {
        installed: status.installed,
        connected: status.connected,
        preJakShieldBackup: status.preJakShieldBackup,
        mcpServerCount: status.mcpServerCount,
        configPath: status.configPath,
      },
      jakShieldMcpEntry: defaultStdioPath() || null,
      mcpEntryReady: stdioEntryExists(),
    };
  });

  app.post('/claude-desktop/connect', async (req, reply) => {
    const stdioPath = defaultStdioPath();
    if (!stdioEntryExists()) {
      return reply.code(409).send({ ok: false, error: 'JAK Shield MCP entry is not built. Run the installer / build first.' });
    }
    const body = (req.body ?? {}) as { env?: Record<string, string> };
    const result = connectClaudeDesktop({ stdioPath, env: body.env });
    if (result.ok) {
      await getAuditLogger().log({
        tenantId: process.env.SHIELD_DEFAULT_TENANT_ID ?? 'local',
        action: AuditAction.CONNECTOR_CONFIG_CHANGED,
        severity: AuditSeverity.INFO,
        resource: 'claude-desktop',
        details: { connected: true, configPath: result.configPath, backup: result.backupPath },
      });
      return result;
    }
    return reply.code(409).send(result);
  });

  app.delete('/claude-desktop', async () => {
    const result = disconnectClaudeDesktop();
    await getAuditLogger().log({
      tenantId: process.env.SHIELD_DEFAULT_TENANT_ID ?? 'local',
      action: AuditAction.CONNECTOR_CONFIG_CHANGED,
      severity: AuditSeverity.INFO,
      resource: 'claude-desktop',
      details: { connected: false, restoredFromBackup: result.restoredFromBackup },
    });
    return result;
  });
};