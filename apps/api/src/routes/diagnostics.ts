import type { FastifyPluginAsync } from 'fastify';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { arch, platform, release } from 'node:os';
import { existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { getFloodgateStatus, getRecentBlockedCalls, SECURITY_LEVELS } from '@jak-shield/risk-detectors';
import { UserRole } from '@jak-shield/shared';
import { resolveAuth, requireRoleAtLeast } from '../middleware/auth.js';
import { readStatus, stdioEntryExists, defaultStdioPath } from '../lib/claude-desktop-config.js';

/**
 * GET /api/diagnostics — a single, honest, locally-computed snapshot for the
 * desktop diagnostics page and the early-tester "copy report" button. Mirrors
 * the desktop's gatherDiagnostics() for fields the API alone can authoritatively
 * report (engine state, claude-desktop detection, settings/data paths). Nothing
 * here reaches the cloud.
 *
 * This surface exposes host, path, configuration and security-posture metadata,
 * so it is restricted to authenticated tenant administrators. Local desktop mode
 * remains compatible through resolveAuth's SHIELD_AUTH_OPTIONAL identity.
 */
const here = import.meta.url ?? (typeof __filename !== 'undefined' ? pathToFileURL(__filename).href : '');
const API_VERSION = here ? (() => { try { return createRequire(here)('../package.json').version; } catch { return '0.0.0-dev'; } })() : '0.0.0-dev';

const startedAt = Date.now();

export const diagnosticsRoutes: FastifyPluginAsync = async (app) => {
  app.get('/diagnostics', {
    preHandler: [resolveAuth, requireRoleAtLeast(UserRole.TENANT_ADMIN)],
  }, async (req) => {
    const tenantId = req.auth!.tenantId;
    const fg = getFloodgateStatus(tenantId);
    const cd = readStatus();
    const dataDir = process.env.JAK_SHIELD_DATA_DIR ?? '';
    const settingsPath = process.env.JAK_SHIELD_SETTINGS_PATH ?? (dataDir ? join(dataDir, 'settings.json') : '');
    const stdioPath = defaultStdioPath() ?? process.env.JAK_SHIELD_STDIO_PATH ?? '';

    const logs: { name: string; bytes: number }[] = [];
    if (dataDir) {
      const logDir = join(dataDir, 'logs');
      if (existsSync(logDir)) {
        for (const name of ['api.log', 'dashboard.log']) {
          const p = join(logDir, name);
          if (existsSync(p)) {
            try { logs.push({ name, bytes: statSync(p).size }); } catch { /* ignore */ }
          }
        }
      }
    }

    return {
      app: {
        name: 'jak-shield-api',
        version: API_VERSION,
        node: process.versions.node,
        electron: process.versions.electron ?? null,
      },
      uptime_ms: Date.now() - startedAt,
      os: { platform: platform(), arch: arch(), release: release() },
      engine: {
        classifierConfigured: Boolean(process.env.OPENAI_API_KEY),
        db: process.env.DATABASE_URL ? 'configured' : 'in-memory',
        decisionHmacConfigured: Boolean(process.env.JAK_SHIELD_DECISION_HMAC),
        jwtSecretConfigured: Boolean(process.env.JAK_SHIELD_JWT_SECRET),
        cookieSecretConfigured: Boolean(process.env.JAK_SHIELD_COOKIE_SECRET),
        authMode: process.env.SHIELD_AUTH_OPTIONAL === '1' ? 'optional (local)' : 'required',
      },
      floodgate: {
        level: fg.level,
        locked: fg.locked,
        blocked_call_count: fg.blockedCallCount,
        recent_blocked_calls: getRecentBlockedCalls(tenantId),
        available_levels: SECURITY_LEVELS,
      },
      claudeDesktop: {
        installed: cd.installed,
        connected: cd.connected,
        preJakShieldBackup: cd.preJakShieldBackup,
        mcpServerCount: cd.mcpServerCount,
        configPath: cd.configPath,
        mcpEntryReady: stdioEntryExists(),
        stdioPath,
      },
      paths: { dataDir, settingsPath, stdioPath },
      logs,
    };
  });
};
