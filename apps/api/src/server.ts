import Fastify from 'fastify';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import cookie from '@fastify/cookie';
import rateLimit from '@fastify/rate-limit';
import { createLogger } from '@jak-shield/shared';
import { assertSigningSecretReady } from '@jak-shield/core';
import { assertCapabilityPolicyReady, setTokenConsumptionStore } from '@jak-shield/policy-engine';
import { registerAllConnectors } from '@jak-shield/connectors-bundle';
import { getDurableSettingsStore, PrismaTokenConsumptionStore } from '@jak-shield/approval-gateway';
import { setSettingsStore, loadSettings, hydrateTenantSecurityOverrides } from '@jak-shield/risk-detectors';
import { httpRequestCounter, rateLimitCounter } from '@jak-shield/observability';
import { approvalsRoutes } from './routes/approvals.js';
import { auditRoutes } from './routes/audit.js';
import { policyRoutes } from './routes/policies.js';
import { connectorRoutes } from './routes/connectors.js';
import { evaluateRoutes } from './routes/evaluate.js';
import { healthRoute } from './routes/health.js';
import { sseRoutes } from './routes/sse.js';
import { authRoutes } from './routes/auth.js';
import { teamRoutes } from './routes/teams.js';
import { apiKeyRoutes } from './routes/api-keys.js';
import { credentialRoutes } from './routes/credentials.js';
import { analyticsRoutes } from './routes/analytics.js';
import { auditSearchRoutes } from './routes/audit-search.js';
import { billingRoutes } from './routes/billing.js';
import { riskRoutes } from './routes/risk.js';
import { floodgateRoutes } from './routes/floodgate.js';
import { localRoutes } from './routes/local.js';
import { diagnosticsRoutes } from './routes/diagnostics.js';
import { metricsRoute } from './routes/metrics.js';
import { rateLimitMiddleware } from './middleware/rate-limit.js';
import { resolveCorsOrigins } from './cors-origins.js';
import {
  allowsLocalManagementRoutes,
  assertDeploymentProfileReady,
  mustFailClosedOnHydration,
  resolveDeploymentProfile,
} from './deployment-profile.js';

const log = createLogger('api');

const PORT = Number(process.env.SHIELD_API_PORT ?? 4100);
const HOST = process.env.SHIELD_API_HOST ?? '127.0.0.1';

async function main(): Promise<void> {
  const deploymentProfile = resolveDeploymentProfile(process.env);
  assertDeploymentProfileReady(deploymentProfile, process.env);
  log.info(`Deployment profile: ${deploymentProfile}`);

  assertSigningSecretReady();
  assertCapabilityPolicyReady();
  registerAllConnectors();

  const durableSettings = getDurableSettingsStore();
  if (durableSettings) setSettingsStore(durableSettings);
  if (process.env.DATABASE_URL) {
    setTokenConsumptionStore(new PrismaTokenConsumptionStore());
    log.info('Using PrismaTokenConsumptionStore (DATABASE_URL configured) — durable cap-token burn');
  }

  try {
    await loadSettings();
  } catch (err) {
    const message = `settings hydration failed: ${(err as Error).message}`;
    if (mustFailClosedOnHydration(deploymentProfile)) throw new Error(message, { cause: err });
    log.error(`${message}; continuing only because this is not hosted-multi-tenant`);
  }

  try {
    await hydrateTenantSecurityOverrides();
  } catch (err) {
    const message = `tenant security-state hydration failed: ${(err as Error).message}`;
    if (mustFailClosedOnHydration(deploymentProfile)) throw new Error(message, { cause: err });
    log.error(`${message}; continuing only because this is not hosted-multi-tenant`);
  }

  const app = Fastify({ logger: false });
  await app.register(helmet, { contentSecurityPolicy: false });
  await app.register(cookie, { secret: process.env.JAK_SHIELD_COOKIE_SECRET ?? 'dev-cookie-secret-change-me' });

  const allowedOrigins = resolveCorsOrigins(process.env);
  await app.register(cors, {
    origin: allowedOrigins,
    credentials: true,
  });

  await app.register(rateLimit, {
    global: true,
    hook: 'preHandler',
    max: 60,
    timeWindow: '1 minute',
    allowList: (req) => !req.url.startsWith('/api/'),
    keyGenerator: (req) => req.ip,
    onExceeded: (req) => {
      rateLimitCounter.inc({ route: req.url.startsWith('/api/auth/') ? 'auth' : 'api' });
    },
  });

  app.addHook('onRequest', (req, _reply, done) => {
    (req as unknown as { __start: number }).__start = Date.now();
    done();
  });
  app.addHook('onResponse', (req, reply, done) => {
    const start = (req as unknown as { __start: number }).__start ?? Date.now();
    const elapsed = Date.now() - start;
    const route = (req.routeOptions?.url ?? req.url ?? 'unknown').replace(/\/[\da-f-]{8,}/g, '/:id');
    httpRequestCounter.inc({ method: req.method, route, status: String(reply.statusCode) });
    log.debug(`${req.method} ${req.url} → ${reply.statusCode} (${elapsed}ms)`);
    done();
  });

  app.addHook('preHandler', async (req, reply) => {
    if (!req.url?.startsWith('/api/auth/')) return;
    await rateLimitMiddleware(req, reply);
  });

  app.register(healthRoute);
  app.register(metricsRoute);
  app.register(authRoutes, { prefix: '/api/auth' });
  app.register(approvalsRoutes, { prefix: '/api/approvals' });
  app.register(auditRoutes, { prefix: '/api/audit' });
  app.register(auditSearchRoutes, { prefix: '/api/audit-search' });
  app.register(policyRoutes, { prefix: '/api/policies' });
  app.register(connectorRoutes, { prefix: '/api/connectors' });
  app.register(credentialRoutes, { prefix: '/api/credentials' });
  app.register(evaluateRoutes, { prefix: '/api/evaluate' });
  app.register(teamRoutes, { prefix: '/api/teams' });
  app.register(apiKeyRoutes, { prefix: '/api/api-keys' });
  app.register(analyticsRoutes, { prefix: '/api/analytics' });
  app.register(billingRoutes, { prefix: '/api/billing' });
  app.register(riskRoutes, { prefix: '/api/risk' });
  app.register(floodgateRoutes, { prefix: '/api/floodgate' });

  if (allowsLocalManagementRoutes(deploymentProfile)) {
    app.register(localRoutes, { prefix: '/api/local' });
    app.register(diagnosticsRoutes, { prefix: '/api' });
  }

  app.register(sseRoutes, { prefix: '/api/stream' });

  for (const signal of ['SIGTERM', 'SIGINT'] as const) {
    process.on(signal, async () => {
      log.info(`Received ${signal}, draining…`);
      await app.close();
      process.exit(0);
    });
  }

  await app.listen({ port: PORT, host: HOST });
  log.info(`JAK Shield API listening on http://${HOST}:${PORT}`);
}

main().catch((err) => {
  log.error('fatal', err);
  process.exit(1);
});
