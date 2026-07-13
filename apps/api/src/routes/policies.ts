import type { FastifyPluginAsync } from 'fastify';
import { ALL_RULES } from '@jak-shield/policy-engine';
import { resolveAuth } from '../middleware/auth.js';

export const policyRoutes: FastifyPluginAsync = async (app) => {
  // Both routes are authenticated (`resolveAuth`) so the policy-rule catalog is
  // not an open hosted endpoint. In local desktop mode (SHIELD_AUTH_OPTIONAL=1)
  // resolveAuth yields the local identity, so the dashboard keeps working.
  app.get('/', { preHandler: resolveAuth }, async () => {
    return ALL_RULES.map((r) => ({
      name: r.name,
      description: r.description,
      enabled: true,
    }));
  });

  app.get('/:name', { preHandler: resolveAuth }, async (req, reply) => {
    const { name } = req.params as { name: string };
    const rule = ALL_RULES.find((r) => r.name === name);
    if (!rule) return reply.code(404).send({ error: 'not_found' });
    return { name: rule.name, description: rule.description, enabled: true };
  });
};
