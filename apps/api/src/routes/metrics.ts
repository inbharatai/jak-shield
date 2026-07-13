import type { FastifyPluginAsync } from 'fastify';
import { UserRole } from '@jak-shield/shared';
import { renderPrometheus } from '@jak-shield/observability';
import { resolveAuth, requireRoleAtLeast } from '../middleware/auth.js';

/**
 * Prometheus scrape endpoint.
 *
 * Exposes operational counters (HTTP request counter, etc.). These are
 * observability data describing traffic shape and decision volumes — not
 * tenant secrets, but still operational signal an unauthenticated caller has
 * no business reading on a hosted deployment. Gated to OPERATOR+ (or a scoped
 * API key); the desktop-local identity still works through the explicit
 * SHIELD_AUTH_OPTIONAL local identity in `resolveAuth`.
 *
 * A Prometheus scraper authenticates by presenting a `jks_` API key (bearer or
 * `x-api-key`) with at least OPERATOR role — the same credentials the control
 * plane accepts.
 */
export const metricsRoute: FastifyPluginAsync = async (app) => {
  app.get('/metrics', { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.OPERATOR)] }, async (_req, reply) => {
    reply.header('content-type', 'text/plain; version=0.0.4');
    return reply.send(renderPrometheus());
  });
};