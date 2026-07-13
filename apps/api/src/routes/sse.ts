import type { FastifyPluginAsync, FastifyReply } from 'fastify';
import type { ApprovalRecord } from '@jak-shield/shared';
import { resolveAuth } from '../middleware/auth.js';

interface ApprovalEvent {
  type: 'created' | 'decided';
  approval: ApprovalRecord;
}

/**
 * Subscribers are scoped to the tenant whose auth established the stream. The
 * map keys a live SSE reply to that tenantId so `broadcastApprovalEvent` can
 * deliver an event ONLY to subscribers in the same tenant as the event's
 * approval — closing a cross-tenant confidentiality leak (review item: the
 * prior `Set<FastifyReply>` broadcast every tenant's approval records to
 * every subscriber, with no auth and no tenant filter).
 */
const subscribers = new Map<FastifyReply, string>();

export function broadcastApprovalEvent(event: ApprovalEvent): void {
  const payload = `event: approval\ndata: ${JSON.stringify(event)}\n\n`;
  const tenantId = event.approval.tenantId;
  for (const [reply, subTenantId] of subscribers) {
    if (subTenantId !== tenantId) continue; // never leak another tenant's approval
    try {
      reply.raw.write(payload);
    } catch {
      subscribers.delete(reply);
    }
  }
}

/** Test-only: clear subscribers between suites so streams don't leak across tests. */
export function __clearSseSubscribersForTests(): void {
  subscribers.clear();
}

/**
 * Test-only: register a mock reply bound to `tenantId` so `broadcastApprovalEvent`'s
 * tenant filtering can be exercised without a live HTTP stream. Production code
 * registers subscribers only through the authenticated `/approvals` route.
 */
export function __subscribeForTests(reply: FastifyReply, tenantId: string): void {
  subscribers.set(reply, tenantId);
}

export const sseRoutes: FastifyPluginAsync = async (app) => {
  // Auth is mandatory (resolveAuth fails closed with 401 when no valid
  // session/API key is present, except in the desktop-local profile where
  // SHIELD_AUTH_OPTIONAL=1 yields the single local identity). The subscriber
  // is then bound to `req.auth.tenantId`, and broadcastApprovalEvent filters
  // on that tenant — an unauthenticated or cross-tenant client receives nothing.
  app.get('/approvals', { preHandler: resolveAuth }, (req, reply) => {
    const tenantId = req.auth!.tenantId;
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-store',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    reply.raw.write(`event: hello\ndata: ${JSON.stringify({ ok: true })}\n\n`);
    subscribers.set(reply, tenantId);
    req.raw.on('close', () => {
      subscribers.delete(reply);
    });
  });
};