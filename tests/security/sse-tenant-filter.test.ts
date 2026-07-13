/**
 * P0-A regression: the SSE approval stream must be authenticated AND scoped to
 * the subscriber's tenant. The prior implementation (`subscribers = Set<FastifyReply>`,
 * no `preHandler`) broadcast EVERY tenant's full approval record (tenantId,
 * argsRedacted, userId, reason) to every subscriber — an unauthenticated
 * cross-tenant confidentiality leak.
 *
 * These tests lock in:
 *   (a) unauthenticated GET /api/stream/approvals → 401 (resolveAuth fails closed);
 *   (b) broadcastApprovalEvent delivers an event ONLY to subscribers in the same
 *       tenant as the event's approval — a tenant-A subscriber never sees tenant-B
 *       approval data, and vice versa;
 *   (c) a subscriber whose write throws is reaped (no zombie entries).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Fastify from 'fastify';
import type { FastifyReply, FastifyInstance } from 'fastify';
import type { ApprovalRecord } from '@jak-shield/shared';
import { sseRoutes, broadcastApprovalEvent, __clearSseSubscribersForTests, __subscribeForTests } from '../../apps/api/src/routes/sse.js';

const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;

function rec(tenantId: string): ApprovalRecord {
  return {
    id: `apr_${tenantId}`,
    tenantId,
    toolName: 'github.create_issue',
    argsRedacted: { repo: 'secret/leak' },
    reason: 'leak fixture',
    risk: 'HIGH',
    status: 'PENDING',
    requestedAt: '2026-07-13T00:00:00.000Z',
  } as unknown as ApprovalRecord;
}

function mockReply(): FastifyReply {
  return { raw: { write: vi.fn(() => true) } } as unknown as FastifyReply;
}

let app: FastifyInstance;

beforeEach(async () => {
  delete process.env.SHIELD_AUTH_OPTIONAL; // hosted-style: auth required
  __clearSseSubscribersForTests();
  app = Fastify();
  await app.register(sseRoutes, { prefix: '/api/stream' });
  await app.ready();
});

afterEach(async () => {
  await app.close();
  __clearSseSubscribersForTests();
  if (prevAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = prevAuthOptional;
});

describe('P0-A — SSE approval stream is authenticated + tenant-scoped', () => {
  it('unauthenticated GET /api/stream/approvals → 401', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/stream/approvals' });
    expect(res.statusCode).toBe(401);
  });

  it('a tenant-A subscriber receives tenant-A events but NEVER tenant-B events', () => {
    const replyA = mockReply();
    const replyB = mockReply();
    __subscribeForTests(replyA, 'tenant-a');
    __subscribeForTests(replyB, 'tenant-b');

    // Tenant-A approval event: only replyA is written to.
    broadcastApprovalEvent({ type: 'created', approval: rec('tenant-a') });
    expect((replyA.raw.write as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(1);
    expect((replyB.raw.write as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(0);

    // Tenant-B approval event: only replyB is written to.
    broadcastApprovalEvent({ type: 'decided', approval: rec('tenant-b') });
    expect((replyA.raw.write as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(1); // unchanged
    expect((replyB.raw.write as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(1);
  });

  it('a subscriber whose write throws is reaped (no zombie broadcast)', () => {
    const replyA = mockReply();
    const replyBroken = { raw: { write: vi.fn(() => { throw new Error('client gone'); }) } } as unknown as FastifyReply;
    __subscribeForTests(replyA, 'tenant-a');
    __subscribeForTests(replyBroken, 'tenant-a');

    broadcastApprovalEvent({ type: 'created', approval: rec('tenant-a') });
    // replyA still received the event exactly once despite the broken peer.
    expect((replyA.raw.write as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(1);
    // The broken subscriber was reaped — a second broadcast does NOT retry it.
    broadcastApprovalEvent({ type: 'decided', approval: rec('tenant-a') });
    expect((replyBroken.raw.write as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(1); // not called a second time
    expect((replyA.raw.write as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(2);
  });
});