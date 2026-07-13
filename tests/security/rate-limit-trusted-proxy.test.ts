import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { FastifyReply, FastifyRequest } from 'fastify';

const { consumeMock, incMock } = vi.hoisted(() => ({
  consumeMock: vi.fn(),
  incMock: vi.fn(),
}));

vi.mock('@jak-shield/observability', () => ({
  consume: consumeMock,
  rateLimitCounter: { inc: incMock },
}));

import { rateLimitMiddleware } from '../../apps/api/src/middleware/rate-limit.js';

function request(overrides: Partial<FastifyRequest> = {}): FastifyRequest {
  return {
    url: '/api/evaluate',
    ip: '203.0.113.10',
    headers: {},
    ...overrides,
  } as FastifyRequest;
}

function reply(): FastifyReply {
  const r = {
    header: vi.fn(),
    code: vi.fn(),
    send: vi.fn(),
  };
  r.header.mockReturnValue(r);
  r.code.mockReturnValue(r);
  r.send.mockReturnValue(r);
  return r as unknown as FastifyReply;
}

describe('P1 trusted-proxy rate limiting', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    consumeMock.mockReturnValue({ allowed: true, remaining: 59, resetMs: 1_000 });
  });

  it('ignores attacker-controlled x-forwarded-for when choosing the bucket', async () => {
    await rateLimitMiddleware(
      request({ headers: { 'x-forwarded-for': '198.51.100.1' } }),
      reply(),
    );
    await rateLimitMiddleware(
      request({ headers: { 'x-forwarded-for': '198.51.100.250' } }),
      reply(),
    );

    expect(consumeMock).toHaveBeenNthCalledWith(
      1,
      '203.0.113.10:api',
      1,
      { capacity: 60, refillPerSecond: 1 },
    );
    expect(consumeMock).toHaveBeenNthCalledWith(
      2,
      '203.0.113.10:api',
      1,
      { capacity: 60, refillPerSecond: 1 },
    );
  });

  it('prefers authenticated API-key identity over the socket IP', async () => {
    await rateLimitMiddleware(
      request({ auth: { tenantId: 'tenant-a', apiKeyId: 'key-123' } } as Partial<FastifyRequest>),
      reply(),
    );

    expect(consumeMock).toHaveBeenCalledWith(
      'key-123:api',
      1,
      { capacity: 60, refillPerSecond: 1 },
    );
  });

  it('uses the stricter auth bucket and emits retry metadata on rejection', async () => {
    consumeMock.mockReturnValue({ allowed: false, remaining: 0, resetMs: 12_345 });
    const res = reply();

    await rateLimitMiddleware(
      request({ url: '/api/auth/login' }),
      res,
    );

    expect(consumeMock).toHaveBeenCalledWith(
      '203.0.113.10:auth',
      1,
      { capacity: 10, refillPerSecond: 10 / 60 },
    );
    expect(res.header).toHaveBeenCalledWith('retry-after', 13);
    expect(res.code).toHaveBeenCalledWith(429);
    expect(res.send).toHaveBeenCalledWith({
      error: 'rate_limited',
      retry_after_ms: 12_345,
    });
    expect(incMock).toHaveBeenCalledWith({ route: 'auth' });
  });
});
