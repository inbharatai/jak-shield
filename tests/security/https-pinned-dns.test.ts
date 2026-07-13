import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { httpsRequestMock } = vi.hoisted(() => ({ httpsRequestMock: vi.fn() }));
vi.mock('node:https', () => ({ request: httpsRequestMock }));
vi.mock('node:http', () => ({ request: httpsRequestMock }));

import { createPinnedLookup, requestWithPinnedAddress } from '../../packages/core/src/pinned-http.js';

function installSuccessfulRequest(): { captured: Array<Record<string, unknown>> } {
  const captured: Array<Record<string, unknown>> = [];
  httpsRequestMock.mockImplementation((options: Record<string, unknown>, onResponse: (response: Readable) => void) => {
    captured.push(options);
    const request = new EventEmitter() as EventEmitter & {
      write: ReturnType<typeof vi.fn>;
      end: () => void;
      destroy: ReturnType<typeof vi.fn>;
    };
    request.write = vi.fn();
    request.destroy = vi.fn((error?: Error) => request.emit('error', error));
    request.end = () => {
      const response = Readable.from([Buffer.from('ok')]) as Readable & {
        statusCode?: number;
        statusMessage?: string;
        headers?: Record<string, string>;
      };
      response.statusCode = 200;
      response.statusMessage = 'OK';
      response.headers = { 'content-type': 'text/plain' };
      onResponse(response);
    };
    return request;
  });
  return { captured };
}

beforeEach(() => httpsRequestMock.mockReset());

describe('HTTPS connection-time DNS pinning', () => {
  it('returns only the previously validated IPv4 address', async () => {
    const lookup = createPinnedLookup('api.example.test', '203.0.113.10');
    const result = await new Promise<{ address: string; family: number }>((resolve, reject) => {
      lookup('api.example.test', {}, (err, address, family) => {
        if (err) reject(err);
        else resolve({ address: address as string, family: family as number });
      });
    });
    expect(result).toEqual({ address: '203.0.113.10', family: 4 });
  });

  it('supports all=true without performing another DNS lookup', async () => {
    const lookup = createPinnedLookup('api.example.test', '2606:4700:4700::1111');
    const result = await new Promise<Array<{ address: string; family: number }>>((resolve, reject) => {
      lookup('api.example.test', { all: true }, (err, addresses) => {
        if (err) reject(err);
        else resolve(addresses as Array<{ address: string; family: number }>);
      });
    });
    expect(result).toEqual([{ address: '2606:4700:4700::1111', family: 6 }]);
  });

  it('fails closed if the transport asks to resolve a different hostname', () => {
    const lookup = createPinnedLookup('api.example.test', '203.0.113.10');
    const callback = vi.fn();
    lookup('attacker.test', {}, callback);
    expect(callback).toHaveBeenCalledTimes(1);
    const [error] = callback.mock.calls[0]!;
    expect(error).toBeInstanceOf(Error);
    expect((error as NodeJS.ErrnoException).code).toBe('EPERM');
  });

  it('preserves TLS identity while forcing the socket lookup to the validated IP', async () => {
    const { captured } = installSuccessfulRequest();
    const response = await requestWithPinnedAddress(
      'https://api.example.test:8443/path?q=1',
      '203.0.113.10',
      { headers: { host: 'attacker.test', 'x-test': '1' } },
    );

    expect(await response.text()).toBe('ok');
    expect(captured).toHaveLength(1);
    const options = captured[0]!;
    expect(options.hostname).toBe('api.example.test');
    expect(options.servername).toBe('api.example.test');
    expect(options.port).toBe('8443');
    expect(options.path).toBe('/path?q=1');
    expect(options.headers).toMatchObject({ host: 'api.example.test:8443', 'x-test': '1' });

    const lookup = options.lookup as ReturnType<typeof createPinnedLookup>;
    const resolved = await new Promise<{ address: string; family: number }>((resolve, reject) => {
      lookup('api.example.test', {}, (err, address, family) => {
        if (err) reject(err);
        else resolve({ address: address as string, family: family as number });
      });
    });
    expect(resolved).toEqual({ address: '203.0.113.10', family: 4 });
  });

  it('rejects URL userinfo and malformed pin values', async () => {
    expect(() => createPinnedLookup('api.example.test', 'attacker.test')).toThrow(/IP literal/);
    await expect(requestWithPinnedAddress(
      'https://user:password@api.example.test/path',
      '203.0.113.10',
    )).rejects.toThrow(/userinfo/);
    expect(httpsRequestMock).not.toHaveBeenCalled();
  });
});
