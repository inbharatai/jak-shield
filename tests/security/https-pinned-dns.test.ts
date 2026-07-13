import { describe, expect, it, vi } from 'vitest';
import { createPinnedLookup } from '../../packages/core/src/pinned-http.js';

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

  it('fails closed if the transport asks to resolve a different hostname', async () => {
    const lookup = createPinnedLookup('api.example.test', '203.0.113.10');
    const callback = vi.fn();
    lookup('attacker.test', {}, callback);
    expect(callback).toHaveBeenCalledTimes(1);
    const [error] = callback.mock.calls[0]!;
    expect(error).toBeInstanceOf(Error);
    expect((error as NodeJS.ErrnoException).code).toBe('EPERM');
  });

  it('rejects non-IP pinned values', () => {
    expect(() => createPinnedLookup('api.example.test', 'attacker.test')).toThrow(/IP literal/);
  });
});
