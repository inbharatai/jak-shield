import { afterEach, describe, expect, it, vi } from 'vitest';
import { classifyHost, fetchWithNetworkPolicy, validateUrl } from '@jak-shield/core';

afterEach(() => vi.unstubAllGlobals());

describe('IPv6 multicast SSRF protection', () => {
  it.each([
    'ff01::1',
    'ff02::1',
    'ff05::2',
    'ff0e::1',
    'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
  ])('classifies %s as reserved', (address) => {
    expect(classifyHost(address)).toBe('reserved');
    expect(classifyHost(`[${address}]`)).toBe('reserved');
  });

  it('continues to allow a public IPv6 unicast literal', () => {
    expect(classifyHost('2606:4700:4700::1111')).toBe('public');
  });

  it('rejects an IPv6 multicast URL before network access', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const validation = await validateUrl('http://[ff02::1]/admin');
    expect(validation.ok).toBe(false);
    if (!validation.ok) expect(validation.reason).toContain('reserved/multicast');

    const result = await fetchWithNetworkPolicy('http://[ff02::1]/admin');
    expect(result.success).toBe(false);
    expect(result.error).toContain('reserved/multicast');
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
