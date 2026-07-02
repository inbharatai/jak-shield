/**
 * India MCA provider — exercised with a stub `fetch` that returns the
 * documented aggregator JSON shape. No network, no mock of the provider
 * itself: the real createMcaIndiaProvider runs end-to-end against the
 * expected response structure.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  createMcaIndiaProvider,
  mcaIndiaEnabled,
} from '../mca-india.js';

beforeEach(() => {
  delete process.env.SHIELD_MCA_REGISTRY_URL;
  delete process.env.SHIELD_MCA_ENABLE;
});

afterEach(() => {
  delete process.env.SHIELD_MCA_REGISTRY_URL;
  delete process.env.SHIELD_MCA_ENABLE;
});

/** Build a stub fetch returning canned JSON, or a non-ok Response for the
 *  `{ status }` shape. Matches the spec's stub shape. */
function stubFetch(
  routes: Record<string, unknown | { status: number; body?: unknown }>,
): typeof globalThis.fetch {
  return (async (input: any) => {
    const url = typeof input === 'string' ? input : input?.url ?? '';
    const match = Object.keys(routes).find((k) => url.includes(k));
    if (!match) return new Response('{}', { status: 404 });
    const route = routes[match];
    // Envelope shape is `{ status, body }` — require BOTH keys so a data
    // response that legitimately carries a `status` field (MCA registration
    // status, e.g. 'Active') is not misread as an envelope.
    if (
      route &&
      typeof route === 'object' &&
      'body' in route &&
      'status' in route
    ) {
      return new Response(JSON.stringify(route.body ?? {}), { status: route.status });
    }
    return new Response(JSON.stringify(route), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }) as any;
}

describe('India MCA provider', () => {
  it('returns null honestly when no aggregator URL is configured', async () => {
    let called = false;
    const fetchImpl: typeof globalThis.fetch = (async () => {
      called = true;
      return new Response('{}', { status: 200 });
    }) as any;
    const p = createMcaIndiaProvider({ fetchImpl }); // no baseUrl, env unset
    expect(await p.lookupCompany('Acme Builders Pvt Ltd')).toBeNull();
    expect(called).toBe(false); // never even tries the network without a URL
  });

  it('resolves a company + directors (directors: string[]) into a CorporateRecord', async () => {
    const p = createMcaIndiaProvider({
      fetchImpl: stubFetch({
        'http://mca-proxy.test': {
          name: 'ACME BUILDERS PRIVATE LIMITED',
          cin: 'U70100DL2018PTC123456',
          status: 'Active',
          directors: ['RAJESH KUMAR', 'S PATEL'],
        },
      }),
      baseUrl: 'http://mca-proxy.test/lookup',
    });
    const rec = await p.lookupCompany('Acme Builders Pvt Ltd');
    expect(rec).not.toBeNull();
    expect(rec!.available).toBe(true);
    expect(rec!.jurisdiction).toBe('in');
    expect(rec!.source).toBe('mca-india');
    expect(rec!.cin).toBe('U70100DL2018PTC123456');
    expect(rec!.companyNumber).toBe('U70100DL2018PTC123456');
    expect(rec!.directors).toEqual(['RAJESH KUMAR', 'S PATEL']);
    expect(rec!.status).toBe('Active');
  });

  it('parses the directorsList variant', async () => {
    const p = createMcaIndiaProvider({
      fetchImpl: stubFetch({
        'http://mca-proxy.test': {
          name: 'ACME BUILDERS PRIVATE LIMITED',
          cin: 'U70100DL2018PTC123456',
          directorsList: ['ANITA SHARMA', 'V MEHTA'],
        },
      }),
      baseUrl: 'http://mca-proxy.test/lookup',
    });
    const rec = await p.lookupCompany('Acme Builders');
    expect(rec).not.toBeNull();
    expect(rec!.directors).toEqual(['ANITA SHARMA', 'V MEHTA']);
  });

  it('extracts names when directors is an array of {name} objects', async () => {
    const p = createMcaIndiaProvider({
      fetchImpl: stubFetch({
        'http://mca-proxy.test': {
          name: 'ACME BUILDERS PRIVATE LIMITED',
          cin: 'U70100DL2018PTC123456',
          directors: [{ name: 'RAJESH KUMAR' }, { name: 'S PATEL' }],
        },
      }),
      baseUrl: 'http://mca-proxy.test/lookup',
    });
    const rec = await p.lookupCompany('Acme Builders');
    expect(rec).not.toBeNull();
    expect(rec!.directors).toEqual(['RAJESH KUMAR', 'S PATEL']);
  });

  it('returns null when the response has an error field or is empty', async () => {
    const pErr = createMcaIndiaProvider({
      fetchImpl: stubFetch({
        'http://mca-proxy.test': { error: 'company not found' },
      }),
      baseUrl: 'http://mca-proxy.test/lookup',
    });
    expect(await pErr.lookupCompany('Acme Builders')).toBeNull();

    const pEmpty = createMcaIndiaProvider({
      fetchImpl: stubFetch({ 'http://mca-proxy.test': {} }),
      baseUrl: 'http://mca-proxy.test/lookup',
    });
    expect(await pEmpty.lookupCompany('Acme Builders')).toBeNull();
  });

  it('returns null on a non-ok response without throwing', async () => {
    const p = createMcaIndiaProvider({
      fetchImpl: stubFetch({
        'http://mca-proxy.test': { status: 503, body: { error: 'down' } },
      }),
      baseUrl: 'http://mca-proxy.test/lookup',
    });
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
  });

  describe('mcaIndiaEnabled()', () => {
    it('is false without a URL', () => {
      delete process.env.SHIELD_MCA_REGISTRY_URL;
      expect(mcaIndiaEnabled()).toBe(false);
    });
    it('is true with a URL and not disabled', () => {
      process.env.SHIELD_MCA_REGISTRY_URL = 'http://mca-proxy.test/lookup';
      expect(mcaIndiaEnabled()).toBe(true);
    });
    it('is false when explicitly disabled even with a URL', () => {
      process.env.SHIELD_MCA_REGISTRY_URL = 'http://mca-proxy.test/lookup';
      process.env.SHIELD_MCA_ENABLE = '0';
      expect(mcaIndiaEnabled()).toBe(false);
    });
  });
});