/**
 * Open Corporates provider — exercised with a stub `fetch` that returns the
 * REAL Open Corporates API JSON shape (search hit + per-company officers). No
 * network, no mock of the provider itself: the real createOpenCorporatesProvider
 * runs end-to-end against the documented response structure.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import {
  createOpenCorporatesProvider,
  corporateRegistryEnabled,
} from '../open-corporates.js';

beforeEach(() => {
  delete process.env.SHIELD_OPENCORPORATES_TOKEN;
  delete process.env.SHIELD_CORPORATE_REGISTRY_ENABLE;
});

/** Build a stub fetch that maps URL → canned JSON (or a Response with status). */
function stubFetch(routes: Record<string, unknown | { status: number; body?: unknown }>): typeof globalThis.fetch {
  return (async (input: any) => {
    const url = typeof input === 'string' ? input : input?.url ?? '';
    const match = Object.keys(routes).find((k) => url.includes(k));
    if (!match) return new Response('{}', { status: 404 });
    const route = routes[match];
    if (route && typeof route === 'object' && 'status' in route) {
      return new Response(JSON.stringify(route.body ?? {}), { status: route.status });
    }
    return new Response(JSON.stringify(route), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as any;
}

const SEARCH_HIT = {
  results: {
    companies: [
      {
        company: {
          name: 'ACME BUILDERS LIMITED',
          company_number: '1234567',
          jurisdiction_code: 'gb',
          current_status: 'Active',
          inactive: false,
          opencorporates_url: 'https://opencorporates.com/companies/gb/1234567',
        },
      },
    ],
  },
};

const DETAIL = {
  results: {
    company: {
      name: 'ACME BUILDERS LIMITED',
      company_number: '1234567',
      jurisdiction_code: 'gb',
      current_status: 'Active',
      officers: [
        { officer: { name: 'RAJESH KUMAR', position: 'director', start_date: '2018-01-01', end_date: null } },
        { officer: { name: 'S PATEL', position: 'director', start_date: '2019-05-01', end_date: null } },
        { officer: { name: 'J DOE', position: 'secretary', start_date: '2018-01-01', end_date: null } },
      ],
    },
  },
};

describe('Open Corporates provider', () => {
  it('resolves a company + directors via search then per-company detail', async () => {
    const p = createOpenCorporatesProvider({
      fetchImpl: stubFetch({ '/v0.4/companies/search': SEARCH_HIT, '/v0.4/companies/gb/1234567': DETAIL }),
      apiToken: 'tok',
    });
    const rec = await p.lookupCompany('Acme Builders Pvt Ltd');
    expect(rec).not.toBeNull();
    expect(rec!.available).toBe(true);
    expect(rec!.name).toBe('ACME BUILDERS LIMITED');
    expect(rec!.directors).toEqual(['RAJESH KUMAR', 'S PATEL']); // secretary filtered out
    expect(rec!.companyNumber).toBe('1234567');
    expect(rec!.jurisdiction).toBe('gb');
    expect(rec!.status).toBe('Active');
    expect(rec!.source).toBe('opencorporates:gb');
  });

  it('caches the resolved record (second lookup does not re-hit search)', async () => {
    let calls = 0;
    const fetchImpl: typeof globalThis.fetch = (async (input: any) => {
      calls++;
      const url = typeof input === 'string' ? input : input?.url ?? '';
      if (url.includes('/companies/search')) return new Response(JSON.stringify(SEARCH_HIT), { status: 200 });
      if (url.includes('/companies/gb/')) return new Response(JSON.stringify(DETAIL), { status: 200 });
      return new Response('{}', { status: 404 });
    }) as any;
    const p = createOpenCorporatesProvider({ fetchImpl, apiToken: 'tok' });
    const a = await p.lookupCompany('Acme Builders');
    const b = await p.lookupCompany('Acme Builders');
    expect(a).not.toBeNull();
    expect(b).toBe(a);
    expect(calls).toBe(2); // one search + one detail, not doubled
  });

  it('rejects a search hit whose name does not match the query (no wrong-company link)', async () => {
    const p = createOpenCorporatesProvider({
      fetchImpl: stubFetch({
        '/v0.4/companies/search': {
          results: {
            companies: [{ company: { name: 'GLOBEX UNRELATED CORP', company_number: '999', jurisdiction_code: 'us_de', current_status: 'Active' } }],
          },
        },
      }),
      apiToken: 'tok',
    });
    const rec = await p.lookupCompany('Acme Builders');
    expect(rec).toBeNull(); // honest "no confident match" — never attach Globex's data to Acme
  });

  it('returns null honestly when the search returns no companies', async () => {
    const p = createOpenCorporatesProvider({
      fetchImpl: stubFetch({ '/v0.4/companies/search': { results: { companies: [] } } }),
      apiToken: 'tok',
    });
    expect(await p.lookupCompany('Nonexistent Co')).toBeNull();
  });

  it('returns null honestly when no token is configured', async () => {
    let called = false;
    const fetchImpl: typeof globalThis.fetch = (async () => {
      called = true;
      return new Response('{}', { status: 200 });
    }) as any;
    const p = createOpenCorporatesProvider({ fetchImpl }); // no apiToken, env unset
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
    expect(called).toBe(false); // never even tries the network without a token
  });

  it('returns null on a 401/403 (bad/expired token) without throwing', async () => {
    const p = createOpenCorporatesProvider({
      fetchImpl: stubFetch({ '/v0.4/companies/search': { status: 403, body: { error: 'rate limited' } } }),
      apiToken: 'tok',
    });
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
  });

  it('still returns the search hit (without directors) when the detail call fails', async () => {
    const p = createOpenCorporatesProvider({
      fetchImpl: stubFetch({
        '/v0.4/companies/search': SEARCH_HIT,
        '/v0.4/companies/gb/1234567': { status: 500, body: {} },
      }),
      apiToken: 'tok',
    });
    const rec = await p.lookupCompany('Acme Builders');
    expect(rec).not.toBeNull();
    expect(rec!.available).toBe(true);
    expect(rec!.directors).toEqual([]); // honest: identity known, directors not
  });

  it('flags an inactive / dormant status from current_status', async () => {
    const p = createOpenCorporatesProvider({
      fetchImpl: stubFetch({
        '/v0.4/companies/search': {
          results: {
            companies: [{ company: { name: 'ACME BUILDERS LTD', company_number: '1', jurisdiction_code: 'gb', current_status: 'Dissolved', inactive: true } }],
          },
        },
        '/v0.4/companies/gb/1': { results: { company: { officers: [] } } },
      }),
      apiToken: 'tok',
    });
    const rec = await p.lookupCompany('Acme Builders');
    expect(rec).not.toBeNull();
    expect(rec!.status).toBe('Dissolved');
  });

  describe('corporateRegistryEnabled()', () => {
    it('is false without a token', () => {
      delete process.env.SHIELD_OPENCORPORATES_TOKEN;
      expect(corporateRegistryEnabled()).toBe(false);
    });
    it('is true with a token and not disabled', () => {
      process.env.SHIELD_OPENCORPORATES_TOKEN = 'tok';
      expect(corporateRegistryEnabled()).toBe(true);
    });
    it('is false when explicitly disabled even with a token', () => {
      process.env.SHIELD_OPENCORPORATES_TOKEN = 'tok';
      process.env.SHIELD_CORPORATE_REGISTRY_ENABLE = '0';
      expect(corporateRegistryEnabled()).toBe(false);
    });
  });
});