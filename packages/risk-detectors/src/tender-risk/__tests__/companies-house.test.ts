/**
 * UK Companies House provider — exercised with a stub `fetch` that returns the
 * REAL Companies House API JSON shape (search hit + officers). No network, no
 * mock of the provider itself: the real createCompaniesHouseProvider runs
 * end-to-end against the documented response structure.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  createCompaniesHouseProvider,
  companiesHouseEnabled,
} from '../companies-house.js';

beforeEach(() => {
  delete process.env.SHIELD_COMPANIES_HOUSE_TOKEN;
  delete process.env.SHIELD_COMPANIES_HOUSE_ENABLE;
  delete process.env.SHIELD_COMPANIES_HOUSE_BASE_URL;
});

afterEach(() => {
  delete process.env.SHIELD_COMPANIES_HOUSE_TOKEN;
  delete process.env.SHIELD_COMPANIES_HOUSE_ENABLE;
  delete process.env.SHIELD_COMPANIES_HOUSE_BASE_URL;
});

/** Build a stub fetch that maps URL substring → canned JSON (or a Response with status). */
function stubFetch(
  routes: Record<string, unknown | { status: number; body?: unknown }>,
): typeof globalThis.fetch {
  return (async (input: any) => {
    const url = typeof input === 'string' ? input : input?.url ?? '';
    const match = Object.keys(routes).find((k) => url.includes(k));
    if (!match) return new Response('{}', { status: 404 });
    const route = routes[match];
    if (route && typeof route === 'object' && 'status' in route) {
      return new Response(JSON.stringify(route.body ?? {}), { status: route.status });
    }
    return new Response(JSON.stringify(route), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }) as any;
}

const SEARCH_HIT = {
  items: [
    {
      company_number: '1234567',
      title: 'ACME BUILDERS LIMITED',
      company_status: 'active',
    },
  ],
};

const OFFICERS = {
  items: [
    { name: 'RAJESH KUMAR', officer_role: 'director', resigned_on: null },
    { name: 'S PATEL', officer_role: 'managing-director', resigned_on: null },
    { name: 'J DOE', officer_role: 'secretary', resigned_on: null },
  ],
};

describe('UK Companies House provider', () => {
  it('no token → lookupCompany returns null (never tries the network)', async () => {
    let called = false;
    const fetchImpl: typeof globalThis.fetch = (async () => {
      called = true;
      return new Response('{}', { status: 200 });
    }) as any;
    const p = createCompaniesHouseProvider({ fetchImpl }); // no apiToken, env unset
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
    expect(called).toBe(false);
  });

  it('fetch stub returns a search hit + officers → parses to CorporateRecord with directors and jurisdiction "gb"', async () => {
    const p = createCompaniesHouseProvider({
      fetchImpl: stubFetch({
        '/search/companies': SEARCH_HIT,
        '/company/1234567/officers': OFFICERS,
      }),
      apiToken: 'tok',
    });
    const rec = await p.lookupCompany('Acme Builders Ltd');
    expect(rec).not.toBeNull();
    expect(rec!.available).toBe(true);
    expect(rec!.name).toBe('ACME BUILDERS LIMITED');
    expect(rec!.companyNumber).toBe('1234567');
    expect(rec!.jurisdiction).toBe('gb');
    expect(rec!.status).toBe('active');
    expect(rec!.source).toBe('companies-house');
    expect(rec!.directors).toEqual(['RAJESH KUMAR', 'S PATEL']); // secretary excluded
  });

  it('non-ok response → null', async () => {
    const p = createCompaniesHouseProvider({
      fetchImpl: stubFetch({
        '/search/companies': { status: 401, body: { error: 'unauthorized' } },
      }),
      apiToken: 'tok',
    });
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
  });

  it('no matching search hit (low Jaccard) → null', async () => {
    const p = createCompaniesHouseProvider({
      fetchImpl: stubFetch({
        '/search/companies': {
          items: [
            {
              company_number: '999',
              title: 'GLOBEX UNRELATED CORP',
              company_status: 'active',
            },
          ],
        },
      }),
      apiToken: 'tok',
    });
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
  });

  describe('companiesHouseEnabled()', () => {
    it('is false without a token', () => {
      delete process.env.SHIELD_COMPANIES_HOUSE_TOKEN;
      expect(companiesHouseEnabled()).toBe(false);
    });
    it('is true with a token and not disabled', () => {
      process.env.SHIELD_COMPANIES_HOUSE_TOKEN = 'tok';
      expect(companiesHouseEnabled()).toBe(true);
    });
    it('is false when explicitly disabled even with a token', () => {
      process.env.SHIELD_COMPANIES_HOUSE_TOKEN = 'tok';
      process.env.SHIELD_COMPANIES_HOUSE_ENABLE = '0';
      expect(companiesHouseEnabled()).toBe(false);
    });
  });
});