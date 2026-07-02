/**
 * SAM.gov provider — exercised with a stub `fetch` that returns the REAL SAM.gov
 * Entity Information API JSON shape. No network, no mock of the provider itself:
 * the real createSamGovProvider runs end-to-end against the documented response
 * structure.
 */
import { describe, test, expect, beforeEach, afterEach } from 'vitest';
import { createSamGovProvider, samGovEnabled } from '../sam-gov.js';

beforeEach(() => {
  delete process.env.SHIELD_SAMGOV_API_KEY;
  delete process.env.SHIELD_SAMGOV_ENABLE;
  delete process.env.SHIELD_SAMGOV_BASE_URL;
});

afterEach(() => {
  delete process.env.SHIELD_SAMGOV_API_KEY;
  delete process.env.SHIELD_SAMGOV_ENABLE;
  delete process.env.SHIELD_SAMGOV_BASE_URL;
});

/** Build a stub fetch that maps URL substring → canned JSON (or a Response with
 *  status). Mirrors the open-corporates test helper. */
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
    return new Response(JSON.stringify(route), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as any;
}

const ACTIVE_ENTITY = {
  entities: [
    {
      entityRegistration: {
        legalBusinessName: 'ACME BUILDERS LLC',
        samRegistration: 'Y',
        registrationStatus: 'ACTIVE',
        ueiSAM: 'UEI123456789',
        ueiDUNS: '012345678',
      },
      coreData: {},
    },
  ],
};

const INACTIVE_ENTITY = {
  entities: [
    {
      entityRegistration: {
        legalBusinessName: 'ACME BUILDERS LLC',
        samRegistration: 'N',
        registrationStatus: 'INACTIVE',
        ueiSAM: 'UEI987654321',
      },
      coreData: {},
    },
  ],
};

describe('SAM.gov provider', () => {
  test('no api key → null', async () => {
    let called = false;
    const fetchImpl: typeof globalThis.fetch = (async () => {
      called = true;
      return new Response('{}', { status: 200 });
    }) as any;
    const p = createSamGovProvider({ fetchImpl }); // no apiKey, env unset
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
    expect(called).toBe(false); // never even tries the network without a key
  });

  test('fetch stub returns an ACTIVE entity → CorporateRecord with jurisdiction us, status ACTIVE, directors []', async () => {
    const p = createSamGovProvider({
      fetchImpl: stubFetch({ '/entity-information/v3/entities': ACTIVE_ENTITY }),
      apiKey: 'key',
    });
    const rec = await p.lookupCompany('Acme Builders LLC');
    expect(rec).not.toBeNull();
    expect(rec!.available).toBe(true);
    expect(rec!.name).toBe('ACME BUILDERS LLC');
    expect(rec!.jurisdiction).toBe('us');
    expect(rec!.status).toBe('ACTIVE');
    expect(rec!.directors).toEqual([]); // documented SAM.gov limitation: no directors exposed
    expect(rec!.companyNumber).toBe('UEI123456789');
    expect(rec!.source).toBe('sam-gov');
  });

  test('INACTIVE entity → status maps to INACTIVE', async () => {
    const p = createSamGovProvider({
      fetchImpl: stubFetch({ '/entity-information/v3/entities': INACTIVE_ENTITY }),
      apiKey: 'key',
    });
    const rec = await p.lookupCompany('Acme Builders LLC');
    expect(rec).not.toBeNull();
    expect(rec!.status).toBe('INACTIVE');
    expect(rec!.directors).toEqual([]);
  });

  test('low Jaccard mismatch → null', async () => {
    const p = createSamGovProvider({
      fetchImpl: stubFetch({
        '/entity-information/v3/entities': {
          entities: [
            {
              entityRegistration: {
                legalBusinessName: 'GLOBEX UNRELATED CORP',
                samRegistration: 'Y',
                registrationStatus: 'ACTIVE',
              },
              coreData: {},
            },
          ],
        },
      }),
      apiKey: 'key',
    });
    const rec = await p.lookupCompany('Acme Builders');
    expect(rec).toBeNull(); // honest "no confident match" — never attach Globex's data to Acme
  });

  test('non-ok response → null', async () => {
    const p = createSamGovProvider({
      fetchImpl: stubFetch({
        '/entity-information/v3/entities': { status: 403, body: { error: 'rate limited' } },
      }),
      apiKey: 'key',
    });
    expect(await p.lookupCompany('Acme Builders')).toBeNull();
  });

  describe('samGovEnabled()', () => {
    test('is false without an api key', () => {
      delete process.env.SHIELD_SAMGOV_API_KEY;
      expect(samGovEnabled()).toBe(false);
    });
    test('is true with an api key and not disabled', () => {
      process.env.SHIELD_SAMGOV_API_KEY = 'key';
      expect(samGovEnabled()).toBe(true);
    });
    test('is false when explicitly disabled even with an api key', () => {
      process.env.SHIELD_SAMGOV_API_KEY = 'key';
      process.env.SHIELD_SAMGOV_ENABLE = '0';
      expect(samGovEnabled()).toBe(false);
    });
  });
});