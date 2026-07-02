/**
 * BrasilAPI CNPJ provider — exercised with a stub `fetch` that returns the
 * REAL BrasilAPI `/api/cnpj/v1/{cnpj}` JSON shape. No network, no mock of the
 * provider itself: the real createCnpjBrazilProvider runs end-to-end against
 * the documented response structure.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  createCnpjBrazilProvider,
  cnpjBrazilEnabled,
} from '../cnpj-brazil.js';

beforeEach(() => {
  delete process.env.SHIELD_CNPJ_ENABLE;
  delete process.env.SHIELD_CNPJ_BASE_URL;
});

afterEach(() => {
  delete process.env.SHIELD_CNPJ_ENABLE;
  delete process.env.SHIELD_CNPJ_BASE_URL;
});

/** Build a stub fetch that maps URL substring → canned JSON (or a Response
 *  with a non-200 status). */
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

/** Compute a guaranteed-valid CNPJ from any 12-digit root using the same
 *  mod-11 algorithm the provider implements, so the test never depends on a
 *  hard-coded number that a future Receita Federal change could invalidate. */
function validCnpjFor(root12: string): string {
  if (!/^\d{12}$/.test(root12)) throw new Error('root must be 12 digits');
  const calc = (slice: string, weights: number[]): number => {
    let sum = 0;
    for (let i = 0; i < slice.length; i++) sum += parseInt(slice[i], 10) * weights[i];
    const r = sum % 11;
    return r < 2 ? 0 : 11 - r;
  };
  const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const d1 = calc(root12, w1);
  const w2 = [6, ...w1];
  const d2 = calc(root12 + String(d1), w2);
  return root12 + String(d1) + String(d2);
}

const VALID_CNPJ = validCnpjFor('112223330001');
const VALID_CNPJ_FORMATTED = '11.222.333/0001-' + VALID_CNPJ.slice(12);

const BRASILAPI_RECORD = {
  cnpj: VALID_CNPJ,
  nome: 'ACME CONSTRUCOES LTDA',
  razao_social: 'ACME CONSTRUCOES LTDA',
  situacao_cadastral: 'ATIVA',
  porte: 'DEMAIS',
  natureza_juridica: '2062 - Sociedade Empresaria Limitada',
  capital_social: '100000.00',
  qsa: [
    { nome: 'JOAO SILVA', qual: '49-Socio-Administrador' },
    { nome: 'MARIA SOUZA', qual: '22-Socio' },
    { nome: '', qual: '05-Administrador' },
  ],
};

describe('BrasilAPI CNPJ provider', () => {
  it('returns null for a name with no CNPJ (name-search is not available)', async () => {
    const p = createCnpjBrazilProvider({
      fetchImpl: stubFetch({ '/api/cnpj/v1/': BRASILAPI_RECORD }),
    });
    expect(await p.lookupCompany('Acme Ltda')).toBeNull();
  });

  it('returns null for a name with an invalid CNPJ (checksum fails)', async () => {
    const p = createCnpjBrazilProvider({
      fetchImpl: stubFetch({ '/api/cnpj/v1/': BRASILAPI_RECORD }),
    });
    // 11.222.333/0001-99 — wrong check digits.
    expect(await p.lookupCompany('Acme Ltda 11.222.333/0001-99')).toBeNull();
  });

  it('resolves a CorporateRecord from a valid CNPJ embedded in the name', async () => {
    const p = createCnpjBrazilProvider({
      fetchImpl: stubFetch({ '/api/cnpj/v1/': BRASILAPI_RECORD }),
    });
    const rec = await p.lookupCompany('ACME CONSTRUCOES LTDA — ' + VALID_CNPJ_FORMATTED);
    expect(rec).not.toBeNull();
    expect(rec!.available).toBe(true);
    expect(rec!.jurisdiction).toBe('br');
    expect(rec!.source).toBe('brasilapi-cnpj');
    expect(rec!.name).toBe('ACME CONSTRUCOES LTDA');
    expect(rec!.status).toBe('ATIVA');
    expect(rec!.companyNumber).toBe(VALID_CNPJ);
    expect(rec!.directors).toContain('JOAO SILVA');
    expect(rec!.directors).toContain('MARIA SOUZA');
    expect(rec!.directors).not.toContain('');
  });

  it('returns null honestly on a non-ok response', async () => {
    const p = createCnpjBrazilProvider({
      fetchImpl: stubFetch({ '/api/cnpj/v1/': { status: 500, body: { error: 'server' } } }),
    });
    expect(await p.lookupCompany('Acme ' + VALID_CNPJ_FORMATTED)).toBeNull();
  });

  describe('cnpjBrazilEnabled()', () => {
    it('is on by default (free, no token)', () => {
      delete process.env.SHIELD_CNPJ_ENABLE;
      expect(cnpjBrazilEnabled()).toBe(true);
    });
    it('is off when SHIELD_CNPJ_ENABLE=0', () => {
      process.env.SHIELD_CNPJ_ENABLE = '0';
      expect(cnpjBrazilEnabled()).toBe(false);
    });
  });
});