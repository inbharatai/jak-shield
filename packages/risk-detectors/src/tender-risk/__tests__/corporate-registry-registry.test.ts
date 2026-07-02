import { afterEach, describe, expect, test } from 'vitest';
import type { CorporateRecord, CorporateRegistryProvider } from '../../shared/types.js';
import {
  registerCorporateRegistryProvider,
  selectCorporateRegistryProvider,
  setUniversalCorporateRegistryFallback,
  getUniversalCorporateRegistryFallback,
  listCorporateRegistryJurisdictions,
  listCorporateRegistryProviders,
  resolveCorporateRegistries,
  composeCorporateRegistries,
  clearCorporateRegistryRegistry,
} from '../corporate-registry-registry.js';

afterEach(() => clearCorporateRegistryRegistry());

function provider(name: string, rec: CorporateRecord | null): CorporateRegistryProvider {
  return {
    name,
    async lookupCompany() {
      return rec;
    },
  };
}

describe('corporate-registry-registry — per-jurisdiction dispatch', () => {
  test('register + select by jurisdiction code (case-insensitive)', () => {
    const gb = provider('gb-prov', { name: 'Acme Ltd', available: true, directors: ['Alice'], jurisdiction: 'gb' });
    registerCorporateRegistryProvider('GB', gb);
    expect(selectCorporateRegistryProvider('gb')).toBe(gb);
    expect(selectCorporateRegistryProvider('Gb')).toBe(gb);
    expect(selectCorporateRegistryProvider('us')).toBeNull();
    expect(listCorporateRegistryJurisdictions()).toEqual(['gb']);
  });

  test('resolveCorporateRegistries(jurisdiction) returns the matching provider + universal fallback', () => {
    const gb = provider('gb-prov', { name: 'Acme', available: true, directors: ['Alice'], jurisdiction: 'gb' });
    const uni = provider('uni', { name: 'Acme', available: true, directors: ['Bob'], jurisdiction: 'in' });
    registerCorporateRegistryProvider('gb', gb);
    setUniversalCorporateRegistryFallback(uni);
    const resolved = resolveCorporateRegistries('gb');
    expect(resolved).toHaveLength(2);
    expect(resolved[0]).toBe(gb);
    expect(resolved[1]).toBe(uni);
  });

  test('resolveCorporateRegistries() with no jurisdiction returns ALL registered + fallback', () => {
    registerCorporateRegistryProvider('gb', provider('gb', null));
    registerCorporateRegistryProvider('us', provider('us', null));
    setUniversalCorporateRegistryFallback(provider('uni', null));
    expect(resolveCorporateRegistries()).toHaveLength(3);
  });

  test('resolveCorporateRegistries with nothing configured → []', () => {
    expect(resolveCorporateRegistries('gb')).toEqual([]);
    expect(resolveCorporateRegistries()).toEqual([]);
  });

  test('composeCorporateRegistries([]) → null', () => {
    expect(composeCorporateRegistries([])).toBeNull();
  });

  test('composite fans out + merges directors from multiple providers (deduped)', async () => {
    const gb = provider('gb-prov', { name: 'Acme Ltd', available: true, directors: ['Alice Smith', 'Bob Jones'], jurisdiction: 'gb', companyNumber: '12345' });
    const uni = provider('uni', { name: 'Acme Ltd', available: true, directors: ['Bob Jones', 'Carol Rao'], jurisdiction: 'in', status: 'active' });
    const composite = composeCorporateRegistries([gb, uni])!;
    expect(composite).not.toBeNull();
    const rec = await composite.lookupCompany('Acme Ltd');
    expect(rec?.available).toBe(true);
    expect(rec?.directors).toEqual(['Alice Smith', 'Bob Jones', 'Carol Rao']); // deduped, order-preserved
    expect(rec?.companyNumber).toBe('12345');
    expect(rec?.status).toBe('active');
  });

  test('composite skips providers that return null / unavailable and still returns the first available', async () => {
    const dead = provider('dead', null);
    const unavail = provider('unavail', { name: '', available: false });
    const good = provider('good', { name: 'Acme', available: true, directors: ['Alice'], jurisdiction: 'gb' });
    const composite = composeCorporateRegistries([dead, unavail, good])!;
    const rec = await composite.lookupCompany('Acme');
    expect(rec?.available).toBe(true);
    expect(rec?.directors).toEqual(['Alice']);
  });

  test('composite returns null when every provider returns null', async () => {
    const composite = composeCorporateRegistries([provider('a', null), provider('b', null)])!;
    const rec = await composite.lookupCompany('nobody');
    expect(rec).toBeNull();
  });

  test('clear resets the registry', () => {
    registerCorporateRegistryProvider('gb', provider('gb', null));
    setUniversalCorporateRegistryFallback(provider('uni', null));
    clearCorporateRegistryRegistry();
    expect(listCorporateRegistryProviders()).toEqual([]);
    expect(getUniversalCorporateRegistryFallback()).toBeNull();
  });
});