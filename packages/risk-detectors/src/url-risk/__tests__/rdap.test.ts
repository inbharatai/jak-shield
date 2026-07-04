/**
 * RDAP registry provider + url-risk registry-signal tests.
 *
 * No network: a fake `fetch` returns canned RDAP JSON so the provider's parsing
 * and the pack's signal mapping are exercised deterministically.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { scan, createRdapProvider, parseRdap } from '../../index.js';
import { setCurrentPolicyMode } from '../../index.js';
import { verifyRiskCaseSignature } from '@jak-shield/core';
import { DecisionAction } from '@jak-shield/shared';
import type { DomainRecord, RegistryProvider } from '../../shared/types.js';

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-rdap-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  setCurrentPolicyMode('general');
});

/** A canned RDAP response: registered `daysAgo` days ago, with optional statuses/registrar. */
function rdapJson(domain: string, daysAgo: number, opts: { registrar?: string; statuses?: string[] } = {}) {
  const registered = new Date(Date.now() - daysAgo * 24 * 3600 * 1000).toISOString();
  return {
    ldhName: domain,
    events: [{ eventAction: 'registration', eventDate: registered }],
    status: opts.statuses ?? ['active'],
    entities: [
      {
        roles: ['registrar'],
        vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', opts.registrar ?? 'Test Registrar Inc.']]],
      },
    ],
  };
}

function fakeFetch(json: any, ok = true) {
  return (async () => ({ ok, status: ok ? 200 : 404, json: async () => json, text: async () => '' })) as unknown as typeof globalThis.fetch;
}

describe('RDAP parseRdap', () => {
  it('extracts registrar, registration date, yearsAgo, statuses', () => {
    const json = rdapJson('example.com', 10, { registrar: 'GoDaddy', statuses: ['clientTransferProhibited', 'serverHold'] });
    const rec = parseRdap(json, 'example.com');
    expect(rec.registrar).toBe('GoDaddy');
    expect(rec.registeredAtISO).toBeTruthy();
    expect(rec.yearsAgo).toBeLessThan(1);
    expect(rec.statuses).toContain('serverHold');
  });

  it('tolerates a minimal RDAP object with no events/entities', () => {
    const rec = parseRdap({ ldhName: 'x.io' }, 'x.io');
    expect(rec.domain).toBe('x.io');
    expect(rec.registrar).toBeUndefined();
    expect(rec.yearsAgo).toBeUndefined();
  });
});

describe('RDAP provider', () => {
  it('returns a DomainRecord on a 200 and caches it', async () => {
    let calls = 0;
    const fetchImpl = (async (_url: string) => {
      calls++;
      return { ok: true, status: 200, json: async () => rdapJson('acme.test', 5) };
    }) as unknown as typeof globalThis.fetch;
    const provider = createRdapProvider({ fetchImpl, baseUrl: 'https://rdap.test/' });
    const r1 = await provider.lookupDomain('acme.test');
    const r2 = await provider.lookupDomain('acme.test');
    expect(r1?.registrar).toBe('Test Registrar Inc.');
    expect(r2).toBe(r1); // cache hit
    expect(calls).toBe(1);
  });

  it('returns null on a non-200 (offline-fail-honest)', async () => {
    const provider = createRdapProvider({ fetchImpl: fakeFetch({}, false), baseUrl: 'https://rdap.test/' });
    expect(await provider.lookupDomain('down.test')).toBeNull();
  });

  it('returns null when fetch throws (timeout/network)', async () => {
    const fetchImpl = (async () => { throw new Error('timeout'); }) as unknown as typeof globalThis.fetch;
    const provider = createRdapProvider({ fetchImpl, baseUrl: 'https://rdap.test/' });
    expect(await provider.lookupDomain('err.test')).toBeNull();
  });
});

/** A fake registry provider for pack-level tests (no fetch wiring needed). */
function fakeRegistry(rec: DomainRecord | null): RegistryProvider {
  return { name: 'fake', async lookupDomain() { return rec; } };
}

describe('url-risk registry signals via scan()', () => {
  it('raises recently-registered for a domain registered < 1 month ago', async () => {
    const rec: DomainRecord = {
      domain: 'fresh-phish.test',
      registrar: 'ShadyReg',
      registeredAtISO: new Date(Date.now() - 10 * 24 * 3600 * 1000).toISOString(),
      yearsAgo: 10 / 365.25,
      statuses: ['active'],
    };
    const c = await scan({ kind: 'url', url: 'https://fresh-phish.test/login' }, { registry: fakeRegistry(rec) });
    expect(verifyRiskCaseSignature(c)).toBe(true);
    const f = c.findings.find((x) => x.detectorPack === 'url-risk')!;
    const sig = f.signals.find((s) => s.source === 'url-signals:recently-registered');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBeGreaterThanOrEqual(0.6);
    // Provenance note recorded.
    expect(f.signals.some((s) => s.source === 'url-signals:registry-record')).toBe(true);
  });

  it('raises suspicious-status for a held domain', async () => {
    const rec: DomainRecord = { domain: 'held.test', yearsAgo: 2, statuses: ['clientHold', 'ok'] };
    const c = await scan({ kind: 'url', url: 'https://held.test/x' }, { registry: fakeRegistry(rec) });
    const f = c.findings.find((x) => x.detectorPack === 'url-risk')!;
    expect(f.signals.some((s) => s.source === 'url-signals:suspicious-status')).toBe(true);
  });

  it('records registry-unavailable (weight 0) when the lookup fails, never "clean"', async () => {
    const c = await scan({ kind: 'url', url: 'https://offline.test/x' }, { registry: fakeRegistry(null) });
    const f = c.findings.find((x) => x.detectorPack === 'url-risk')!;
    const sig = f.signals.find((s) => s.source === 'url-signals:registry-unavailable');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBe(0);
  });

  it('does not raise registry signals when no provider is injected (deterministic)', async () => {
    const c = await scan({ kind: 'url', url: 'https://plain.test/x' });
    const f = c.findings.find((x) => x.detectorPack === 'url-risk')!;
    expect(f.signals.some((s) => s.source.startsWith('url-signals:registry'))).toBe(false);
    expect(c.recommendedAction).toBe(DecisionAction.ALLOW);
  });

  it('an old, clean domain produces no registry risk signal', async () => {
    const rec: DomainRecord = { domain: 'old.test', yearsAgo: 12, statuses: ['ok'] };
    const c = await scan({ kind: 'url', url: 'https://old.test/x' }, { registry: fakeRegistry(rec) });
    const f = c.findings.find((x) => x.detectorPack === 'url-risk')!;
    expect(f.signals.some((s) => s.source === 'url-signals:recently-registered')).toBe(false);
    expect(f.signals.some((s) => s.source === 'url-signals:registry-record')).toBe(true);
  });
});