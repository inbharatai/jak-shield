/**
 * tender-risk vendor-graph + conflict engine — adversarial tests.
 *
 * A fake CorporateRegistryProvider injects directors so the shared-director
 * (revolving-door / shell-company) signal is exercised without any external
 * API. Lexical cross-references (EMD-payee, officer↔bidder, fuzzy
 * evaluator↔bidder, trusted-vendor) need no registry.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { scan } from '../../index.js';
import { setCurrentPolicyMode } from '../../index.js';
import { verifyRiskCaseSignature } from '@jak-shield/core';
import { DecisionAction } from '@jak-shield/shared';
import type { CorporateRecord, CorporateRegistryProvider, Watchlists } from '../../shared/types.js';

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-vendor-graph-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  setCurrentPolicyMode('general');
});

const EMPTY_WL: Watchlists = { trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] };

function tenderJson(fields: Record<string, unknown>): string {
  return JSON.stringify({ rawText: '', ...fields });
}

function fakeRegistry(byName: Record<string, CorporateRecord>): CorporateRegistryProvider {
  return {
    name: 'fake-mca',
    async lookupCompany(name: string) {
      // Match by normalized key so "Acme Builders Pvt Ltd" → "acme builders".
      const key = name.toLowerCase().replace(/[^a-z0-9\s]/g, '').trim();
      for (const [k, v] of Object.entries(byName)) {
        if (k.toLowerCase().replace(/[^a-z0-9\s]/g, '').trim() === key) return v;
      }
      return null;
    },
  };
}

function findingOf(c: Awaited<ReturnType<typeof scan>>) {
  return c.findings.find((f) => f.detectorPack === 'tender-risk')!;
}

describe('tender-risk vendor-graph + conflict engine', () => {
  it('flags a shared director across two bidders via the corporate registry', async () => {
    const registry = fakeRegistry({
      'Acme Builders': { name: 'Acme Builders', available: true, directors: ['Rajesh Kumar', 'S Patel'], status: 'active', source: 'mca' },
      'Acme Infra': { name: 'Acme Infra', available: true, directors: ['Rajesh Kumar'], status: 'active', source: 'mca' },
    });
    const c = await scan(
      { kind: 'tender', content: tenderJson({ bidderNames: ['Acme Builders', 'Acme Infra'] }) },
      { corporateRegistry: registry, watchlists: EMPTY_WL },
    );
    expect(verifyRiskCaseSignature(c)).toBe(true);
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:shared-director');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBeGreaterThanOrEqual(0.8);
    expect(sig!.detail).toMatch(/Rajesh Kumar/);
  });

  it('flags a bidder whose EMD payee shares its name (self-dealing)', async () => {
    const c = await scan(
      { kind: 'tender', content: tenderJson({ bidderNames: ['Acme Builders'], emdPayee: 'Acme Builders Pvt Ltd', emdAccountType: 'private' }) },
      { watchlists: EMPTY_WL },
    );
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:bidder-emd-payee-overlap');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBeGreaterThanOrEqual(0.7);
  });

  it('records a trusted-vendor note (weight 0) for a known-good bidder', async () => {
    const c = await scan(
      { kind: 'tender', content: tenderJson({ bidderNames: ['Tata Projects'] }) },
      { watchlists: { ...EMPTY_WL, trustedVendors: ['tata projects'] } },
    );
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:trusted-vendor');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBe(0);
  });

  it('honestly marks director linkage NOT assessed when no corporate registry is configured', async () => {
    const c = await scan(
      { kind: 'tender', content: tenderJson({ bidderNames: ['Acme Builders', 'Acme Infra'] }) },
      { watchlists: EMPTY_WL },
    );
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:director-linkage-not-assessed');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBe(0);
    expect(f.disclaimer).toMatch(/NOT assessed/i);
  });

  it('flags exact evaluator↔bidder name overlap', async () => {
    const c = await scan(
      { kind: 'tender', content: tenderJson({ evaluatorNames: ['Rajesh Kumar'], bidderNames: ['Rajesh Kumar'] }) },
      { watchlists: EMPTY_WL },
    );
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:evaluator-bidder-overlap');
    expect(sig).toBeDefined();
    expect(sig!.validators).toContain('name-overlap-exact');
  });

  it('flags fuzzy evaluator↔bidder token overlap', async () => {
    const c = await scan(
      { kind: 'tender', content: tenderJson({ evaluatorNames: ['Rajesh Sharma'], bidderNames: ['Rajesh K Sharma'] }) },
      { watchlists: EMPTY_WL },
    );
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:evaluator-bidder-overlap');
    expect(sig).toBeDefined();
    expect(sig!.validators).toContain('name-overlap-jaccard');
  });

  it('flags the approving officer also appearing as a bidder', async () => {
    const c = await scan(
      { kind: 'tender', content: tenderJson({ approvingOfficer: 'Vikram Singh', bidderNames: ['Vikram Singh'] }) },
      { watchlists: EMPTY_WL },
    );
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:officer-bidder-overlap');
    expect(sig).toBeDefined();
    expect(sig!.weight).toBeGreaterThanOrEqual(0.7);
  });

  it('flags a bidder with a dormant / struck-off registry status', async () => {
    const registry = fakeRegistry({
      'Ghost Co': { name: 'Ghost Co', available: true, directors: ['X'], status: 'Under Liquidation', source: 'mca' },
    });
    const c = await scan(
      { kind: 'tender', content: tenderJson({ bidderNames: ['Ghost Co'] }) },
      { corporateRegistry: registry, watchlists: EMPTY_WL },
    );
    const f = findingOf(c);
    const sig = f.signals.find((s) => s.source === 'tender-signals:bidder-dormant-status');
    expect(sig).toBeDefined();
  });

  it('a clean tender with no conflict signals stays ALLOW', async () => {
    const registry = fakeRegistry({
      'Acme Builders': { name: 'Acme Builders', available: true, directors: ['Dir A'], status: 'active', source: 'mca' },
      'Globex Corp': { name: 'Globex Corp', available: true, directors: ['Dir B'], status: 'active', source: 'mca' },
    });
    const c = await scan(
      { kind: 'tender', content: tenderJson({ bidderNames: ['Acme Builders', 'Globex Corp'] }) },
      { corporateRegistry: registry, watchlists: EMPTY_WL },
    );
    const f = findingOf(c);
    expect(f.signals.some((s) => s.source === 'tender-signals:shared-director')).toBe(false);
    expect(c.recommendedAction).toBe(DecisionAction.ALLOW);
  });
});