/**
 * Durable settings store — persistence tests.
 *
 * Covers the three sinks (in-memory, JSON-file, injected), the singleton +
 * injection seam, boot hydration, sync-cache-vs-durable-write semantics, and
 * the honesty guarantee that a missing/corrupt settings file boots to defaults
 * instead of throwing.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  InMemorySettingsStore,
  JsonFileSettingsStore,
  getSettingsStore,
  setSettingsStore,
  loadSettings,
  flushSettings,
  resetSettings,
  getWatchlists,
  setWatchlists,
  addToWatchlist,
  resetWatchlists,
  getCurrentPolicyMode,
  setCurrentPolicyMode,
  __resetSettingsForTests,
  type RiskCaseReview,
} from '../store.js';

function tmpPath(): string {
  return join(tmpdir(), `jak-shield-settings-${Date.now()}-${Math.round(Math.random() * 1e9)}.json`);
}

const SAMPLE_REVIEW: RiskCaseReview = {
  reviewId: 'rev_test1',
  caseId: 'case_abc',
  artifactKind: 'tender',
  decision: 'block',
  reviewer: 'procurement-officer-1',
  signatureValid: true,
  caseScore: 0.91,
  caseRecommendedAction: 'block',
  note: 'Case signature verified.',
  createdAtISO: '2026-07-01T00:00:00.000Z',
};

describe('InMemorySettingsStore', () => {
  it('round-trips watchlists (normalized), policy mode, and reviews', async () => {
    const s = new InMemorySettingsStore();
    await s.saveWatchlists({ trustedVendors: ['Tata', 'TATA'], blockedDomains: ['phish.COM'], suspiciousPaymentAccounts: ['ACC1'] });
    const w = await s.loadWatchlists();
    expect(w.trustedVendors).toEqual(['tata']); // deduped + lowercased
    expect(w.blockedDomains).toEqual(['phish.com']);
    expect(w.suspiciousPaymentAccounts).toEqual(['ACC1']); // payment accounts case-preserved
    await s.savePolicyMode('strict');
    expect(await s.loadPolicyMode()).toBe('strict');
    await s.saveReview(SAMPLE_REVIEW);
    expect(await s.loadReviews()).toHaveLength(1);
    await s.reset();
    expect((await s.loadWatchlists()).trustedVendors).toEqual([]);
    expect(await s.loadReviews()).toEqual([]);
  });
});

describe('JsonFileSettingsStore', () => {
  let path: string;
  beforeEach(() => { path = tmpPath(); });
  afterEach(async () => { await fs.rm(path, { force: true }); await fs.rm(`${path}.tmp-${process.pid}`, { force: true }); });

  it('persists + reloads across instances (durable)', async () => {
    const a = new JsonFileSettingsStore(path);
    await a.saveWatchlists({ trustedVendors: ['Tata Projects'], blockedDomains: ['evil.example'], suspiciousPaymentAccounts: [] });
    await a.savePolicyMode('procurement');
    await a.saveReview(SAMPLE_REVIEW);
    // A fresh instance reading the same file sees the persisted state.
    const b = new JsonFileSettingsStore(path);
    const w = await b.loadWatchlists();
    expect(w.trustedVendors).toEqual(['tata projects']);
    expect(await b.loadPolicyMode()).toBe('procurement');
    expect(await b.loadReviews()).toHaveLength(1);
    // The file exists on disk (atomic rename left it intact).
    const raw = await fs.readFile(path, 'utf8');
    expect(JSON.parse(raw).policyMode).toBe('procurement');
  });

  it('boots to defaults from a missing file without throwing', async () => {
    const s = new JsonFileSettingsStore(join(tmpdir(), `does-not-exist-${Date.now()}.json`));
    await expect(s.loadWatchlists()).resolves.toEqual({ trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] });
    expect(await s.loadPolicyMode()).toBe('general');
  });

  it('boots to defaults from a corrupt file without throwing', async () => {
    const p = tmpPath();
    await fs.writeFile(p, '{ not valid json }}}', 'utf8');
    const s = new JsonFileSettingsStore(p);
    await expect(s.loadWatchlists()).resolves.toEqual({ trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] });
    await fs.rm(p, { force: true });
  });
});

describe('settings singleton + injection seam', () => {
  beforeEach(() => __resetSettingsForTests());

  it('defaults to an in-memory store when no path/env is set', () => {
    delete process.env.JAK_SHIELD_SETTINGS_PATH;
    __resetSettingsForTests();
    expect(getSettingsStore().name).toBe('in-memory');
  });

  it('picks a JSON-file store when JAK_SHIELD_SETTINGS_PATH is set', () => {
    const p = tmpPath();
    process.env.JAK_SHIELD_SETTINGS_PATH = p;
    __resetSettingsForTests();
    expect(getSettingsStore().name).toBe('json-file');
    delete process.env.JAK_SHIELD_SETTINGS_PATH;
  });

  it('prefers an injected store over the env path', () => {
    process.env.JAK_SHIELD_SETTINGS_PATH = tmpPath();
    __resetSettingsForTests();
    const injected = new InMemorySettingsStore();
    setSettingsStore(injected);
    expect(getSettingsStore()).toBe(injected);
    delete process.env.JAK_SHIELD_SETTINGS_PATH;
  });
});

describe('cached settings: sync read + durable write-through', () => {
  beforeEach(() => __resetSettingsForTests());

  it('updates the sync cache immediately, persists after flush', async () => {
    const store = new InMemorySettingsStore();
    setSettingsStore(store);
    addToWatchlist('trustedVendors', ['Tata Projects']);
    // Sync read sees it instantly (no await needed for in-process behavior).
    expect(getWatchlists().trustedVendors).toEqual(['tata projects']);
    await flushSettings();
    // Durable sink now reflects it too.
    expect((await store.loadWatchlists()).trustedVendors).toEqual(['tata projects']);
  });

  it('policy-mode mutator updates sync cache + persists', async () => {
    const store = new InMemorySettingsStore();
    setSettingsStore(store);
    setCurrentPolicyMode('regulated');
    expect(getCurrentPolicyMode()).toBe('regulated');
    await flushSettings();
    expect(await store.loadPolicyMode()).toBe('regulated');
  });

  it('setWatchlists normalizes + dedupes', () => {
    setWatchlists({ trustedVendors: ['A', 'a', 'B'], blockedDomains: [], suspiciousPaymentAccounts: ['X', 'X'] });
    const w = getWatchlists();
    expect(w.trustedVendors).toEqual(['a', 'b']);
    expect(w.suspiciousPaymentAccounts).toEqual(['X']);
  });

  it('loadSettings hydrates the cache from the durable sink', async () => {
    const p = tmpPath();
    await fs.writeFile(p, JSON.stringify({
      watchlists: { trustedVendors: ['Seed Co'], blockedDomains: ['bad.example'], suspiciousPaymentAccounts: [] },
      policyMode: 'strict',
      reviews: [],
    }), 'utf8');
    setSettingsStore(new JsonFileSettingsStore(p));
    await loadSettings();
    expect(getWatchlists().trustedVendors).toEqual(['seed co']);
    expect(getWatchlists().blockedDomains).toEqual(['bad.example']);
    expect(getCurrentPolicyMode()).toBe('strict');
    await fs.rm(p, { force: true });
  });

  it('resetSettings clears the cache and the durable sink', async () => {
    const store = new InMemorySettingsStore();
    setSettingsStore(store);
    addToWatchlist('blockedDomains', ['phish.example']);
    setCurrentPolicyMode('strict');
    await flushSettings();
    await resetSettings();
    expect(getWatchlists().blockedDomains).toEqual([]);
    expect(getCurrentPolicyMode()).toBe('general');
    expect(await store.loadPolicyMode()).toBe('general');
  });

  it('resetWatchlists clears only watchlists (back-compat with existing test setup)', () => {
    addToWatchlist('trustedVendors', ['x']);
    resetWatchlists();
    expect(getWatchlists().trustedVendors).toEqual([]);
  });
});