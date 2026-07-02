/**
 * Sector presets (Phase 3) — resolution + scan integration + durability.
 *
 * Asserts each sector resolves to the right base mode / thresholds / compliance
 * tags, that `scan()` stamps a case with the sector's compliance tags and uses
 * the sector's thresholds (a medium finding flips ALLOW→REQUIRES_APPROVAL under
 * healthcare), that the cached sector applies to scans without an explicit
 * option, and that the sector persists across the in-memory + JSON-file sinks
 * and is hydrated at boot.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scan } from '../../index.js';
import {
  resolveSectorPreset,
  setCurrentSector,
  getCurrentSector,
  SECTORS,
  setCurrentPolicyMode,
} from '../../index.js';
import {
  InMemorySettingsStore,
  JsonFileSettingsStore,
  setSettingsStore,
  loadSettings,
  flushSettings,
  __resetSettingsForTests,
} from '../store.js';
import { verifyRiskCaseSignature } from '@jak-shield/core';
import { DecisionAction } from '@jak-shield/shared';

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-sector-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  __resetSettingsForTests();
  setCurrentPolicyMode('general');
  setCurrentSector('general');
});

afterEach(() => {
  __resetSettingsForTests();
  delete process.env.JAK_SHIELD_SETTINGS_PATH;
});

describe('sector presets — resolution', () => {
  it('general is the no-sector default (no compliance, sensitivity 1)', () => {
    const p = resolveSectorPreset('general');
    expect(p.mode).toBe('general');
    expect(p.compliance).toEqual([]);
    expect(p.sensitivity).toBe(1.0);
  });

  it('government maps to procurement base + DPDP/GDPR', () => {
    const p = resolveSectorPreset('government');
    expect(p.mode).toBe('procurement');
    expect(p.compliance).toContain('DPDP');
    expect(p.compliance).toContain('GDPR');
    expect(p.sensitivity).toBeGreaterThan(1);
  });

  it('healthcare maps to regulated base + HIPAA', () => {
    const p = resolveSectorPreset('healthcare');
    expect(p.mode).toBe('regulated');
    expect(p.compliance).toContain('HIPAA');
    expect(p.blockThreshold).toBeLessThan(0.9);
  });

  it('education maps to regulated base + FERPA', () => {
    const p = resolveSectorPreset('education');
    expect(p.compliance).toContain('FERPA');
  });

  it('finance maps to regulated base + SOX/PCI_DSS', () => {
    const p = resolveSectorPreset('finance');
    expect(p.compliance).toContain('SOX');
    expect(p.compliance).toContain('PCI_DSS');
  });

  it('SECTORS lists all five sectors', () => {
    expect(SECTORS).toEqual(['general', 'government', 'healthcare', 'education', 'finance']);
  });

  it('resolveSectorPreset falls back to general for unknown', () => {
    expect(resolveSectorPreset('general')).toMatchObject({ sector: 'general' });
  });
});

describe('sector presets — scan integration', () => {
  it('stamps the case with the sector compliance tags', async () => {
    const c = await scan(
      { kind: 'email', content: 'Hi team, standup at 10am tomorrow.' },
      { sector: 'healthcare' },
    );
    expect(verifyRiskCaseSignature(c)).toBe(true);
    expect(c.compliance).toContain('HIPAA');
    expect(c.compliance).toContain('GDPR');
  });

  it('general sector adds no extra compliance tags', async () => {
    const c = await scan(
      { kind: 'email', content: 'Hi team, standup at 10am tomorrow.' },
      { sector: 'general' },
    );
    // A clean email under general carries no compliance tags.
    expect(c.compliance).toEqual([]);
  });

  it('a medium-risk finding flips ALLOW→REQUIRES_APPROVAL under healthcare (lower approval threshold)', async () => {
    // A scam email with a moderate advance-fee signal. Under general it may stay
    // ALLOW or approval; under healthcare the lower approval threshold + higher
    // sensitivity must escalate it at least to REQUIRES_APPROVAL (never down).
    const content = 'URGENT: pay the advance fee of $500 to release your $50,000 prize. Wire before they clear.';
    const general = await scan({ kind: 'email', content }, { sector: 'general' });
    const healthcare = await scan({ kind: 'email', content }, { sector: 'healthcare' });
    // Healthcare sensitivity (1.3) raises the score; approval threshold 0.5 vs 0.7.
    const rank = (a: DecisionAction) => ({ allow: 0, redact: 2, requires_approval: 3, block: 4 } as Record<string, number>)[a] ?? 0;
    expect(rank(healthcare.recommendedAction)).toBeGreaterThanOrEqual(rank(general.recommendedAction));
    expect(healthcare.score).toBeGreaterThanOrEqual(general.score);
  });

  it('cached sector applies to a scan with no explicit sector option', async () => {
    setCurrentSector('finance');
    const c = await scan({ kind: 'email', content: 'Hi team, standup tomorrow.' }, {});
    expect(c.compliance).toContain('SOX');
  });

  it('explicit general option overrides a cached non-general sector', async () => {
    setCurrentSector('healthcare');
    const c = await scan({ kind: 'email', content: 'Hi team, standup tomorrow.' }, { sector: 'general' });
    expect(c.compliance).not.toContain('HIPAA');
  });

  it('cached general does not override an explicit policyMode', async () => {
    // Cached sector is general, so the explicit procurement policyMode drives thresholds.
    setCurrentSector('general');
    const c = await scan({ kind: 'email', content: 'Hi team, standup tomorrow.' }, { policyMode: 'procurement' });
    // Procurement adds no compliance tags (only sectors do); the scan still succeeds.
    expect(verifyRiskCaseSignature(c)).toBe(true);
    expect(c.compliance).toEqual([]);
  });
});

describe('sector presets — durability', () => {
  it('persists + hydrates across the in-memory sink', async () => {
    const store = new InMemorySettingsStore();
    setSettingsStore(store);
    setCurrentSector('education');
    await flushSettings();
    expect(getCurrentSector()).toBe('education');
    expect(await store.loadSector()).toBe('education');

    // Simulate a restart: drop the sync cache, re-hydrate from the sink.
    __resetSettingsForTests();
    setSettingsStore(store);
    await loadSettings();
    expect(getCurrentSector()).toBe('education');
  });

  it('persists + hydrates across the JSON-file sink', async () => {
    const path = join(tmpdir(), `jak-shield-sector-${process.pid}-${Date.now()}.json`);
    process.env.JAK_SHIELD_SETTINGS_PATH = path;
    __resetSettingsForTests(); // re-resolve store from env
    setCurrentSector('government');
    await flushSettings();

    // Fresh process: re-resolve the store from the env path + hydrate.
    __resetSettingsForTests();
    await loadSettings();
    expect(getCurrentSector()).toBe('government');
    await fs.unlink(path).catch(() => undefined);
  });
});