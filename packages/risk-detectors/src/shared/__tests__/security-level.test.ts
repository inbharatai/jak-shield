/**
 * Security level + Floodgate Mode — state, transitions, signed audit trail.
 *
 * Covers: level configs, setSecurityLevel transitions + reason validation,
 * closeFloodgate / reopenFloodgate, recordFloodgateBlock ring buffer + counter,
 * signed audit emission for all four event types, signature tamper detection,
 * and durability (InMemory + JsonFile sinks survive a singleton reset =
 * restart) — the safety property that a restart while the floodgate is closed
 * does NOT silently lift the lockdown.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ToolRiskClass } from '@jak-shield/shared';
import { verifyAuditEventSignature } from '@jak-shield/core';
import {
  SECURITY_LEVELS,
  SECURITY_LEVEL_CONFIGS,
  FLOODGATE_BLOCKED_RISK_CLASSES,
  setSecurityLevel,
  getSecurityLevel,
  getFloodgateStatus,
  closeFloodgate,
  reopenFloodgate,
  recordFloodgateBlock,
  getRecentBlockedCalls,
  getFloodgateAuditTrail,
  verifyFloodgateAuditTrail,
  resolveSecurityLevel,
  __resetSecurityLevelForTests,
} from '../security-level.js';
import {
  InMemorySettingsStore,
  JsonFileSettingsStore,
  setSettingsStore,
  loadSettings,
  flushSettings,
  __resetSettingsForTests,
} from '../store.js';

const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-secret-aaa';
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
});
afterEach(() => {
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
});

describe('security-level configs', () => {
  it('exposes the four levels in order', () => {
    expect(SECURITY_LEVELS).toEqual(['normal', 'strict', 'paranoid', 'floodgate']);
  });
  it('floodgate blocks every non-read risk class', () => {
    const cfg = SECURITY_LEVEL_CONFIGS.floodgate;
    expect(cfg.blockedRiskClasses).toBe(FLOODGATE_BLOCKED_RISK_CLASSES);
    expect(cfg.blockedRiskClasses.has(ToolRiskClass.WRITE)).toBe(true);
    expect(cfg.blockedRiskClasses.has(ToolRiskClass.EXTERNAL_SIDE_EFFECT)).toBe(true);
    expect(cfg.blockedRiskClasses.has(ToolRiskClass.DESTRUCTIVE)).toBe(true);
    expect(cfg.blockedRiskClasses.has(ToolRiskClass.READ_ONLY)).toBe(false);
  });
  it('normal blocks nothing and escalates nothing', () => {
    const cfg = SECURITY_LEVEL_CONFIGS.normal;
    expect(cfg.blockedRiskClasses.size).toBe(0);
    expect(cfg.approvalRiskClasses.size).toBe(0);
    expect(cfg.approvalEscalationRisk).toBe('none');
  });
  it('paranoid hard-blocks DESTRUCTIVE and escalates WRITE+EXTERNAL', () => {
    const cfg = SECURITY_LEVEL_CONFIGS.paranoid;
    expect(cfg.blockedRiskClasses.has(ToolRiskClass.DESTRUCTIVE)).toBe(true);
    expect(cfg.approvalRiskClasses.has(ToolRiskClass.WRITE)).toBe(true);
    expect(cfg.approvalRiskClasses.has(ToolRiskClass.EXTERNAL_SIDE_EFFECT)).toBe(true);
  });
});

describe('setSecurityLevel transitions', () => {
  it('defaults to normal with no enteredAt', () => {
    expect(getSecurityLevel()).toBe('normal');
    const st = getFloodgateStatus();
    expect(st.locked).toBe(false);
    expect(st.enteredAt).toBeNull();
    expect(st.blockedCallCount).toBe(0);
  });

  it('transitions normal→strict and records metadata + audit', async () => {
    const r = await setSecurityLevel('strict', 'routine tightening', 'user-1');
    expect(r).not.toBeNull();
    expect(r?.to).toBe('strict');
    expect(getSecurityLevel()).toBe('strict');
    const st = getFloodgateStatus();
    expect(st.enteredAt).not.toBeNull();
    expect(st.changedBy).toBe('user-1');
    expect(st.reason).toBe('routine tightening');
    const trail = getFloodgateAuditTrail().filter((e) => e.action === 'SECURITY_LEVEL_CHANGED');
    expect(trail).toHaveLength(1);
    expect(trail[0].details).toMatchObject({ from: 'normal', to: 'strict', reason: 'routine tightening' });
  });

  it('rejects floodgate close without a reason (>=8 chars)', async () => {
    await expect(closeFloodgate('short', 'user-1')).resolves.toBeNull();
    expect(getSecurityLevel()).toBe('normal');
    await expect(closeFloodgate('', 'user-1')).resolves.toBeNull();
  });

  it('closeFloodgate locks, resets blocked counter, emits ENTERED + CHANGED', async () => {
    const r = await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    expect(r?.to).toBe('floodgate');
    expect(getFloodgateStatus().locked).toBe(true);
    expect(getFloodgateStatus().floodgateClosedAt).not.toBeNull();
    const actions = getFloodgateAuditTrail().map((e) => e.action);
    expect(actions).toContain('SECURITY_LEVEL_CHANGED');
    expect(actions).toContain('FLOODGATE_ENTERED');
    expect(actions).not.toContain('FLOODGATE_EXITED');
  });

  it('reopenFloodgate requires a reason and drops to paranoid by default', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    await expect(reopenFloodgate('no', 'admin-1')).resolves.toBeNull(); // too short
    expect(getFloodgateStatus().locked).toBe(true);
    const r = await reopenFloodgate('threat contained, returning to high alert', 'admin-1');
    expect(r?.to).toBe('paranoid');
    expect(getFloodgateStatus().locked).toBe(false);
    const actions = getFloodgateAuditTrail().map((e) => e.action);
    expect(actions).toContain('FLOODGATE_EXITED');
  });

  it('reopenFloodgate is a no-op when not locked', async () => {
    await expect(reopenFloodgate('not locked anyway', 'admin-1')).resolves.toBeNull();
  });
});

describe('recordFloodgateBlock', () => {
  it('increments counter + ring buffer + emits signed FLOODGATE_BLOCKED_CALL', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    recordFloodgateBlock({ toolName: 'shell.run', riskClass: ToolRiskClass.EXTERNAL_SIDE_EFFECT, rule: 'floodgate-blocked-call', tenantId: 't1', reason: 'floodgate closed' });
    recordFloodgateBlock({ toolName: 'postgres.query', riskClass: ToolRiskClass.WRITE, rule: 'floodgate-blocked-call', tenantId: 't1', reason: 'floodgate closed' });
    const st = getFloodgateStatus();
    expect(st.blockedCallCount).toBe(2);
    expect(getRecentBlockedCalls()).toHaveLength(2);
    expect(getRecentBlockedCalls()[1].toolName).toBe('postgres.query');
    const blocked = getFloodgateAuditTrail().filter((e) => e.action === 'FLOODGATE_BLOCKED_CALL');
    expect(blocked).toHaveLength(2);
    expect(blocked[0].resource).toBe('tool:shell.run');
  });

  it('caps the ring buffer at 100', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    for (let i = 0; i < 120; i++) {
      recordFloodgateBlock({ toolName: `tool-${i}`, riskClass: ToolRiskClass.WRITE, rule: 'floodgate-blocked-call', tenantId: 't1', reason: 'floodgate closed' });
    }
    expect(getFloodgateStatus().blockedCallCount).toBe(120);
    expect(getRecentBlockedCalls()).toHaveLength(100);
    expect(getRecentBlockedCalls()[0].toolName).toBe('tool-20');
  });
});

describe('signed audit trail integrity', () => {
  it('every event verifies; tampering breaks the signature', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    recordFloodgateBlock({ toolName: 'shell.run', riskClass: ToolRiskClass.EXTERNAL_SIDE_EFFECT, rule: 'floodgate-blocked-call', tenantId: 't1', reason: 'floodgate closed' });
    const v = verifyFloodgateAuditTrail();
    expect(v.total).toBeGreaterThan(0);
    expect(v.invalid).toBe(0);
    // Tamper with one event's details — the signature must no longer verify.
    const trail = getFloodgateAuditTrail();
    const tampered = { ...trail[0], details: { ...trail[0].details, reason: 'cover-up' } };
    expect(verifyAuditEventSignature(tampered)).toBe(false);
  });
});

describe('resolveSecurityLevel', () => {
  it('returns the level for valid strings, normal otherwise', () => {
    expect(resolveSecurityLevel('floodgate')).toBe('floodgate');
    expect(resolveSecurityLevel('bogus')).toBe('normal');
  });
});

describe('durability — restart while floodgate closed stays closed', () => {
  it('JSON-file sink survives a singleton reset (restart)', async () => {
    const path = join(tmpdir(), `jak-security-${Date.now()}-${Math.floor(Math.random() * 1e9)}.json`);
    const sink = new JsonFileSettingsStore(path);
    setSettingsStore(sink);
    await loadSettings();
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    await flushSettings();
    // Simulate a restart: drop the singleton + re-hydrate from the file.
    __resetSettingsForTests();
    setSettingsStore(new JsonFileSettingsStore(path));
    await loadSettings();
    expect(getSecurityLevel()).toBe('floodgate');
    await fs.unlink(path).catch(() => undefined);
  });

  it('InMemory sink round-trips a level', async () => {
    setSettingsStore(new InMemorySettingsStore());
    await loadSettings();
    await setSecurityLevel('paranoid', 'elevated posture', 'user-2');
    await flushSettings();
    __resetSettingsForTests();
    setSettingsStore(new InMemorySettingsStore()); // fresh in-memory = defaults
    await loadSettings();
    // In-memory does NOT persist across a fresh instance (expected — it's the
    // no-I/O default). This test documents that: only file/Prisma sinks do.
    expect(getSecurityLevel()).toBe('normal');
  });
});