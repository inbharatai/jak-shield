/**
 * Integration test for the 4 security-level / floodgate MCP tools.
 *
 * No mocks of the unit under test: the real SHIELD_TOOLS handlers, the real
 * risk-detectors security-level module, the real audit logger (default console
 * sink), and the real durable settings store (in-memory default). We assert on
 * the returned state + the side-effects on the live security-level module.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SHIELD_TOOLS } from '../shield-tools.js';
import {
  getFloodgateStatus,
  getSecurityLevel,
  __resetSecurityLevelForTests,
} from '@jak-shield/risk-detectors';
import { __resetSettingsForTests } from '@jak-shield/risk-detectors';

function tool(name: string) {
  const t = SHIELD_TOOLS.find((x) => x.name === name);
  if (!t) throw new Error(`tool ${name} not registered`);
  return t;
}

beforeEach(() => {
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
});
afterEach(() => {
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
});

describe('shield.get_security_level', () => {
  it('returns the default normal state with empty audit trail + valid signatures', async () => {
    const out = (await tool('shield.get_security_level').handler({})) as Record<string, unknown>;
    expect(out.level).toBe('normal');
    expect(out.locked).toBe(false);
    expect(out.blocked_call_count).toBe(0);
    expect(out.audit_signature_valid).toBe(true);
    expect(Array.isArray(out.available_levels)).toBe(true);
  });
});

describe('shield.set_security_level', () => {
  it('escalates normal → strict and records the transition', async () => {
    const out = (await tool('shield.set_security_level').handler({
      level: 'strict',
      reason: 'tightening for the incident response window',
      context: { userId: 'u1' },
    })) as Record<string, unknown>;
    expect(out.ok).toBe(true);
    expect(out.from).toBe('normal');
    expect(out.to).toBe('strict');
    expect(getSecurityLevel()).toBe('strict');
  });
  it('rejects floodgate enter without a real reason', async () => {
    const out = (await tool('shield.set_security_level').handler({
      level: 'floodgate',
      reason: 'x',
      context: { userId: 'u1' },
    })) as Record<string, unknown>;
    expect(out.ok).toBe(false);
    expect(getSecurityLevel()).toBe('normal'); // unchanged
  });
});

describe('shield.close_floodgate / shield.reopen_floodgate', () => {
  it('closes the floodgate (locked, reason captured) then reopens to paranoid', async () => {
    const closed = (await tool('shield.close_floodgate').handler({
      reason: 'exfiltration in progress from prod DB',
      context: { userId: 'ops-1' },
    })) as Record<string, unknown>;
    expect(closed.ok).toBe(true);
    expect(getFloodgateStatus().locked).toBe(true);
    expect(getFloodgateStatus().reason).toContain('exfiltration');

    const reopened = (await tool('shield.reopen_floodgate').handler({
      reason: 'threat contained, verified no data left the perimeter',
      target: 'paranoid',
      context: { userId: 'admin-1' },
    })) as Record<string, unknown>;
    expect(reopened.ok).toBe(true);
    expect(reopened.from).toBe('floodgate');
    expect(reopened.to).toBe('paranoid');
    expect(getFloodgateStatus().locked).toBe(false);
  });
  it('reopen is a no-op when the floodgate is not closed', async () => {
    const out = (await tool('shield.reopen_floodgate').handler({
      reason: 'nothing to reopen here',
      context: { userId: 'admin-1' },
    })) as Record<string, unknown>;
    expect(out.ok).toBe(false);
    expect(out.code).toBe('NOT_LOCKED');
  });
  it('a floodgate block is reflected in get_security_level counters + audit trail', async () => {
    await tool('shield.close_floodgate').handler({
      reason: 'incident: credential export attempt detected',
      context: { userId: 'ops-1' },
    });
    // Simulate the decide() gate recording a block (the gate calls this in
    // production). We exercise the module directly to prove the counter +
    // audit trail the dashboard reads are populated.
    const { recordFloodgateBlock } = await import('@jak-shield/risk-detectors');
    recordFloodgateBlock({
      toolName: 'github.merge_pr',
      riskClass: 'DESTRUCTIVE',
      rule: 'floodgate-blocked-call',
      tenantId: 'default',
      reason: 'floodgate closed',
    });
    const out = (await tool('shield.get_security_level').handler({})) as Record<string, unknown>;
    expect(out.blocked_call_count).toBe(1);
    expect((out.recent_blocked_calls as unknown[]).length).toBe(1);
    expect((out.audit_trail as unknown[]).length).toBeGreaterThanOrEqual(2); // entered + blocked
    expect(out.audit_signature_valid).toBe(true);
  });
});