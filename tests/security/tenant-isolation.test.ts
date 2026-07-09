/**
 * P0-7 tenant-keyed security-level / floodgate state.
 *
 * Closes the gap where `getSecurityLevel()` / `getFloodgateStatus()` were
 * process-global: one tenant closing its floodgate locked every tenant. The
 * decide() hot path now resolves the level per `req.context.tenantId`; a
 * per-tenant override layer isolates real tenants, while the base tenants
 * (`undefined` / 'default' / 'local') share the existing process-global
 * posture so local / single-tenant mode is byte-identical.
 *
 * No mocks of the unit under test: the real risk-detectors security-level
 * module, the real policy-engine `decide()` + `applySecurityLevelGate`, the
 * real HMAC decision signing. Driven at the module + decide() level (the hot
 * path the audit flagged).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DecisionAction, RiskLevel, UserRole } from '@jak-shield/shared';
import type { ToolCallContext } from '@jak-shield/shared';
import { decide } from '@jak-shield/policy-engine';
import {
  setSecurityLevel,
  closeFloodgate,
  reopenFloodgate,
  getSecurityLevel,
  getFloodgateStatus,
  getRecentBlockedCalls,
  __resetSecurityLevelForTests,
} from '@jak-shield/risk-detectors';
import { __resetSettingsForTests } from '@jak-shield/risk-detectors';

const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;

function ctx(tenantId: string): ToolCallContext {
  return {
    tenantId,
    userId: 'u1',
    role: UserRole.TENANT_ADMIN,
    agentId: 'agent-1',
    sessionId: 's-1',
    requestId: `req-${tenantId}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
  };
}

// filesystem.write /tmp/a → WRITE class. Under floodgate it is hard-blocked;
// under normal it is not (filesystem-sandbox may REQUIRE_APPROVAL, but never
// the floodgate-blocked-call rule).
const WRITE_TOOL = 'filesystem.write';
const WRITE_ARGS = { path: '/tmp/a', content: 'x' };

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'p07-test-hmac-aaa';
  delete process.env.DATABASE_URL;
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
});

afterEach(() => {
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
});

describe('P0-7 per-tenant floodgate isolation', () => {
  it('tenant A closing ITS floodgate does NOT lock tenant B (hot path)', async () => {
    // Tenant A closes its own floodgate (per-tenant override on 'tenantA').
    const closed = await closeFloodgate('incident: exfiltration in progress from prod DB', 'ops-a', 'tenantA');
    expect(closed).not.toBeNull();
    expect(getSecurityLevel('tenantA')).toBe('floodgate');
    // Tenant B has no override → inherits the base posture (normal).
    expect(getSecurityLevel('tenantB')).toBe('normal');

    // A's WRITE call is hard-blocked by the floodgate.
    const a = decide({ toolName: WRITE_TOOL, args: WRITE_ARGS, context: ctx('tenantA') });
    expect(a.action).toBe(DecisionAction.BLOCK);
    expect(a.rule).toBe('floodgate-blocked-call');
    expect(a.risk).toBe(RiskLevel.CRITICAL);

    // B's same WRITE call is NOT floodgate-blocked (different rule).
    const b = decide({ toolName: WRITE_TOOL, args: WRITE_ARGS, context: ctx('tenantB') });
    expect(b.action).not.toBe(DecisionAction.BLOCK);
    expect(b.rule).not.toBe('floodgate-blocked-call');
  });

  it('the blocked-call counter + audit trail are per-tenant, not shared', async () => {
    await closeFloodgate('incident: exfiltration in progress from prod DB', 'ops-a', 'tenantA');

    // A triggers a floodgate block; B (normal) does not.
    decide({ toolName: WRITE_TOOL, args: WRITE_ARGS, context: ctx('tenantA') });
    decide({ toolName: WRITE_TOOL, args: WRITE_ARGS, context: ctx('tenantB') });

    expect(getFloodgateStatus('tenantA').blockedCallCount).toBe(1);
    expect(getRecentBlockedCalls('tenantA')).toHaveLength(1);
    expect(getFloodgateStatus('tenantB').blockedCallCount).toBe(0);
    expect(getRecentBlockedCalls('tenantB')).toHaveLength(0);
  });

  it('reopen lifts ONLY the reopening tenant lockdown', async () => {
    await closeFloodgate('incident: exfiltration in progress from prod DB', 'ops-a', 'tenantA');
    await closeFloodgate('incident: separate compromise in tenant B', 'ops-b', 'tenantB');
    expect(getFloodgateStatus('tenantA').locked).toBe(true);
    expect(getFloodgateStatus('tenantB').locked).toBe(true);

    const r = await reopenFloodgate('threat contained, verified no data left tenant A', 'admin-a', 'normal', 'tenantA');
    expect(r).not.toBeNull();
    expect(getFloodgateStatus('tenantA').locked).toBe(false);
    // B remains locked — A's reopen did not touch B.
    expect(getFloodgateStatus('tenantB').locked).toBe(true);
  });

  it('per-tenant strict escalation applies only to the overriding tenant', async () => {
    await setSecurityLevel('strict', 'tightening for tenant A incident response', 'ops-a', 'tenantA');
    // HIGH-risk EXTERNAL_SIDE_EFFECT ALLOW under strict → REQUIRES_APPROVAL.
    // github.create_issue is EXTERNAL_SIDE_EFFECT (HIGH); TENANT_ADMIN passes
    // RBAC, so the base decision is ALLOW/REQUIRES_APPROVAL, then strict
    // escalates a HIGH ALLOW to REQUIRES_APPROVAL.
    const a = decide({ toolName: 'github.create_issue', args: { owner: 'o', repo: 'r', title: 't', body: 'b' }, context: ctx('tenantA') });
    expect(a.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    // Tenant B (normal) is not escalated by A's strict override.
    const b = decide({ toolName: 'github.create_issue', args: { owner: 'o', repo: 'r', title: 't', body: 'b' }, context: ctx('tenantB') });
    expect([DecisionAction.REQUIRES_APPROVAL, DecisionAction.ALLOW]).toContain(b.action);
    // And B's decision does NOT carry A's strict metadata.
    expect((b.metadata?.securityLevel as string | undefined)).not.toBe('strict');
  });

  it('base tenants (undefined / default / local) still share the global posture (local mode unchanged)', async () => {
    // Closing on the base tenant locks every base read AND a non-overridden
    // real tenant inherits it (the platform default still applies).
    await closeFloodgate('incident: platform-wide exfiltration signal', 'ops', 'default');
    expect(getFloodgateStatus().locked).toBe(true); // no-arg = base
    expect(getFloodgateStatus('default').locked).toBe(true);
    expect(getFloodgateStatus('local').locked).toBe(true);
    // A real tenant with no override inherits the base lockdown.
    expect(getFloodgateStatus('tenantC').locked).toBe(true);
    // But an explicit override on tenantC isolates it from the base.
    await setSecurityLevel('normal', 'tenant C cleared and isolated', 'admin-c', 'tenantC');
    expect(getFloodgateStatus('tenantC').locked).toBe(false);
    expect(getFloodgateStatus('default').locked).toBe(true); // base still locked
  });
});