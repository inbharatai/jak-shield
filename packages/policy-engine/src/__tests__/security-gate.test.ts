/**
 * Security-level gate — pure-function transformation tests + decide() integration.
 *
 * The pure tests craft the input `PolicyDecision` so the gate's transformation
 * is asserted precisely (independent of RBAC / filesystem-sandbox / attack-chain
 * state). The decide() integration tests cover the applyTracking ordering
 * (gate → pause → override) end-to-end with isolated session/tenant ids so
 * the stateful attack-chain / anomaly / taint trackers don't leak across cases.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { DecisionAction, RiskLevel, ToolRiskClass, UserRole } from '@jak-shield/shared';
import type { PolicyDecision } from '@jak-shield/shared';
import { decide } from '../decide.js';
import { applySecurityLevelGate, FLOODGATE_BLOCK_RULE, SECURITY_LEVEL_BLOCK_RULE, SECURITY_LEVEL_APPROVAL_RULE } from '../security-gate.js';
import { beginPause } from '../shield-pause.js';
import {
  setSecurityLevel,
  closeFloodgate,
  reopenFloodgate,
  getFloodgateStatus,
  getRecentBlockedCalls,
  __resetSecurityLevelForTests,
} from '@jak-shield/risk-detectors';
import { __resetSettingsForTests } from '@jak-shield/risk-detectors';

const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;

let seq = 0;
function freshCtx() {
  seq += 1;
  return {
    tenantId: `t-${seq}`,
    userId: 'u1',
    role: UserRole.TENANT_ADMIN,
    agentId: 'agent-1',
    sessionId: `s-${seq}`,
    requestId: `req-${seq}`,
    timestamp: new Date().toISOString(),
  };
}
function req(toolName: string, args: Record<string, unknown> = {}, role: UserRole = UserRole.TENANT_ADMIN) {
  const c = freshCtx();
  c.role = role;
  return { toolName, args, context: c };
}
function allowDec(rule = 'allow', risk: RiskLevel = RiskLevel.LOW): PolicyDecision {
  return { action: DecisionAction.ALLOW, risk, reason: 'ok', rule };
}

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'test-secret-aaa';
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
  seq = 0;
});
afterEach(() => {
  __resetSettingsForTests();
  __resetSecurityLevelForTests();
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
});

describe('applySecurityLevelGate (pure)', () => {
  it('normal: returns the decision byte-identical (no securityLevel metadata)', () => {
    const d = allowDec();
    const r = applySecurityLevelGate(d, req('filesystem.read'));
    expect(r.decision).toBe(d); // same reference — truly untouched
    expect(r.floodgateBlocked).toBe(false);
  });

  it('floodgate: flips a WRITE ALLOW → BLOCK + reports block info', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const r = applySecurityLevelGate(allowDec('allow', RiskLevel.LOW), req('filesystem.write'));
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.decision.rule).toBe(FLOODGATE_BLOCK_RULE);
    expect(r.decision.risk).toBe(RiskLevel.CRITICAL);
    expect(r.decision.metadata?.floodgate).toMatchObject({ blocked: true, riskClass: ToolRiskClass.WRITE, originalAction: 'allow' });
    expect(r.floodgateBlocked).toBe(true);
    expect(r.blockInfo?.toolName).toBe('filesystem.write');
    expect(r.blockInfo?.riskClass).toBe(ToolRiskClass.WRITE);
  });

  it('floodgate: flips REDACT on a non-read → BLOCK', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const d: PolicyDecision = { action: DecisionAction.REDACT, risk: RiskLevel.HIGH, reason: 'pii', rule: 'dlp-input-redact', redactedArgs: {} };
    const r = applySecurityLevelGate(d, req('gmail.send_email'));
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.decision.rule).toBe(FLOODGATE_BLOCK_RULE);
  });

  it('floodgate: flips REQUIRES_APPROVAL on a non-read → BLOCK', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const d: PolicyDecision = { action: DecisionAction.REQUIRES_APPROVAL, risk: RiskLevel.HIGH, reason: 'needs approval', rule: 'payment' };
    const r = applySecurityLevelGate(d, req('submit_payment'));
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.decision.rule).toBe(FLOODGATE_BLOCK_RULE);
  });

  it('floodgate: leaves a pre-existing BLOCK untouched (own rule kept)', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const d: PolicyDecision = { action: DecisionAction.BLOCK, risk: RiskLevel.CRITICAL, reason: 'drop', rule: 'dangerous-sql' };
    const r = applySecurityLevelGate(d, req('postgres.query', { sql: 'DROP TABLE t' }));
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.decision.rule).toBe('dangerous-sql'); // gate did NOT overwrite
    expect(r.floodgateBlocked).toBe(false);
    expect(r.decision.metadata?.securityLevel).toBe('floodgate');
  });

  it('floodgate: read-only ALLOW passes (annotated, not blocked)', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const r = applySecurityLevelGate(allowDec(), req('filesystem.read'));
    expect(r.decision.action).toBe(DecisionAction.ALLOW);
    expect(r.floodgateBlocked).toBe(false);
    expect(r.decision.metadata?.securityLevel).toBe('floodgate');
  });

  it('paranoid: hard-blocks a DESTRUCTIVE ALLOW', async () => {
    await setSecurityLevel('paranoid', 'elevated posture', 'user-2');
    const r = applySecurityLevelGate(allowDec('allow', RiskLevel.LOW), req('github.merge_pr'));
    expect(r.decision.action).toBe(DecisionAction.BLOCK);
    expect(r.decision.rule).toBe(SECURITY_LEVEL_BLOCK_RULE);
    expect(r.decision.risk).toBe(RiskLevel.CRITICAL);
  });

  it('paranoid: escalates a WRITE ALLOW → REQUIRES_APPROVAL', async () => {
    await setSecurityLevel('paranoid', 'elevated posture', 'user-2');
    const r = applySecurityLevelGate(allowDec('allow', RiskLevel.LOW), req('filesystem.write'));
    expect(r.decision.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(r.decision.rule).toBe(SECURITY_LEVEL_APPROVAL_RULE);
  });

  it('paranoid: escalates an EXTERNAL_SIDE_EFFECT ALLOW → REQUIRES_APPROVAL', async () => {
    await setSecurityLevel('paranoid', 'elevated posture', 'user-2');
    const r = applySecurityLevelGate(allowDec('allow', RiskLevel.LOW), req('slack.send_message'));
    expect(r.decision.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(r.decision.rule).toBe(SECURITY_LEVEL_APPROVAL_RULE);
  });

  it('paranoid: read-only ALLOW passes (annotated)', async () => {
    await setSecurityLevel('paranoid', 'elevated posture', 'user-2');
    const r = applySecurityLevelGate(allowDec(), req('filesystem.read'));
    expect(r.decision.action).toBe(DecisionAction.ALLOW);
    expect(r.decision.metadata?.securityLevel).toBe('paranoid');
  });

  it('strict: escalates a HIGH-risk ALLOW → REQUIRES_APPROVAL', async () => {
    await setSecurityLevel('strict', 'routine tightening for the day', 'user-3');
    const r = applySecurityLevelGate(allowDec('allow', RiskLevel.HIGH), req('http.post'));
    expect(r.decision.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(r.decision.rule).toBe(SECURITY_LEVEL_APPROVAL_RULE);
  });

  it('strict: does NOT escalate a LOW-risk ALLOW', async () => {
    await setSecurityLevel('strict', 'routine tightening for the day', 'user-3');
    const r = applySecurityLevelGate(allowDec('allow', RiskLevel.LOW), req('filesystem.read'));
    expect(r.decision.action).toBe(DecisionAction.ALLOW);
    expect(r.decision.metadata?.securityLevel).toBe('strict');
  });
});

describe('security-gate via decide() (integration)', () => {
  it('normal: read-only ALLOW is byte-identical (no securityLevel metadata)', () => {
    // relative path → inside sandbox → clean ALLOW (no filesystem-sandbox step-up)
    const d = decide(req('filesystem.read', { path: 'data.txt' }));
    expect(d.action).toBe(DecisionAction.ALLOW);
    expect(d.metadata?.securityLevel).toBeUndefined();
  });

  it('floodgate: read-only ALLOW passes (annotated)', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const d = decide(req('filesystem.read', { path: 'data.txt' }));
    expect(d.action).toBe(DecisionAction.ALLOW);
    expect(d.metadata?.securityLevel).toBe('floodgate');
  });

  it('floodgate: a WRITE path (filesystem.write) is hard-blocked + recorded', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const d = decide(req('filesystem.write', { path: '/tmp/a', content: 'x' }));
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe(FLOODGATE_BLOCK_RULE);
    expect(d.risk).toBe(RiskLevel.CRITICAL);
    expect(d.override).toBeUndefined();
    expect(getFloodgateStatus().blockedCallCount).toBe(1);
    expect(getRecentBlockedCalls()).toHaveLength(1);
  });

  it('floodgate: a critical rule (DROP TABLE) keeps its own rule, annotated', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const d = decide(req('postgres.query', { sql: 'DROP TABLE users' }));
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe('dangerous-sql');
    expect(d.metadata?.securityLevel).toBe('floodgate');
  });

  it('floodgate block is never pausable (pause does not lift it)', async () => {
    const r = req('filesystem.write', { path: '/tmp/a', content: 'x' });
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const pause = beginPause({
      tenantId: r.context.tenantId, sessionId: r.context.sessionId, scope: 'tenant', durationMs: 60000,
      reason: 'temporary maintenance window for testing pause-vs-floodgate',
      triggeredBy: 'u1',
    });
    expect(pause.ok).toBe(true);
    const d = decide(r);
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe(FLOODGATE_BLOCK_RULE);
    expect(d.metadata?.paused).not.toBe(true);
  });

  it('reopen drops the lockdown (write ALLOWs again)', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    await reopenFloodgate('threat contained, returning to normal ops', 'admin-1', 'normal');
    // filesystem.write /tmp/a triggers filesystem-sandbox (requires_approval)
    // under normal — assert the floodgate gate is no longer blocking: the rule
    // is NOT floodgate-blocked-call.
    const d = decide(req('filesystem.write', { path: '/tmp/a', content: 'x' }));
    expect(d.rule).not.toBe(FLOODGATE_BLOCK_RULE);
    expect(getFloodgateStatus().locked).toBe(false);
  });

  it('noTracking: floodgate blocks but does not record the block', async () => {
    await closeFloodgate('incident: exfiltration in progress', 'operator-1');
    const d = decide(req('filesystem.write', { path: '/tmp/a', content: 'x' }), { noTracking: true });
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe(FLOODGATE_BLOCK_RULE);
    expect(getFloodgateStatus().blockedCallCount).toBe(0);
  });

  it('paranoid: a DESTRUCTIVE call is hard-blocked via decide() (TENANT_ADMIN bypasses RBAC)', async () => {
    await setSecurityLevel('paranoid', 'elevated posture', 'user-2');
    const d = decide(req('github.merge_pr', { pr: 1 }));
    expect(d.action).toBe(DecisionAction.BLOCK);
    expect(d.rule).toBe(SECURITY_LEVEL_BLOCK_RULE);
  });
});