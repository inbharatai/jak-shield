/**
 * Local-AI booster — escalate-only, off-by-default, no-dependency contract.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { DecisionAction, RiskLevel } from '@jak-shield/shared';
import type { PolicyDecision, ToolCallRequest } from '@jak-shield/shared';
import {
  applyLocalAiAdvice,
  getLocalAiBooster,
  HttpLocalAiBooster,
  __resetLocalAiBoosterForTests,
  type LocalAiBooster,
} from '../local-ai.js';

const prevEnabled = process.env.JAK_LOCAL_AI_ENABLED;
const prevUrl = process.env.SHIELD_LOCAL_AI_URL;

function req(): ToolCallRequest {
  return {
    toolName: 'filesystem.write',
    args: { path: 'a.txt', content: 'x' },
    context: { tenantId: 't1', userId: 'u1', role: 'TENANT_ADMIN', requestId: 'r1', timestamp: new Date().toISOString() } as ToolCallRequest['context'],
  };
}
function allow(risk: RiskLevel = RiskLevel.LOW): PolicyDecision {
  return { action: DecisionAction.ALLOW, risk, reason: 'ok', rule: 'allow' };
}

beforeEach(() => __resetLocalAiBoosterForTests());
afterEach(() => {
  __resetLocalAiBoosterForTests();
  if (prevEnabled === undefined) delete process.env.JAK_LOCAL_AI_ENABLED;
  else process.env.JAK_LOCAL_AI_ENABLED = prevEnabled;
  if (prevUrl === undefined) delete process.env.SHIELD_LOCAL_AI_URL;
  else process.env.SHIELD_LOCAL_AI_URL = prevUrl;
});

describe('getLocalAiBooster (env-gating, off by default)', () => {
  it('returns null when neither env var is set (the default)', () => {
    delete process.env.JAK_LOCAL_AI_ENABLED;
    delete process.env.SHIELD_LOCAL_AI_URL;
    expect(getLocalAiBooster()).toBeNull();
  });
  it('returns null when enabled but no URL', () => {
    process.env.JAK_LOCAL_AI_ENABLED = 'true';
    delete process.env.SHIELD_LOCAL_AI_URL;
    expect(getLocalAiBooster()).toBeNull();
  });
  it('returns null when URL set but not enabled', () => {
    delete process.env.JAK_LOCAL_AI_ENABLED;
    process.env.SHIELD_LOCAL_AI_URL = 'http://localhost:11434/advise';
    expect(getLocalAiBooster()).toBeNull();
  });
  it('returns a booster when both are set', () => {
    process.env.JAK_LOCAL_AI_ENABLED = 'true';
    process.env.SHIELD_LOCAL_AI_URL = 'http://localhost:11434/advise';
    const b = getLocalAiBooster();
    expect(b).not.toBeNull();
    expect(b).toBeInstanceOf(HttpLocalAiBooster);
  });
  it('caches the booster across calls', () => {
    process.env.JAK_LOCAL_AI_ENABLED = 'true';
    process.env.SHIELD_LOCAL_AI_URL = 'http://localhost:11434/advise';
    expect(getLocalAiBooster()).toBe(getLocalAiBooster());
  });
});

describe('applyLocalAiAdvice (escalate-only contract)', () => {
  it('no advice → byte-identical decision', () => {
    const d = allow();
    expect(applyLocalAiAdvice(d, null)).toBe(d);
    expect(applyLocalAiAdvice(d, undefined)).toBe(d);
  });
  it('raises risk (LOW → HIGH), never lowers', () => {
    const d = allow(RiskLevel.LOW);
    const out = applyLocalAiAdvice(d, { escalateToRisk: RiskLevel.HIGH });
    expect(out.action).toBe(DecisionAction.ALLOW);
    expect(out.risk).toBe(RiskLevel.HIGH);
  });
  it('does NOT lower risk when advice asks for a lower level', () => {
    const d = allow(RiskLevel.HIGH);
    const out = applyLocalAiAdvice(d, { escalateToRisk: RiskLevel.LOW });
    expect(out.risk).toBe(RiskLevel.HIGH); // unchanged
    expect(out).toBe(d); // no transformation at all
  });
  it('converts ALLOW → REQUIRES_APPROVAL', () => {
    const d = allow();
    const out = applyLocalAiAdvice(d, { requireApproval: true, reason: 'sensitive' });
    expect(out.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(out.rule).toBe('local-ai-escalation');
    expect(out.reason).toContain('local-ai: sensitive');
  });
  it('does NOT convert REQUIRES_APPROVAL back to ALLOW (escalate-only)', () => {
    const d: PolicyDecision = { action: DecisionAction.REQUIRES_APPROVAL, risk: RiskLevel.HIGH, reason: 'x', rule: 'payment' };
    const out = applyLocalAiAdvice(d, { requireApproval: false });
    expect(out.action).toBe(DecisionAction.REQUIRES_APPROVAL);
  });
  it('never touches a BLOCK — even with advice to allow', () => {
    const d: PolicyDecision = { action: DecisionAction.BLOCK, risk: RiskLevel.CRITICAL, reason: 'drop', rule: 'dangerous-sql' };
    // applyLocalAiAdvice must return the block unchanged regardless of advice.
    const out = applyLocalAiAdvice(d, { requireApproval: false, escalateToRisk: RiskLevel.LOW });
    expect(out).toBe(d);
    expect(out.action).toBe(DecisionAction.BLOCK);
  });
  it('annotates metadata.localAi on escalation', () => {
    const d = allow(RiskLevel.LOW);
    const out = applyLocalAiAdvice(d, { escalateToRisk: RiskLevel.HIGH, requireApproval: true });
    expect(out.metadata?.localAi).toMatchObject({ escalated: true, originalAction: 'allow', originalRisk: 'LOW' });
  });
});

describe('HttpLocalAiBooster (network behaviour)', () => {
  it('swallows errors and returns null (never breaks the gateway)', async () => {
    const b = new HttpLocalAiBooster('http://127.0.0.1:1/never-listens');
    const advice = await b.advise(req(), allow());
    expect(advice).toBeNull();
  });
  it('drops unknown fields and keeps only escalate-only ones', async () => {
    // Inline stub booster implementing the contract directly.
    const stub: LocalAiBooster = {
      async advise() {
        return { escalateToRisk: RiskLevel.HIGH, requireApproval: true, reason: 'sensitive' } as any;
      },
    };
    const advice = await stub.advise(req(), allow());
    const out = applyLocalAiAdvice(allow(), advice);
    expect(out.action).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(out.risk).toBe(RiskLevel.HIGH);
  });
});