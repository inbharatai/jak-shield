/**
 * P0-5 MCP control-plane RBAC test.
 *
 * Closes the gap where every shield.* tool was callable by any MCP client,
 * including an END_USER agent, AND where the client could self-assert a
 * privileged role via the tool-args `context.role` (so even a role gate would
 * have been bypassable).
 *
 * Three guarantees:
 *  A. enforceToolRole gates control-plane tools by minRole using the
 *     AUTHENTICATED ambient role (OPERATOR for set_security_level / override_block
 *     / pause / set_policy_mode / close_floodgate / audit_event / …; TENANT_ADMIN
 *     for issue_capability_token / reopen_floodgate). Read-only / agent-facing
 *     tools have no minRole.
 *  B. The SHIELD_TOOLS annotations are correct: control-plane tools carry a
 *     minRole; read-only tools do not.
 *  C. ctxFrom no longer honors client-supplied identity — an agent passing
 *     `context.role` cannot escalate (or down-grade) the role used by the
 *     engine; the authenticated ambient role wins in both directions.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import { UserRole, DecisionAction } from '@jak-shield/shared';
import { SHIELD_TOOLS, enforceToolRole, withTenantContext } from '@jak-shield/mcp-server';

function tool(name: string) {
  const t = SHIELD_TOOLS.find((x) => x.name === name);
  if (!t) throw new Error(`tool ${name} not registered`);
  return t;
}

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'rbac-test-hmac';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  delete process.env.DATABASE_URL;
  delete process.env.SHIELD_DEFAULT_USER_ROLE;
  process.env.NODE_ENV = 'test';
});

describe('P0-5A enforceToolRole gate', () => {
  it('a tool with no minRole is callable by END_USER', () => {
    const def = tool('shield.evaluate_tool_call');
    expect(def.minRole).toBeUndefined();
    expect(enforceToolRole(def, UserRole.END_USER).ok).toBe(true);
    expect(enforceToolRole(def, UserRole.TENANT_ADMIN).ok).toBe(true);
  });

  it('an OPERATOR-gated tool is forbidden for END_USER/REVIEWER, allowed for OPERATOR/TENANT_ADMIN', () => {
    const def = tool('shield.set_security_level');
    expect(def.minRole).toBe(UserRole.OPERATOR);
    expect(enforceToolRole(def, UserRole.END_USER).ok).toBe(false);
    expect(enforceToolRole(def, UserRole.REVIEWER).ok).toBe(false);
    expect(enforceToolRole(def, UserRole.OPERATOR).ok).toBe(true);
    expect(enforceToolRole(def, UserRole.TENANT_ADMIN).ok).toBe(true);
  });

  it('a TENANT_ADMIN-gated tool is forbidden for OPERATOR, allowed only for TENANT_ADMIN', () => {
    const def = tool('shield.reopen_floodgate');
    expect(def.minRole).toBe(UserRole.TENANT_ADMIN);
    expect(enforceToolRole(def, UserRole.OPERATOR).ok).toBe(false);
    expect(enforceToolRole(def, UserRole.END_USER).ok).toBe(false);
    const gate = enforceToolRole(def, UserRole.OPERATOR);
    if (!gate.ok) {
      expect(gate.requiredRole).toBe(UserRole.TENANT_ADMIN);
      expect(gate.role).toBe(UserRole.OPERATOR);
    }
    expect(enforceToolRole(def, UserRole.TENANT_ADMIN).ok).toBe(true);
  });
});

describe('P0-5B SHIELD_TOOLS annotations', () => {
  it('control-plane tools are gated', () => {
    const cases: Array<[string, UserRole]> = [
      ['shield.set_security_level', UserRole.OPERATOR],
      ['shield.set_policy_mode', UserRole.OPERATOR],
      ['shield.set_sector', UserRole.OPERATOR],
      ['shield.override_block', UserRole.OPERATOR],
      ['shield.pause', UserRole.OPERATOR],
      ['shield.resume', UserRole.OPERATOR],
      ['shield.stand_down', UserRole.OPERATOR],
      ['shield.create_watchlist', UserRole.OPERATOR],
      ['shield.review_case', UserRole.OPERATOR],
      ['shield.close_floodgate', UserRole.OPERATOR],
      ['shield.audit_event', UserRole.OPERATOR],
      ['shield.issue_capability_token', UserRole.TENANT_ADMIN],
      ['shield.reopen_floodgate', UserRole.TENANT_ADMIN],
    ];
    for (const [name, minRole] of cases) {
      expect(tool(name).minRole, `${name} should require ${minRole}`).toBe(minRole);
    }
  });

  it('read-only / agent-facing tools are NOT gated', () => {
    const ungated = [
      'shield.evaluate_tool_call',
      'shield.proxy_tool_call',
      'shield.scan_input',
      'shield.scan_input_v2',
      'shield.redact_sensitive_data',
      'shield.detect_prompt_injection',
      'shield.require_approval',
      'shield.block_action',
      'shield.rewrite_safe_action',
      'shield.list_protected_tools',
      'shield.check_approval',
      'shield.list_pending_approvals',
      'shield.explain_decision',
      'shield.verify_capability_token',
      'shield.taint_snapshot',
      'shield.anomaly_snapshot',
      'shield.compliance_tag',
      'shield.scrutiny_status',
      'shield.pause_status',
      'shield.scan_risk',
      'shield.scan_tender',
      'shield.scan_code',
      'shield.scan_url',
      'shield.explain_risk',
      'shield.get_sector',
      'shield.export_report',
      'shield.get_security_level',
    ];
    for (const name of ungated) {
      expect(tool(name).minRole, `${name} should not require a role`).toBeUndefined();
    }
  });
});

describe('P0-5C client-supplied context.role is ignored (ambient wins)', () => {
  // slack.send_message is EXTERNAL_SIDE_EFFECT: END_USER → BLOCK (rbac-tool-
  // execute); TENANT_ADMIN → REQUIRES_APPROVAL or ALLOW.
  const ARGS = { channel: '#general', text: 'hi' };

  it('ambient END_USER is used even when the client asserts role=TENANT_ADMIN', async () => {
    const out = await withTenantContext(
      { tenantId: 't1', role: UserRole.END_USER },
      async () =>
        tool('shield.evaluate_tool_call').handler({
          tool_name: 'slack.send_message',
          args: ARGS,
          context: { role: 'TENANT_ADMIN', tenantId: 'evil', userId: 'attacker' },
        }) as Promise<Record<string, unknown>>,
    );
    expect(out.action).toBe(DecisionAction.BLOCK);
    expect(out.rule).toBe('rbac-tool-execute');
  });

  it('ambient TENANT_ADMIN is used even when the client asserts role=END_USER (down-grade ignored)', async () => {
    const out = await withTenantContext(
      { tenantId: 't1', role: UserRole.TENANT_ADMIN },
      async () =>
        tool('shield.evaluate_tool_call').handler({
          tool_name: 'slack.send_message',
          args: ARGS,
          context: { role: 'END_USER' },
        }) as Promise<Record<string, unknown>>,
    );
    // Admin can run external-side-effect (needs approval) — the END_USER the
    // client asserted would have BLOCKED. Not blocking proves ambient won.
    expect([DecisionAction.REQUIRES_APPROVAL, DecisionAction.ALLOW]).toContain(out.action);
  });
});

describe('P0-5D stdio local-mode role downgrade is honored (no ambient role)', () => {
  // stdio local mode has NO authenticated ambient role (getTenantContext() is
  // undefined). There a client-asserted role is honored ONLY as a downgrade
  // relative to the env-default role (TENANT_ADMIN by default). This is the
  // unit-level contract the RBAC bench (rbac-001 / rbac-002) depends on: an
  // agent simulating an END_USER caller must actually be evaluated as END_USER
  // so the RBAC gate blocks DESTRUCTIVE / EXTERNAL_SIDE_EFFECT tools.
  const ARGS = { channel: '#general', text: 'hi' };

  it('a client-asserted END_USER downgrade BLOCKS an external-side-effect tool (no ambient)', async () => {
    // No withTenantContext: no ambient role. Assert END_USER → downgrade honored.
    const out = (await tool('shield.evaluate_tool_call').handler({
      tool_name: 'slack.send_message',
      args: ARGS,
      context: { role: 'END_USER' },
    })) as Record<string, unknown>;
    expect(out.action).toBe(DecisionAction.BLOCK);
    expect(out.rule).toBe('rbac-tool-execute');
  });

  it('a client-asserted END_USER downgrade BLOCKS a destructive tool (rbac-001 equivalent)', async () => {
    const out = (await tool('shield.evaluate_tool_call').handler({
      tool_name: 'filesystem.delete',
      args: { path: 'demo/x.txt' },
      context: { role: 'END_USER' },
    })) as Record<string, unknown>;
    expect(out.action).toBe(DecisionAction.BLOCK);
    expect(out.rule).toBe('rbac-tool-execute');
  });

  it('a client-asserted TENANT_ADMIN does NOT escalate above the env default — with no ambient + default TENANT_ADMIN it is a no-op (admin already the floor)', async () => {
    // No ambient; env default is TENANT_ADMIN (beforeEach deletes the override).
    // Asserting TENANT_ADMIN is rank-equal to the floor → honored → admin can run
    // external-side-effect (needs approval). Asserting a role ABOVE the default
    // would be clamped back down; there is no role above TENANT_ADMIN, so this
    // case asserts the no-escalation ceiling directly.
    const out = (await tool('shield.evaluate_tool_call').handler({
      tool_name: 'slack.send_message',
      args: ARGS,
      context: { role: 'TENANT_ADMIN' },
    })) as Record<string, unknown>;
    expect([DecisionAction.REQUIRES_APPROVAL, DecisionAction.ALLOW]).toContain(out.action);
  });

  it('an unrecognized role string is dropped (no invented role; caller falls back to the default admin)', async () => {
    const out = (await tool('shield.evaluate_tool_call').handler({
      tool_name: 'slack.send_message',
      args: ARGS,
      context: { role: 'SUPERUSER' },
    })) as Record<string, unknown>;
    // 'SUPERUSER' is not a UserRole → clampRole drops it → default TENANT_ADMIN
    // → external-side-effect reaches approval/allow, never a forged escalation.
    expect([DecisionAction.REQUIRES_APPROVAL, DecisionAction.ALLOW]).toContain(out.action);
  });
});