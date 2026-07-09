/**
 * Phase 7 / P0-5 hostile re-verification — RBAC role derived from the API key.
 *
 * The original P0-5 defect: `packages/mcp-server/src/http.ts:83` hardcoded
 * `setTenantContext({ tenantId, role: UserRole.OPERATOR })` for EVERY
 * authenticated HTTP caller. `validateApiKey` returned scopes, not a role. So on
 * the MCP HTTP transport the RBAC matrix was wrong in two directions:
 *   - an `admin`-scoped key was stuck at OPERATOR and could NOT reach the
 *     TENANT_ADMIN-gated tools (issue_capability_token, reopen_floodgate);
 *   - the role was never actually derived from the caller's identity.
 *
 * The fix: `roleFromScopes(scopes)` in `@jak-shield/auth` derives the role from
 * the key's scopes; `validateApiKey` returns it; `http.ts` sets it as the
 * ambient role. The RBAC gate `enforceToolRole` (server.ts:90, the REAL dispatch
 * path for both stdio + HTTP) reads that ambient role.
 *
 * This file exercises the REAL enforcement-path functions, not mocks:
 *   - the real `roleFromScopes` (pure) over the scope→role matrix;
 *   - the real `enforceToolRole` gate (the function server.ts invokes) with the
 *     derived roles against the real shield.* tool definitions, including the
 *     two TENANT_ADMIN-gated tools and a representative OPERATOR-gated tool.
 *
 * What is NOT claimed here: a live MCP HTTP server round-trip. The handler-level
 * gate proven here is the exact function the HTTP transport's dispatch invokes
 * (server.ts:90); the transport wiring is one line (http.ts sets the derived
 * role as ambient). A live-HTTP round-trip is a deferred integration step (see
 * SECURITY_ENFORCEMENT_VERIFICATION.md §3).
 */
import { describe, it, expect } from 'vitest';
import { roleFromScopes, ALL_SCOPES } from '@jak-shield/auth';
import { SHIELD_TOOLS, enforceToolRole } from '@jak-shield/mcp-server';
import { UserRole } from '@jak-shield/shared';

function tool(name: string) {
  const t = SHIELD_TOOLS.find((x) => x.name === name);
  if (!t) throw new Error(`tool ${name} not registered`);
  return t;
}

describe('P0-5 roleFromScopes — scope → role derivation', () => {
  it('an admin-scoped key derives TENANT_ADMIN (reaches admin-only tools)', () => {
    expect(roleFromScopes(['admin'])).toBe(UserRole.TENANT_ADMIN);
    expect(roleFromScopes(['admin', 'mcp:invoke', 'audit:read'])).toBe(UserRole.TENANT_ADMIN);
  });

  it('an mcp:invoke (non-admin) key derives OPERATOR', () => {
    expect(roleFromScopes(['mcp:invoke'])).toBe(UserRole.OPERATOR);
    expect(roleFromScopes(['mcp:invoke', 'approvals:read', 'audit:read'])).toBe(UserRole.OPERATOR);
  });

  it('a key with neither admin nor mcp:invoke derives END_USER (safe floor)', () => {
    expect(roleFromScopes(['approvals:read'])).toBe(UserRole.END_USER);
    expect(roleFromScopes(['audit:read', 'approvals:decide'])).toBe(UserRole.END_USER);
  });

  it('null / undefined / empty scopes derive END_USER (never a privileged role by default)', () => {
    expect(roleFromScopes(undefined)).toBe(UserRole.END_USER);
    expect(roleFromScopes(null)).toBe(UserRole.END_USER);
    expect(roleFromScopes([])).toBe(UserRole.END_USER);
  });

  it('admin wins over mcp:invoke when both are present', () => {
    expect(roleFromScopes(['mcp:invoke', 'admin'])).toBe(UserRole.TENANT_ADMIN);
  });

  it('the derivation covers every declared scope without throwing', () => {
    expect(() => roleFromScopes(ALL_SCOPES)).not.toThrow();
    expect(roleFromScopes(ALL_SCOPES)).toBe(UserRole.TENANT_ADMIN); // ALL_SCOPES includes 'admin'
  });
});

describe('P0-5 enforceToolRole — real RBAC gate with the derived roles', () => {
  const adminTool = tool('shield.issue_capability_token');    // minRole: TENANT_ADMIN
  const floodgateTool = tool('shield.reopen_floodgate');      // minRole: TENANT_ADMIN
  const operatorTool = tool('shield.set_policy_mode');        // minRole: OPERATOR

  it('a TENANT_ADMIN (admin-scoped) key reaches the admin-only capability tool', () => {
    const role = roleFromScopes(['admin']);
    expect(enforceToolRole(adminTool, role)).toEqual({ ok: true });
  });

  it('a TENANT_ADMIN (admin-scoped) key reaches the admin-only floodgate tool', () => {
    const role = roleFromScopes(['admin']);
    expect(enforceToolRole(floodgateTool, role)).toEqual({ ok: true });
  });

  it('an OPERATOR (mcp:invoke) key is DENIED the admin-only capability tool (no escalation)', () => {
    const role = roleFromScopes(['mcp:invoke']);
    const gate = enforceToolRole(adminTool, role);
    expect(gate.ok).toBe(false);
    if (!gate.ok) {
      expect(gate.requiredRole).toBe(UserRole.TENANT_ADMIN);
      expect(gate.role).toBe(UserRole.OPERATOR);
    }
  });

  it('an OPERATOR (mcp:invoke) key is DENIED the admin-only floodgate tool', () => {
    const role = roleFromScopes(['mcp:invoke']);
    const gate = enforceToolRole(floodgateTool, role);
    expect(gate.ok).toBe(false);
    if (!gate.ok) expect(gate.requiredRole).toBe(UserRole.TENANT_ADMIN);
  });

  it('an OPERATOR key reaches the OPERATOR-gated set_policy_mode tool', () => {
    const role = roleFromScopes(['mcp:invoke']);
    expect(enforceToolRole(operatorTool, role)).toEqual({ ok: true });
  });

  it('an END_USER (non-invoke) key is DENIED the OPERATOR-gated tool (lowest role)', () => {
    const role = roleFromScopes(['approvals:read']); // no mcp:invoke, no admin
    const gate = enforceToolRole(operatorTool, role);
    expect(gate.ok).toBe(false);
    if (!gate.ok) expect(gate.role).toBe(UserRole.END_USER);
  });

  it('the OLD hardcoded-OPERATOR posture is NOT the default: an admin key now gets TENANT_ADMIN, not OPERATOR', () => {
    // Regression guard for http.ts:83's old `role: UserRole.OPERATOR` hardcoded line.
    const derivedAdmin = roleFromScopes(['admin']);
    expect(derivedAdmin).not.toBe(UserRole.OPERATOR);
    expect(derivedAdmin).toBe(UserRole.TENANT_ADMIN);
    // And that TENANT_ADMIN actually unlocks what OPERATOR could not:
    expect(enforceToolRole(adminTool, derivedAdmin).ok).toBe(true);
    expect(enforceToolRole(adminTool, UserRole.OPERATOR).ok).toBe(false);
  });
});