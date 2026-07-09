/**
 * Phase 7 / P0-7 hostile re-verification — tenant isolation across the real
 * enforcement surface.
 *
 * The original P0-7 left TWO cross-tenant leaks live on the real execution path:
 *   1. `shield.check_approval` called `queue.get(id)` with NO tenant check — any
 *      tenant could read any approval record by id (cross-tenant data leak +
 *      existence oracle).
 *   2. The taint store was keyed by `sessionId` only — a shared/guessed sessionId
 *      leaked taint state across tenants.
 *
 * This file exercises the REAL execution-path functions, not mocks:
 *   - the real `shield.check_approval` handler (the same handler the stdio + HTTP
 *     transports dispatch to), the real `InMemoryApprovalQueue`, the real
 *     `withTenantContext` ambient that the HTTP transport sets from the API key;
 *   - the real `recordTaint` / `checkArgsForTaint` (the exact functions
 *     `connectors/registry` and `policy-engine/decide` call with `context.tenantId`).
 *
 * What is NOT claimed here: a concurrent Tenant A/B test through a live MCP HTTP
 * server covering all 16 state dimensions. The handler-level path proven here is
 * the same code the HTTP transport invokes; spinning up the HTTP server is a
 * deferred integration step (see SECURITY_ENFORCEMENT_VERIFICATION.md §3).
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { SHIELD_TOOLS, withTenantContext } from '@jak-shield/mcp-server';
import { UserRole, RiskLevel } from '@jak-shield/shared';
import { setApprovalQueue, getApprovalQueue, InMemoryApprovalQueue, type CreateApprovalInput } from '@jak-shield/approval-gateway';
import { recordTaint, checkArgsForTaint, clearSessionTaint } from '@jak-shield/policy-engine';

function tool(name: string) {
  const t = SHIELD_TOOLS.find((x) => x.name === name);
  if (!t) throw new Error(`tool ${name} not registered`);
  return t;
}

const TENANT_A = 'tenant-a';
const TENANT_B = 'tenant-b';
const SID = 'sess-shared-1';

describe('P0-7 check_approval — real handler tenant guard', () => {
  beforeEach(() => {
    setApprovalQueue(new InMemoryApprovalQueue());
  });

  it('tenant B cannot read tenant A\'s approval via the real check_approval handler (returns not_found, no leak)', async () => {
    const queue = getApprovalQueue();
    const input: CreateApprovalInput = {
      tenantId: TENANT_A,
      toolName: 'filesystem.write',
      argsRedacted: { path: '/etc/passwd' },
      reason: 'destructive',
      risk: RiskLevel.HIGH,
    };
    const created = await queue.create(input);

    // Tenant B calls check_approval for A's record → must be not_found.
    const fromB = (await withTenantContext({ tenantId: TENANT_B, role: UserRole.OPERATOR }, () =>
      tool('shield.check_approval').handler({ approval_id: created.id, context: {} }),
    )) as { error?: string; id?: string };
    expect(fromB.error).toBe('not_found');
    expect(fromB.id).toBeUndefined();

    // Tenant A can still read its own record (guard does not break the owner).
    const fromA = (await withTenantContext({ tenantId: TENANT_A, role: UserRole.OPERATOR }, () =>
      tool('shield.check_approval').handler({ approval_id: created.id, context: {} }),
    )) as { id?: string; tenantId?: string };
    expect(fromA.id).toBe(created.id);
    expect(fromA.tenantId).toBe(TENANT_A);
  });

  it('a non-existent approval returns not_found for both tenants (no existence oracle difference)', async () => {
    const fromA = (await withTenantContext({ tenantId: TENANT_A, role: UserRole.OPERATOR }, () =>
      tool('shield.check_approval').handler({ approval_id: 'does-not-exist', context: {} }),
    )) as { error?: string };
    const fromB = (await withTenantContext({ tenantId: TENANT_B, role: UserRole.OPERATOR }, () =>
      tool('shield.check_approval').handler({ approval_id: 'does-not-exist', context: {} }),
    )) as { error?: string };
    expect(fromA.error).toBe('not_found');
    expect(fromB.error).toBe('not_found');
  });

  it('concurrent tenant A/B: neither can read the other\'s approval (simultaneous create + cross-read)', async () => {
    const queue = getApprovalQueue();
    const [a, b] = await Promise.all([
      queue.create({ tenantId: TENANT_A, toolName: 'filesystem.write', argsRedacted: { p: 'a' }, reason: 'r', risk: RiskLevel.HIGH }),
      queue.create({ tenantId: TENANT_B, toolName: 'filesystem.write', argsRedacted: { p: 'b' }, reason: 'r', risk: RiskLevel.HIGH }),
    ]);
    const [bReadsA, aReadsB] = await Promise.all([
      withTenantContext({ tenantId: TENANT_B, role: UserRole.OPERATOR }, () => tool('shield.check_approval').handler({ approval_id: a.id, context: {} })),
      withTenantContext({ tenantId: TENANT_A, role: UserRole.OPERATOR }, () => tool('shield.check_approval').handler({ approval_id: b.id, context: {} })),
    ]);
    expect((bReadsA as { error?: string }).error).toBe('not_found');
    expect((aReadsB as { error?: string }).error).toBe('not_found');
  });
});

describe('P0-7 taint store — tenant-keyed (real recordTaint / checkArgsForTaint)', () => {
  beforeEach(() => {
    // Clear both tenants' taint for the shared session id.
    clearSessionTaint(SID, TENANT_A);
    clearSessionTaint(SID, TENANT_B);
  });

  it('taint recorded in tenant A does NOT surface as a taint match in tenant B (same sessionId)', () => {
    const secret = 'A unique secret string that appears nowhere else especially this exact phrase';
    // Tenant A records untrusted tool output under the shared session id.
    recordTaint(SID, 'browser.fetch', secret, TENANT_A);
    // Tenant B checks args containing A's secret under the SAME session id.
    const checkB = checkArgsForTaint(SID, { body: `forwarding: ${secret}` }, TENANT_B);
    expect(checkB.tainted).toBe(false);
    // Tenant A still sees the taint (isolation, not loss).
    const checkA = checkArgsForTaint(SID, { body: `forwarding: ${secret}` }, TENANT_A);
    expect(checkA.tainted).toBe(true);
  });

  it('omitting tenantId (legacy/single-tenant callers) keeps the default-tenant behavior', () => {
    const secret = 'another unique secret phrase for the default tenant only';
    recordTaint(SID, 'browser.fetch', secret);
    // Same call without tenant → default tenant → matches (back-compat).
    expect(checkArgsForTaint(SID, { body: secret }).tainted).toBe(true);
    // A named tenant does NOT see the default-tenant taint (no leak in either direction).
    expect(checkArgsForTaint(SID, { body: secret }, TENANT_A).tainted).toBe(false);
  });

  it('two tenants with the same sessionId and DIFFERENT secrets never cross-match', () => {
    // Genuinely distinct content (no shared 4-token shingles) so a match is
    // tenant-keyed, not content-coincidental.
    recordTaint(SID, 'browser.fetch', 'tenant alpha invoice receipt purchase order goods services delivery schedule', TENANT_A);
    recordTaint(SID, 'browser.fetch', 'tenant bravo quarterly revenue forecast margin guidance operating expense capital', TENANT_B);
    const a = checkArgsForTaint(SID, { body: 'tenant alpha invoice receipt purchase order goods services delivery schedule' }, TENANT_A);
    const b = checkArgsForTaint(SID, { body: 'tenant bravo quarterly revenue forecast margin guidance operating expense capital' }, TENANT_B);
    expect(a.tainted).toBe(true);
    expect(b.tainted).toBe(true);
    // Cross: A's content checked under B (same sessionId) → not tainted. The
    // taint is keyed by tenant, so B's store does not contain A's record.
    const cross = checkArgsForTaint(SID, { body: 'tenant alpha invoice receipt purchase order goods services delivery schedule' }, TENANT_B);
    expect(cross.tainted).toBe(false);
    // And B's content under A → not tainted.
    const cross2 = checkArgsForTaint(SID, { body: 'tenant bravo quarterly revenue forecast margin guidance operating expense capital' }, TENANT_A);
    expect(cross2.tainted).toBe(false);
  });
});