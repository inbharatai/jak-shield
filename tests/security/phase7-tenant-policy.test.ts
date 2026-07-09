/**
 * Phase 7 — P1-20: tenant-keyed MCP policy settings.
 *
 * The MCP shield.* handlers previously mutated the process-wide sync cache
 * (setCurrentPolicyMode / setCurrentSector / addToWatchlist) and the scan
 * handlers read it — so in HTTP multi-tenant mode every tenant shared ONE
 * policy mode, sector, and watchlist set. P1-20 keys these reads/writes by the
 * caller's tenant (via the per-tenant store helpers) and makes `scan()` stop
 * falling back to the global sector cache when a tenant is present.
 *
 * The InMemory sink (no DATABASE_URL) ignores the tenant id, so per-tenant
 * ISOLATION at the durable store is a Prisma-sink property not exercised here.
 * What IS exercised — the actual P1-20 behavior at the MCP + scan layer:
 *   - `scan()` does NOT leak the global sector to a tenanted call.
 *   - A non-base tenant set_policy_mode / set_sector writes the durable store
 *     WITHOUT polluting the base (stdio) sync cache.
 *   - The base (`local`) tenant preserves the pre-P1-20 single-tenant behavior.
 *
 * No mocks: the real handlers, the real store helpers, the real scan().
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { SHIELD_TOOLS, withTenantContext } from '@jak-shield/mcp-server';
import { UserRole, ComplianceTag } from '@jak-shield/shared';
import {
  scan,
  setCurrentSector,
  getCurrentSector,
  getCurrentPolicyMode,
  setCurrentPolicyMode,
  loadTenantPolicyMode,
  saveTenantPolicyMode,
  saveTenantSector,
  flushSettings,
} from '@jak-shield/risk-detectors';
import type { ArtifactRef } from '@jak-shield/risk-detectors';

function tool(name: string) {
  const t = SHIELD_TOOLS.find((x) => x.name === name);
  if (!t) throw new Error(`tool ${name} not registered`);
  return t;
}

const URL_ART = { kind: 'url', content: 'http://example.com/' } as ArtifactRef;

describe('P1-20 tenant-keyed MCP policy settings', () => {
  beforeEach(async () => {
    process.env.JAK_SHIELD_DECISION_HMAC = 'p20-test';
    delete process.env.DATABASE_URL;
    delete process.env.JAK_SHIELD_TENANT_ID;
    setCurrentPolicyMode('general');
    setCurrentSector('general');
    // Reset the durable entry for the non-base tenant used below.
    await saveTenantPolicyMode('general', 'tenant-a');
    await saveTenantSector('general', 'tenant-a');
  });
  afterEach(() => {
    setCurrentSector('general');
    setCurrentPolicyMode('general');
  });

  it('scan() ignores the process-wide sector cache when a tenantId is present (no cross-tenant sector leak)', async () => {
    setCurrentSector('healthcare'); // global cache → stamps HIPAA/GDPR/DPDP
    // No tenantId → the global sector applies → HIPAA stamped.
    const baseCase = await scan(URL_ART, {});
    expect(baseCase.compliance).toContain(ComplianceTag.HIPAA);
    // A tenant present + no per-request sector → scan must NOT fall back to the
    // global sector (would leak another tenant's sector) → no HIPAA.
    const tenanted = await scan(URL_ART, { tenantId: 'tenant-x' });
    expect(tenanted.compliance).not.toContain(ComplianceTag.HIPAA);
  });

  it('set_policy_mode for a NON-base tenant writes the tenant store WITHOUT polluting the base sync cache', async () => {
    const def = tool('shield.set_policy_mode');
    await withTenantContext({ tenantId: 'tenant-a', role: UserRole.OPERATOR }, () =>
      def.handler({ mode: 'strict', context: {} }),
    );
    expect(await loadTenantPolicyMode('tenant-a')).toBe('strict');
    // The base (stdio) sync cache is untouched — no cross-tenant leak.
    expect(getCurrentPolicyMode()).toBe('general');
  });

  it('set_policy_mode for the BASE tenant (local) writes the sync cache (stdio behavior preserved)', async () => {
    const def = tool('shield.set_policy_mode');
    await withTenantContext({ tenantId: 'local', role: UserRole.OPERATOR }, () =>
      def.handler({ mode: 'procurement', context: {} }),
    );
    expect(getCurrentPolicyMode()).toBe('procurement');
  });

  it('set_sector for a NON-base tenant does NOT change the base global sector', async () => {
    const def = tool('shield.set_sector');
    setCurrentSector('healthcare'); // base global sector
    await withTenantContext({ tenantId: 'tenant-a', role: UserRole.OPERATOR }, () =>
      def.handler({ sector: 'finance', context: {} }),
    );
    // Base global sector is unchanged.
    expect(getCurrentSector()).toBe('healthcare');
  });

  it('get_sector for a NON-base tenant reads the TENANT sector, not the global cache', async () => {
    setCurrentSector('healthcare'); // global
    // Drain setCurrentSector's fire-and-forget durable write so it cannot race
    // with the explicit tenant write below and clobber the store sector.
    await flushSettings();
    await saveTenantSector('finance', 'tenant-a'); // tenant-a's sector
    const def = tool('shield.get_sector');
    const out = (await withTenantContext({ tenantId: 'tenant-a', role: UserRole.OPERATOR }, () =>
      def.handler({ context: {} }),
    )) as { sector: string };
    expect(out.sector).toBe('finance');
    // And the base still sees the global healthcare sector.
    expect(getCurrentSector()).toBe('healthcare');
  });
});