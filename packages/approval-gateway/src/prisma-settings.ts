/**
 * Prisma-backed durable `SettingsStore` — hosted / Postgres deployments.
 *
 * Implements the `SettingsStore` interface from `@jak-shield/risk-detectors`
 * (type-only dep) so the control-layer watchlists, active policy mode, and
 * risk-case reviews survive restarts across multiple processes. The in-memory
 * + JSON-file sinks in `risk-detectors/shared/store.ts` cover the local CLI /
 * MCP / desktop case; this sink covers hosted SaaS. The active sink is chosen
 * at boot by `getDurableSettingsStore()` and injected via `setSettingsStore()`.
 *
 * Per-tenant scoping: every method accepts an optional `tenantId` (threaded
 * through from the request's auth context by the HTTP API control endpoints).
 * When omitted it falls back to `JAK_SHIELD_TENANT_ID ?? 'default'` — the
 * single-tenant / CLI / MCP-stdio path.
 */
import { PrismaClient } from '@prisma/client';
import type { SettingsStore, RiskCaseReview, Watchlists, PolicyMode, Sector, SecurityLevel, TenantSecurityState } from '@jak-shield/risk-detectors';
import { SECURITY_LEVELS } from '@jak-shield/risk-detectors';
import { getPrisma } from './client.js';
import { createLogger } from '@jak-shield/shared';

const log = createLogger('approval-gateway:prisma-settings');

const DEFAULT_WATCHLISTS: Watchlists = {
  trustedVendors: [],
  blockedDomains: [],
  suspiciousPaymentAccounts: [],
};

function tenantId(tid?: string): string {
  return tid ?? process.env.JAK_SHIELD_TENANT_ID ?? 'default';
}

export class PrismaSettingsStore implements SettingsStore {
  readonly name = 'prisma';
  private prisma: PrismaClient = getPrisma();

  private async ensureTenant(tid?: string): Promise<string> {
    const resolved = tenantId(tid);
    await this.prisma.tenant.upsert({
      where: { id: resolved },
      create: { id: resolved, name: resolved },
      update: {},
    });
    return resolved;
  }

  async loadWatchlists(tid?: string): Promise<Watchlists> {
    const resolved = tenantId(tid);
    const rows = await this.prisma.watchlistEntry.findMany({ where: { tenantId: resolved } });
    const w: Watchlists = { ...DEFAULT_WATCHLISTS };
    for (const r of rows) {
      if (r.list === 'trustedVendors' || r.list === 'blockedDomains' || r.list === 'suspiciousPaymentAccounts') {
        w[r.list].push(r.value);
      }
    }
    return w;
  }

  async saveWatchlists(lists: Watchlists, tid?: string): Promise<void> {
    const resolved = await this.ensureTenant(tid);
    const desired: Array<{ list: keyof Watchlists; value: string }> = [];
    for (const list of ['trustedVendors', 'blockedDomains', 'suspiciousPaymentAccounts'] as const) {
      for (const v of lists[list]) desired.push({ list, value: v });
    }
    // Replace all rows for this tenant in a transaction.
    await this.prisma.$transaction(async (tx) => {
      await tx.watchlistEntry.deleteMany({ where: { tenantId: resolved } });
      if (desired.length) {
        await tx.watchlistEntry.createMany({
          data: desired.map((d) => ({ tenantId: resolved, list: d.list, value: d.value })),
          skipDuplicates: true,
        });
      }
    });
  }

  async loadPolicyMode(tid?: string): Promise<PolicyMode> {
    const row = await this.prisma.policyModeSetting.findUnique({ where: { tenantId: tenantId(tid) } });
    return (row?.mode as PolicyMode) ?? 'general';
  }

  async savePolicyMode(mode: PolicyMode, tid?: string): Promise<void> {
    const resolved = await this.ensureTenant(tid);
    await this.prisma.policyModeSetting.upsert({
      where: { tenantId: resolved },
      create: { tenantId: resolved, mode },
      update: { mode },
    });
  }

  async loadSector(tid?: string): Promise<Sector> {
    const row = await this.prisma.sectorSetting.findUnique({ where: { tenantId: tenantId(tid) } });
    return (row?.sector as Sector) ?? 'general';
  }

  async saveSector(sector: Sector, tid?: string): Promise<void> {
    const resolved = await this.ensureTenant(tid);
    await this.prisma.sectorSetting.upsert({
      where: { tenantId: resolved },
      create: { tenantId: resolved, sector },
      update: { sector },
    });
  }

  async loadSecurityLevel(tid?: string): Promise<SecurityLevel> {
    const row = await this.prisma.securityLevelSetting.findUnique({ where: { tenantId: tenantId(tid) } });
    if (!row?.level) return 'normal'; // fresh install / never set → safe default (NOT fail-closed)
    // D3 fail-closed: a corrupt / future-version base level is NOT trusted
    // as-is — an invalid level cast straight to `SecurityLevel` would break the
    // decide() gate or fail open to permissive behavior. Lock the base to
    // `floodgate` until an operator corrects the durable record. A missing row
    // (above) still returns the fresh-install `normal` default so a brand-new
    // tenant/install is never self-DoSed.
    return (SECURITY_LEVELS as readonly string[]).includes(row.level) ? (row.level as SecurityLevel) : 'floodgate';
  }

  async saveSecurityLevel(level: SecurityLevel, tid?: string): Promise<void> {
    const resolved = await this.ensureTenant(tid);
    await this.prisma.securityLevelSetting.upsert({
      where: { tenantId: resolved },
      create: { tenantId: resolved, level },
      update: { level },
    });
  }

  /**
   * Full per-tenant security-state durability (review item 9). The level +
   * reason + actor + enteredAt + blockedCount are upserted into
   * `SecurityLevelSetting` so a per-tenant Floodgate lockdown survives a
   * restart and can be rehydrated by `hydrateTenantSecurityOverrides`. The
   * `version` column is bumped on every write so a stale writer (e.g. a second
   * process that hasn't seen the latest transition) can detect a clobber.
   */
  async loadTenantSecurityState(tid: string): Promise<TenantSecurityState | null> {
    const row = await this.prisma.securityLevelSetting.findUnique({ where: { tenantId: tid } });
    if (!row) return null;
    return {
      level: row.level as SecurityLevel,
      reason: row.reason ?? null,
      actor: row.actor ?? null,
      enteredAt: row.enteredAt ? row.enteredAt.toISOString() : null,
      blockedCount: row.blockedCount ?? 0,
    };
  }

  async saveTenantSecurityState(state: TenantSecurityState, tid: string): Promise<void> {
    const resolved = await this.ensureTenant(tid);
    await this.prisma.securityLevelSetting.upsert({
      where: { tenantId: resolved },
      create: {
        tenantId: resolved,
        level: state.level,
        reason: state.reason,
        actor: state.actor,
        enteredAt: state.enteredAt ? new Date(state.enteredAt) : null,
        blockedCount: state.blockedCount,
        version: 1,
      },
      update: {
        level: state.level,
        reason: state.reason,
        actor: state.actor,
        enteredAt: state.enteredAt ? new Date(state.enteredAt) : null,
        blockedCount: state.blockedCount,
        // optimistic-concurrency bump; a stale process writing an older
        // transition still lands, but the bumped version lets a reader detect
        // that a newer write occurred after its snapshot.
        version: { increment: 1 },
      },
    });
  }

  async listTenantSecurityStates(): Promise<Array<TenantSecurityState & { tenantId: string }>> {
    const rows = await this.prisma.securityLevelSetting.findMany();
    return rows.map((r) => ({
      tenantId: r.tenantId,
      level: r.level as SecurityLevel,
      reason: r.reason ?? null,
      actor: r.actor ?? null,
      enteredAt: r.enteredAt ? r.enteredAt.toISOString() : null,
      blockedCount: r.blockedCount ?? 0,
    }));
  }

  async loadReviews(tid?: string): Promise<RiskCaseReview[]> {
    const rows = await this.prisma.riskCaseReview.findMany({
      where: { tenantId: tenantId(tid) },
      orderBy: { createdAt: 'desc' },
    });
    return rows.map((r) => ({
      reviewId: r.reviewId,
      caseId: r.caseId,
      artifactKind: r.artifactKind,
      decision: r.decision as RiskCaseReview['decision'],
      reviewer: r.reviewer,
      signatureValid: r.signatureValid,
      caseScore: r.caseScore,
      caseRecommendedAction: r.caseRecommendedAction,
      note: r.note ?? undefined,
      createdAtISO: r.createdAt.toISOString(),
    }));
  }

  async saveReview(review: RiskCaseReview, tid?: string): Promise<void> {
    const resolved = await this.ensureTenant(tid);
    await this.prisma.riskCaseReview.create({
      data: {
        reviewId: review.reviewId,
        tenantId: resolved,
        caseId: review.caseId,
        artifactKind: review.artifactKind,
        decision: review.decision,
        reviewer: review.reviewer,
        signatureValid: review.signatureValid,
        caseScore: review.caseScore,
        caseRecommendedAction: review.caseRecommendedAction,
        note: review.note,
      },
    });
  }

  async reset(tid?: string): Promise<void> {
    const resolved = tenantId(tid);
    await this.prisma.$transaction([
      this.prisma.watchlistEntry.deleteMany({ where: { tenantId: resolved } }),
      this.prisma.riskCaseReview.deleteMany({ where: { tenantId: resolved } }),
      this.prisma.policyModeSetting.deleteMany({ where: { tenantId: resolved } }),
      this.prisma.sectorSetting.deleteMany({ where: { tenantId: resolved } }),
      this.prisma.securityLevelSetting.deleteMany({ where: { tenantId: resolved } }),
    ]);
    log.info('Reset settings for tenant', { tenantId: resolved });
  }
}