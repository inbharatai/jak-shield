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
 * Per-tenant scoping uses `JAK_SHIELD_TENANT_ID ?? 'default'`; full multi-tenant
 * routing through the request context is Phase 3.
 */
import { PrismaClient } from '@prisma/client';
import type { SettingsStore, RiskCaseReview, Watchlists, PolicyMode } from '@jak-shield/risk-detectors';
import { getPrisma } from './client.js';
import { createLogger } from '@jak-shield/shared';

const log = createLogger('approval-gateway:prisma-settings');

const DEFAULT_WATCHLISTS: Watchlists = {
  trustedVendors: [],
  blockedDomains: [],
  suspiciousPaymentAccounts: [],
};

function tenantId(): string {
  return process.env.JAK_SHIELD_TENANT_ID ?? 'default';
}

export class PrismaSettingsStore implements SettingsStore {
  readonly name = 'prisma';
  private prisma: PrismaClient = getPrisma();

  private async ensureTenant(): Promise<string> {
    const tid = tenantId();
    await this.prisma.tenant.upsert({
      where: { id: tid },
      create: { id: tid, name: tid },
      update: {},
    });
    return tid;
  }

  async loadWatchlists(): Promise<Watchlists> {
    const tid = tenantId();
    const rows = await this.prisma.watchlistEntry.findMany({ where: { tenantId: tid } });
    const w: Watchlists = { ...DEFAULT_WATCHLISTS };
    for (const r of rows) {
      if (r.list === 'trustedVendors' || r.list === 'blockedDomains' || r.list === 'suspiciousPaymentAccounts') {
        w[r.list].push(r.value);
      }
    }
    return w;
  }

  async saveWatchlists(lists: Watchlists): Promise<void> {
    const tid = await this.ensureTenant();
    const desired: Array<{ list: keyof Watchlists; value: string }> = [];
    for (const list of ['trustedVendors', 'blockedDomains', 'suspiciousPaymentAccounts'] as const) {
      for (const v of lists[list]) desired.push({ list, value: v });
    }
    // Replace all rows for this tenant in a transaction.
    await this.prisma.$transaction(async (tx) => {
      await tx.watchlistEntry.deleteMany({ where: { tenantId: tid } });
      if (desired.length) {
        await tx.watchlistEntry.createMany({
          data: desired.map((d) => ({ tenantId: tid, list: d.list, value: d.value })),
          skipDuplicates: true,
        });
      }
    });
  }

  async loadPolicyMode(): Promise<PolicyMode> {
    const row = await this.prisma.policyModeSetting.findUnique({ where: { tenantId: tenantId() } });
    return (row?.mode as PolicyMode) ?? 'general';
  }

  async savePolicyMode(mode: PolicyMode): Promise<void> {
    const tid = await this.ensureTenant();
    await this.prisma.policyModeSetting.upsert({
      where: { tenantId: tid },
      create: { tenantId: tid, mode },
      update: { mode },
    });
  }

  async loadReviews(): Promise<RiskCaseReview[]> {
    const rows = await this.prisma.riskCaseReview.findMany({
      where: { tenantId: tenantId() },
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

  async saveReview(review: RiskCaseReview): Promise<void> {
    const tid = await this.ensureTenant();
    await this.prisma.riskCaseReview.create({
      data: {
        reviewId: review.reviewId,
        tenantId: tid,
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

  async reset(): Promise<void> {
    const tid = tenantId();
    await this.prisma.$transaction([
      this.prisma.watchlistEntry.deleteMany({ where: { tenantId: tid } }),
      this.prisma.riskCaseReview.deleteMany({ where: { tenantId: tid } }),
      this.prisma.policyModeSetting.deleteMany({ where: { tenantId: tid } }),
    ]);
    log.info('Reset settings for tenant', { tenantId: tid });
  }
}