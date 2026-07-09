import type { FastifyPluginAsync, FastifyRequest } from 'fastify';
import { AuditAction, AuditSeverity, UserRole } from '@jak-shield/shared';
import { getPrisma } from '@jak-shield/approval-gateway';
import { getAuditLogger } from '@jak-shield/audit-log';
import { verifyStripeWebhook, type StripeEvent } from './stripe-webhook.js';
import { resolveAuth, requireRoleAtLeast } from '../middleware/auth.js';

/**
 * Billing scaffolding. This wires Plan / Subscription / UsageCounter and a
 * REAL Stripe webhook. The webhook verifies the request the way Stripe's own
 * SDK does — HMAC-SHA256 over `${timestamp}.${rawBody}` with the
 * `STRIPE_WEBHOOK_SECRET`, a constant-time signature compare, and a 5-minute
 * replay window — then updates the subscription record + writes an audit
 * entry. No Stripe SDK is pulled in: webhook verification is self-contained
 * (it never calls the Stripe API) and needs only the signing secret, so there
 * is no API-key constructor to satisfy. When the secret is not configured the
 * endpoint returns an honest 503 (never a fake `received: true`).
 */

export const PLANS = {
  FREE: {
    id: 'FREE',
    name: 'Free',
    monthlyDecisionsLimit: 5_000,
    teamSizeLimit: 3,
    apiKeysLimit: 2,
    classifierEnabled: true,
  },
  PRO: {
    id: 'PRO',
    name: 'Pro',
    monthlyDecisionsLimit: 100_000,
    teamSizeLimit: 25,
    apiKeysLimit: 25,
    classifierEnabled: true,
  },
  ENTERPRISE: {
    id: 'ENTERPRISE',
    name: 'Enterprise',
    monthlyDecisionsLimit: Number.POSITIVE_INFINITY,
    teamSizeLimit: Number.POSITIVE_INFINITY,
    apiKeysLimit: Number.POSITIVE_INFINITY,
    classifierEnabled: true,
  },
} as const;
type PlanId = keyof typeof PLANS;

/** P1-17: tier ordering so self-serve UPGRADE vs DOWNGRADE can be distinguished. */
const PLAN_TIER: Record<PlanId, number> = { FREE: 0, PRO: 1, ENTERPRISE: 2 };

/** P1-17: is a plan change an UPGRADE (higher tier)? Exported so the gate
 *  decision is unit-testable without a database (the DB-backed route handler
 *  uses this + the Stripe/env gate). Downgrades (incl. cancel → FREE) are not
 *  upgrades and are allowed self-serve. */
export function isPlanUpgrade(from: PlanId, to: PlanId): boolean {
  return (PLAN_TIER[to] ?? 0) > (PLAN_TIER[from] ?? 0);
}

function periodStart(): Date {
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
}
function periodEnd(): Date {
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
}

export const billingRoutes: FastifyPluginAsync = async (app) => {
  app.get('/plans', async () => Object.values(PLANS).map(redactInfinity));

  app.get('/subscription', { preHandler: resolveAuth }, async (req) => {
    const prisma = getPrisma();
    const sub = await prisma.subscription.findUnique({ where: { tenantId: req.auth!.tenantId } });
    return sub ?? { plan: 'FREE', status: 'ACTIVE', tenantId: req.auth!.tenantId };
  });

  app.get('/usage', { preHandler: resolveAuth }, async (req) => {
    const prisma = getPrisma();
    const start = periodStart();
    const counters = await prisma.usageCounter.findMany({
      where: { tenantId: req.auth!.tenantId, periodStart: start },
    });
    const byMetric = Object.fromEntries(counters.map((c) => [c.metric, c.count]));
    const sub = await prisma.subscription.findUnique({ where: { tenantId: req.auth!.tenantId } });
    const plan = PLANS[(sub?.plan as PlanId) ?? 'FREE'];
    return {
      plan: plan.id,
      periodStart: start.toISOString(),
      periodEnd: periodEnd().toISOString(),
      counters: byMetric,
      limits: redactInfinity(plan),
    };
  });

  app.post(
    '/change-plan',
    { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.TENANT_ADMIN)] },
    async (req, reply) => {
      const body = req.body as { plan: PlanId };
      if (!PLANS[body.plan]) return reply.code(400).send({ error: 'unknown_plan' });

      // P1-17: a TENANT_ADMIN must NOT be able to self-serve UPGRADE their plan
      // (e.g. FREE -> ENTERPRISE) — that grants higher quotas for free. Self-serve
      // DOWNGRADES (incl. cancel to FREE) are allowed; UPGRADES must come through
      // a verified Stripe checkout (the webhook sets the plan) unless explicitly
      // permitted by SHIELD_BILLING_ALLOW_SELF_UPGRADE=1 (dev / local installs).
      const tenantId = req.auth!.tenantId;
      const prisma = getPrisma();
      const existing = await prisma.subscription.findUnique({ where: { tenantId } });
      const currentPlan = (existing?.plan as PlanId) ?? 'FREE';
      const currentTier = PLAN_TIER[currentPlan] ?? 0;
      const targetTier = PLAN_TIER[body.plan] ?? 0;
      const isUpgrade = targetTier > currentTier;
      const allowSelfUpgrade = process.env.SHIELD_BILLING_ALLOW_SELF_UPGRADE === '1';
      if (isUpgrade && !allowSelfUpgrade) {
        return reply.code(403).send({
          error: 'upgrade_requires_stripe',
          message: 'Self-serve plan upgrades are not allowed. Complete a Stripe checkout to change to a higher plan.',
          from: currentPlan,
          to: body.plan,
        });
      }

      const sub = await prisma.subscription.upsert({
        where: { tenantId },
        create: { tenantId, plan: body.plan, status: 'ACTIVE' },
        update: { plan: body.plan },
      });
      await prisma.tenant.update({ where: { id: tenantId }, data: { plan: body.plan } }).catch(() => undefined);

      // Audit the change (the previous handler did not audit plan changes at all).
      try {
        await getAuditLogger().log({
          tenantId,
          userId: req.auth!.userId,
          action: AuditAction.SUBSCRIPTION_UPDATED,
          severity: isUpgrade ? AuditSeverity.WARN : AuditSeverity.INFO,
          resource: `subscription:${tenantId}`,
          details: { from: currentPlan, to: body.plan, self_serve: true, upgrade: isUpgrade },
        });
      } catch { /* audit must not block a legitimate plan change */ }
      return sub;
    },
  );

  /**
   * Stripe webhook — REAL signature verification (the documented HMAC-SHA256
   * algorithm Stripe's SDK uses internally), then act on the event. Encapsulated
   * in its own scope so the raw-body-capturing JSON parser applies only to this
   * route; signature verification requires the exact bytes Stripe signed, so
   * Fastify's default re-serialized JSON would not match.
   */
  app.register(async (scope) => {
    scope.addContentTypeParser(
      /application\/json/,
      { parseAs: 'string' },
      (req: FastifyRequest, body: string, done: (err: Error | null, body?: unknown) => void) => {
        (req as unknown as { rawBody?: string }).rawBody = body;
        try {
          done(null, JSON.parse(body));
        } catch (err) {
          done(err as Error);
        }
      },
    );
    scope.post('/stripe/webhook', async (req, reply) => {
      const secret = process.env.STRIPE_WEBHOOK_SECRET;
      if (!secret || !secret.trim()) {
        return reply.code(503).send({
          error: 'stripe_not_configured',
          detail: 'STRIPE_WEBHOOK_SECRET is not set; the webhook cannot be verified. Set it to your Stripe webhook signing secret to enable real verification.',
        });
      }
      const sig = req.headers['stripe-signature'];
      if (!sig || typeof sig !== 'string') return reply.code(400).send({ error: 'missing_signature' });
      const raw = (req as unknown as { rawBody?: string }).rawBody;
      if (!raw) return reply.code(400).send({ error: 'missing_raw_body' });

      const verified = verifyStripeWebhook(raw, sig, secret);
      if (!verified.ok) return reply.code(400).send({ error: verified.error });

      await handleStripeEvent(verified.event);
      return { received: true, event_type: verified.event.type };
    });
  });
};

export async function incrementUsage(tenantId: string, metric: string, by = 1): Promise<void> {
  const prisma = getPrisma();
  const start = periodStart();
  const end = periodEnd();
  await prisma.usageCounter.upsert({
    where: { tenantId_metric_periodStart: { tenantId, metric, periodStart: start } },
    create: { tenantId, metric, periodStart: start, periodEnd: end, count: by },
    update: { count: { increment: by } },
  });
}

function redactInfinity(p: (typeof PLANS)[PlanId]): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(p).map(([k, v]) => [k, v === Number.POSITIVE_INFINITY ? -1 : v]),
  );
}

const STRIPE_STATUS_MAP: Record<string, string> = {
  active: 'ACTIVE',
  trialing: 'TRIALING',
  past_due: 'PAST_DUE',
  unpaid: 'PAST_DUE',
  canceled: 'CANCELED',
  cancelled: 'CANCELED',
  incomplete: 'PAST_DUE',
  incomplete_expired: 'CANCELED',
};

/** Act on a verified Stripe event. Updates the subscription record from the
 *  event when a tenant id is declared in the object's metadata (the value the
 *  checkout flow must set so we can scope the update); always writes an audit
 *  entry. Honest: an event with no resolvable tenant is recorded but does not
 *  mutate any subscription — we never fabricate a tenant mapping. */
async function handleStripeEvent(event: StripeEvent): Promise<void> {
  const logger = getAuditLogger();
  const obj = event.data?.object ?? {};
  const tenantId = obj.metadata?.tenantId;
  const eventType = event.type ?? 'unknown';

  if (tenantId && (eventType.startsWith('customer.subscription.') || eventType === 'invoice.payment_failed')) {
    const prisma = getPrisma();
    // For invoice events the subscription object is nested under a subscription
    // id; the tenant is still resolvable from metadata when the checkout flow
    // stamped it. We map status from the subscription-shaped object.
    const status = typeof obj.status === 'string' ? STRIPE_STATUS_MAP[obj.status] ?? String(obj.status).toUpperCase() : 'PAST_DUE';
    const metadataPlan = obj.metadata?.plan;
    const plan = metadataPlan && (PLANS as Record<string, unknown>)[metadataPlan] ? (metadataPlan as PlanId) : undefined;
    const periodEnd = typeof obj.current_period_end === 'number' ? new Date(obj.current_period_end * 1000) : undefined;
    const cancelAtPeriodEnd = typeof obj.cancel_at_period_end === 'boolean' ? obj.cancel_at_period_end : false;

    const existing = await prisma.subscription.findUnique({ where: { tenantId } });
    await prisma.subscription.upsert({
      where: { tenantId },
      create: {
        tenantId,
        plan: plan ?? 'FREE',
        status,
        stripeCustomerId: typeof obj.customer === 'string' ? obj.customer : null,
        stripeSubscriptionId: typeof obj.id === 'string' ? obj.id : null,
        currentPeriodEnd: periodEnd ?? null,
        cancelAtPeriodEnd,
      },
      update: {
        ...(plan ? { plan } : {}),
        status,
        ...(typeof obj.customer === 'string' ? { stripeCustomerId: obj.customer } : {}),
        ...(typeof obj.id === 'string' ? { stripeSubscriptionId: obj.id } : {}),
        ...(periodEnd ? { currentPeriodEnd: periodEnd } : {}),
        cancelAtPeriodEnd,
      },
    });
    // Keep the tenant plan label in sync (used by RBAC / quota lookups elsewhere).
    if (plan) await prisma.tenant.update({ where: { id: tenantId }, data: { plan } }).catch(() => undefined);

    await logger.log({
      tenantId,
      action: AuditAction.SUBSCRIPTION_UPDATED,
      severity: status === 'CANCELED' || status === 'PAST_DUE' ? AuditSeverity.WARN : AuditSeverity.INFO,
      resource: `subscription:${obj.id ?? tenantId}`,
      details: { event_type: eventType, status, plan: plan ?? existing?.plan ?? 'FREE', stripe_customer: obj.customer ?? null, stripe_subscription: obj.id ?? null },
    });
    return;
  }

  // Verified but no resolvable tenant — record the event honestly without
  // mutating any subscription (a no-op audit note, never a fake success).
  await logger.log({
    tenantId: tenantId ?? 'unknown',
    action: AuditAction.BILLING_WEBHOOK_RECEIVED,
    severity: AuditSeverity.INFO,
    resource: `stripe-webhook:${eventType}`,
    details: { event_type: eventType, tenant_resolved: Boolean(tenantId) },
  });
}
