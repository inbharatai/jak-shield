/**
 * Universal risk-detector REST surface for the dashboard / external callers.
 *
 * POST /api/risk/scan         — scan an artifact, return a SIGNED RiskCase.
 * GET  /api/risk/policy-modes — list the four modes + their thresholds.
 * POST /api/risk/verify       — verify a RiskCase HMAC signature.
 *
 * Control-layer (durable — backed by the active SettingsStore, hydrated at
 * boot, persisted on every mutation):
 * GET  /api/risk/policy-mode  — the active mode + resolved thresholds.
 * POST /api/risk/policy-mode  — set the active mode.
 * GET  /api/risk/watchlists   — current watchlists.
 * POST /api/risk/watchlists   — add entries to a list (body: { list, values }).
 * PUT  /api/risk/watchlists   — replace a list (body: { list, values }).
 * GET  /api/risk/reviews      — list risk-case review records.
 *
 * `scan()` stays a pure function of (artifact, watchlists, policyMode). The
 * scan endpoint still accepts per-request watchlists/policyMode (stateless
 * override); the control endpoints read/write the durable store so the
 * dashboard's mode picker + watchlist editor persist across restarts.
 */
import type { FastifyPluginAsync, FastifyRequest } from 'fastify';
import {
  scan,
  resolvePolicyMode,
  POLICY_MODES,
  getRdapProvider,
  rdapEnabled,
  loadTenantWatchlists,
  saveTenantWatchlists,
  loadTenantPolicyMode,
  saveTenantPolicyMode,
  loadTenantReviews,
  buildRiskReport,
  riskReportToJson,
  riskReportToText,
} from '@jak-shield/risk-detectors';
import type { ArtifactRef, PolicyMode, RiskCase, RegistryProvider, Watchlists, RiskCaseReview } from '@jak-shield/risk-detectors';
import { verifyRiskCaseSignature } from '@jak-shield/core';
import { UserRole } from '@jak-shield/shared';
import { renderRiskReportPdf } from '../report-pdf.js';
import { optionalAuth, resolveAuth, requireRoleAtLeast } from '../middleware/auth.js';

const EMPTY_WATCHLISTS: Watchlists = { trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] };

const WATCHLIST_KEYS: (keyof Watchlists)[] = ['trustedVendors', 'blockedDomains', 'suspiciousPaymentAccounts'];

/** The request's tenant, or `undefined` for the unauthed / local / MCP-stdio
 *  path (the per-tenant helpers then fall back to the single-tenant sync cache,
 *  preserving existing behavior). */
function tenantOf(req: FastifyRequest): string | undefined {
  return req.auth?.tenantId;
}

export const riskRoutes: FastifyPluginAsync = async (app) => {
  /**
   * POST /api/risk/scan — body: { artifact, policyMode?, watchlists?, packs? }
   * Returns the signed RiskCase (findings, score, recommendedAction, provenance,
   * signature). Mirrors the shield.scan_* MCP tools over REST. Hosted-mode auth:
   * `resolveAuth` 401s an unauthenticated caller — an open scan endpoint would
   * let anyone drive server-side detector + RDAP lookups. In local desktop mode
   * (SHIELD_AUTH_OPTIONAL=1) it yields the local identity, so the dashboard +
   * browser extension (which sends a Bearer apiKey when configured) keep working.
   */
  app.post('/scan', { preHandler: resolveAuth }, async (req, reply) => {
    const body = (req.body ?? {}) as {
      artifact: Partial<ArtifactRef> & { kind: ArtifactRef['kind'] };
      policyMode?: PolicyMode;
      watchlists?: Watchlists;
    };
    if (!body.artifact || typeof body.artifact.kind !== 'string') {
      return reply.code(400).send({ error: 'artifact.kind is required' });
    }
    const artifact: ArtifactRef = {
      kind: body.artifact.kind,
      content: body.artifact.content,
      url: body.artifact.url,
      name: body.artifact.name,
      mimeType: body.artifact.mimeType,
      sizeBytes: body.artifact.sizeBytes,
      contentRefId: body.artifact.contentRefId,
    };
    const riskCase = await scan(artifact, {
      policyMode: body.policyMode,
      watchlists: body.watchlists ?? EMPTY_WATCHLISTS,
      // RDAP registry is ON by default (free + unauthenticated, 2.5s timeout +
      // 1h cache). Set SHIELD_RDAP_ENABLE=0 for offline/deterministic runs.
      registry: rdapEnabled() ? (getRdapProvider() as RegistryProvider) : undefined,
    });
    return riskCase;
  });

  /**
   * GET /api/risk/policy-modes — the four modes with their thresholds + sensitivity,
   * so the dashboard can render a mode picker without duplicating the config.
   * Authenticated (`resolveAuth`) so the mode catalog is not an open hosted endpoint.
   */
  app.get('/policy-modes', { preHandler: resolveAuth }, async () => ({
    modes: POLICY_MODES.map((m) => resolvePolicyMode(m)),
    defaultMode: 'general',
  }));

  /**
   * POST /api/risk/verify — body: a RiskCase. Returns whether its HMAC signature
   * is valid (and still accepted under the current/previous key window).
   * Authenticated (`resolveAuth`) so signature verification is not an open endpoint.
   */
  app.post('/verify', { preHandler: resolveAuth }, async (req) => {
    const riskCase = req.body as RiskCase;
    return { valid: verifyRiskCaseSignature(riskCase) };
  });

  /* ------------------ control layer (durable, per-tenant settings) ----------- */
  /* The control endpoints resolve the caller's tenant from the auth context
   * (optionalAuth — never 401s). With a tenant, they read/write the durable
   * store scoped to that tenant; without one (local / unauthed / MCP stdio)
   * they fall back to the single-tenant sync cache, preserving every existing
   * test + the local CLI/MCP flow. scan() itself stays pure + stateless. */

  /** GET /api/risk/policy-mode — the active mode + resolved thresholds. */
  app.get('/policy-mode', { preHandler: optionalAuth }, async (req) => {
    const mode = await loadTenantPolicyMode(tenantOf(req));
    return resolvePolicyMode(mode);
  });

  /**
   * POST /api/risk/policy-mode — body: { mode }. Set + persist the active mode.
   * Control-plane mutation: gated to OPERATOR+ (TENANT_ADMIN). Reads stay open
   * to any authenticated caller; only operators/admins may change the policy
   * mode for the tenant. Desktop-local is unaffected: its local identity
   * defaults to TENANT_ADMIN. (P4-2)
   */
  app.post('/policy-mode', { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.OPERATOR)] }, async (req, reply) => {
    const body = (req.body ?? {}) as { mode?: PolicyMode };
    if (!body.mode || !POLICY_MODES.includes(body.mode)) {
      return reply.code(400).send({ error: 'mode must be one of general|procurement|regulated|strict' });
    }
    await saveTenantPolicyMode(body.mode, tenantOf(req));
    return { ok: true, ...resolvePolicyMode(body.mode) };
  });

  /** GET /api/risk/watchlists — current watchlists (per-tenant when authed). */
  app.get('/watchlists', { preHandler: optionalAuth }, async (req) => loadTenantWatchlists(tenantOf(req)));

  /**
   * POST /api/risk/watchlists — body: { list, values }. Add entries to a list.
   * Control-plane mutation: gated to OPERATOR+ (TENANT_ADMIN). (P4-2)
   */
  app.post('/watchlists', { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.OPERATOR)] }, async (req, reply) => {
    const body = (req.body ?? {}) as { list?: keyof Watchlists; values?: string[] };
    if (!body.list || !WATCHLIST_KEYS.includes(body.list)) {
      return reply.code(400).send({ error: 'list must be trustedVendors|blockedDomains|suspiciousPaymentAccounts' });
    }
    if (!Array.isArray(body.values) || body.values.some((v) => typeof v !== 'string')) {
      return reply.code(400).send({ error: 'values must be a string array' });
    }
    const tenant = tenantOf(req);
    const current = await loadTenantWatchlists(tenant);
    const incoming = body.list === 'suspiciousPaymentAccounts' ? body.values : body.values.map((v) => v.toLowerCase());
    const merged = [...new Set([...current[body.list], ...incoming])];
    const next: Watchlists = { ...current, [body.list]: merged } as Watchlists;
    await saveTenantWatchlists(next, tenant);
    return { ok: true, list: body.list, current: merged };
  });

  /**
   * PUT /api/risk/watchlists — body: { list, values }. Replace a list.
   * Control-plane mutation: gated to OPERATOR+ (TENANT_ADMIN). (P4-2)
   */
  app.put('/watchlists', { preHandler: [resolveAuth, requireRoleAtLeast(UserRole.OPERATOR)] }, async (req, reply) => {
    const body = (req.body ?? {}) as { list?: keyof Watchlists; values?: string[] };
    if (!body.list || !WATCHLIST_KEYS.includes(body.list)) {
      return reply.code(400).send({ error: 'list must be trustedVendors|blockedDomains|suspiciousPaymentAccounts' });
    }
    if (!Array.isArray(body.values) || body.values.some((v) => typeof v !== 'string')) {
      return reply.code(400).send({ error: 'values must be a string array' });
    }
    const tenant = tenantOf(req);
    const current = await loadTenantWatchlists(tenant);
    const next: Watchlists = { ...current, [body.list]: body.values } as Watchlists;
    await saveTenantWatchlists(next, tenant);
    return { ok: true, list: body.list, current: next[body.list] };
  });

  /** GET /api/risk/reviews — list persisted risk-case review records (per-tenant). */
  app.get('/reviews', { preHandler: optionalAuth }, async (req) => ({
    reviews: await loadTenantReviews(tenantOf(req)),
  }));

  /**
   * POST /api/risk/report — body: { risk_case, format? }.
   * format = 'json' (default) | 'pdf' | 'text'. Builds a structured evidence
   * report from the signed RiskCase, attaches any persisted reviews for that
   * case (scoped to the caller's tenant), and returns JSON / a PDF
   * (application/pdf) / plain text.
   */
  app.post('/report', { preHandler: optionalAuth }, async (req, reply) => {
    const body = (req.body ?? {}) as { risk_case?: RiskCase; format?: 'json' | 'pdf' | 'text' };
    if (!body.risk_case || typeof body.risk_case.caseId !== 'string') {
      return reply.code(400).send({ error: 'risk_case (a signed RiskCase) is required' });
    }
    const format = body.format ?? 'json';
    // Attach any persisted human reviews linked to this case (tenant-scoped).
    let reviews: RiskCaseReview[];
    try {
      const all = await loadTenantReviews(tenantOf(req));
      reviews = all.filter((r) => r.caseId === body.risk_case!.caseId);
    } catch {
      reviews = [];
    }
    const report = buildRiskReport(body.risk_case, { reviews });

    if (format === 'text') {
      return reply.type('text/plain; charset=utf-8').send(riskReportToText(report));
    }
    if (format === 'pdf') {
      const pdf = await renderRiskReportPdf(report);
      return reply
        .type('application/pdf')
        .header('Content-Disposition', `attachment; filename="jak-shield-${report.caseId}.pdf"`)
        .send(pdf);
    }
    return reply.type('application/json; charset=utf-8').send(riskReportToJson(report));
  });
};