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
import type { FastifyPluginAsync } from 'fastify';
import {
  scan,
  resolvePolicyMode,
  POLICY_MODES,
  getRdapProvider,
  rdapEnabled,
  getCurrentPolicyMode,
  setCurrentPolicyMode,
  getWatchlists,
  addToWatchlist,
  setWatchlists,
  getSettingsStore,
  flushSettings,
  buildRiskReport,
  riskReportToJson,
  riskReportToText,
} from '@jak-shield/risk-detectors';
import type { ArtifactRef, PolicyMode, RiskCase, RegistryProvider, Watchlists, RiskCaseReview } from '@jak-shield/risk-detectors';
import { verifyRiskCaseSignature } from '@jak-shield/core';
import { renderRiskReportPdf } from '../report-pdf.js';

const EMPTY_WATCHLISTS: Watchlists = { trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] };

export const riskRoutes: FastifyPluginAsync = async (app) => {
  /**
   * POST /api/risk/scan — body: { artifact, policyMode?, watchlists?, packs? }
   * Returns the signed RiskCase (findings, score, recommendedAction, provenance,
   * signature). Mirrors the shield.scan_* MCP tools over REST.
   */
  app.post('/scan', async (req, reply) => {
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
      // RDAP registry is opt-in (SHIELD_RDAP_ENABLE=1) so the REST scanner stays
      // deterministic + latency-bounded unless a deployment enables live lookups.
      registry: rdapEnabled() ? (getRdapProvider() as RegistryProvider) : undefined,
    });
    return riskCase;
  });

  /**
   * GET /api/risk/policy-modes — the four modes with their thresholds + sensitivity,
   * so the dashboard can render a mode picker without duplicating the config.
   */
  app.get('/policy-modes', async () => ({
    modes: POLICY_MODES.map((m) => resolvePolicyMode(m)),
    defaultMode: 'general',
  }));

  /**
   * POST /api/risk/verify — body: a RiskCase. Returns whether its HMAC signature
   * is valid (and still accepted under the current/previous key window).
   */
  app.post('/verify', async (req) => {
    const riskCase = req.body as RiskCase;
    return { valid: verifyRiskCaseSignature(riskCase) };
  });

  /* ------------------ control layer (durable settings) ------------------ */

  /** GET /api/risk/policy-mode — the active mode + resolved thresholds. */
  app.get('/policy-mode', async () => {
    const mode = getCurrentPolicyMode();
    return resolvePolicyMode(mode);
  });

  /** POST /api/risk/policy-mode — body: { mode }. Set + persist the active mode. */
  app.post('/policy-mode', async (req, reply) => {
    const body = (req.body ?? {}) as { mode?: PolicyMode };
    if (!body.mode || !POLICY_MODES.includes(body.mode)) {
      return reply.code(400).send({ error: 'mode must be one of general|procurement|regulated|strict' });
    }
    const cfg = setCurrentPolicyMode(body.mode);
    try { await flushSettings(); } catch { /* sink errors logged in store.ts */ }
    return { ok: true, ...cfg };
  });

  /** GET /api/risk/watchlists — current watchlists (from the hydrated cache). */
  app.get('/watchlists', async () => getWatchlists());

  /** POST /api/risk/watchlists — body: { list, values }. Add entries to a list. */
  app.post('/watchlists', async (req, reply) => {
    const body = (req.body ?? {}) as { list?: keyof Watchlists; values?: string[] };
    if (!body.list || !['trustedVendors', 'blockedDomains', 'suspiciousPaymentAccounts'].includes(body.list)) {
      return reply.code(400).send({ error: 'list must be trustedVendors|blockedDomains|suspiciousPaymentAccounts' });
    }
    if (!Array.isArray(body.values) || body.values.some((v) => typeof v !== 'string')) {
      return reply.code(400).send({ error: 'values must be a string array' });
    }
    addToWatchlist(body.list, body.values);
    try { await flushSettings(); } catch { /* sink errors logged in store.ts */ }
    return { ok: true, list: body.list, current: getWatchlists()[body.list] };
  });

  /** PUT /api/risk/watchlists — body: { list, values }. Replace a list. */
  app.put('/watchlists', async (req, reply) => {
    const body = (req.body ?? {}) as { list?: keyof Watchlists; values?: string[] };
    if (!body.list || !['trustedVendors', 'blockedDomains', 'suspiciousPaymentAccounts'].includes(body.list)) {
      return reply.code(400).send({ error: 'list must be trustedVendors|blockedDomains|suspiciousPaymentAccounts' });
    }
    if (!Array.isArray(body.values) || body.values.some((v) => typeof v !== 'string')) {
      return reply.code(400).send({ error: 'values must be a string array' });
    }
    const next: Watchlists = { ...getWatchlists(), [body.list]: body.values } as Watchlists;
    setWatchlists(next);
    try { await flushSettings(); } catch { /* sink errors logged in store.ts */ }
    return { ok: true, list: body.list, current: getWatchlists()[body.list] };
  });

  /** GET /api/risk/reviews — list persisted risk-case review records. */
  app.get('/reviews', async () => ({ reviews: await getSettingsStore().loadReviews() }));

  /**
   * POST /api/risk/report — body: { risk_case, format? }.
   * format = 'json' (default) | 'pdf' | 'text'. Builds a structured evidence
   * report from the signed RiskCase, attaches any persisted reviews for that
   * case, and returns JSON / a PDF (application/pdf) / plain text.
   */
  app.post('/report', async (req, reply) => {
    const body = (req.body ?? {}) as { risk_case?: RiskCase; format?: 'json' | 'pdf' | 'text' };
    if (!body.risk_case || typeof body.risk_case.caseId !== 'string') {
      return reply.code(400).send({ error: 'risk_case (a signed RiskCase) is required' });
    }
    const format = body.format ?? 'json';
    // Attach any persisted human reviews linked to this case.
    let reviews: RiskCaseReview[];
    try {
      const all = await getSettingsStore().loadReviews();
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