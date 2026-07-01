/**
 * Universal risk-detector REST surface for the dashboard / external callers.
 *
 * POST /api/risk/scan        — scan an artifact, return a SIGNED RiskCase.
 * GET  /api/risk/policy-modes — list the four modes + their thresholds.
 * POST /api/risk/verify       — verify a RiskCase HMAC signature.
 *
 * Stateless by design: `scan()` is a pure function of (artifact, watchlists,
 * policyMode). Callers pass watchlists + policyMode per request so the API
 * needs no shared mutable store (the in-process store used by the MCP server
 * is a separate concern). This keeps the dashboard scanner self-consistent.
 */
import type { FastifyPluginAsync } from 'fastify';
import { scan, resolvePolicyMode, POLICY_MODES, getRdapProvider, rdapEnabled } from '@jak-shield/risk-detectors';
import type { ArtifactRef, PolicyMode, RiskCase, RegistryProvider, Watchlists } from '@jak-shield/risk-detectors';
import { verifyRiskCaseSignature } from '@jak-shield/core';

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
};