/**
 * Tamper-evident decision signing. HMAC-SHA256 over the canonicalized
 * decision so a downstream audit reader can detect mutation.
 *
 * Production safety:
 *   - Calling `assertSigningSecretReady()` at boot fails loudly when running
 *     in NODE_ENV=production with the default dev secret. The api / mcp-http
 *     services should call this on startup.
 *   - Key rotation via JAK_SHIELD_DECISION_HMAC + JAK_SHIELD_DECISION_HMAC_PREVIOUS
 *     so verification accepts both keys during a rotation window.
 */

import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type { Evidence, PolicyDecision } from '@jak-shield/shared';

const DEV_DEFAULT = 'dev-decision-hmac';

export function currentSecret(): Buffer {
  const env = process.env.JAK_SHIELD_DECISION_HMAC ?? process.env.JAK_SHIELD_JWT_SECRET ?? DEV_DEFAULT;
  return Buffer.from(env, 'utf8');
}

export function previousSecret(): Buffer | null {
  const env = process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  return env ? Buffer.from(env, 'utf8') : null;
}

/**
 * Stable, deterministic stringify that sorts keys at every level.
 *
 * Important: this is NOT the same as `JSON.stringify(obj, keysArray)` —
 * that form uses the array as a recursive selector, which would strip nested
 * properties whose keys aren't in the top-level array. Our previous
 * implementation hit that bug and silently dropped the `override` nested
 * object from the signed canonical form, meaning a caller could mutate
 * `override.overridable` without invalidating the HMAC.
 */
function stableStringify(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(',')}]`;
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

function canonical(d: PolicyDecision): string {
  // The signed canonical form MUST cover every load-bearing field. A REDACT
  // decision's whole point is the redacted payload the agent executes against,
  // so `redactedArgs` is signed — otherwise a tamperer on the transport/audit
  // path could swap it back to the un-redacted PII and `verifyDecisionSignature`
  // would still return true. `metadata` (pause/originalRule), `compliance` tags,
  // `requiresRole`, and `classifierAdvice` are signed for the same reason: they
  // change what a downstream reader concludes about the decision.
  const fields = [
    'action', 'risk', 'reason', 'rule', 'safeAlternative', 'approvalId', 'decisionId',
    'redactedArgs', 'metadata', 'compliance', 'requiresRole', 'classifierAdvice',
  ] as const;
  const obj: Record<string, unknown> = {};
  for (const f of fields) {
    const v = (d as unknown as Record<string, unknown>)[f];
    if (v !== undefined) obj[f] = v;
  }
  if (d.provenance) {
    obj.provenanceEvidence = d.provenance.evidence.map((e: Evidence) => ({
      source: e.source,
      detail: e.detail,
      weight: e.weight,
      // `confidence` is signed so an audit reader can recompute the weight×confidence
      // that produced the signed score — without it the unsigned confidence is
      // forgeable while the derived score appears verified.
      confidence: e.confidence,
      validators: e.validators,
    }));
  }
  // Override offer is signed so a downstream caller can't flip `overridable`
  // from false to true without invalidating the HMAC.
  if (d.override) {
    obj.override = {
      overridable: d.override.overridable,
      scopedToRule: d.override.scopedToRule,
      blockId: d.override.blockId,
      scrutinyCalls: d.override.scrutinyCalls,
      ttlSeconds: d.override.ttlSeconds,
    };
  }
  // Heightened-scrutiny state is signed too — prevents a caller from claiming
  // their session is NOT under scrutiny to dodge tighter thresholds.
  if (d.heightenedScrutiny) {
    obj.heightenedScrutiny = {
      callsRemaining: d.heightenedScrutiny.callsRemaining,
      triggeredBy: d.heightenedScrutiny.triggeredBy,
      originalBlockId: d.heightenedScrutiny.originalBlockId,
    };
  }
  return stableStringify(obj);
}

export function signDecision(d: PolicyDecision): PolicyDecision {
  const sig = createHmac('sha256', currentSecret()).update(canonical(d)).digest('hex');
  return { ...d, signature: sig };
}

export function verifyDecisionSignature(d: PolicyDecision): boolean {
  if (!d.signature) return false;
  const a = Buffer.from(d.signature, 'hex');
  for (const sec of [currentSecret(), previousSecret()]) {
    if (!sec) continue;
    const expected = createHmac('sha256', sec).update(canonical(d)).digest('hex');
    const b = Buffer.from(expected, 'hex');
    if (a.length === b.length && timingSafeEqual(a, b)) return true;
  }
  return false;
}

/**
 * Tamper-evident signing for `RiskCase` (the artifact-scan analogue of
 * `PolicyDecision`). Defined in `core` so detectors sign with the same secret +
 * rotation machinery as tool-call decisions, but kept structurally typed so
 * `core` does NOT depend on `@jak-shield/risk-detectors` (which depends on
 * `core` — a structural type breaks that cycle cleanly).
 *
 * Signed fields mirror the `PolicyDecision` precedent: the load-bearing verdict
 * (score / action / risk / caseId / artifactId) plus the `provenanceEvidence`
 * projection (the flattened signals). Raw `findings[]` are NOT signed directly
 * — their `disclaimer` strings are non-load-bearing and would bloat the canonical
 * form — but P1-19 binds a sha256 over the load-bearing PROJECTION of findings
 * (`findingsHash`) into the canonical, so a tamperer who edits a finding's score,
 * recommended action, or signals invalidates the signature even though the
 * verdict header is unchanged. Verification recomputes the hash from the LIVE
 * findings and rejects a mismatch.
 */
export interface RiskCaseCanonical {
  artifactId: string;
  score: number;
  recommendedAction: string;
  risk: string;
  safeAlternative?: string;
  caseId: string;
  compliance?: string[];
  provenance?: { evidence: Evidence[] };
  /**
   * P1-19: sha256 over the load-bearing projection of `findings[]` (per-pack
   * detectorPack / score / recommendedAction / safeAlternative / compliance /
   * signals[{source,detail,weight,confidence}]). Bound into the signed canonical
   * by `signRiskCase` and recomputed from the live findings by
   * `verifyRiskCaseSignature` so any finding mutation is detectable. Absent on
   * pre-P1-19 cases (HMAC-only verification, back-compat).
   */
  findingsHash?: string;
}

/**
 * Structural projection of a `RiskFinding`'s load-bearing fields — kept in
 * `core` so `core` does not depend on `@jak-shield/risk-detectors`. Extra
 * finding fields (artifactId, disclaimer) are intentionally NOT hashed:
 * artifactId is constant across a case (already bound via caseId), and
 * disclaimer is non-load-bearing prose.
 */
export interface FindingCanonical {
  detectorPack: string;
  score: number;
  recommendedAction: string;
  safeAlternative?: string;
  compliance?: string[];
  signals: Array<{ source: string; detail: string; weight: number; confidence: number }>;
}

/**
 * P1-19: deterministic sha256 over the load-bearing projection of `findings[]`.
 * Array order is preserved (a reordering is a mutation and must invalidate the
 * signature); keys are sorted by `stableStringify` so field order within a
 * finding does not matter.
 */
export function hashFindings(findings: FindingCanonical[]): string {
  const projection = findings.map((f) => {
    const o: Record<string, unknown> = {
      detectorPack: f.detectorPack,
      score: f.score,
      recommendedAction: f.recommendedAction,
      signals: (f.signals ?? []).map((s) => ({
        source: s.source,
        detail: s.detail,
        weight: s.weight,
        confidence: s.confidence,
      })),
    };
    if (f.safeAlternative !== undefined) o.safeAlternative = f.safeAlternative;
    if (f.compliance !== undefined) o.compliance = f.compliance;
    return o;
  });
  return createHash('sha256').update(stableStringify(projection)).digest('hex');
}

function canonicalRiskCase(c: RiskCaseCanonical): string {
  const obj: Record<string, unknown> = {
    artifactId: c.artifactId,
    score: c.score,
    recommendedAction: c.recommendedAction,
    risk: c.risk,
    caseId: c.caseId,
  };
  if (c.safeAlternative !== undefined) obj.safeAlternative = c.safeAlternative;
  if (c.compliance !== undefined) obj.compliance = c.compliance;
  if (c.provenance) {
    obj.provenanceEvidence = c.provenance.evidence.map((e: Evidence) => ({
      source: e.source,
      detail: e.detail,
      weight: e.weight,
      confidence: e.confidence,
      validators: e.validators,
    }));
  }
  if (c.findingsHash !== undefined) obj.findingsHash = c.findingsHash;
  return stableStringify(obj);
}

export function signRiskCase<C extends RiskCaseCanonical>(c: C): C {
  // P1-19: bind the findings hash into the signed canonical. Read `findings`
  // structurally (core must not depend on risk-detectors); if the caller passed
  // a findingsHash already, honor it, otherwise compute it from the live
  // findings (empty/absent findings → no findingsHash, matching pre-P1-19).
  const liveFindings = (c as { findings?: FindingCanonical[] }).findings;
  const findingsHash = c.findingsHash ?? (liveFindings && liveFindings.length > 0 ? hashFindings(liveFindings) : undefined);
  const sig = createHmac('sha256', currentSecret()).update(canonicalRiskCase({ ...c, findingsHash })).digest('hex');
  return { ...c, findingsHash, signature: sig };
}

export function verifyRiskCaseSignature(c: RiskCaseCanonical & { signature?: string; findings?: FindingCanonical[] }): boolean {
  if (!c.signature) return false;
  // P1-19: recompute the findings hash from the LIVE findings. If the case
  // carries a signed findingsHash, the live hash MUST equal it — else findings
  // were mutated (score edited, signal dropped, order changed) and the case no
  // longer verifies, even if the verdict header is untouched.
  const liveFindingsHash = c.findings && c.findings.length > 0 ? hashFindings(c.findings) : undefined;
  const signedFindingsHash = c.findingsHash;
  const a = Buffer.from(c.signature, 'hex');
  for (const sec of [currentSecret(), previousSecret()]) {
    if (!sec) continue;
    // The canonical at sign time included findingsHash iff it was present. For
    // back-compat with pre-P1-19 cases (no findingsHash), compute the canonical
    // WITHOUT it so the stored signature still matches.
    const canonicalInput = signedFindingsHash !== undefined ? { ...c, findingsHash: signedFindingsHash } : { ...c };
    const expected = createHmac('sha256', sec).update(canonicalRiskCase(canonicalInput)).digest('hex');
    const b = Buffer.from(expected, 'hex');
    if (a.length === b.length && timingSafeEqual(a, b)) {
      if (signedFindingsHash !== undefined && liveFindingsHash !== undefined && signedFindingsHash !== liveFindingsHash) {
        return false;
      }
      return true;
    }
  }
  return false;
}

/**
 * Boot-time assertion. Call from each service entrypoint. Throws if we're
 * running in production but no signing secret has been configured — this
 * prevents an accidental deploy that emits silently-unverifiable decisions.
 */
export function assertSigningSecretReady(): void {
  const env = process.env.NODE_ENV ?? 'development';
  const configured = Boolean(process.env.JAK_SHIELD_DECISION_HMAC ?? process.env.JAK_SHIELD_JWT_SECRET);
  if (env === 'production' && !configured) {
    throw new Error(
      'JAK Shield production boot: JAK_SHIELD_DECISION_HMAC is not set. ' +
      'Refusing to start — decisions would be signed with the dev default. ' +
      'Set JAK_SHIELD_DECISION_HMAC to a high-entropy secret and restart.',
    );
  }
  // Also require the JWT secret to be non-default in production.
  if (env === 'production') {
    const jwt = process.env.JAK_SHIELD_JWT_SECRET;
    if (!jwt || jwt.startsWith('dev-')) {
      throw new Error('JAK Shield production boot: JAK_SHIELD_JWT_SECRET must be set to a non-default value.');
    }
    const cookie = process.env.JAK_SHIELD_COOKIE_SECRET;
    if (!cookie || cookie.startsWith('dev-')) {
      throw new Error('JAK Shield production boot: JAK_SHIELD_COOKIE_SECRET must be set to a non-default value.');
    }
  }
}

export const __TEST_ONLY = { DEV_DEFAULT };
