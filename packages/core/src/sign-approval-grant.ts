/**
 * Tamper-evident approval grants — the missing link that joins a human
 * approval to a later tool execution.
 *
 * Problem this closes (P0-3): `decide()` can return REQUIRES_APPROVAL and the
 * approval queue can record a human APPROVED verdict, but nothing bound the
 * later *execution* to that approval. A caller could claim "this call was
 * approved" with no proof, or replay an approval for different args. This
 * module issues an HMAC-SHA256 grant over the exact {approvalId, toolName,
 * argsHash, tenantId, decisionId, expiry, nonce} a human approved, so the
 * execution path can verify (1) the grant was minted by this service, (2) it
 * is for the exact tool + args that were approved, (3) it belongs to the same
 * tenant, (4) it has not expired, and (5) (with the queue's `consume()`) it is
 * single-use.
 *
 * The grant carries `argsHash` (not raw args) so it contains no PII and so the
 * caller must resubmit the original args at execute time; the execution path
 * recomputes `hashArgs(submittedArgs)` and requires it to equal the signed
 * `argsHash` — a grant issued for approval X cannot authorize a different call.
 *
 * Secret + rotation: reuses the decision-signing secret
 * (`JAK_SHIELD_DECISION_HMAC` / `_PREVIOUS`) so a single rotation window covers
 * both decisions and grants, and `assertSigningSecretReady()` already gates
 * production boot.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';
import { hashArgs } from './hash.js';
import { newId } from './ids.js';
import { currentSecret, previousSecret } from './sign-decision.js';

export interface ApprovalGrant {
  approvalId: string;
  toolName: string;
  /** hashArgs(originalArgs) — binds the grant to the exact approved args. */
  argsHash: string;
  tenantId: string;
  decisionId?: string;
  /** ISO timestamp; the execution path rejects grants past this time. */
  expiresAt: string;
  /** Single-use token; consumed via the approval queue's `consume()`. */
  nonce: string;
  signature: string;
}

/** Inputs needed to mint a grant at the moment a human APPROVES a request. */
export interface CreateApprovalGrantInput {
  approvalId: string;
  toolName: string;
  /** The original (pre-redaction) args the caller will resubmit at execute time. */
  args: Record<string, unknown>;
  tenantId: string;
  decisionId?: string;
  /** Grant lifetime in seconds. Default 300 (5 min). Bounded — never unbounded. */
  ttlSeconds?: number;
}

/** Inputs the execution path checks the grant against (the resubmitted call). */
export interface VerifyApprovalGrantInput {
  toolName: string;
  /** The args the caller is asking to execute now. */
  args: Record<string, unknown>;
  tenantId: string;
}

export type ApprovalGrantVerifyResult = { ok: true } | { ok: false; reason: string };

const DEFAULT_GRANT_TTL_SECONDS = 300;
const MAX_GRANT_TTL_SECONDS = 3600;

function canonical(g: Omit<ApprovalGrant, 'signature'>): string {
  const obj: Record<string, unknown> = {
    approvalId: g.approvalId,
    toolName: g.toolName,
    argsHash: g.argsHash,
    tenantId: g.tenantId,
    expiresAt: g.expiresAt,
    nonce: g.nonce,
  };
  if (g.decisionId !== undefined) obj.decisionId = g.decisionId;
  return stableStringify(obj);
}

function stableStringify(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(',')}]`;
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

function sign(g: Omit<ApprovalGrant, 'signature'>): string {
  return createHmac('sha256', currentSecret()).update(canonical(g)).digest('hex');
}

export function createApprovalGrant(input: CreateApprovalGrantInput): ApprovalGrant {
  return createApprovalGrantFromHash({
    approvalId: input.approvalId,
    toolName: input.toolName,
    argsHash: hashArgs(input.args),
    tenantId: input.tenantId,
    ...(input.decisionId !== undefined ? { decisionId: input.decisionId } : {}),
    ttlSeconds: input.ttlSeconds,
  });
}

/**
 * Mint a grant from a precomputed `argsHash` (the value stored on the approval
 * record at request time). Used by the approvals `/:id/decide` endpoint, which
 * has the stored hash but not the raw args (raw args are never persisted — only
 * the PII-free truncated hash is).
 */
export interface CreateApprovalGrantFromHashInput {
  approvalId: string;
  toolName: string;
  argsHash: string;
  tenantId: string;
  decisionId?: string;
  ttlSeconds?: number;
}

export function createApprovalGrantFromHash(input: CreateApprovalGrantFromHashInput): ApprovalGrant {
  const ttl = Math.min(Math.max(input.ttlSeconds ?? DEFAULT_GRANT_TTL_SECONDS, 1), MAX_GRANT_TTL_SECONDS);
  const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
  const base: Omit<ApprovalGrant, 'signature'> = {
    approvalId: input.approvalId,
    toolName: input.toolName,
    argsHash: input.argsHash,
    tenantId: input.tenantId,
    ...(input.decisionId !== undefined ? { decisionId: input.decisionId } : {}),
    expiresAt,
    nonce: newId('gnonce'),
  };
  return { ...base, signature: sign(base) };
}

export function verifyApprovalGrant(grant: ApprovalGrant, expected: VerifyApprovalGrantInput): ApprovalGrantVerifyResult {
  if (!grant || typeof grant !== 'object' || !grant.signature) {
    return { ok: false, reason: 'malformed_grant' };
  }
  // 1. Signature authentic + not tampered (accept current or previous secret).
  const a = Buffer.from(grant.signature, 'hex');
  const base: Omit<ApprovalGrant, 'signature'> = {
    approvalId: grant.approvalId,
    toolName: grant.toolName,
    argsHash: grant.argsHash,
    tenantId: grant.tenantId,
    ...(grant.decisionId !== undefined ? { decisionId: grant.decisionId } : {}),
    expiresAt: grant.expiresAt,
    nonce: grant.nonce,
  };
  let sigOk = false;
  for (const sec of [currentSecret(), previousSecret()]) {
    if (!sec) continue;
    const expected = createHmac('sha256', sec).update(canonical(base)).digest('hex');
    const b = Buffer.from(expected, 'hex');
    if (a.length === b.length && timingSafeEqual(a, b)) { sigOk = true; break; }
  }
  if (!sigOk) return { ok: false, reason: 'invalid_signature' };

  // 2. Tenant match — a grant from tenant A cannot authorize tenant B's call.
  if (grant.tenantId !== expected.tenantId) return { ok: false, reason: 'tenant_mismatch' };

  // 3. Tool match.
  if (grant.toolName !== expected.toolName) return { ok: false, reason: 'tool_mismatch' };

  // 4. Args match — the resubmitted call must be the exact approved call.
  if (grant.argsHash !== hashArgs(expected.args)) return { ok: false, reason: 'args_mismatch' };

  // 5. Not expired.
  const exp = Date.parse(grant.expiresAt);
  if (!Number.isFinite(exp) || exp <= Date.now()) return { ok: false, reason: 'expired' };

  return { ok: true };
}