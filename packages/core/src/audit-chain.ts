/**
 * Tamper-evident hash chain for the GENERAL audit log (P1-10).
 *
 * The floodgate/security-level control stream already has its own signed ring
 * buffer (`sign-audit.ts`); the broad operational audit log was previously
 * unsigned and unchained — a tamperer who could rewrite or drop a line left no
 * trace. This module gives those entries both:
 *
 *   - a per-entry HMAC (`hash`) over a canonical form, so any edit to a stored
 *     entry is detectable; and
 *   - a `prevHash` chain, so deletion or reordering of entries within a
 *     session is detectable (each entry's hash incorporates the previous
 *     entry's hash).
 *
 * The chain is maintained in-memory by the logger for a single process
 * session. Across a restart the chain resets to the genesis hash (the per-
 * entry HMAC still detects tampering of any individual entry); a durable cross
 * restart chain would require hydrating `prevHash` from the last persisted
 * entry on boot, which is left as a follow-up. Same secret + rotation machinery
 * as `sign-audit.ts` (`JAK_SHIELD_DECISION_HMAC` / `_PREVIOUS`).
 *
 * Kept structurally typed (`AuditChainEntry`) so `core` does not depend on
 * `@jak-shield/audit-log` (same cycle-break trick as `AuditEventCanonical`).
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

const DEV_DEFAULT = 'dev-decision-hmac';

/** P1-22: the general audit hash chain prefers its own signing key
 *  (`JAK_SHIELD_AUDIT_HMAC`), distinct from the decision stream, then falls
 *  back to the shared secret for single-secret installs (back-compat). */
function currentSecret(): Buffer {
  const env = process.env.JAK_SHIELD_AUDIT_HMAC ?? process.env.JAK_SHIELD_DECISION_HMAC ?? process.env.JAK_SHIELD_JWT_SECRET ?? DEV_DEFAULT;
  return Buffer.from(env, 'utf8');
}

function previousSecret(): Buffer | null {
  const env = process.env.JAK_SHIELD_AUDIT_HMAC_PREVIOUS ?? process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  return env ? Buffer.from(env, 'utf8') : null;
}

function stableStringify(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(',')}]`;
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

/**
 * Structural canonical form for a chained audit entry. `core` consumes this
 * shape; the audit logger projects its `AuditEntry` into it before hashing.
 * `prevHash` and `hash` are excluded from the canonical form (they are the
 * chain output, not inputs).
 */
export interface AuditChainEntry {
  id: string;
  action: string;
  severity: string;
  timestamp: string;
  tenantId: string;
  userId?: string;
  agentId?: string;
  resource?: string;
  details?: Record<string, unknown>;
}

/** Genesis hash for the first entry in a chain (all-zero, fixed). */
export const AUDIT_CHAIN_GENESIS = '0'.repeat(64);

function canonical(e: AuditChainEntry): string {
  const obj: Record<string, unknown> = {
    id: e.id,
    action: e.action,
    severity: e.severity,
    timestamp: e.timestamp,
    tenantId: e.tenantId,
  };
  if (e.userId !== undefined) obj.userId = e.userId;
  if (e.agentId !== undefined) obj.agentId = e.agentId;
  if (e.resource !== undefined) obj.resource = e.resource;
  if (e.details !== undefined) obj.details = e.details;
  return stableStringify(obj);
}

function computeHash(e: AuditChainEntry, prevHash: string, secret: Buffer): string {
  return createHmac('sha256', secret).update(`${canonical(e)}|${prevHash}`).digest('hex');
}

/** Stamp an entry with its chain `prevHash` + HMAC `hash`. */
export function hashAuditEntry<E extends AuditChainEntry>(e: E, prevHash: string = AUDIT_CHAIN_GENESIS): E & { prevHash: string; hash: string } {
  const hash = computeHash(e, prevHash, currentSecret());
  return { ...e, prevHash, hash };
}

export interface AuditChainVerification {
  valid: boolean;
  /** Index of the first entry whose chain link or hash failed (-1 if valid). */
  brokenAtIndex: number;
  /** Why the chain broke at `brokenAtIndex`, if it did. */
  reason?: string;
  verified: number;
}

/**
 * Verify a sequence of chained entries: each entry's `prevHash` must equal the
 * previous entry's `hash` (genesis for the first), and each `hash` must match
 * the recomputed HMAC. Accepts the current OR previous secret (rotation).
 */
export function verifyAuditChainEntries(entries: Array<AuditChainEntry & { prevHash?: string; hash?: string }>): AuditChainVerification {
  let prev = AUDIT_CHAIN_GENESIS;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    if (e.prevHash !== prev) {
      return { valid: false, brokenAtIndex: i, reason: `prevHash mismatch at index ${i}`, verified: i };
    }
    if (!e.hash) {
      return { valid: false, brokenAtIndex: i, reason: `missing hash at index ${i}`, verified: i };
    }
    const a = Buffer.from(e.hash, 'hex');
    let matched = false;
    for (const sec of [currentSecret(), previousSecret()]) {
      if (!sec) continue;
      const expected = computeHash(e, prev, sec);
      const b = Buffer.from(expected, 'hex');
      if (a.length === b.length && timingSafeEqual(a, b)) { matched = true; break; }
    }
    if (!matched) {
      return { valid: false, brokenAtIndex: i, reason: `hash mismatch at index ${i}`, verified: i };
    }
    prev = e.hash;
  }
  return { valid: true, brokenAtIndex: -1, verified: entries.length };
}