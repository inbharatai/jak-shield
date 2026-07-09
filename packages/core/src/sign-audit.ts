/**
 * Tamper-evident signing for audit events — the audit analogue of
 * `signDecision`. HMAC-SHA256 over a canonicalized event with the same
 * secret + rotation machinery (`JAK_SHIELD_DECISION_HMAC` /
 * `JAK_SHIELD_DECISION_HMAC_PREVIOUS`).
 *
 * Why this exists separately from `packages/audit-log`: the existing
 * `AuditEntry`/`AuditSink` path is a broad firehose of operational events
 * and is not HMAC-signed. The floodgate/security-level audit trail is a
 * *security-control* stream — a tamperer who could rewrite "floodgate was
 * closed at T by operator X" or drop a `FLOODGATE_BLOCKED_CALL` would cover
 * their tracks during an incident. So these four events
 * (`SECURITY_LEVEL_CHANGED`, `FLOODGATE_ENTERED`, `FLOODGATE_EXITED`,
 * `FLOODGATE_BLOCKED_CALL`) get their own signed ring buffer that the
 * dashboard renders with a "signature verified" indicator.
 *
 * Kept structurally typed (`AuditEventCanonical`) so `core` does not depend
 * on `@jak-shield/audit-log` — same cycle-break trick as `RiskCaseCanonical`.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

const DEV_DEFAULT = 'dev-decision-hmac';

/**
 * P1-22: the security-control audit stream prefers its own signing key
 * (`JAK_SHIELD_AUDIT_HMAC`) so it is cryptographically distinct from the
 * decision stream, then falls back to the shared decision/JWT secret for
 * single-secret installs (back-compat). Rotation via `_PREVIOUS` for both.
 */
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
 * Structural canonical form for a signed audit event. `core` consumes this
 * shape; `policy-engine`'s floodgate-audit module projects its events into
 * it before signing. `signature` is excluded from the canonical form (it is
 * the output, not an input).
 */
export interface AuditEventCanonical {
  /** Stable event id (.ulid-style or uuid). */
  id: string;
  /** AuditAction enum value, e.g. `FLOODGATE_ENTERED`. */
  action: string;
  /** AuditSeverity enum value. */
  severity: string;
  /** ISO timestamp. */
  timestamp: string;
  /** Tenant scope. */
  tenantId: string;
  /** Who/what triggered the event (userId, agentId, or 'system'). */
  actor?: string;
  /** What resource/subject the event concerns (e.g. 'security-level:floodgate'). */
  resource?: string;
  /** Free-form load-bearing payload (level, reason, blocked call summary). */
  details?: Record<string, unknown>;
}

function canonical(e: AuditEventCanonical): string {
  const obj: Record<string, unknown> = {
    id: e.id,
    action: e.action,
    severity: e.severity,
    timestamp: e.timestamp,
    tenantId: e.tenantId,
  };
  if (e.actor !== undefined) obj.actor = e.actor;
  if (e.resource !== undefined) obj.resource = e.resource;
  if (e.details !== undefined) obj.details = e.details;
  return stableStringify(obj);
}

export function signAuditEvent<E extends AuditEventCanonical>(e: E): E & { signature: string } {
  const sig = createHmac('sha256', currentSecret()).update(canonical(e)).digest('hex');
  return { ...e, signature: sig };
}

export function verifyAuditEventSignature(e: AuditEventCanonical & { signature?: string }): boolean {
  if (!e.signature) return false;
  const a = Buffer.from(e.signature, 'hex');
  for (const sec of [currentSecret(), previousSecret()]) {
    if (!sec) continue;
    const expected = createHmac('sha256', sec).update(canonical(e)).digest('hex');
    const b = Buffer.from(expected, 'hex');
    if (a.length === b.length && timingSafeEqual(a, b)) return true;
  }
  return false;
}