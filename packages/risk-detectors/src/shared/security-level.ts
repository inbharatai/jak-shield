/**
 * Security level + Floodgate Mode — the decision-layer hardening posture.
 *
 * DISTINCT from `PolicyMode` (which tunes the artifact-scan layer). A security
 * level tightens how the tool-call `decide()` pipeline treats a request:
 *
 *   normal    — default behaviour (the existing engine, unchanged)
 *   strict    — escalate HIGH-risk ALLOWs to REQUIRES_APPROVAL
 *   paranoid  — hard-block DESTRUCTIVE; escalate WRITE / EXTERNAL_SIDE_EFFECT
 *               ALLOWs to REQUIRES_APPROVAL
 *   floodgate — emergency hard lock: every non-READ_ONLY path is BLOCKed,
 *               no pause, no override, no approval path open
 *
 * `floodgate` IS the "closed floodgate" state. The dashboard's emergency
 * "Close Floodgate" button calls `closeFloodgate()`; "Reopen" calls
 * `reopenFloodgate()`. `getFloodgateStatus().locked` is `level === 'floodgate'`.
 *
 * This module owns:
 *   - the level type + configs (which risk classes each level blocks/escalates)
 *   - the in-memory state (enteredAt, reason, changedBy, blocked-call ring
 *     buffer, signed audit ring buffer)
 *   - the transition operations that emit SIGNED audit events
 *     (`SECURITY_LEVEL_CHANGED`, `FLOODGATE_ENTERED`, `FLOODGATE_EXITED`,
 *     `FLOODGATE_BLOCKED_CALL`) — signed with the same HMAC secret + rotation
 *     as `PolicyDecision` so the audit trail is tamper-evident.
 *
 * The level itself is persisted via the `SettingsStore` cache
 * (`getCurrentSecurityLevel`/`setCurrentSecurityLevel` in `store.ts`) so a
 * restart while the floodgate is closed does NOT silently lift the lockdown —
 * that is a safety property. The transition metadata (reason, timestamps,
 * blocked count, audit trail) is in-process state; the signed audit ring
 * buffer is queryable via the API/dashboard.
 */
import { AuditAction, AuditSeverity, ToolRiskClass } from '@jak-shield/shared';
import { newAuditId, signAuditEvent, verifyAuditEventSignature, type AuditEventCanonical } from '@jak-shield/core';
import type { SecurityLevel, FloodgateStatus } from './types.js';
import { getCurrentSecurityLevel, setCurrentSecurityLevel } from './store.js';

export const SECURITY_LEVELS: SecurityLevel[] = ['normal', 'strict', 'paranoid', 'floodgate'];

/** Risk classes the floodgate hard-blocks (everything except pure reads). */
export const FLOODGATE_BLOCKED_RISK_CLASSES: ReadonlySet<ToolRiskClass> = new Set([
  ToolRiskClass.WRITE,
  ToolRiskClass.EXTERNAL_SIDE_EFFECT,
  ToolRiskClass.DESTRUCTIVE,
]);

/** Risk classes `paranoid` hard-blocks (irreversible / external harm). */
export const PARANOID_BLOCKED_RISK_CLASSES: ReadonlySet<ToolRiskClass> = new Set([
  ToolRiskClass.DESTRUCTIVE,
]);

/** Risk classes `paranoid` escalates to REQUIRES_APPROVAL. */
export const PARANOID_APPROVAL_RISK_CLASSES: ReadonlySet<ToolRiskClass> = new Set([
  ToolRiskClass.WRITE,
  ToolRiskClass.EXTERNAL_SIDE_EFFECT,
]);

export interface SecurityLevelConfig {
  level: SecurityLevel;
  description: string;
  /** Risk classes hard-blocked at this level (regardless of rule outcome). */
  blockedRiskClasses: ReadonlySet<ToolRiskClass>;
  /** Risk classes escalated ALLOW → REQUIRES_APPROVAL at this level. */
  approvalRiskClasses: ReadonlySet<ToolRiskClass>;
  /** Risk level at/above which an ALLOW is escalated to REQUIRES_APPROVAL. */
  approvalEscalationRisk: 'none' | 'HIGH' | 'CRITICAL';
}

export const SECURITY_LEVEL_CONFIGS: Record<SecurityLevel, SecurityLevelConfig> = {
  normal: {
    level: 'normal',
    description: 'Default posture — the deterministic engine runs unchanged.',
    blockedRiskClasses: new Set(),
    approvalRiskClasses: new Set(),
    approvalEscalationRisk: 'none',
  },
  strict: {
    level: 'strict',
    description: 'Tightened — HIGH-risk ALLOWs escalate to REQUIRES_APPROVAL.',
    blockedRiskClasses: new Set(),
    approvalRiskClasses: new Set(),
    approvalEscalationRisk: 'HIGH',
  },
  paranoid: {
    level: 'paranoid',
    description: 'High alert — DESTRUCTIVE paths hard-blocked; WRITE + external side effects need approval.',
    blockedRiskClasses: PARANOID_BLOCKED_RISK_CLASSES,
    approvalRiskClasses: PARANOID_APPROVAL_RISK_CLASSES,
    approvalEscalationRisk: 'none',
  },
  floodgate: {
    level: 'floodgate',
    description: 'Emergency hard lock — every non-read-only execution path is closed. No pause, no override, no approval.',
    blockedRiskClasses: FLOODGATE_BLOCKED_RISK_CLASSES,
    approvalRiskClasses: new Set(),
    approvalEscalationRisk: 'none',
  },
};

/** A blocked call recorded while the floodgate is closed. */
export interface FloodgateBlockedCall {
  /** ISO timestamp of the blocked call. */
  at: string;
  /** Tool that was blocked. */
  toolName: string;
  /** Risk class of the tool. */
  riskClass: ToolRiskClass;
  /** The rule that the gate applied (`floodgate-blocked-call` or the original). */
  rule: string;
  /** Tenant scope. */
  tenantId: string;
  /** Short reason string. */
  reason: string;
}

/** A signed audit event in the floodgate/security-level trail. */
export type SignedFloodgateAuditEvent = AuditEventCanonical & { signature: string };

const MAX_BLOCKED_CALLS = 100;
const MAX_AUDIT_EVENTS = 200;

interface SecurityLevelState {
  enteredAt: string | null;
  floodgateClosedAt: string | null;
  reason: string | null;
  changedBy: string | null;
  blockedCallCount: number;
  recentBlocked: FloodgateBlockedCall[];
  auditTrail: SignedFloodgateAuditEvent[];
}

const initialState: SecurityLevelState = {
  enteredAt: null,
  floodgateClosedAt: null,
  reason: null,
  changedBy: null,
  blockedCallCount: 0,
  recentBlocked: [],
  auditTrail: [],
};

let state: SecurityLevelState = { ...initialState, recentBlocked: [], auditTrail: [] };

/** The `Date` constructor + `Date.now` are avoided in module scope; transitions
 *  stamp with `new Date().toISOString()` at call time (runtime, not module
 *  load). Tests inject deterministic clocks by calling `setSecurityLevel`. */
function nowIso(): string {
  return new Date().toISOString();
}

function pushAudit(event: AuditEventCanonical): SignedFloodgateAuditEvent {
  const signed = signAuditEvent(event);
  state.auditTrail.push(signed);
  if (state.auditTrail.length > MAX_AUDIT_EVENTS) {
    state.auditTrail.splice(0, state.auditTrail.length - MAX_AUDIT_EVENTS);
  }
  return signed;
}

function emitTransition(
  from: SecurityLevel,
  to: SecurityLevel,
  reason: string,
  actor: string,
  tenantId: string,
): void {
  const ts = nowIso();
  pushAudit({
    id: newAuditId(),
    action: AuditAction.SECURITY_LEVEL_CHANGED,
    severity: AuditSeverity.INFO,
    timestamp: ts,
    tenantId,
    actor,
    resource: `security-level:${to}`,
    details: { from, to, reason },
  });
  if (from !== 'floodgate' && to === 'floodgate') {
    pushAudit({
      id: newAuditId(),
      action: AuditAction.FLOODGATE_ENTERED,
      severity: AuditSeverity.CRITICAL,
      timestamp: ts,
      tenantId,
      actor,
      resource: 'floodgate',
      details: { from, to, reason },
    });
  } else if (from === 'floodgate' && to !== 'floodgate') {
    pushAudit({
      id: newAuditId(),
      action: AuditAction.FLOODGATE_EXITED,
      severity: AuditSeverity.WARN,
      timestamp: ts,
      tenantId,
      actor,
      resource: 'floodgate',
      details: { from, to, reason },
    });
  }
}

/** Current security level (sync, from the store cache). */
export function getSecurityLevel(): SecurityLevel {
  return getCurrentSecurityLevel();
}

/** Resolve a level string to a valid `SecurityLevel` (falls back to `normal`). */
export function resolveSecurityLevel(level: string): SecurityLevel {
  return (SECURITY_LEVELS as readonly string[]).includes(level) ? (level as SecurityLevel) : 'normal';
}

/** Snapshot of the floodgate/control state for the dashboard + API. */
export function getFloodgateStatus(): FloodgateStatus {
  const level = getSecurityLevel();
  return {
    level,
    locked: level === 'floodgate',
    enteredAt: state.enteredAt,
    floodgateClosedAt: state.floodgateClosedAt,
    reason: state.reason,
    changedBy: state.changedBy,
    blockedCallCount: state.blockedCallCount,
  };
}

/** Resolve the active level's config (used by the decide() gate). */
export function getSecurityLevelConfig(): SecurityLevelConfig {
  return SECURITY_LEVEL_CONFIGS[getSecurityLevel()];
}

export interface SetSecurityLevelResult {
  from: SecurityLevel;
  to: SecurityLevel;
  status: FloodgateStatus;
}

/**
 * Set the security level. Updates the sync cache + write-throughs to the
 * durable sink, stamps transition metadata, and emits signed audit events.
 * `reason` is required for the `floodgate` level (the lockdown must be
 * justified) and for any exit from `floodgate` (the reopen must be
 * justified); returns `null` to signal a validation failure so callers can
 * map it to an HTTP 400 / MCP error rather than throwing across the sync
 * decide() path.
 */
export function setSecurityLevel(
  to: SecurityLevel,
  reason: string | null,
  actor: string,
  tenantId = 'default',
): SetSecurityLevelResult | null {
  const from = getSecurityLevel();
  const needReason = to === 'floodgate' || from === 'floodgate';
  if (needReason && (!reason || reason.trim().length < 8)) {
    return null;
  }
  const cleanReason = (reason ?? '').trim() || null;
  setCurrentSecurityLevel(to);
  const ts = nowIso();
  state.enteredAt = ts;
  state.changedBy = actor;
  state.reason = cleanReason;
  if (from !== 'floodgate' && to === 'floodgate') {
    state.floodgateClosedAt = ts;
    state.blockedCallCount = 0;
    state.recentBlocked = [];
  } else if (from === 'floodgate' && to !== 'floodgate') {
    state.floodgateClosedAt = null;
  }
  emitTransition(from, to, cleanReason ?? '', actor, tenantId);
  return { from, to, status: getFloodgateStatus() };
}

/** Emergency close — jump straight to `floodgate`. Reason required. */
export function closeFloodgate(reason: string, actor: string, tenantId = 'default'): SetSecurityLevelResult | null {
  return setSecurityLevel('floodgate', reason, actor, tenantId);
}

/** Reopen the floodgate — drop to a lower level (default `paranoid`). Reason
 *  required (the reopen of an emergency lockdown must be justified). */
export function reopenFloodgate(
  reason: string,
  actor: string,
  target: SecurityLevel = 'paranoid',
  tenantId = 'default',
): SetSecurityLevelResult | null {
  if (getSecurityLevel() !== 'floodgate') return null; // nothing to reopen
  return setSecurityLevel(target, reason, actor, tenantId);
}

/**
 * Record a tool call that the floodgate gate blocked. Increments the counter,
 * pushes to the recent-blocked ring buffer, and emits a signed
 * `FLOODGATE_BLOCKED_CALL` audit event. Called from the decide() gate
 * (policy-engine) on every floodgate block.
 */
export function recordFloodgateBlock(call: Omit<FloodgateBlockedCall, 'at'>): void {
  const entry: FloodgateBlockedCall = { ...call, at: nowIso() };
  state.blockedCallCount += 1;
  state.recentBlocked.push(entry);
  if (state.recentBlocked.length > MAX_BLOCKED_CALLS) {
    state.recentBlocked.splice(0, state.recentBlocked.length - MAX_BLOCKED_CALLS);
  }
  pushAudit({
    id: newAuditId(),
    action: AuditAction.FLOODGATE_BLOCKED_CALL,
    severity: AuditSeverity.WARN,
    timestamp: entry.at,
    tenantId: call.tenantId,
    actor: 'decide-gate',
    resource: `tool:${call.toolName}`,
    details: {
      toolName: call.toolName,
      riskClass: call.riskClass,
      rule: call.rule,
      reason: call.reason,
    },
  });
}

/** Recent blocked calls (newest last), copy-out. */
export function getRecentBlockedCalls(): FloodgateBlockedCall[] {
  return state.recentBlocked.map((c) => ({ ...c }));
}

/** Signed floodgate/security-level audit trail (newest last), copy-out. */
export function getFloodgateAuditTrail(): SignedFloodgateAuditEvent[] {
  return state.auditTrail.map((e) => ({ ...e }));
}

/** Verify every event in the trail against its HMAC signature. Returns the
 *  count of events whose signature did NOT verify (0 = trail intact). */
export function verifyFloodgateAuditTrail(): { total: number; invalid: number } {
  let invalid = 0;
  for (const e of state.auditTrail) {
    if (!verifyAuditEventSignature(e)) invalid += 1;
  }
  return { total: state.auditTrail.length, invalid };
}

/** TEST ONLY — reset all in-memory state + the store cache. */
export function __resetSecurityLevelForTests(): void {
  state = { ...initialState, recentBlocked: [], auditTrail: [] };
  setCurrentSecurityLevel('normal');
}