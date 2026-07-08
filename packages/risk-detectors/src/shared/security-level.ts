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
import { getCurrentSecurityLevel, setCurrentSecurityLevel, saveTenantSecurityLevel } from './store.js';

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

/**
 * P0-7: per-tenant security-level override layer.
 *
 * The base tenants — `undefined`, `'default'` (the durable-settings store's
 * base key), and `'local'` (the local / single-tenant deployment's tenant id,
 * used by makeContext + the API auth fallback + desktop) — all share the
 * process-global `state` singleton + the `getCurrentSecurityLevel()` cache
 * that `loadSettings()` hydrates from the durable sink. This keeps local /
 * single-tenant mode byte-identical (the level survives restart, the existing
 * tests pass unchanged).
 *
 * Any OTHER tenant id (a real multi-tenant HTTP client's tenant) gets its own
 * `{ level, state }` override. A per-tenant override is isolated: tenant A
 * closing its floodgate does NOT lock tenant B. A tenant without an override
 * inherits the base posture (level + metadata + counters + audit trail), so
 * the platform default still applies unless a tenant explicitly overrides it.
 *
 * The decide() hot path threads `req.context.tenantId` through
 * `applySecurityLevelGate` → `getSecurityLevel(tenantId)`, so each tenant's
 * decision uses its own (override or inherited) level.
 */
interface TenantOverride {
  level: SecurityLevel;
  state: SecurityLevelState;
}
const overrides = new Map<string, TenantOverride>();

const BASE_TENANT = 'default';

/** Is `tenantId` one of the base/local pseudo-tenants that share the global state? */
function isBaseTenant(tenantId?: string): boolean {
  return tenantId === undefined || tenantId === BASE_TENANT || tenantId === 'local';
}

function freshState(): SecurityLevelState {
  return { ...initialState, recentBlocked: [], auditTrail: [] };
}

/**
 * Resolve the effective level + state + source-tenant for a read. Tenants
 * without an override inherit the base level + base state. `source` is the
 * tenant whose state counters/audit trail a `recordFloodgateBlock` should
 * write to (the override tenant when one exists, else the base).
 */
function resolveTenant(tenantId?: string): { level: SecurityLevel; state: SecurityLevelState; source: string } {
  if (isBaseTenant(tenantId)) {
    return { level: getCurrentSecurityLevel(), state, source: BASE_TENANT };
  }
  const ov = overrides.get(tenantId as string);
  if (ov) return { level: ov.level, state: ov.state, source: tenantId as string };
  return { level: getCurrentSecurityLevel(), state, source: BASE_TENANT };
}

/** The `Date` constructor + `Date.now` are avoided in module scope; transitions
 *  stamp with `new Date().toISOString()` at call time (runtime, not module
 *  load). Tests inject deterministic clocks by calling `setSecurityLevel`. */
function nowIso(): string {
  return new Date().toISOString();
}

function pushAudit(target: SecurityLevelState, event: AuditEventCanonical): SignedFloodgateAuditEvent {
  const signed = signAuditEvent(event);
  target.auditTrail.push(signed);
  if (target.auditTrail.length > MAX_AUDIT_EVENTS) {
    target.auditTrail.splice(0, target.auditTrail.length - MAX_AUDIT_EVENTS);
  }
  return signed;
}

function emitTransition(
  target: SecurityLevelState,
  from: SecurityLevel,
  to: SecurityLevel,
  reason: string,
  actor: string,
  tenantId: string,
): void {
  const ts = nowIso();
  pushAudit(target, {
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
    pushAudit(target, {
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
    pushAudit(target, {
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

/**
 * Current security level (sync). P0-7: `tenantId` selects the per-tenant
 * override; base tenants (`undefined` / `'default'` / `'local'`) and any tenant
 * without an override inherit the base level. Defaults to the base level so
 * existing no-arg callers (local mode, dashboard, tests) are unchanged.
 */
export function getSecurityLevel(tenantId?: string): SecurityLevel {
  return resolveTenant(tenantId).level;
}

/** Resolve a level string to a valid `SecurityLevel` (falls back to `normal`). */
export function resolveSecurityLevel(level: string): SecurityLevel {
  return (SECURITY_LEVELS as readonly string[]).includes(level) ? (level as SecurityLevel) : 'normal';
}

/**
 * Snapshot of the floodgate/control state for the dashboard + API. P0-7: the
 * level + metadata + blocked-call counter are per-tenant (override, else
 * inherited from the base posture).
 */
export function getFloodgateStatus(tenantId?: string): FloodgateStatus {
  const r = resolveTenant(tenantId);
  return {
    level: r.level,
    locked: r.level === 'floodgate',
    enteredAt: r.state.enteredAt,
    floodgateClosedAt: r.state.floodgateClosedAt,
    reason: r.state.reason,
    changedBy: r.state.changedBy,
    blockedCallCount: r.state.blockedCallCount,
  };
}

/** Resolve the active level's config (used by the decide() gate). P0-7: per-tenant. */
export function getSecurityLevelConfig(tenantId?: string): SecurityLevelConfig {
  return SECURITY_LEVEL_CONFIGS[getSecurityLevel(tenantId)];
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
  const base = isBaseTenant(tenantId);
  const from = getSecurityLevel(tenantId);
  const needReason = to === 'floodgate' || from === 'floodgate';
  if (needReason && (!reason || reason.trim().length < 8)) {
    return null;
  }
  const cleanReason = (reason ?? '').trim() || null;
  const ts = nowIso();

  // P0-7: base tenants mutate the shared base cache + state (durable + restart-
  // safe via the existing store path); non-base tenants mutate an isolated
  // per-tenant override (durable write fire-and-forget; reverts to base on
  // restart, which is the safe direction — a runtime escalation expires).
  let target: SecurityLevelState;
  let auditTenant: string;
  if (base) {
    setCurrentSecurityLevel(to);
    target = state;
    auditTenant = BASE_TENANT;
  } else {
    const tid = tenantId as string;
    let ov = overrides.get(tid);
    if (!ov) {
      ov = { level: from, state: freshState() };
      overrides.set(tid, ov);
    }
    ov.level = to;
    target = ov.state;
    auditTenant = tid;
    // fire-and-forget durable write so a per-tenant level can survive a restart
    // when the durable sink is configured; failures are logged in store.ts.
    void saveTenantSecurityLevel(to, tid);
  }

  target.enteredAt = ts;
  target.changedBy = actor;
  target.reason = cleanReason;
  if (from !== 'floodgate' && to === 'floodgate') {
    target.floodgateClosedAt = ts;
    target.blockedCallCount = 0;
    target.recentBlocked = [];
  } else if (from === 'floodgate' && to !== 'floodgate') {
    target.floodgateClosedAt = null;
  }
  emitTransition(target, from, to, cleanReason ?? '', actor, auditTenant);
  return { from, to, status: getFloodgateStatus(tenantId) };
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
  if (getSecurityLevel(tenantId) !== 'floodgate') return null; // nothing to reopen
  return setSecurityLevel(target, reason, actor, tenantId);
}

/**
 * Record a tool call that the floodgate gate blocked. Increments the counter,
 * pushes to the recent-blocked ring buffer, and emits a signed
 * `FLOODGATE_BLOCKED_CALL` audit event. Called from the decide() gate
 * (policy-engine) on every floodgate block.
 *
 * P0-7: the counter + ring buffer + audit trail belong to the SOURCE tenant —
 * the tenant whose effective level caused the block (the override tenant when
 * one exists, else the base). The signed audit event is still stamped with the
 * CALL's `tenantId`, so the trail records which tenant's call was blocked even
 * when the level was inherited from the base posture.
 */
export function recordFloodgateBlock(call: Omit<FloodgateBlockedCall, 'at'>): void {
  const entry: FloodgateBlockedCall = { ...call, at: nowIso() };
  const target = resolveTenant(call.tenantId).state;
  target.blockedCallCount += 1;
  target.recentBlocked.push(entry);
  if (target.recentBlocked.length > MAX_BLOCKED_CALLS) {
    target.recentBlocked.splice(0, target.recentBlocked.length - MAX_BLOCKED_CALLS);
  }
  pushAudit(target, {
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

/** Recent blocked calls (newest last), copy-out. P0-7: per-tenant (override
 *  else inherited base). No-arg reads the base trail (local mode / dashboard). */
export function getRecentBlockedCalls(tenantId?: string): FloodgateBlockedCall[] {
  return resolveTenant(tenantId).state.recentBlocked.map((c) => ({ ...c }));
}

/** Signed floodgate/security-level audit trail (newest last), copy-out. P0-7:
 *  per-tenant (override else inherited base). */
export function getFloodgateAuditTrail(tenantId?: string): SignedFloodgateAuditEvent[] {
  return resolveTenant(tenantId).state.auditTrail.map((e) => ({ ...e }));
}

/** Verify every event in the trail against its HMAC signature. Returns the
 *  count of events whose signature did NOT verify (0 = trail intact). P0-7:
 *  per-tenant (override else inherited base). */
export function verifyFloodgateAuditTrail(tenantId?: string): { total: number; invalid: number } {
  const trail = resolveTenant(tenantId).state.auditTrail;
  let invalid = 0;
  for (const e of trail) {
    if (!verifyAuditEventSignature(e)) invalid += 1;
  }
  return { total: trail.length, invalid };
}

/** TEST ONLY — reset all in-memory state + the store cache, including the
 *  P0-7 per-tenant override map. */
export function __resetSecurityLevelForTests(): void {
  state = freshState();
  overrides.clear();
  setCurrentSecurityLevel('normal');
}