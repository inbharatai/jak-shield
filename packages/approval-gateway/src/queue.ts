import { ApprovalStatus, RiskLevel } from '@jak-shield/shared';
import type { ApprovalRecord } from '@jak-shield/shared';

export interface CreateApprovalInput {
  tenantId: string;
  userId?: string;
  agentId?: string;
  toolName: string;
  argsRedacted: Record<string, unknown>;
  reason: string;
  rule?: string;
  risk: RiskLevel;
  expiresInSeconds?: number;
  /**
   * hashArgs(originalArgs) — stored so a signed approval grant can later bind
   * execution to the exact call a human approved. PII-free (truncated hash).
   * Optional only for legacy callers; the decision pipeline always sets it.
   */
  argsHash?: string;
  /**
   * The API key that lodged the request (review item 4 — separation of duties).
   * Persisted so a later decider can be blocked from approving their OWN
   * request. Undefined for session-authenticated requesters.
   */
  requestedByApiKeyId?: string;
}

export interface DecideApprovalInput {
  id: string;
  decidedBy: string;
  status: ApprovalStatus.APPROVED | ApprovalStatus.REJECTED | ApprovalStatus.DEFERRED;
  note?: string;
}

export interface ApprovalQueue {
  create(input: CreateApprovalInput): Promise<ApprovalRecord>;
  get(id: string): Promise<ApprovalRecord | null>;
  list(tenantId: string, status?: ApprovalStatus, limit?: number): Promise<ApprovalRecord[]>;
  decide(input: DecideApprovalInput): Promise<ApprovalRecord>;
  /**
   * Flip this tenant's past-due PENDING approvals to EXPIRED. Scoped to
   * `tenantId` so a TENANT_ADMIN of one tenant cannot expire another tenant's
   * stale pendings (cross-tenant write). The `/expire-stale` route passes the
   * caller's resolved tenant; there is no global-sweep caller.
   */
  expireStale(tenantId: string): Promise<number>;
  /**
   * Atomically mark an APPROVED request as consumed by a successful execution,
   * enforcing single-use approval grants. The atomicity closes the TOCTOU gap
   * between a pre-check read of `consumedAt` and the write: N concurrent callers
   * racing to consume the same grant must result in EXACTLY ONE winner; the rest
   * throw `ApprovalAlreadyConsumedError` (fail closed — covers already-consumed,
   * wrong-tenant, and not-approved, since the conditional update matches only
   * an APPROVED, unconsumed row in `tenantId`).
   *
   * `tenantId` is REQUIRED (review item 7): a consume for tenant B on tenant A's
   * approval must fail closed, not silently consume another tenant's grant.
   */
  consume(id: string, tenantId: string): Promise<ApprovalRecord>;
}

/**
 * Thrown by `consume()` when the conditional single-use update matched zero
 * rows — i.e. the approval is missing, belongs to another tenant, is not
 * APPROVED, or was already consumed by a concurrent winner. Callers should
 * treat this as a single-use-replay rejection (block, do not crash).
 */
export class ApprovalAlreadyConsumedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApprovalAlreadyConsumedError';
  }
}
