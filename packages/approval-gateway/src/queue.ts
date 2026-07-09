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
  expireStale(): Promise<number>;
  /**
   * Mark an APPROVED request as consumed by a successful execution. Enforces
   * single-use approval grants: a second execute attempt with the same
   * approvalId is rejected because `consumedAt` is already set. Throws if the
   * approval is missing or not in the APPROVED state.
   */
  consume(id: string): Promise<ApprovalRecord>;
}
