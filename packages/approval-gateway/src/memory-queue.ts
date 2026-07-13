import { ApprovalStatus } from '@jak-shield/shared';
import type { ApprovalRecord } from '@jak-shield/shared';
import { newApprovalId } from '@jak-shield/core';
import type { ApprovalQueue, CreateApprovalInput, DecideApprovalInput } from './queue.js';
import { ApprovalAlreadyConsumedError } from './queue.js';

const DEFAULT_TTL_SEC = Number(process.env.SHIELD_APPROVAL_TTL_SEC ?? 60 * 60 * 24);

export class InMemoryApprovalQueue implements ApprovalQueue {
  private store = new Map<string, ApprovalRecord>();

  async create(input: CreateApprovalInput): Promise<ApprovalRecord> {
    const id = newApprovalId();
    const now = new Date();
    const ttl = (input.expiresInSeconds ?? DEFAULT_TTL_SEC) * 1000;
    const record: ApprovalRecord = {
      id,
      tenantId: input.tenantId,
      toolName: input.toolName,
      argsRedacted: input.argsRedacted,
      reason: input.reason,
      risk: input.risk,
      status: ApprovalStatus.PENDING,
      requestedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + ttl).toISOString(),
      ...(input.userId !== undefined ? { userId: input.userId } : {}),
      ...(input.argsHash !== undefined ? { argsHash: input.argsHash } : {}),
      ...(input.requestedByApiKeyId !== undefined ? { requestedByApiKeyId: input.requestedByApiKeyId } : {}),
    };
    this.store.set(id, record);
    return record;
  }

  async get(id: string): Promise<ApprovalRecord | null> {
    return this.store.get(id) ?? null;
  }

  async list(tenantId: string, status?: ApprovalStatus, limit = 100): Promise<ApprovalRecord[]> {
    const all = Array.from(this.store.values()).filter((r) => r.tenantId === tenantId);
    const filtered = status ? all.filter((r) => r.status === status) : all;
    return filtered.sort((a, b) => b.requestedAt.localeCompare(a.requestedAt)).slice(0, limit);
  }

  async decide(input: DecideApprovalInput): Promise<ApprovalRecord> {
    const existing = this.store.get(input.id);
    if (!existing) throw new Error(`Approval not found: ${input.id}`);
    const updated: ApprovalRecord = {
      ...existing,
      status: input.status,
      decidedBy: input.decidedBy,
      decidedAt: new Date().toISOString(),
    };
    this.store.set(input.id, updated);
    return updated;
  }

  async expireStale(tenantId: string): Promise<number> {
    const now = Date.now();
    let count = 0;
    for (const [id, record] of this.store.entries()) {
      if (
        record.tenantId === tenantId &&
        record.status === ApprovalStatus.PENDING &&
        record.expiresAt &&
        new Date(record.expiresAt).getTime() < now
      ) {
        this.store.set(id, { ...record, status: ApprovalStatus.EXPIRED, decidedAt: new Date().toISOString() });
        count++;
      }
    }
    return count;
  }

  /**
   * Single-process atomic consume (review item 7): there is no `await` between
   * the guard checks and `this.store.set`, so within one Node event loop no two
   * callers can interleave — the first to reach the set wins and the second sees
   * `consumedAt` set and fails closed. `tenantId` is required so a consume for
   * tenant B cannot consume tenant A's grant (fail closed).
   */
  async consume(id: string, tenantId: string): Promise<ApprovalRecord> {
    const existing = this.store.get(id);
    if (!existing) throw new ApprovalAlreadyConsumedError(`Approval not found: ${id}`);
    if (existing.tenantId !== tenantId) {
      throw new ApprovalAlreadyConsumedError(`Approval ${id} not found for tenant ${tenantId}`);
    }
    if (existing.status !== ApprovalStatus.APPROVED) {
      throw new ApprovalAlreadyConsumedError(`Approval ${id} is ${existing.status}, not APPROVED — cannot consume`);
    }
    if (existing.consumedAt) {
      throw new ApprovalAlreadyConsumedError(`Approval ${id} already consumed — single-use grant replay rejected`);
    }
    const updated: ApprovalRecord = { ...existing, consumedAt: new Date().toISOString() };
    this.store.set(id, updated);
    return updated;
  }
}
