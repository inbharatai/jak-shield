/**
 * File-backed approval queue for the local / desktop / no-Postgres install.
 *
 * The local-first product must survive a restart: a human-in-the-loop approval
 * that an agent is waiting on must NOT vanish because the user rebooted their
 * laptop. The Prisma queue already gives that to hosted deployments; the
 * in-memory queue gives it to nobody. This implementation persists the whole
 * queue to a single JSON file with an atomic temp+rename write, so a crash
 * mid-write leaves the previous file intact.
 *
 * Selected by `getApprovalQueue()` when `JAK_SHIELD_DATA_DIR` is set and
 * `DATABASE_URL` is not. It mirrors `InMemoryApprovalQueue` exactly (same
 * `ApprovalQueue` interface, same ordering, same expiry semantics) — the only
 * difference is durability.
 *
 * Capacity is bounded (default 1000 records, oldest decided records trimmed
 * first) so a long-running desktop install cannot grow the file without limit.
 */
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';
import { dirname, resolve as resolvePath } from 'node:path';
import { ApprovalStatus } from '@jak-shield/shared';
import type { ApprovalRecord } from '@jak-shield/shared';
import { newApprovalId } from '@jak-shield/core';
import { createLogger } from '@jak-shield/shared';
import type { ApprovalQueue, CreateApprovalInput, DecideApprovalInput } from './queue.js';
import { ApprovalAlreadyConsumedError } from './queue.js';

const log = createLogger('approval-gateway:file-queue');

const DEFAULT_TTL_SEC = Number(process.env.SHIELD_APPROVAL_TTL_SEC ?? 60 * 60 * 24);
const MAX_RECORDS = Number(process.env.JAK_SHIELD_APPROVAL_MAX_RECORDS ?? 1000);

interface FileShape {
  records: ApprovalRecord[];
}

export class JsonFileApprovalQueue implements ApprovalQueue {
  readonly name = 'json-file';
  private readonly path: string;
  private cache: FileShape | null = null;
  /**
   * In-process RMW serialization for `consume()` (review item 7). The file
   * queue is the single-process desktop install (one Electron app), so there
   * is no cross-process contender for the JSON file; the race that matters is
   * two concurrent `consume()` calls in THIS process both reading an
   * unconsumed APPROVED record and both writing `consumedAt`. This promise
   * chain serializes the read-check-write so exactly one wins. Cross-process
   * safety would need `proper-lockfile`; intentionally not added (no dep) —
   * the desktop product is single-process.
   */
  private chain: Promise<unknown> = Promise.resolve();
  private runSerialized<T>(task: () => Promise<T>): Promise<T> {
    const run = this.chain.then(task, task);
    this.chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run as Promise<T>;
  }

  constructor(filePath: string) {
    this.path = resolvePath(filePath);
  }

  private defaults(): FileShape {
    return { records: [] };
  }

  private async read(): Promise<FileShape> {
    if (this.cache) return this.cache;
    try {
      const raw = await readFile(this.path, 'utf8');
      const parsed = JSON.parse(raw) as Partial<FileShape>;
      const records = Array.isArray(parsed.records) ? (parsed.records as ApprovalRecord[]) : [];
      this.cache = { records };
      return this.cache;
    } catch {
      // Missing or corrupt file → start empty. A fresh install MUST boot cleanly.
      this.cache = this.defaults();
      return this.cache;
    }
  }

  private async write(shape: FileShape): Promise<void> {
    this.cache = shape;
    await mkdir(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp-${process.pid}`;
    await writeFile(tmp, JSON.stringify(shape, null, 2), 'utf8');
    // Atomic replace — a crash mid-write leaves the old file intact.
    await rename(tmp, this.path);
  }

  /** Bound file growth: drop oldest decided records beyond the cap. */
  private trim(shape: FileShape): FileShape {
    if (shape.records.length <= MAX_RECORDS) return shape;
    const decided = shape.records.filter((r) => r.status !== ApprovalStatus.PENDING);
    const pending = shape.records.filter((r) => r.status === ApprovalStatus.PENDING);
    // Keep all pending; trim oldest decided first.
    const keep = decided
      .sort((a, b) => (b.decidedAt ?? b.requestedAt).localeCompare(a.decidedAt ?? a.requestedAt))
      .slice(0, Math.max(0, MAX_RECORDS - pending.length));
    const trimmed = [...pending, ...keep];
    log.debug(`trimmed approval file to ${trimmed.length} records (cap ${MAX_RECORDS})`);
    return { records: trimmed };
  }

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
    const shape = await this.read();
    await this.write(this.trim({ records: [...shape.records, record] }));
    return record;
  }

  async get(id: string): Promise<ApprovalRecord | null> {
    const shape = await this.read();
    return shape.records.find((r) => r.id === id) ?? null;
  }

  async list(tenantId: string, status?: ApprovalStatus, limit = 100): Promise<ApprovalRecord[]> {
    const shape = await this.read();
    const all = shape.records.filter((r) => r.tenantId === tenantId);
    const filtered = status ? all.filter((r) => r.status === status) : all;
    return filtered.sort((a, b) => b.requestedAt.localeCompare(a.requestedAt)).slice(0, limit);
  }

  async decide(input: DecideApprovalInput): Promise<ApprovalRecord> {
    const shape = await this.read();
    const idx = shape.records.findIndex((r) => r.id === input.id);
    if (idx === -1) throw new Error(`Approval not found: ${input.id}`);
    const updated: ApprovalRecord = {
      ...shape.records[idx]!,
      status: input.status,
      decidedBy: input.decidedBy,
      decidedAt: new Date().toISOString(),
    };
    const records = [...shape.records];
    records[idx] = updated;
    await this.write({ records });
    return updated;
  }

  async expireStale(tenantId: string): Promise<number> {
    const shape = await this.read();
    const now = Date.now();
    let count = 0;
    const records = shape.records.map((r) => {
      if (r.tenantId === tenantId && r.status === ApprovalStatus.PENDING && r.expiresAt && new Date(r.expiresAt).getTime() < now) {
        count++;
        return { ...r, status: ApprovalStatus.EXPIRED, decidedAt: new Date().toISOString() };
      }
      return r;
    });
    if (count > 0) await this.write({ records });
    return count;
  }

  /**
   * Serialized single-use consume (review item 7): the in-process mutex
   * (`runSerialized`) guarantees the read-check-write is atomic, so exactly one
   * of N concurrent callers wins; the rest see `consumedAt` set and fail closed
   * with `ApprovalAlreadyConsumedError`. `tenantId` is required so a consume
   * for tenant B cannot consume tenant A's grant.
   */
  async consume(id: string, tenantId: string): Promise<ApprovalRecord> {
    return this.runSerialized(async () => {
      const shape = await this.read();
      const idx = shape.records.findIndex((r) => r.id === id);
      if (idx === -1) throw new ApprovalAlreadyConsumedError(`Approval not found: ${id}`);
      const existing = shape.records[idx]!;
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
      const records = [...shape.records];
      records[idx] = updated;
      await this.write({ records });
      return updated;
    });
  }
}