import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { newAuditId, hashAuditEntry, AUDIT_CHAIN_GENESIS, verifyAuditChainEntries, type AuditChainEntry } from '@jak-shield/core';
import { redactJsonForPersistence } from '@jak-shield/dlp';
import type { AuditEntry, AuditQueryFilter, AuditSink } from './sink.js';
import { AuditChainConflictError, ConsoleAuditSink } from './sink.js';
import { JsonFileAuditSink } from './file-sink.js';
// Static ESM import. The previous code lazily `require('./prisma-sink.js')`
// from inside getAuditLogger() when DATABASE_URL was set, but this package is
// `"type": "module"` (ESM) — there is no CommonJS `require` at runtime, so that
// call threw `ReferenceError: require is not defined` and crashed the API at
// boot in every Postgres-backed deployment profile (self-hosted-single-tenant
// and hosted-multi-tenant). A static import is ESM-safe and is the documented
// fix. The eager-load trade-off this removes (the lazy require existed "so
// console-only deployments don't pull in @prisma/client") is already moot:
// @jak-shield/approval-gateway's barrel re-exports `getPrisma` from
// `./client.js`, which top-level imports `@prisma/client`, so any consumer
// that imports the approval gateway already loads @prisma/client. Note that
// importing PrismaAuditSink does NOT construct a PrismaClient —
// `getPrisma()` runs only when an instance is created, which happens only on
// the DATABASE_URL branch below, so console-only deployments still pay no
// Prisma *connection* cost.
import { PrismaAuditSink } from './prisma-sink.js';

export interface AuditLogInput {
  tenantId: string;
  action: AuditAction;
  severity?: AuditSeverity;
  userId?: string;
  agentId?: string;
  resource?: string;
  details?: Record<string, unknown>;
}

export interface AuditLoggerOptions {
  /**
   * When true, a sink write failure REJECTS the `log()` call (throws) instead
   * of being swallowed — fail-closed for callers that must not proceed
   * unaudited. Default false: the broad operational log stays fail-open so an
   * audit-store outage does not break tool execution. Emergency control-plane
   * writes (e.g. floodgate close) intentionally stay fail-open: an audit-store
   * outage during an incident must not block the lockdown.
   */
  failClosed?: boolean;
}

export class AuditLogger {
  // Review item 12 — per-tenant chain heads. The OLD code kept a SINGLE
  // `lastHash` shared across all tenants, so tenant A's entry hash became
  // tenant B's entry prevHash: the chains were entangled, breaking tenant
  // isolation in the audit trail (a tenant could only verify its chain by
  // holding another tenant's entries, and deleting a tenant-A entry broke
  // tenant-B's chain). Each tenant now has its own chain head.
  private readonly lastHashByTenant = new Map<string, string>();
  private readonly hydrated = new Set<string>();
  private readonly hydrating = new Map<string, Promise<void>>();
  /**
   * Tail promise for each tenant's write lane. Hash calculation and sink
   * persistence must be one serialized operation: without this lane, two
   * concurrent calls can read the same chain head and create sibling entries
   * with the same `prevHash`, permanently forking the durable audit chain.
   * Different tenants retain independent lanes and can write concurrently.
   */
  private readonly writeTailByTenant = new Map<string, Promise<void>>();
  private readonly failClosed: boolean;

  constructor(private readonly sink: AuditSink = new ConsoleAuditSink(), opts: AuditLoggerOptions = {}) {
    this.failClosed = opts.failClosed === true;
  }

  /**
   * Lazily hydrate a tenant's chain head from the durable sink on first use,
   * so the chain CONTINUES across a restart instead of resetting to genesis
   * (review item 12). Per-tenant promise dedup serializes concurrent first
   * logs for the same tenant. Hydration failure is non-fatal: the chain starts
   * from genesis for this session (the per-entry HMAC still detects tampering
   * of any individual entry); we never block a log on hydration.
   */
  private ensureHydrated(tenantId: string): Promise<void> {
    if (this.hydrated.has(tenantId)) return Promise.resolve();
    let p = this.hydrating.get(tenantId);
    if (!p) {
      p = (async () => {
        try {
          const last = await this.sink.lastEntryForTenant(tenantId);
          if (last?.hash) this.lastHashByTenant.set(tenantId, last.hash);
        } catch (err) {
          // eslint-disable-next-line no-console
          console.error('[audit-log] chain hydration failed for tenant', tenantId, err);
        } finally {
          this.hydrated.add(tenantId);
          this.hydrating.delete(tenantId);
        }
      })();
      this.hydrating.set(tenantId, p);
    }
    return p;
  }

  /** Run one hash-and-write operation after the tenant's previous operation. */
  private serializeTenantWrite<T>(tenantId: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.writeTailByTenant.get(tenantId) ?? Promise.resolve();
    // The lane must remain usable after either a fail-open or fail-closed error.
    const result = previous.catch(() => undefined).then(operation);
    const tail = result.then(() => undefined, () => undefined);
    this.writeTailByTenant.set(tenantId, tail);
    void tail.then(() => {
      if (this.writeTailByTenant.get(tenantId) === tail) {
        this.writeTailByTenant.delete(tenantId);
      }
    });
    return result;
  }

  /** Explicitly seed a tenant's chain head (eager boot hydration). */
  async hydrateTenantChain(tenantId: string): Promise<void> {
    await this.ensureHydrated(tenantId);
  }

  async log(input: AuditLogInput, opts: { failClosed?: boolean } = {}): Promise<AuditEntry> {
    const tenantId = input.tenantId;
    // Per-call failClosed overrides the logger default UP (stricter) only — a
    // call can opt into fail-closed; it cannot weaken a fail-closed logger.
    const failClosed = this.failClosed || opts.failClosed === true;

    return this.serializeTenantWrite(tenantId, async () => {
      await this.ensureHydrated(tenantId);

      // `base` is the immutable content of this audit event — id, timestamp and
      // the redacted details are fixed for the event regardless of how many
      // conflict retries it takes to land on the canonical chain. Only the chain
      // link (prevHash) and the derived HMAC (hash) change across retries, both
      // recomputed from the re-hydrated tenant head below.
      const base: AuditEntry = {
        id: newAuditId(),
        tenantId,
        userId: input.userId,
        agentId: input.agentId,
        action: input.action,
        severity: input.severity ?? AuditSeverity.INFO,
        resource: input.resource,
        details: redactJsonForPersistence(input.details ?? {}) as Record<string, unknown>,
        timestamp: new Date().toISOString(),
      };

      // Cross-process chain-fork recovery (audit-chain item 4). Within this
      // process the serializeTenantWrite lane serializes hash+write so two
      // concurrent calls never race the SAME head. But a SECOND process can
      // hydrate the same head and commit first; the sink's
      // @@unique([tenantId, prevHash]) then rejects our write as a fork
      // (AuditChainConflictError). We recover by re-hydrating the tenant head
      // (now the winner's entry), recomputing this entry's prevHash/hash onto
      // the canonical chain, and retrying. Bounded retries: under sustained
      // contention from N processes each retry re-links onto the new head; if we
      // cannot land within CHAIN_CONFLICT_MAX_RETRIES attempts the chain is
      // genuinely contended and we follow the configured failure policy rather
      // than spinning forever. The id is reused across retries because a P2002
      // is atomic — the rejected row is never persisted, so the id stays free.
      const CHAIN_CONFLICT_MAX_RETRIES = 8;
      for (let attempt = 0; ; attempt++) {
        // P1-10: stamp the entry with the tamper-evident hash chain before it
        // reaches the sink. `hash` = HMAC over the canonical entry + prevHash
        // (the per-tenant chain head, or genesis for the tenant's first entry).
        const prevHash = this.lastHashByTenant.get(tenantId) ?? AUDIT_CHAIN_GENESIS;
        const chained = hashAuditEntry(base as AuditChainEntry, prevHash);
        const entry: AuditEntry = { ...base, prevHash: chained.prevHash, hash: chained.hash };
        try {
          await this.sink.write(entry);
          // Advance ONLY this tenant's chain head, and only on a successful write
          // (a failed write must not advance the chain — the next entry would link
          // to a hash the sink never persisted).
          this.lastHashByTenant.set(tenantId, chained.hash);
          return entry;
        } catch (err) {
          if (err instanceof AuditChainConflictError && attempt < CHAIN_CONFLICT_MAX_RETRIES) {
            // Another writer committed this head first. Re-hydrate from the sink
            // (lastEntryForTenant → the winner's entry) so the next attempt links
            // onto the single canonical chain instead of forking again.
            this.hydrated.delete(tenantId);
            await this.ensureHydrated(tenantId);
            continue;
          }
          // Fail-closed callers see the throw; fail-open callers (default) keep the
          // old contract: log to stderr and do not break the calling path. This
          // branch also covers a conflict that exhausted retries — treated as a
          // normal write failure rather than a silent fork.
          if (failClosed) throw err;
          // eslint-disable-next-line no-console
          console.error('[audit-log] sink.write failed', err);
          return entry;
        }
      }
    });
  }

  async query(filter: AuditQueryFilter): Promise<AuditEntry[]> {
    return this.sink.query(filter);
  }

  /** Verify the hash chain of a sequence of entries (deletion/tamper check). */
  static verifyChain(entries: Array<AuditChainEntry & { prevHash?: string; hash?: string }>) {
    return verifyAuditChainEntries(entries);
  }
}

let defaultInstance: AuditLogger | null = null;

export function getAuditLogger(): AuditLogger {
  if (defaultInstance) return defaultInstance;
  if (process.env.DATABASE_URL) {
    // ESM-safe: PrismaAuditSink is a static import (see top of file). The
    // prior CommonJS `require()` here threw `ReferenceError: require is not
    // defined` under ESM and crashed boot in every Postgres-backed profile.
    defaultInstance = new AuditLogger(new PrismaAuditSink());
  } else if (process.env.JAK_SHIELD_DATA_DIR) {
    const file = `${process.env.JAK_SHIELD_DATA_DIR}/audit.ndjson`;
    defaultInstance = new AuditLogger(new JsonFileAuditSink(file));
  } else {
    defaultInstance = new AuditLogger();
  }
  return defaultInstance;
}

export function setAuditLogger(logger: AuditLogger): void {
  defaultInstance = logger;
}

/**
 * Test-only: clear the cached default logger so a test can re-exercise
 * `getAuditLogger()` sink selection under a different environment without
 * process reload. Not for production use — it intentionally drops the cached
 * instance (and any in-memory chain head) the next selection rebuilds fresh.
 */
export function _resetDefaultLoggerForTests(): void {
  defaultInstance = null;
}
