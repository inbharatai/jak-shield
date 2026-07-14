import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { newAuditId, hashAuditEntry, AUDIT_CHAIN_GENESIS, verifyAuditChainEntries, type AuditChainEntry } from '@jak-shield/core';
import { redactJsonForPersistence } from '@jak-shield/dlp';
import type { AuditEntry, AuditQueryFilter, AuditSink } from './sink.js';
import { ConsoleAuditSink } from './sink.js';
import { JsonFileAuditSink } from './file-sink.js';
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
  private readonly lastHashByTenant = new Map<string, string>();
  private readonly hydrated = new Set<string>();
  private readonly hydrating = new Map<string, Promise<void>>();
  private readonly writeTailByTenant = new Map<string, Promise<void>>();
  private readonly failClosed: boolean;

  constructor(private readonly sink: AuditSink = new ConsoleAuditSink(), opts: AuditLoggerOptions = {}) {
    this.failClosed = opts.failClosed === true;
  }

  private ensureHydrated(tenantId: string): Promise<void> {
    if (this.hydrated.has(tenantId)) return Promise.resolve();
    let p = this.hydrating.get(tenantId);
    if (!p) {
      p = (async () => {
        try {
          const last = await this.sink.lastEntryForTenant(tenantId);
          if (last?.hash) this.lastHashByTenant.set(tenantId, last.hash);
        } catch (err) {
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

  private serializeTenantWrite<T>(tenantId: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.writeTailByTenant.get(tenantId) ?? Promise.resolve();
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

  async hydrateTenantChain(tenantId: string): Promise<void> {
    await this.ensureHydrated(tenantId);
  }

  async log(input: AuditLogInput, opts: { failClosed?: boolean } = {}): Promise<AuditEntry> {
    const tenantId = input.tenantId;
    const failClosed = this.failClosed || opts.failClosed === true;

    return this.serializeTenantWrite(tenantId, async () => {
      await this.ensureHydrated(tenantId);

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
      const prevHash = this.lastHashByTenant.get(tenantId) ?? AUDIT_CHAIN_GENESIS;
      const chained = hashAuditEntry(base as AuditChainEntry, prevHash);
      const entry: AuditEntry = { ...base, prevHash: chained.prevHash, hash: chained.hash };
      try {
        await this.sink.write(entry);
        this.lastHashByTenant.set(tenantId, chained.hash);
      } catch (err) {
        if (failClosed) throw err;
        console.error('[audit-log] sink.write failed', err);
      }
      return entry;
    });
  }

  async query(filter: AuditQueryFilter): Promise<AuditEntry[]> {
    return this.sink.query(filter);
  }

  static verifyChain(entries: Array<AuditChainEntry & { prevHash?: string; hash?: string }>) {
    return verifyAuditChainEntries(entries);
  }
}

let defaultInstance: AuditLogger | null = null;

export function getAuditLogger(): AuditLogger {
  if (defaultInstance) return defaultInstance;
  if (process.env.DATABASE_URL) {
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
