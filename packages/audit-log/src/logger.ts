import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { newAuditId, hashAuditEntry, AUDIT_CHAIN_GENESIS, verifyAuditChainEntries, type AuditChainEntry } from '@jak-shield/core';
import { redactJsonForPersistence } from '@jak-shield/dlp';
import type { AuditEntry, AuditQueryFilter, AuditSink } from './sink.js';
import { ConsoleAuditSink } from './sink.js';
import { JsonFileAuditSink } from './file-sink.js';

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
  private lastHash = AUDIT_CHAIN_GENESIS;
  private readonly failClosed: boolean;

  constructor(private readonly sink: AuditSink = new ConsoleAuditSink(), opts: AuditLoggerOptions = {}) {
    this.failClosed = opts.failClosed === true;
  }

  async log(input: AuditLogInput): Promise<AuditEntry> {
    const base: AuditEntry = {
      id: newAuditId(),
      tenantId: input.tenantId,
      userId: input.userId,
      agentId: input.agentId,
      action: input.action,
      severity: input.severity ?? AuditSeverity.INFO,
      resource: input.resource,
      details: redactJsonForPersistence(input.details ?? {}) as Record<string, unknown>,
      timestamp: new Date().toISOString(),
    };
    // P1-10: stamp the entry with the tamper-evident hash chain before it
    // reaches the sink. `hash` = HMAC over the canonical entry + prevHash.
    const chained = hashAuditEntry(base as AuditChainEntry, this.lastHash);
    const entry: AuditEntry = { ...base, prevHash: chained.prevHash, hash: chained.hash };
    try {
      await this.sink.write(entry);
      this.lastHash = chained.hash;
    } catch (err) {
      // Fail-closed callers see the throw; fail-open callers (default) keep the
      // old contract: log to stderr and do not break the calling path.
      if (this.failClosed) throw err;
      // eslint-disable-next-line no-console
      console.error('[audit-log] sink.write failed', err);
    }
    return entry;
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
    // Lazy import so console-only deployments don't pull in @prisma/client.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { PrismaAuditSink } = require('./prisma-sink.js') as typeof import('./prisma-sink.js');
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
