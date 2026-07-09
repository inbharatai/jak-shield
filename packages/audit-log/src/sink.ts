import { AuditAction, AuditSeverity, createLogger } from '@jak-shield/shared';

export interface AuditEntry {
  id: string;
  tenantId: string;
  userId?: string;
  agentId?: string;
  action: AuditAction;
  severity: AuditSeverity;
  resource?: string;
  details: Record<string, unknown>;
  timestamp: string;
  /** Tamper-evident hash chain (P1-10): hash of the previous entry. */
  prevHash?: string;
  /** Tamper-evident HMAC over this entry's canonical form + prevHash (P1-10). */
  hash?: string;
}

export interface AuditSink {
  write(entry: AuditEntry): Promise<void>;
  query(filter: AuditQueryFilter): Promise<AuditEntry[]>;
  /**
   * The most recent persisted entry for a tenant (review item 12 — used to
   * boot-hydrate the per-tenant hash chain so it continues across a restart
   * instead of resetting to genesis). Returns null when the tenant has no
   * entries yet. Implementations MUST return the entry with its `hash` populated
   * so the logger can seed `lastHashByTenant`.
   */
  lastEntryForTenant(tenantId: string): Promise<AuditEntry | null>;
}

export interface AuditQueryFilter {
  tenantId?: string;
  action?: AuditAction;
  severity?: AuditSeverity;
  since?: string;
  until?: string;
  limit?: number;
}

const log = createLogger('audit-log:console-sink');

export class ConsoleAuditSink implements AuditSink {
  private entries: AuditEntry[] = [];

  async write(entry: AuditEntry): Promise<void> {
    this.entries.push(entry);
    log.info({ action: entry.action, severity: entry.severity, tenant: entry.tenantId, resource: entry.resource });
  }

  async query(filter: AuditQueryFilter): Promise<AuditEntry[]> {
    let out = this.entries;
    if (filter.tenantId) out = out.filter((e) => e.tenantId === filter.tenantId);
    if (filter.action) out = out.filter((e) => e.action === filter.action);
    if (filter.severity) out = out.filter((e) => e.severity === filter.severity);
    if (filter.since) out = out.filter((e) => e.timestamp >= filter.since!);
    if (filter.until) out = out.filter((e) => e.timestamp <= filter.until!);
    if (filter.limit) out = out.slice(-filter.limit);
    return out;
  }

  async lastEntryForTenant(tenantId: string): Promise<AuditEntry | null> {
    for (let i = this.entries.length - 1; i >= 0; i--) {
      if (this.entries[i]!.tenantId === tenantId) return this.entries[i]!;
    }
    return null;
  }
}
