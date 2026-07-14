import { getPrisma } from '@jak-shield/approval-gateway';
import { AuditChainConflictError, type AuditEntry, type AuditQueryFilter, type AuditSink } from './sink.js';
import type { AuditAction, AuditSeverity } from '@jak-shield/shared';

/**
 * True for a Prisma unique-constraint violation on the audit entry create. We
 * duck-type on `code === 'P2002'` rather than importing `@prisma/client`'s
 * `PrismaClientKnownRequestError` so this package keeps no direct Prisma type
 * dependency (it already lazily pulls Prisma via the approval gateway). P2002
 * is the stable, documented code Prisma throws for a UNIQUE violation.
 */
function isPrismaUniqueViolation(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code: unknown }).code === 'P2002'
  );
}

export class PrismaAuditSink implements AuditSink {
  private prisma = getPrisma();

  async write(entry: AuditEntry): Promise<void> {
    // Ensure the tenant exists (idempotent) — the MCP gateway is sometimes the
    // first writer for a brand-new tenant.
    await this.prisma.tenant.upsert({
      where: { id: entry.tenantId },
      create: { id: entry.tenantId, name: entry.tenantId },
      update: {},
    });
    try {
      await this.prisma.auditLogEntry.create({
        data: {
          id: entry.id,
          tenantId: entry.tenantId,
          userId: entry.userId,
          agentId: entry.agentId,
          action: entry.action,
          severity: entry.severity,
          resource: entry.resource,
          details: entry.details as object,
          timestamp: new Date(entry.timestamp),
          // Review item 12 — persist the tamper-evident chain link + HMAC so the
          // chain survives a restart and can be re-hydrated by lastEntryForTenant.
          // (Previously the logger computed these but the sink dropped them, so the
          // hosted chain reset to genesis on every restart.)
          prevHash: entry.prevHash,
          hash: entry.hash,
        },
      });
    } catch (err) {
      // Cross-process chain-fork detection (audit-chain item 4): the
      // @@unique([tenantId, prevHash]) constraint rejects a second writer that
      // raced the same head. Surface it as the retryable conflict so the logger
      // re-hydrates the head and re-links this entry onto the canonical chain.
      // Any other error (connection, disk, etc.) propagates unchanged and
      // follows the configured fail-open / fail-closed policy.
      if (isPrismaUniqueViolation(err)) {
        throw new AuditChainConflictError(
          `audit chain conflict for tenant ${entry.tenantId}: prevHash ${entry.prevHash} already committed by another writer`,
        );
      }
      throw err;
    }
  }

  async query(filter: AuditQueryFilter): Promise<AuditEntry[]> {
    const where: Record<string, unknown> = {};
    if (filter.tenantId) where.tenantId = filter.tenantId;
    if (filter.action) where.action = filter.action;
    if (filter.severity) where.severity = filter.severity;
    if (filter.since || filter.until) {
      const ts: Record<string, Date> = {};
      if (filter.since) ts.gte = new Date(filter.since);
      if (filter.until) ts.lte = new Date(filter.until);
      where.timestamp = ts;
    }
    type FindMany = Parameters<typeof this.prisma.auditLogEntry.findMany>[0];
    const rows = (await this.prisma.auditLogEntry.findMany({
      where: where as FindMany extends { where?: infer W } ? W : never,
      orderBy: { timestamp: 'desc' },
      take: filter.limit ?? 200,
    })) as Array<{
      id: string;
      tenantId: string;
      userId: string | null;
      agentId: string | null;
      action: string;
      severity: string;
      resource: string | null;
      details: unknown;
      timestamp: Date;
      prevHash: string | null;
      hash: string | null;
    }>;
    return rows.map((r) => ({
      id: r.id,
      tenantId: r.tenantId,
      userId: r.userId ?? undefined,
      agentId: r.agentId ?? undefined,
      action: r.action as AuditAction,
      severity: r.severity as AuditSeverity,
      resource: r.resource ?? undefined,
      details: (r.details ?? {}) as Record<string, unknown>,
      timestamp: r.timestamp.toISOString(),
      prevHash: r.prevHash ?? undefined,
      hash: r.hash ?? undefined,
    }));
  }

  async lastEntryForTenant(tenantId: string): Promise<AuditEntry | null> {
    type FindFirst = Parameters<typeof this.prisma.auditLogEntry.findFirst>[0];
    const row = (await this.prisma.auditLogEntry.findFirst({
      where: { tenantId } as FindFirst extends { where?: infer W } ? W : never,
      orderBy: { timestamp: 'desc' },
    })) as {
      id: string;
      tenantId: string;
      userId: string | null;
      agentId: string | null;
      action: string;
      severity: string;
      resource: string | null;
      details: unknown;
      timestamp: Date;
      prevHash: string | null;
      hash: string | null;
    } | null;
    if (!row) return null;
    return {
      id: row.id,
      tenantId: row.tenantId,
      userId: row.userId ?? undefined,
      agentId: row.agentId ?? undefined,
      action: row.action as AuditAction,
      severity: row.severity as AuditSeverity,
      resource: row.resource ?? undefined,
      details: (row.details ?? {}) as Record<string, unknown>,
      timestamp: row.timestamp.toISOString(),
      prevHash: row.prevHash ?? undefined,
      hash: row.hash ?? undefined,
    };
  }
}
