/**
 * Regression coverage for the cross-process audit-chain-fork recovery
 * (audit-chain item 4).
 *
 * The in-process `serializeTenantWrite` lane serializes hash+write for one
 * tenant WITHIN a single process, but it cannot stop a SECOND process from
 * hydrating the same chain head and committing first. When that happens the
 * storage layer's `@@unique([tenantId, prevHash])` rejects the loser's write
 * (Prisma P2002 → `AuditChainConflictError`). The logger MUST then re-hydrate
 * the tenant head from the sink (now the winner's entry) and re-link this
 * entry's `prevHash`/`hash` onto the single canonical chain instead of forking.
 *
 * These tests use a mock sink (no Postgres) so the retry behaviour is fully
 * deterministic and fast. The real storage-layer constraint is validated
 * separately against a throwaway local Postgres (see
 * `packages/approval-gateway/scripts/audit-chain-conflict-pg.mjs`).
 */
import { describe, expect, test } from 'vitest';
import { AUDIT_CHAIN_GENESIS } from '@jak-shield/core';
import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { AuditLogger } from '../logger.js';
import {
  AuditChainConflictError,
  type AuditEntry,
  type AuditSink,
  type AuditQueryFilter,
} from '../sink.js';

/**
 * A mock sink that can simulate a cross-process fork: the first `write` for a
 * tenant is rejected as a conflict, and a "winner" entry (a different entry
 * that committed the same `prevHash` first) is installed as the new head. On
 * the retry the logger re-hydrates (sees the winner), re-links, and the write
 * succeeds.
 */
class ConflictMockSink implements AuditSink {
  readonly entries: AuditEntry[] = [];
  private readonly conflictOnceFor = new Set<string>();

  /** Reject the next write for this tenant once, installing `winner` as head. */
  conflictOnce(tenantId: string, winner: AuditEntry): void {
    this.entries.push(winner);
    this.conflictOnceFor.add(tenantId);
  }

  async write(entry: AuditEntry): Promise<void> {
    if (this.conflictOnceFor.delete(entry.tenantId)) {
      // Another process committed this head first. The loser's row is NOT
      // persisted (P2002 is atomic). Throw the retryable conflict.
      throw new AuditChainConflictError(`mock fork: prevHash ${entry.prevHash} already committed`);
    }
    this.entries.push(entry);
  }

  async query(_filter: AuditQueryFilter): Promise<AuditEntry[]> {
    return [...this.entries];
  }

  async lastEntryForTenant(tenantId: string): Promise<AuditEntry | null> {
    for (let i = this.entries.length - 1; i >= 0; i--) {
      const e = this.entries[i];
      if (e && e.tenantId === tenantId) return e;
    }
    return null;
  }
}

function winnerEntry(tenantId: string, prevHash: string): AuditEntry {
  // A distinct entry a second process committed against the same head. Its
  // `hash` becomes the new canonical head the loser must re-link onto.
  return {
    id: 'winner-id',
    tenantId,
    action: AuditAction.TOOL_CALL_RECEIVED,
    severity: AuditSeverity.INFO,
    details: { source: 'other-process' },
    timestamp: new Date('2026-07-14T00:00:00.000Z').toISOString(),
    prevHash,
    hash: 'winner-hash',
  };
}

describe('audit-chain conflict retry — logger re-links onto the canonical head', () => {
  test('a conflicting write is retried onto the winner\'s head (no fork)', async () => {
    const sink = new ConflictMockSink();
    const logger = new AuditLogger(sink);

    // The tenant's chain currently sits at genesis. A second process races us
    // and commits an entry whose prevHash === genesis first.
    sink.conflictOnce('tenant-a', winnerEntry('tenant-a', AUDIT_CHAIN_GENESIS));

    const entry = await logger.log({
      tenantId: 'tenant-a',
      action: AuditAction.POLICY_DECISION,
      severity: AuditSeverity.INFO,
      details: { decision: 'ALLOW' },
    });

    // CRITICAL: the returned entry must link onto the WINNER's hash, not
    // genesis. If the logger had NOT re-hydrated, entry.prevHash would be
    // AUDIT_CHAIN_GENESIS (a fork — two entries sharing the same prevHash).
    expect(entry.prevHash).toBe('winner-hash');
    expect(entry.hash).not.toBe(entry.prevHash);
    expect(typeof entry.hash).toBe('string');
    expect(entry.hash!.length).toBeGreaterThan(0);

    // The persisted chain is [winner, this-entry], and this-entry.prevHash
    // === winner.hash → a single canonical chain, no fork. (The winner's own
    // hash is a synthetic stand-in for "the other process's entry" — full HMAC
    // validity of the whole chain is proven against real Postgres, not here.)
    const chain = sink.entries;
    expect(chain).toHaveLength(2);
    expect(chain[0]!.id).toBe('winner-id');
    expect(chain[1]!.prevHash).toBe(chain[0]!.hash);
  });

  test('the in-memory tenant head advances to the recovered entry', async () => {
    const sink = new ConflictMockSink();
    const logger = new AuditLogger(sink);
    sink.conflictOnce('tenant-b', winnerEntry('tenant-b', AUDIT_CHAIN_GENESIS));

    const first = await logger.log({
      tenantId: 'tenant-b',
      action: AuditAction.TOOL_CALL_RECEIVED,
      details: { n: 1 },
    });

    // A SECOND log for the same tenant must link onto `first.hash` (the
    // recovered head), proving the head advanced correctly post-conflict and
    // was not left pointing at the winner (which would skip `first`).
    const second = await logger.log({
      tenantId: 'tenant-b',
      action: AuditAction.POLICY_DECISION,
      details: { n: 2 },
    });

    expect(second.prevHash).toBe(first.hash);

    const chain = sink.entries;
    expect(chain).toHaveLength(3); // winner, first, second
    expect(chain[1]!.prevHash).toBe(chain[0]!.hash); // first → winner
    expect(chain[2]!.prevHash).toBe(chain[1]!.hash); // second → first
  });

  test('persistent conflict exhausts retries: fail-open returns an entry, fail-closed throws', async () => {
    // A sink that ALWAYS conflicts — simulates sustained contention that never
    // resolves within the retry bound. The logger must NOT spin forever.
    class AlwaysConflictSink implements AuditSink {
      readonly entries: AuditEntry[] = [];
      async write(_entry: AuditEntry): Promise<void> {
        throw new AuditChainConflictError('persistent mock contention');
      }
      async query(): Promise<AuditEntry[]> {
        return [];
      }
      async lastEntryForTenant(): Promise<AuditEntry | null> {
        return null;
      }
    }

    // Fail-open (default): logs to stderr, returns an entry (the chain link is
    // best-effort under unrecoverable contention — audibility is preserved as
    // the event is still returned to the caller for its own handling).
    const openLogger = new AuditLogger(new AlwaysConflictSink());
    const openEntry = await openLogger.log({
      tenantId: 'tenant-c',
      action: AuditAction.TOOL_CALL_RECEIVED,
      details: {},
    });
    expect(openEntry).toBeDefined();
    expect(openEntry.tenantId).toBe('tenant-c');

    // Fail-closed: the unrecoverable conflict surfaces as a throw.
    const closedLogger = new AuditLogger(new AlwaysConflictSink(), { failClosed: true });
    await expect(
      closedLogger.log({
        tenantId: 'tenant-c',
        action: AuditAction.TOOL_CALL_RECEIVED,
        details: {},
      }),
    ).rejects.toBeInstanceOf(AuditChainConflictError);
  });

  test('a NON-conflict write error is NOT retried (only AuditChainConflictError is retryable)', async () => {
    let writes = 0;
    class GenericErrorSink implements AuditSink {
      async write(): Promise<void> {
        writes++;
        throw new Error('disk full / connection lost');
      }
      async query(): Promise<AuditEntry[]> {
        return [];
      }
      async lastEntryForTenant(): Promise<AuditEntry | null> {
        return null;
      }
    }

    const logger = new AuditLogger(new GenericErrorSink(), { failClosed: true });
    await expect(
      logger.log({
        tenantId: 'tenant-d',
        action: AuditAction.TOOL_CALL_RECEIVED,
        details: {},
      }),
    ).rejects.toThrow('disk full / connection lost');
    // Exactly ONE write attempt — generic errors must not be retried as if they
    // were chain conflicts (retrying a disk-full error would only hammer a
    // broken sink and delay the fail-closed throw).
    expect(writes).toBe(1);
  });
});