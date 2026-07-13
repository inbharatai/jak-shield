import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { AuditAction } from '@jak-shield/shared';
import { AuditLogger, type AuditEntry, type AuditQueryFilter, type AuditSink } from '@jak-shield/audit-log';

const previousHmac = process.env.JAK_SHIELD_DECISION_HMAC;

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'audit-concurrency-regression-secret';
});

afterEach(() => {
  if (previousHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = previousHmac;
});

class ControlledSink implements AuditSink {
  readonly entries: AuditEntry[] = [];
  readonly startedTenants: string[] = [];
  private releaseFirstWrite!: () => void;
  private readonly firstWriteGate = new Promise<void>((resolve) => {
    this.releaseFirstWrite = resolve;
  });
  private firstWriteBlocked = true;

  async write(entry: AuditEntry): Promise<void> {
    this.startedTenants.push(entry.tenantId);
    if (this.firstWriteBlocked) {
      this.firstWriteBlocked = false;
      await this.firstWriteGate;
    }
    this.entries.push(entry);
  }

  releaseFirst(): void {
    this.releaseFirstWrite();
  }

  async query(_filter: AuditQueryFilter): Promise<AuditEntry[]> {
    return this.entries;
  }

  async lastEntryForTenant(tenantId: string): Promise<AuditEntry | null> {
    return [...this.entries].reverse().find((entry) => entry.tenantId === tenantId) ?? null;
  }
}

async function waitFor(predicate: () => boolean): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (predicate()) return;
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
  }
  throw new Error('condition was not reached');
}

describe('audit hash-chain concurrency', () => {
  it('serializes hash calculation and durable writes for the same tenant', async () => {
    const sink = new ControlledSink();
    const logger = new AuditLogger(sink);

    const first = logger.log({ tenantId: 'tenant-a', action: AuditAction.POLICY_DECISION });
    await waitFor(() => sink.startedTenants.length === 1);

    const second = logger.log({ tenantId: 'tenant-a', action: AuditAction.TOOL_CALL_BLOCKED });
    await new Promise<void>((resolve) => setTimeout(resolve, 0));

    // The second write must not enter the sink until the first write has landed.
    // Otherwise both calls can hash against the same previous head and fork.
    expect(sink.startedTenants).toEqual(['tenant-a']);

    sink.releaseFirst();
    const [entry1, entry2] = await Promise.all([first, second]);

    expect(entry2.prevHash).toBe(entry1.hash);
    expect(AuditLogger.verifyChain([entry1, entry2]).valid).toBe(true);
    expect(sink.entries).toEqual([entry1, entry2]);
  });

  it('does not globally serialize independent tenant chains', async () => {
    const sink = new ControlledSink();
    const logger = new AuditLogger(sink);

    const tenantA = logger.log({ tenantId: 'tenant-a', action: AuditAction.POLICY_DECISION });
    await waitFor(() => sink.startedTenants.length === 1);
    const tenantB = logger.log({ tenantId: 'tenant-b', action: AuditAction.POLICY_DECISION });

    // tenant-b has its own lane, so it reaches the sink while tenant-a is paused.
    await waitFor(() => sink.startedTenants.length === 2);
    expect(sink.startedTenants).toEqual(['tenant-a', 'tenant-b']);

    sink.releaseFirst();
    const [entryA, entryB] = await Promise.all([tenantA, tenantB]);
    expect(AuditLogger.verifyChain([entryA]).valid).toBe(true);
    expect(AuditLogger.verifyChain([entryB]).valid).toBe(true);
  });
});
