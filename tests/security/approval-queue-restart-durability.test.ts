import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ApprovalStatus } from '@jak-shield/shared';
import {
  ApprovalAlreadyConsumedError,
  JsonFileApprovalQueue,
} from '@jak-shield/approval-gateway';

describe('P0-2 — JSON approval queue restart durability', () => {
  let dir: string;
  let filePath: string;

  beforeEach(async () => {
    dir = join(tmpdir(), `jak-shield-approval-restart-${Math.random().toString(36).slice(2)}`);
    filePath = join(dir, 'approvals.json');
    await mkdir(dir, { recursive: true });
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  test('pending and approved records survive a fresh queue instance', async () => {
    const firstProcess = new JsonFileApprovalQueue(filePath);
    const pending = await firstProcess.create({
      tenantId: 'tenant-a',
      toolName: 'github.create_issue',
      argsRedacted: { repo: 'octocat/Hello-World', title: 'restart durability' },
      reason: 'human approval required',
      risk: 'HIGH',
      argsHash: 'a'.repeat(64),
    });

    const approved = await firstProcess.decide({
      id: pending.id,
      decidedBy: 'reviewer-1',
      status: ApprovalStatus.APPROVED,
    });
    expect(approved.status).toBe(ApprovalStatus.APPROVED);

    // A new instance has an empty in-memory cache and must hydrate from disk.
    const afterRestart = new JsonFileApprovalQueue(filePath);
    const restored = await afterRestart.get(pending.id);

    expect(restored).not.toBeNull();
    expect(restored?.tenantId).toBe('tenant-a');
    expect(restored?.toolName).toBe('github.create_issue');
    expect(restored?.status).toBe(ApprovalStatus.APPROVED);
    expect(restored?.argsHash).toBe('a'.repeat(64));
    expect(restored?.decidedBy).toBe('reviewer-1');
  });

  test('single-use consumption survives restart and replay remains rejected', async () => {
    const firstProcess = new JsonFileApprovalQueue(filePath);
    const pending = await firstProcess.create({
      tenantId: 'tenant-a',
      toolName: 'slack.post_message',
      argsRedacted: { channel: '#security' },
      reason: 'external side effect',
      risk: 'HIGH',
      argsHash: 'b'.repeat(64),
    });
    await firstProcess.decide({
      id: pending.id,
      decidedBy: 'reviewer-1',
      status: ApprovalStatus.APPROVED,
    });

    const consumed = await firstProcess.consume(pending.id, 'tenant-a');
    expect(consumed.consumedAt).toBeDefined();

    // Recreate the queue to model a process restart. The persisted consumedAt
    // must remain the source of truth and prevent a replay after reboot.
    const afterRestart = new JsonFileApprovalQueue(filePath);
    const restored = await afterRestart.get(pending.id);
    expect(restored?.consumedAt).toBe(consumed.consumedAt);

    await expect(afterRestart.consume(pending.id, 'tenant-a')).rejects.toBeInstanceOf(
      ApprovalAlreadyConsumedError,
    );
  });

  test('tenant scoping remains enforced after restart', async () => {
    const firstProcess = new JsonFileApprovalQueue(filePath);
    const pending = await firstProcess.create({
      tenantId: 'tenant-a',
      toolName: 'github.create_issue',
      argsRedacted: {},
      reason: 'tenant isolation',
      risk: 'HIGH',
      argsHash: 'c'.repeat(64),
    });
    await firstProcess.decide({
      id: pending.id,
      decidedBy: 'reviewer-1',
      status: ApprovalStatus.APPROVED,
    });

    const afterRestart = new JsonFileApprovalQueue(filePath);
    await expect(afterRestart.consume(pending.id, 'tenant-b')).rejects.toBeInstanceOf(
      ApprovalAlreadyConsumedError,
    );

    const stillAvailable = await afterRestart.get(pending.id);
    expect(stillAvailable?.consumedAt).toBeUndefined();
    await expect(afterRestart.consume(pending.id, 'tenant-a')).resolves.toMatchObject({
      id: pending.id,
      tenantId: 'tenant-a',
    });
  });
});
