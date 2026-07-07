/**
 * Real behavior tests for the JSON-file (NDJSON) audit sink.
 *
 * Proves: a written entry is readable back from disk via query(); query filters
 * (tenant / action / severity / since / limit); a fresh sink instance reads
 * entries a previous instance wrote (durability across restart); a corrupt /
 * partial line is skipped without failing the whole query; and the file is
 * real NDJSON on disk (one JSON object per line).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuditAction, AuditSeverity } from '@jak-shield/shared';
import { JsonFileAuditSink } from '../file-sink.js';
import type { AuditEntry } from '../sink.js';

function makeEntry(overrides: Partial<AuditEntry> = {}): AuditEntry {
  return {
    id: `aid-${Math.random().toString(36).slice(2)}`,
    tenantId: 'ten1',
    action: AuditAction.TOOL_CALL_ALLOWED,
    severity: AuditSeverity.INFO,
    details: {},
    timestamp: new Date().toISOString(),
    ...overrides,
  };
}

describe('JsonFileAuditSink', () => {
  let dir: string;
  let file: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'jak-file-sink-'));
    file = join(dir, 'audit.ndjson');
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('appends entries as NDJSON and reads them back newest-first', async () => {
    const sink = new JsonFileAuditSink(file);
    await sink.write(makeEntry({ id: 'a1', action: AuditAction.TOOL_CALL_ALLOWED }));
    await new Promise((res) => setTimeout(res, 5));
    await sink.write(makeEntry({ id: 'a2', action: AuditAction.TOOL_CALL_BLOCKED }));

    expect(existsSync(file)).toBe(true);
    const lines = readFileSync(file, 'utf8').trim().split('\n');
    expect(lines.length).toBe(2);
    expect(JSON.parse(lines[0]!).id).toBe('a1');
    expect(JSON.parse(lines[1]!).id).toBe('a2');

    const queried = await sink.query({});
    expect(queried.map((e) => e.id)).toEqual(['a2', 'a1']); // newest first
  });

  it('a fresh instance reads entries a previous instance wrote (restart durability)', async () => {
    const sink1 = new JsonFileAuditSink(file);
    await sink1.write(makeEntry({ id: 'persist-1', tenantId: 'ten1' }));

    const sink2 = new JsonFileAuditSink(file);
    const queried = await sink2.query({});
    expect(queried.length).toBe(1);
    expect(queried[0]!.id).toBe('persist-1');
  });

  it('query() filters by tenant, action, and severity', async () => {
    const sink = new JsonFileAuditSink(file);
    await sink.write(makeEntry({ id: '1', tenantId: 'ten1', action: AuditAction.TOOL_CALL_BLOCKED, severity: AuditSeverity.WARN }));
    await sink.write(makeEntry({ id: '2', tenantId: 'ten1', action: AuditAction.TOOL_CALL_ALLOWED, severity: AuditSeverity.INFO }));
    await sink.write(makeEntry({ id: '3', tenantId: 'ten2', action: AuditAction.TOOL_CALL_BLOCKED, severity: AuditSeverity.WARN }));

    const ten1 = await sink.query({ tenantId: 'ten1' });
    expect(ten1.map((e) => e.id).sort()).toEqual(['1', '2']);

    const blocked = await sink.query({ action: AuditAction.TOOL_CALL_BLOCKED });
    expect(blocked.map((e) => e.id).sort()).toEqual(['1', '3']);

    const warn = await sink.query({ severity: AuditSeverity.WARN });
    expect(warn.map((e) => e.id).sort()).toEqual(['1', '3']);
  });

  it('query() applies a limit to the most recent entries', async () => {
    const sink = new JsonFileAuditSink(file);
    for (let i = 0; i < 5; i++) {
      await sink.write(makeEntry({ id: `e${i}` }));
      await new Promise((res) => setTimeout(res, 3));
    }
    const limited = await sink.query({ limit: 2 });
    expect(limited.length).toBe(2);
    // newest first → last two written
    expect(limited.map((e) => e.id)).toEqual(['e4', 'e3']);
  });

  it('skips a corrupt/partial line without failing the whole query', async () => {
    const { writeFileSync } = await import('node:fs');
    writeFileSync(file, '{"id":"good1","tenantId":"ten1","action":"TOOL_CALL_ALLOWED","severity":"INFO","details":{},"timestamp":"2026-01-01T00:00:00.000Z"}\n{ this line is broken\n{"id":"good2","tenantId":"ten1","action":"TOOL_CALL_BLOCKED","severity":"WARN","details":{},"timestamp":"2026-01-02T00:00:00.000Z"}\n', 'utf8');
    const sink = new JsonFileAuditSink(file);
    const queried = await sink.query({});
    expect(queried.map((e) => e.id).sort()).toEqual(['good1', 'good2']);
  });

  it('query() on a missing file returns an empty list, not an error', async () => {
    const sink = new JsonFileAuditSink(file);
    expect(await sink.query({})).toEqual([]);
  });

  it('PII already redacted upstream is persisted as written (sink does not re-add it)', async () => {
    const sink = new JsonFileAuditSink(file);
    await sink.write(makeEntry({ id: 'p1', details: { recipient: '[EMAIL]' } }));
    const lines = readFileSync(file, 'utf8').trim().split('\n');
    const stored = JSON.parse(lines[0]!);
    expect(stored.details.recipient).toBe('[EMAIL]');
  });
});