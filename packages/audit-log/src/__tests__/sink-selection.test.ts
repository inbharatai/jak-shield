/**
 * Level A regression — `getAuditLogger()` sink selection.
 *
 * This exists to pin the ESM-safety fix for the P0 boot blocker: the previous
 * implementation lazily `require('./prisma-sink.js')` inside `getAuditLogger()`
 * when `DATABASE_URL` was set, which threw `ReferenceError: require is not
 * defined` under ESM and crashed the API at boot in every Postgres-backed
 * deployment. The fix replaces the CommonJS `require` with a static ESM
 * import while keeping `getAuditLogger()` synchronous and preserving the
 * three-way sink selection:
 *   - DATABASE_URL            → PrismaAuditSink (no throw)
 *   - JAK_SHIELD_DATA_DIR     → JsonFileAuditSink
 *   - neither                 → ConsoleAuditSink
 *
 * No real Postgres connection is made here — `PrismaAuditSink` constructs a
 * `PrismaClient` lazily and only connects on first query; we never call
 * write/query, so a non-connecting dummy URL is sufficient to prove SELECTION
 * (the real persistence + restart proof is the Level B CI boot test).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { getAuditLogger, _resetDefaultLoggerForTests } from '../logger.js';
import { ConsoleAuditSink } from '../sink.js';
import { JsonFileAuditSink } from '../file-sink.js';
import { PrismaAuditSink } from '../prisma-sink.js';

// A well-formed but non-connecting URL: PrismaClient construction is lazy
// (connects on first query), and these tests never issue a query, so no
// connection is attempted. Proves selection without a live database.
const DUMMY_DATABASE_URL = 'postgresql://boot-test:boot-test@127.0.0.1:55432/boot_test_dummy';
const DUMMY_DATA_DIR = './audit-sink-selection-test-dir';

describe('getAuditLogger() sink selection (P0 ESM-safety regression)', () => {
  // Snapshot the two env vars the selection reads; restore exactly after.
  let savedDatabaseUrl: string | undefined;
  let savedDataDir: string | undefined;

  beforeEach(() => {
    savedDatabaseUrl = process.env.DATABASE_URL;
    savedDataDir = process.env.JAK_SHIELD_DATA_DIR;
    // Reset the cached singleton so each test re-evaluates selection from env.
    _resetDefaultLoggerForTests();
  });

  afterEach(() => {
    _resetDefaultLoggerForTests();
    if (savedDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = savedDatabaseUrl;
    if (savedDataDir === undefined) delete process.env.JAK_SHIELD_DATA_DIR;
    else process.env.JAK_SHIELD_DATA_DIR = savedDataDir;
  });

  it('selects PrismaAuditSink when DATABASE_URL is set — without throwing (the P0 regression)', () => {
    process.env.DATABASE_URL = DUMMY_DATABASE_URL;
    delete process.env.JAK_SHIELD_DATA_DIR;
    // Must not throw ReferenceError: require is not defined (or anything else).
    const logger = getAuditLogger();
    const sink = (logger as unknown as { sink: unknown }).sink;
    expect(sink).toBeInstanceOf(PrismaAuditSink);
  });

  it('selects JsonFileAuditSink when JAK_SHIELD_DATA_DIR is set and DATABASE_URL is not', () => {
    delete process.env.DATABASE_URL;
    process.env.JAK_SHIELD_DATA_DIR = DUMMY_DATA_DIR;
    const logger = getAuditLogger();
    const sink = (logger as unknown as { sink: unknown }).sink;
    expect(sink).toBeInstanceOf(JsonFileAuditSink);
  });

  it('selects ConsoleAuditSink when neither durable-sink env is set', () => {
    delete process.env.DATABASE_URL;
    delete process.env.JAK_SHIELD_DATA_DIR;
    const logger = getAuditLogger();
    const sink = (logger as unknown as { sink: unknown }).sink;
    expect(sink).toBeInstanceOf(ConsoleAuditSink);
  });

  it('prefers DATABASE_URL (PrismaAuditSink) when both DATABASE_URL and JAK_SHIELD_DATA_DIR are set', () => {
    process.env.DATABASE_URL = DUMMY_DATABASE_URL;
    process.env.JAK_SHIELD_DATA_DIR = DUMMY_DATA_DIR;
    const logger = getAuditLogger();
    const sink = (logger as unknown as { sink: unknown }).sink;
    expect(sink).toBeInstanceOf(PrismaAuditSink);
  });

  it('caches the singleton: a second getAuditLogger() returns the same instance', () => {
    delete process.env.DATABASE_URL;
    delete process.env.JAK_SHIELD_DATA_DIR;
    const first = getAuditLogger();
    const second = getAuditLogger();
    expect(second).toBe(first);
  });
});