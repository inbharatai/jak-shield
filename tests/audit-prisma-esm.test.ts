import { afterEach, describe, expect, it, vi } from 'vitest';

const originalDatabaseUrl = process.env.DATABASE_URL;
const originalDataDir = process.env.JAK_SHIELD_DATA_DIR;

afterEach(() => {
  vi.resetModules();
  if (originalDatabaseUrl === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = originalDatabaseUrl;
  if (originalDataDir === undefined) delete process.env.JAK_SHIELD_DATA_DIR;
  else process.env.JAK_SHIELD_DATA_DIR = originalDataDir;
});

describe('audit logger ESM sink selection', () => {
  it('constructs the Prisma-backed logger when DATABASE_URL is configured', async () => {
    process.env.DATABASE_URL = 'postgresql://test:test@127.0.0.1:5432/jak_shield_test';
    delete process.env.JAK_SHIELD_DATA_DIR;

    const { getAuditLogger } = await import('../packages/audit-log/src/logger.js');

    expect(() => getAuditLogger()).not.toThrow();
  });
});
