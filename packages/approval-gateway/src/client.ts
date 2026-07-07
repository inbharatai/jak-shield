import { PrismaClient } from '@prisma/client';
import type { SettingsStore } from '@jak-shield/risk-detectors';
import type { ApprovalQueue } from './queue.js';
import { InMemoryApprovalQueue } from './memory-queue.js';
import { JsonFileApprovalQueue } from './file-queue.js';
import { PrismaApprovalQueue } from './prisma-queue.js';
import { PrismaSettingsStore } from './prisma-settings.js';
import { createLogger } from '@jak-shield/shared';

const log = createLogger('approval-gateway:client');

let prisma: PrismaClient | null = null;
export function getPrisma(): PrismaClient {
  if (!prisma) {
    prisma = new PrismaClient({
      log: process.env.LOG_LEVEL === 'debug' ? ['warn', 'error'] : ['error'],
    });
  }
  return prisma;
}

let queueInstance: ApprovalQueue | null = null;

/**
 * Returns the configured approval queue.
 * Uses Prisma if DATABASE_URL is set, otherwise falls back to in-memory.
 */
export function getApprovalQueue(): ApprovalQueue {
  if (queueInstance) return queueInstance;
  if (process.env.DATABASE_URL) {
    log.info('Using PrismaApprovalQueue (DATABASE_URL configured)');
    queueInstance = new PrismaApprovalQueue();
  } else if (process.env.JAK_SHIELD_DATA_DIR) {
    const file = `${process.env.JAK_SHIELD_DATA_DIR}/approvals.json`;
    log.info(`Using JsonFileApprovalQueue (${file}) — durable local mode, no Postgres`);
    queueInstance = new JsonFileApprovalQueue(file);
  } else {
    log.info('Using InMemoryApprovalQueue (no DATABASE_URL / JAK_SHIELD_DATA_DIR set — non-persistent)');
    queueInstance = new InMemoryApprovalQueue();
  }
  return queueInstance;
}

export function setApprovalQueue(q: ApprovalQueue): void {
  queueInstance = q;
}

let settingsInstance: SettingsStore | null = null;

/**
 * Returns the Prisma-backed durable `SettingsStore` when `DATABASE_URL` is set,
 * otherwise `null` — in which case the caller should let `risk-detectors` pick
 * its own sink (JSON-file via `JAK_SHIELD_SETTINGS_PATH`, else in-memory). The
 * caller injects the result via `setSettingsStore()` and then `loadSettings()`.
 */
export function getDurableSettingsStore(): SettingsStore | null {
  if (settingsInstance) return settingsInstance;
  if (process.env.DATABASE_URL) {
    log.info('Using PrismaSettingsStore (DATABASE_URL configured)');
    settingsInstance = new PrismaSettingsStore();
    return settingsInstance;
  }
  return null;
}

export function setDurableSettingsStore(s: SettingsStore | null): void {
  settingsInstance = s;
}
