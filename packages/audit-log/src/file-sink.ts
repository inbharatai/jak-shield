/**
 * Append-only file audit sink for the local / desktop / no-Postgres install.
 *
 * The local-first product must show a real "Activity" history after a restart.
 * The console sink (in-memory array) is wiped on every process exit; the Prisma
 * sink needs Postgres. This sink appends each entry as a line-delimited JSON
 * (NDJSON) record to `<dataDir>/audit.ndjson`, so a desktop install keeps a
 * durable, human-inspectable activity log with zero infrastructure.
 *
 * Append-only is deliberate: audit logs must be append-only by design (an
 * attacker who could rewrite history would). The file is size-bounded by a
 * rotating cap (`JAK_SHIELD_AUDIT_MAX_BYTES`, default 10 MiB): when the file
 * exceeds the cap the oldest lines are trimmed to bring it back under, keeping
 * the most recent activity. Trim happens on the next write after the cap is
 * crossed — never on a partial line.
 *
 * Selected by `getAuditLogger()` when `JAK_SHIELD_DATA_DIR` is set and
 * `DATABASE_URL` is not.
 */
import { appendFile, readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, resolve as resolvePath } from 'node:path';
import { createLogger } from '@jak-shield/shared';
import type { AuditEntry, AuditQueryFilter, AuditSink } from './sink.js';

const log = createLogger('audit-log:file-sink');

const MAX_BYTES = Number(process.env.JAK_SHIELD_AUDIT_MAX_BYTES ?? 10 * 1024 * 1024);

export class JsonFileAuditSink implements AuditSink {
  readonly name = 'json-file';
  private readonly path: string;
  private bytesSinceLastCheck = 0;

  constructor(filePath: string) {
    this.path = resolvePath(filePath);
  }

  private async ensureDir(): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true });
  }

  async write(entry: AuditEntry): Promise<void> {
    await this.ensureDir();
    const line = JSON.stringify(entry) + '\n';
    await appendFile(this.path, line, 'utf8');
    this.bytesSinceLastCheck += Buffer.byteLength(line, 'utf8');
    // Only stat + trim occasionally — not on every write.
    if (this.bytesSinceLastCheck > 256 * 1024) {
      this.bytesSinceLastCheck = 0;
      await this.maybeTrim();
    }
  }

  /** If the file exceeds the cap, rewrite it with only the newest lines. */
  private async maybeTrim(): Promise<void> {
    let raw: string;
    try {
      raw = await readFile(this.path, 'utf8');
    } catch {
      return; // file gone — nothing to trim.
    }
    if (Buffer.byteLength(raw, 'utf8') <= MAX_BYTES) return;
    const lines = raw.split('\n').filter((l) => l.length > 0);
    // Drop oldest lines until we're comfortably under the cap.
    let kept = lines;
    while (kept.length > 1 && Buffer.byteLength(kept.join('\n') + '\n', 'utf8') > MAX_BYTES) {
      kept.shift();
    }
    await writeFile(this.path, kept.join('\n') + '\n', 'utf8');
    log.debug(`rotated audit file to ${kept.length} lines (cap ${MAX_BYTES} bytes)`);
  }

  async query(filter: AuditQueryFilter): Promise<AuditEntry[]> {
    let raw: string;
    try {
      raw = await readFile(this.path, 'utf8');
    } catch {
      return []; // no file yet → no entries.
    }
    let entries: AuditEntry[] = [];
    for (const line of raw.split('\n')) {
      if (!line) continue;
      try {
        entries.push(JSON.parse(line) as AuditEntry);
      } catch {
        // Skip a corrupt/partial line rather than failing the whole query.
      }
    }
    // Newest-first to match the other sinks.
    entries.reverse();
    if (filter.tenantId) entries = entries.filter((e) => e.tenantId === filter.tenantId);
    if (filter.action) entries = entries.filter((e) => e.action === filter.action);
    if (filter.severity) entries = entries.filter((e) => e.severity === filter.severity);
    if (filter.since) entries = entries.filter((e) => e.timestamp >= filter.since!);
    if (filter.until) entries = entries.filter((e) => e.timestamp <= filter.until!);
    if (filter.limit) entries = entries.slice(0, filter.limit);
    return entries;
  }

  async lastEntryForTenant(tenantId: string): Promise<AuditEntry | null> {
    let raw: string;
    try {
      raw = await readFile(this.path, 'utf8');
    } catch {
      return null; // no file yet → no entries.
    }
    // Scan newest-first (file is append-order, so read backwards) and return the
    // first entry whose tenant matches. Avoids parsing the whole file.
    const lines = raw.split('\n');
    for (let i = lines.length - 1; i >= 0; i--) {
      const line = lines[i];
      if (!line) continue;
      try {
        const entry = JSON.parse(line) as AuditEntry;
        if (entry.tenantId === tenantId) return entry;
      } catch {
        // Skip a corrupt/partial line.
      }
    }
    return null;
  }
}