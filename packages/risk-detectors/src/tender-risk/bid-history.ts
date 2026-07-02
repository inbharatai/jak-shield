/**
 * Per-tenant bid-history store — the offline memory `bid-patterns.ts` learns
 * from. Every scanned tender contributes its bidder set to this store; future
 * scans query it to detect repeat bidder sets (bid rotation) and cross-tender
 * shared contacts. No external key, no network — fully real + offline.
 *
 * Backing mirrors the `SettingsStore` pattern so behaviour is consistent:
 *   - `InMemoryBidHistoryStore`  — default; no I/O; tests / bench / CLI.
 *   - `JsonFileBidHistoryStore`  — dep-free durable backing for local MCP / CLI
 *     / desktop. Activated by `JAK_SHIELD_BID_HISTORY_PATH`. Atomic
 *     (temp-file + rename), like the JSON-file settings sink.
 *   - a Prisma/Postgres-backed sink can be injected from `@jak-shield/approval-gateway`
 *     for hosted multi-process deployments via `setBidHistoryStore()`.
 *
 * Determinism: the benchmark + CI set `SHIELD_BID_HISTORY_ENABLE=0` so a scan
 * neither reads nor writes history (it stays stateless + reproducible). The
 * gate defaults ON in production so the engine accumulates knowledge over time.
 */
import { promises as fs } from 'node:fs';
import { dirname, resolve as resolvePath } from 'node:path';
import { createHash } from 'node:crypto';

/** A single bidder as declared in a tender (name + best-effort contact). */
export interface Bidder {
  name: string;
  phone?: string;
  email?: string;
}

/** One row of bid history: a bidder observed on a particular tender. Re-scans
 *  of the same tender upsert (increment `appearances`) rather than duplicate. */
export interface BidRecord {
  /** Stable id = hash(tenderFingerprint + normalized bidder name). */
  bidId: string;
  tenantId: string;
  /** Hash of (tenant + department + deadline + sorted bidder names) — groups
   *  records that belong to the same tender so repeat-bidder-set detection can
   *  reconstruct past tender bidder sets. */
  tenderFingerprint: string;
  department?: string;
  deadlineISO?: string;
  bidderName: string;
  bidderPhone?: string;
  bidderEmail?: string;
  estimatedValue?: number;
  /** Times this tender+bidder row has been seen (re-scans increment it). */
  appearances: number;
  firstSeenISO: string;
  lastSeenISO: string;
}

/** Pluggable durable backing for bid history. The optional `tenantId` scopes a
 *  single sink to many tenants; single-tenant sinks accept and ignore it. */
export interface BidHistoryStore {
  readonly name: string;
  loadBids(tenantId?: string): Promise<BidRecord[]>;
  /** Upsert by `bidId`: existing → increment appearances + update lastSeen; new
   *  → append. Implementations must be safe to call concurrently. */
  saveBid(record: BidRecord, tenantId?: string): Promise<void>;
  reset(tenantId?: string): Promise<void>;
}

/** Whether bid-history read/write is enabled for the process. ON by default in
 *  production; the bench + CI set `SHIELD_BID_HISTORY_ENABLE=0` to stay
 *  stateless + deterministic. */
export function bidHistoryEnabled(): boolean {
  return process.env.SHIELD_BID_HISTORY_ENABLE !== '0';
}

export function normalizeBidderName(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9\s]/g, '').replace(/\s+/g, ' ').trim();
}

/** Fingerprint a tender (tenant + department + deadline + sorted bidders) so
 *  re-scans of the same tender upsert instead of duplicate. */
export function tenderFingerprint(opts: {
  tenantId: string;
  department?: string;
  deadlineISO?: string;
  bidderNames: string[];
}): string {
  const canon = [
    opts.tenantId,
    (opts.department ?? '').toLowerCase().trim(),
    opts.deadlineISO ?? '',
    [...opts.bidderNames].map(normalizeBidderName).filter(Boolean).sort().join(','),
  ].join('|');
  return createHash('sha256').update(canon).digest('hex').slice(0, 24);
}

export function bidIdFor(fingerprint: string, bidderName: string): string {
  return createHash('sha256').update(`${fingerprint}|${normalizeBidderName(bidderName)}`).digest('hex').slice(0, 24);
}

/* -------------------------------------------------------------------------- */
/* In-memory sink (default)                                                   */
/* -------------------------------------------------------------------------- */

export class InMemoryBidHistoryStore implements BidHistoryStore {
  readonly name = 'in-memory';
  private records: BidRecord[] = [];

  async loadBids(tenantId?: string): Promise<BidRecord[]> {
    if (tenantId === undefined) return [...this.records];
    return this.records.filter((r) => r.tenantId === tenantId);
  }
  async saveBid(record: BidRecord, _tenantId?: string): Promise<void> {
    const existing = this.records.find((r) => r.bidId === record.bidId);
    if (existing) {
      existing.appearances += 1;
      existing.lastSeenISO = record.lastSeenISO;
      // Contacts may be refined on a re-scan; keep the most-complete version.
      if (record.bidderPhone && !existing.bidderPhone) existing.bidderPhone = record.bidderPhone;
      if (record.bidderEmail && !existing.bidderEmail) existing.bidderEmail = record.bidderEmail;
    } else {
      this.records.push({ ...record });
    }
  }
  async reset(tenantId?: string): Promise<void> {
    if (tenantId === undefined) {
      this.records = [];
    } else {
      this.records = this.records.filter((r) => r.tenantId !== tenantId);
    }
  }
}

/* -------------------------------------------------------------------------- */
/* JSON-file sink (local / CLI / desktop — dep-free durable)                  */
/* -------------------------------------------------------------------------- */

export class JsonFileBidHistoryStore implements BidHistoryStore {
  readonly name = 'json-file';
  private readonly path: string;
  private cache: BidRecord[] | null = null;

  constructor(path: string) {
    this.path = resolvePath(path);
  }

  private async read(): Promise<BidRecord[]> {
    if (this.cache) return this.cache;
    try {
      const raw = await fs.readFile(this.path, 'utf8');
      const parsed = JSON.parse(raw);
      this.cache = Array.isArray(parsed) ? (parsed as BidRecord[]) : [];
      return this.cache;
    } catch {
      // Missing/corrupt file → start empty (a fresh install must boot cleanly).
      this.cache = [];
      return this.cache;
    }
  }

  private async write(records: BidRecord[]): Promise<void> {
    this.cache = records;
    await fs.mkdir(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp-${process.pid}`;
    await fs.writeFile(tmp, JSON.stringify(records, null, 2), 'utf8');
    await fs.rename(tmp, this.path); // atomic replace
  }

  async loadBids(tenantId?: string): Promise<BidRecord[]> {
    const all = await this.read();
    if (tenantId === undefined) return [...all];
    return all.filter((r) => r.tenantId === tenantId);
  }
  async saveBid(record: BidRecord, _tenantId?: string): Promise<void> {
    const records = await this.read();
    const idx = records.findIndex((r) => r.bidId === record.bidId);
    if (idx >= 0) {
      records[idx]!.appearances += 1;
      records[idx]!.lastSeenISO = record.lastSeenISO;
      if (record.bidderPhone && !records[idx]!.bidderPhone) records[idx]!.bidderPhone = record.bidderPhone;
      if (record.bidderEmail && !records[idx]!.bidderEmail) records[idx]!.bidderEmail = record.bidderEmail;
    } else {
      records.push({ ...record });
    }
    await this.write(records);
  }
  async reset(tenantId?: string): Promise<void> {
    const records = await this.read();
    if (tenantId === undefined) {
      await this.write([]);
    } else {
      await this.write(records.filter((r) => r.tenantId !== tenantId));
    }
  }
}

/* -------------------------------------------------------------------------- */
/* Singleton + injection seam                                                 */
/* -------------------------------------------------------------------------- */

let active: BidHistoryStore | null = null;

/** The active bid-history sink. Resolution: injected (`setBidHistoryStore`) >
 *  `JAK_SHIELD_BID_HISTORY_PATH` JSON-file > in-memory default. */
export function getBidHistoryStore(): BidHistoryStore {
  if (active) return active;
  const path = process.env.JAK_SHIELD_BID_HISTORY_PATH;
  if (path && path.trim()) {
    active = new JsonFileBidHistoryStore(path);
  } else {
    active = new InMemoryBidHistoryStore();
  }
  return active;
}

/** Inject a durable sink (e.g. a Prisma-backed store from approval-gateway at
 *  boot). Subsequent `getBidHistoryStore()` calls return it. */
export function setBidHistoryStore(store: BidHistoryStore): void {
  active = store;
}

/** Internal: clear the singleton so the next `getBidHistoryStore()` re-resolves
 *  from the env. TEST ONLY. */
export function __resetBidHistoryForTests(): void {
  active = null;
}

/** Resolve which store a scan should use: an explicit per-scan store from the
 *  `ScanContext` (test isolation), otherwise the process singleton. */
export function resolveBidHistoryStore(explicit?: BidHistoryStore): BidHistoryStore {
  return explicit ?? getBidHistoryStore();
}