/**
 * Bid-pattern collusion engine tests — real per-tenant bid-history store, no
 * network. Tests inject an `InMemoryBidHistoryStore` via `ctx.bidHistory` for
 * isolation (no env / singleton leakage) and assert the three detection paths:
 * intra-tender shared contact, repeat bidder set across scans, cross-tender
 * shared contact. Plus the honest first-scan + disabled-history notes.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { bidPatternSignals } from '../bid-patterns.js';
import { InMemoryBidHistoryStore, __resetBidHistoryForTests } from '../bid-history.js';
import type { TenderDescriptor } from '../tender-parser.js';
import type { ScanContext } from '../../shared/registry.js';

function ctx(store: InMemoryBidHistoryStore, tenantId = 'tenant-a'): ScanContext {
  return {
    watchlists: { trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] },
    tenantId,
    bidHistory: store,
  };
}

function descriptor(bidders: { name: string; phone?: string; email?: string }[], extra: Partial<TenderDescriptor> = {}): TenderDescriptor {
  return { rawText: '', extractionMethod: 'json', bidders, bidderNames: bidders.map((b) => b.name), ...extra };
}

describe('bidPatternSignals — real collusion engine', () => {
  beforeEach(() => {
    delete process.env.SHIELD_BID_HISTORY_ENABLE;
    __resetBidHistoryForTests();
  });
  afterEach(() => {
    delete process.env.SHIELD_BID_HISTORY_ENABLE;
    __resetBidHistoryForTests();
  });

  it('intra-tender: flags two bidders sharing the same phone (stateless, first scan)', async () => {
    const store = new InMemoryBidHistoryStore();
    const sigs = await bidPatternSignals(
      descriptor([
        { name: 'ABC Constructions', phone: '9876543210' },
        { name: 'XYZ Builders', phone: '9876543210' },
      ]),
      ctx(store),
    );
    const shared = sigs.find((s) => s.source === 'tender-signals:shared-bidder-contact');
    expect(shared).toBeDefined();
    expect(shared!.weight).toBe(0.85);
    expect(shared!.detail).toContain('ABC Constructions');
    expect(shared!.detail).toContain('XYZ Builders');
    // First scan → honest "history accumulating" note (weight 0, not a clean bill).
    expect(sigs.some((s) => s.source === 'tender-signals:bid-history-accumulating')).toBe(true);
  });

  it('intra-tender: flags two bidders sharing the same email', async () => {
    const store = new InMemoryBidHistoryStore();
    const sigs = await bidPatternSignals(
      descriptor([
        { name: 'Alpha Ltd', email: 'owner@alpha.in' },
        { name: 'Beta LLP', email: 'owner@alpha.in' },
      ]),
      ctx(store),
    );
    const shared = sigs.find((s) => s.source === 'tender-signals:shared-bidder-contact');
    expect(shared).toBeDefined();
    expect(shared!.detail).toContain('email');
  });

  it('repeat bidder set: same ≥2 bidders across a prior tender fire on the next scan', async () => {
    const store = new InMemoryBidHistoryStore();
    // First tender — two bidders (different tender fingerprint: different deadline).
    await bidPatternSignals(
      descriptor([{ name: 'ABC Constructions' }, { name: 'XYZ Builders' }], { deadlineISO: '2024-10-01', department: 'Roads' }),
      ctx(store),
    );
    // Second tender — same two bidders reappear together.
    const sigs = await bidPatternSignals(
      descriptor([{ name: 'ABC Constructions' }, { name: 'XYZ Builders' }], { deadlineISO: '2024-12-01', department: 'Roads' }),
      ctx(store),
    );
    const repeat = sigs.find((s) => s.source === 'tender-signals:repeat-bidder-set');
    expect(repeat).toBeDefined();
    expect(repeat!.weight).toBeGreaterThanOrEqual(0.7);
    expect(repeat!.detail).toMatch(/prior tender/i);
  });

  it('cross-tender shared contact: a current bidder phone matches a different past bidder', async () => {
    const store = new InMemoryBidHistoryStore();
    // Past tender: bidder "Old Co" owned phone 9000012345.
    await bidPatternSignals(
      descriptor([{ name: 'Old Co', phone: '9000012345' }], { deadlineISO: '2024-09-01', department: 'Power' }),
      ctx(store),
    );
    // Current tender: a DIFFERENT bidder "New Ventures" uses that same phone.
    const sigs = await bidPatternSignals(
      descriptor([{ name: 'New Ventures', phone: '9000012345' }], { deadlineISO: '2024-12-01', department: 'Power' }),
      ctx(store),
    );
    const cross = sigs.find((s) => s.source === 'tender-signals:cross-tender-shared-contact');
    expect(cross).toBeDefined();
    expect(cross!.weight).toBe(0.6);
    expect(cross!.detail).toContain('New Ventures');
    expect(cross!.detail).toContain('Old Co');
  });

  it('does NOT fire cross-tender when the matching contact belongs to the same bidder', async () => {
    const store = new InMemoryBidHistoryStore();
    await bidPatternSignals(
      descriptor([{ name: 'ABC Constructions', phone: '9111122334' }], { deadlineISO: '2024-09-01' }),
      ctx(store),
    );
    const sigs = await bidPatternSignals(
      descriptor([{ name: 'ABC Constructions', phone: '9111122334' }], { deadlineISO: '2024-12-01' }),
      ctx(store),
    );
    expect(sigs.some((s) => s.source === 'tender-signals:cross-tender-shared-contact')).toBe(false);
  });

  it('persists bids across scans (store grows) and is tenant-scoped', async () => {
    const store = new InMemoryBidHistoryStore();
    await bidPatternSignals(descriptor([{ name: 'A', phone: '9333300000' }], { deadlineISO: '2024-09-01' }), ctx(store, 'tenant-a'));
    await bidPatternSignals(descriptor([{ name: 'B' }], { deadlineISO: '2024-09-02' }), ctx(store, 'tenant-b'));
    const a = await store.loadBids('tenant-a');
    const b = await store.loadBids('tenant-b');
    expect(a.some((r) => r.bidderName === 'A')).toBe(true);
    expect(b.some((r) => r.bidderName === 'B')).toBe(true);
    // Tenant isolation: tenant-a history does not contain tenant-b's bidder.
    expect(a.some((r) => r.bidderName === 'B')).toBe(false);
  });

  it('SHIELD_BID_HISTORY_ENABLE=0 disables history read/write; emits honest note', async () => {
    process.env.SHIELD_BID_HISTORY_ENABLE = '0';
    const store = new InMemoryBidHistoryStore();
    const sigs = await bidPatternSignals(
      descriptor([{ name: 'A', phone: '9000000001' }, { name: 'B', phone: '9000000001' }]),
      ctx(store),
    );
    // Intra-tender stateless check STILL fires (no history needed).
    expect(sigs.some((s) => s.source === 'tender-signals:shared-bidder-contact')).toBe(true);
    // History is off → honest note, and the store is untouched.
    expect(sigs.some((s) => s.source === 'tender-signals:bid-history-not-assessed')).toBe(true);
    expect(await store.loadBids()).toHaveLength(0);
  });

  it('re-scan of the same tender upserts (no duplicate records, no self-match)', async () => {
    const store = new InMemoryBidHistoryStore();
    const d = descriptor([{ name: 'A' }, { name: 'B' }], { deadlineISO: '2024-09-01', department: 'Roads' });
    await bidPatternSignals(d, ctx(store));
    await bidPatternSignals(d, ctx(store));
    const all = await store.loadBids('tenant-a');
    // Two bidders → two records; re-scan upserts (no duplication).
    expect(all).toHaveLength(2);
    expect(all.every((r) => r.appearances === 2)).toBe(true);
    // A re-scan must not treat the SAME tender as a "prior tender" for repeat-set.
    const sigs = await bidPatternSignals(d, ctx(store));
    expect(sigs.some((s) => s.source === 'tender-signals:repeat-bidder-set')).toBe(false);
  });
});