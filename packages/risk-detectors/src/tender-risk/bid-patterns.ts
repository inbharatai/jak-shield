/**
 * Historical bid-pattern analysis — REAL offline engine that learns over time.
 *
 * Every scanned tender contributes its bidder set to a per-tenant bid-history
 * store (`bid-history.ts`); future scans query that history to detect:
 *   1. INTRA-TENDER shared contact — two bidders in THIS tender share a phone
 *      or email (a single contact behind two "competing" bidders = strong
 *      collusion / shell-bidder signal). Stateless, fires on the first scan.
 *   2. REPEAT BIDDER SET — the same group of ≥2 bidders has appeared together
 *      in a prior tender (bid rotation / cartel recurrence). Needs history.
 *   3. CROSS-TENDER shared contact — a current bidder's phone/email matches a
 *      DIFFERENT bidder's contact seen in a prior tender. Needs history.
 *
 * Honest by construction:
 *   - When `SHIELD_BID_HISTORY_ENABLE=0` (bench / CI) the engine neither reads
 *     nor writes history — only the stateless intra-tender check can fire, so
 *     runs stay deterministic. (The bench also has no bidder-bearing tender
 *     scenarios, so this pack returns [] there regardless.)
 *   - Store I/O failures are swallowed: persistence never throws into the pack.
 *     If history can't be loaded, only intra-tender signals fire + a weight-0
 *     "history not assessed" note is emitted — never a false "no collusion".
 *   - A first scan with no history emits no cross-tender signals; the disclaimer
 *     states the history is still accumulating.
 */
import type { RiskSignal } from '../shared/types.js';
import type { ScanContext } from '../shared/registry.js';
import type { TenderDescriptor } from './tender-parser.js';
import {
  bidHistoryEnabled,
  bidIdFor,
  normalizeBidderName,
  resolveBidHistoryStore,
  tenderFingerprint,
  type BidRecord,
} from './bid-history.js';

/** Build `BidRecord`s for the current tender's bidders. */
function recordsForTender(d: TenderDescriptor, tenantId: string, stamp: string): BidRecord[] {
  const bidders = d.bidders ?? [];
  const bidderNames = bidders.map((b) => b.name);
  const fp = tenderFingerprint({ tenantId, department: d.department, deadlineISO: d.deadlineISO, bidderNames });
  return bidders.map((b) => ({
    bidId: bidIdFor(fp, b.name),
    tenantId,
    tenderFingerprint: fp,
    department: d.department,
    deadlineISO: d.deadlineISO,
    bidderName: b.name,
    bidderPhone: b.phone,
    bidderEmail: b.email,
    estimatedValue: d.estimatedValue,
    appearances: 1,
    firstSeenISO: stamp,
    lastSeenISO: stamp,
  }));
}

/** 1. Intra-tender shared contact — two bidders in THIS tender share a phone or
 *  email. The strongest stateless collusion signal (one contact behind two
 *  "competing" bidders). */
function intraTenderSharedContact(d: TenderDescriptor): RiskSignal[] {
  const bidders = d.bidders ?? [];
  const out: RiskSignal[] = [];
  for (let i = 0; i < bidders.length; i++) {
    for (let j = i + 1; j < bidders.length; j++) {
      const a = bidders[i]!;
      const b = bidders[j]!;
      if (a.phone && b.phone && a.phone.replace(/\D/g, '') === b.phone.replace(/\D/g, '')) {
        out.push({
          source: 'tender-signals:shared-bidder-contact',
          weight: 0.85,
          detail: `Bidders "${a.name}" and "${b.name}" share the same phone (${a.phone}) — a single contact behind two "competing" bidders`,
          confidence: 0.85,
          validators: ['bidder-phone-overlap'],
          sample: `${a.phone} → ${a.name}, ${b.name}`,
        });
      }
      if (a.email && b.email && a.email.toLowerCase() === b.email.toLowerCase()) {
        out.push({
          source: 'tender-signals:shared-bidder-contact',
          weight: 0.85,
          detail: `Bidders "${a.name}" and "${b.name}" share the same email (${a.email}) — a single contact behind two "competing" bidders`,
          confidence: 0.85,
          validators: ['bidder-email-overlap'],
          sample: `${a.email} → ${a.name}, ${b.name}`,
        });
      }
    }
  }
  return out;
}

/** 2. Repeat bidder set — ≥2 of this tender's bidders appeared together in a
 *  prior tender (group history by tenderFingerprint). */
function repeatBidderSetSignals(d: TenderDescriptor, history: BidRecord[], currentFingerprint: string): RiskSignal[] {
  const current = new Set((d.bidders ?? []).map((b) => normalizeBidderName(b.name)));
  if (current.size < 2) return [];
  // Group past records by tender (fingerprint), excluding the current tender.
  const byTender = new Map<string, Set<string>>();
  for (const r of history) {
    if (r.tenderFingerprint === currentFingerprint) continue; // ignore re-scan of same tender
    const set = byTender.get(r.tenderFingerprint) ?? new Set<string>();
    set.add(normalizeBidderName(r.bidderName));
    byTender.set(r.tenderFingerprint, set);
  }
  let coappearances = 0;
  let exampleTender = '';
  for (const [fp, pastBidders] of byTender) {
    let overlap = 0;
    for (const name of pastBidders) if (current.has(name)) overlap++;
    if (overlap >= 2) {
      coappearances++;
      if (!exampleTender) exampleTender = fp;
    }
  }
  if (coappearances === 0) return [];
  const weight = coappearances >= 3 ? 0.8 : coappearances === 2 ? 0.75 : 0.7;
  return [
    {
      source: 'tender-signals:repeat-bidder-set',
      weight,
      detail: `${coappearances} prior tender(s) share ≥2 of this tender's bidders — recurring bidder set (bid rotation / cartel shape)`,
      confidence: 0.75,
      validators: ['bid-history-repeat-set'],
      sample: `${coappearances} prior tender(s) (e.g. ${exampleTender.slice(0, 12)})`,
    },
  ];
}

/** 3. Cross-tender shared contact — a current bidder's phone/email matches a
 *  DIFFERENT bidder's contact in a prior tender. */
function crossTenderSharedContactSignals(d: TenderDescriptor, history: BidRecord[], currentFingerprint: string): RiskSignal[] {
  const current = d.bidders ?? [];
  const out: RiskSignal[] = [];
  // Index past contacts (excluding the current tender) to the bidder that owns them.
  const pastPhones = new Map<string, string>(); // normalized phone → past bidder name
  const pastEmails = new Map<string, string>();
  for (const r of history) {
    if (r.tenderFingerprint === currentFingerprint) continue;
    if (r.bidderPhone) pastPhones.set(r.bidderPhone.replace(/\D/g, ''), r.bidderName);
    if (r.bidderEmail) pastEmails.set(r.bidderEmail.toLowerCase(), r.bidderName);
  }
  for (const b of current) {
    if (b.phone) {
      const owner = pastPhones.get(b.phone.replace(/\D/g, ''));
      if (owner && normalizeBidderName(owner) !== normalizeBidderName(b.name)) {
        out.push({
          source: 'tender-signals:cross-tender-shared-contact',
          weight: 0.6,
          detail: `Bidder "${b.name}" phone (${b.phone}) matches a different bidder ("${owner}") from a prior tender`,
          confidence: 0.7,
          validators: ['bid-history-phone-overlap'],
          sample: `${b.phone}: ${b.name} ≈ ${owner}`,
        });
      }
    }
    if (b.email) {
      const owner = pastEmails.get(b.email.toLowerCase());
      if (owner && normalizeBidderName(owner) !== normalizeBidderName(b.email)) {
        out.push({
          source: 'tender-signals:cross-tender-shared-contact',
          weight: 0.6,
          detail: `Bidder "${b.name}" email (${b.email}) matches a different bidder ("${owner}") from a prior tender`,
          confidence: 0.7,
          validators: ['bid-history-email-overlap'],
          sample: `${b.email}: ${b.name} ≈ ${owner}`,
        });
      }
    }
  }
  return out;
}

export async function bidPatternSignals(d: TenderDescriptor, ctx: ScanContext): Promise<RiskSignal[]> {
  const signals: RiskSignal[] = [];

  // 1. Intra-tender shared contact is stateless — always available.
  signals.push(...intraTenderSharedContact(d));

  const bidders = d.bidders ?? [];
  if (!bidders.length || !bidHistoryEnabled()) {
    // No bidders on this tender, or history disabled for determinism. Emit a
    // weight-0 note when bidders exist but history is intentionally off.
    if (bidders.length && !bidHistoryEnabled()) {
      signals.push({
        source: 'tender-signals:bid-history-not-assessed',
        weight: 0,
        detail: 'Cross-tender bid-history analysis was not run (SHIELD_BID_HISTORY_ENABLE=0). Repeat-bidder-set + cross-tender shared-contact signals are unavailable in this scan.',
        confidence: 1,
        validators: ['bid-history-disabled'],
      });
    }
    return signals;
  }

  const tenantId = ctx.tenantId ?? 'default';
  const stampISO = new Date().toISOString();
  const store = resolveBidHistoryStore(ctx.bidHistory);
  const fp = tenderFingerprint({ tenantId, department: d.department, deadlineISO: d.deadlineISO, bidderNames: bidders.map((b) => b.name) });

  // Persist this tender's bidders (fire-and-forget, swallow errors). Done before
  // the history read so a re-scan of THIS tender is excluded by fingerprint.
  try {
    const records = recordsForTender(d, tenantId, stampISO);
    await Promise.all(records.map((r) => store.saveBid(r, tenantId)));
  } catch {
    /* persistence failure must never break a scan */
  }

  // Load history (swallow errors → degrade to intra-tender-only).
  let history: BidRecord[] = [];
  let historyLoaded = false;
  try {
    history = await store.loadBids(tenantId);
    historyLoaded = true;
  } catch {
    history = [];
  }

  if (!historyLoaded) {
    signals.push({
      source: 'tender-signals:bid-history-not-assessed',
      weight: 0,
      detail: 'Cross-tender bid-history could not be loaded (store error). Repeat-bidder-set + cross-tender shared-contact signals are unavailable; absence is not evidence of no collusion.',
      confidence: 1,
      validators: ['bid-history-load-error'],
    });
    return signals;
  }

  // Exclude records that belong to the current tender (re-scan safe) before
  // cross-tender analysis.
  const past = history.filter((r) => r.tenderFingerprint !== fp);
  if (past.length === 0) {
    // First scan with no usable history — note it honestly.
    signals.push({
      source: 'tender-signals:bid-history-accumulating',
      weight: 0,
      detail: 'No prior bid history yet for this tenant — cross-tender collusion analysis will activate as tenders are scanned over time.',
      confidence: 1,
      validators: ['bid-history-empty'],
    });
    return signals;
  }

  signals.push(...repeatBidderSetSignals(d, past, fp));
  signals.push(...crossTenderSharedContactSignals(d, past, fp));
  return signals;
}

export const BID_PATTERN_DISCLAIMER =
  'Bid-pattern analysis runs a real per-tenant bid-history store: every scanned tender records its bidders, and repeat bidder sets (bid rotation) + cross-tender shared contacts are detected as history accumulates. ' +
  'Intra-tender shared-contact detection is stateless and runs on every scan; cross-tender signals need prior history (a first scan emits no false "no-collusion"). ' +
  'Set SHIELD_BID_HISTORY_ENABLE=0 for offline/deterministic runs (the benchmark does this).';