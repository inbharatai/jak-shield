/**
 * Vendor ownership / linkage graph — Phase 2 real engine.
 *
 * Two layers:
 *   1. LEXICAL cross-references from what the tender itself declares — bidder ↔
 *      EMD payee token overlap, and trusted-vendor corroboration. These run
 *      always (no external data needed).
 *   2. CORPORATE-REGISTRY director linkage — if a `CorporateRegistryProvider` is
 *      injected via `ScanOptions.corporateRegistry`, resolve each bidder's
 *      directors and flag any director shared across two or more bidders (a
 *      shell-company / revolving-door shape), plus struck-off / liquidation
 *      status. Without a provider, director linkage is honestly marked NOT
 *      assessed — a tender scan never claims "no conflict" when the ownership
 *      graph was never queried.
 *
 * India's GST/MCA registries require authenticated API access (Phase 3); the
 * built-in stub provider returns `available: false` so the interface is real
 * and swap-in ready, while the gap stays visible.
 */
import type { CorporateRecord, RiskSignal, Watchlists } from '../shared/types.js';
import type { ScanContext } from '../shared/registry.js';
import type { TenderDescriptor } from './tender-parser.js';

const NOISE = new Set(['pvt', 'private', 'ltd', 'limited', 'inc', 'corp', 'llp', 'llc', 'company', 'co', 'the', 'and']);
const DORMANT_STATUSES = ['dormant', 'struck off', 'struck-off', 'under liquidation', 'liquidation', 'dissolved', 'inactive'];

function normalize(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9\s]/g, '').trim();
}
function tokens(name: string): Set<string> {
  return new Set(normalize(name).split(/\s+/).filter((t) => t.length > 1 && !NOISE.has(t)));
}
function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  return inter / (a.size + b.size - inter);
}

/** Bidder ↔ EMD payee overlap (payee is the account that receives EMD — a
 * bidder-named payee is a strong self-dealing signal). */
function bidderPayeeSignals(d: TenderDescriptor): RiskSignal[] {
  if (!d.emdPayee || !d.bidderNames?.length) return [];
  const tp = tokens(d.emdPayee);
  const out: RiskSignal[] = [];
  for (const b of d.bidderNames) {
    const sc = jaccard(tp, tokens(b));
    if (sc >= 0.6) {
      out.push({
        source: 'tender-signals:bidder-emd-payee-overlap',
        weight: 0.75,
        detail: `EMD payee "${d.emdPayee}" and bidder "${b}" share ${Math.round(sc * 100)}% of name tokens — possible self-dealing`,
        confidence: 0.75,
        validators: ['emd-payee-token-overlap'],
        sample: `${d.emdPayee} ≈ ${b}`,
      });
    }
  }
  return out;
}

/** Trusted-vendor corroboration — a known-good bidder is recorded as a note. */
function trustedVendorSignals(bidders: string[], watchlists: Watchlists): RiskSignal[] {
  if (!bidders.length || !watchlists.trustedVendors.length) return [];
  const trusted = new Set(watchlists.trustedVendors.map((v) => v.toLowerCase()));
  const matched = bidders.filter((b) => trusted.has(normalize(b)));
  if (!matched.length) return [];
  return [
    {
      source: 'tender-signals:trusted-vendor',
      weight: 0,
      detail: `Bidder(s) on the trusted-vendor watchlist: ${matched.slice(0, 3).join(', ')} — known-good, recorded for context`,
      confidence: 0.9,
      validators: ['trusted-vendor-watchlist'],
      sample: matched[0],
    },
  ];
}

async function directorOverlapSignals(
  d: TenderDescriptor,
  ctx: ScanContext,
): Promise<{ signals: RiskSignal[]; assessed: boolean }> {
  const bidders = d.bidderNames ?? [];
  if (!bidders.length) return { signals: [], assessed: false };
  if (!ctx.corporateRegistry) {
    return { signals: [], assessed: false };
  }

  // Resolve each bidder's directors. Key by normalized name but remember the
  // first original-casing so the signal detail stays human-readable.
  const directorToBidders = new Map<string, string[]>();
  const directorOriginal = new Map<string, string>();
  const out: RiskSignal[] = [];
  for (const b of bidders) {
    let rec: CorporateRecord | null = null;
    try {
      rec = await ctx.corporateRegistry.lookupCompany(b);
    } catch {
      rec = null;
    }
    if (!rec || !rec.available || !rec.directors?.length) continue;
    // Struck-off / liquidation status.
    const status = (rec.status ?? '').toLowerCase();
    if (DORMANT_STATUSES.some((s) => status.includes(s))) {
      out.push({
        source: 'tender-signals:bidder-dormant-status',
        weight: 0.6,
        detail: `Bidder "${b}" has registry status "${rec.status}" — possible shell / non-operational entity`,
        confidence: 0.7,
        validators: ['corporate-registry-status'],
        sample: `${b}: ${rec.status}`,
      });
    }
    for (const dir of rec.directors) {
      const key = normalize(dir);
      if (!key) continue;
      if (!directorOriginal.has(key)) directorOriginal.set(key, dir);
      const arr = directorToBidders.get(key) ?? [];
      arr.push(b);
      directorToBidders.set(key, arr);
    }
  }

  // Any director shared across ≥2 bidders → revolving-door / shell cluster.
  for (const [key, list] of directorToBidders) {
    const unique = [...new Set(list)];
    if (unique.length >= 2) {
      const dir = directorOriginal.get(key) ?? key;
      out.push({
        source: 'tender-signals:shared-director',
        weight: 0.8,
        detail: `Director "${dir}" is shared across bidders: ${unique.slice(0, 4).join(', ')} — common-ownership / shell-company shape`,
        confidence: 0.8,
        validators: ['corporate-registry-director-overlap'],
        sample: `${dir} → ${unique.join(', ')}`,
      });
    }
  }
  return { signals: out, assessed: true };
}

export async function vendorGraphSignals(d: TenderDescriptor, ctx: ScanContext): Promise<RiskSignal[]> {
  const bidders = d.bidderNames ?? [];
  const signals: RiskSignal[] = [];
  signals.push(...bidderPayeeSignals(d));
  signals.push(...trustedVendorSignals(bidders, ctx.watchlists));
  const dir = await directorOverlapSignals(d, ctx);
  signals.push(...dir.signals);
  if (!dir.assessed) {
    signals.push({
      source: 'tender-signals:director-linkage-not-assessed',
      weight: 0,
      detail: 'Corporate-ownership / director linkage was NOT assessed (no corporate-registry provider configured). Absence of a conflict signal is not evidence there is no conflict.',
      confidence: 1,
      validators: ['corporate-registry-absent'],
    });
  }
  return signals;
}

export const VENDOR_GRAPH_DISCLAIMER =
  'Vendor-graph runs lexical cross-references (bidder↔EMD-payee, trusted-vendor) from declared data. ' +
  'Director / common-ownership linkage runs against a corporate registry when a provider is configured ' +
  '(Open Corporates free tier via SHIELD_OPENCORPORATES_TOKEN, or an injected MCA/GST provider); ' +
  'otherwise it is honestly marked NOT assessed — a low score is not a clean bill of tender.';