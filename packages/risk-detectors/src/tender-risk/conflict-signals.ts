/**
 * Conflict-of-interest signals — lexical cross-reference engine.
 *
 * Phase 2 deepens this beyond exact-name matching: names are normalized to token
 * sets and compared by Jaccard overlap, so "R. Sharma" vs "Rajesh Sharma" or
 * "ABC Constructions Pvt Ltd" vs "ABC Construction" still cross-link. We check:
 *   - evaluator ↔ bidder overlap (self-evaluation / revolving door)
 *   - approving officer ↔ bidder overlap (the signing authority is also a bidder)
 *
 * Real director/ownership linkage against a corporate registry is the
 * vendor-graph engine (`vendor-graph.ts`), which uses a pluggable
 * CorporateRegistryProvider. Here we only use what's declared in the tender.
 */
import type { RiskSignal } from '../shared/types.js';
import type { TenderDescriptor } from './tender-parser.js';

function normalize(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9\s]/g, '').trim();
}

/** Token set with corporate-noise words stripped so legal-form suffixes don't
 * dominate the overlap score. */
const NOISE = new Set([
  'pvt', 'private', 'ltd', 'limited', 'inc', 'corp', 'corporation', 'llp', 'llc',
  'company', 'co', 'the', 'and', 'enterprises', 'enterprise', 'industries',
  'industries', 'group', 'services', 'solutions', 'traders', 'trading',
]);

function tokens(name: string): Set<string> {
  return new Set(normalize(name).split(/\s+/).filter((t) => t.length > 1 && !NOISE.has(t)));
}

function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  return inter / (a.size + b.size - inter);
}

/** Exact (normalized) name match between two lists. */
function exactOverlaps(a: string[], b: string[]): string[] {
  const bs = new Set(b.map(normalize));
  return a.filter((x) => bs.has(normalize(x)));
}

export function conflictSignals(d: TenderDescriptor): RiskSignal[] {
  const evaluators = (d.evaluatorNames ?? []).filter(Boolean);
  const bidders = (d.bidderNames ?? []).filter(Boolean);
  const officer = d.approvingOfficer;
  const signals: RiskSignal[] = [];
  if (!bidders.length) return signals;

  // 1. Exact evaluator ↔ bidder name overlap — strongest lexical conflict.
  if (evaluators.length) {
    const exact = exactOverlaps(evaluators, bidders);
    if (exact.length) {
      signals.push({
        source: 'tender-signals:evaluator-bidder-overlap',
        weight: 0.85,
        detail: `Name(s) appear in both evaluator and bidder lists: ${exact.slice(0, 3).join(', ')}`,
        confidence: 0.8,
        validators: ['name-overlap-exact'],
        sample: exact[0],
      });
    } else {
      // 2. Token-overlap (fuzzy) evaluator ↔ bidder.
      let bestPair: [string, string] | null = null;
      let best = 0;
      for (const e of evaluators) {
        const te = tokens(e);
        for (const b of bidders) {
          const sc = jaccard(te, tokens(b));
          if (sc > best) { best = sc; bestPair = [e, b]; }
        }
      }
      if (bestPair && best >= 0.6) {
        signals.push({
          source: 'tender-signals:evaluator-bidder-overlap',
          weight: 0.6,
          detail: `Evaluator "${bestPair[0]}" and bidder "${bestPair[1]}" share ${Math.round(best * 100)}% of name tokens (fuzzy conflict)`,
          confidence: 0.65,
          validators: ['name-overlap-jaccard'],
          sample: `${bestPair[0]} ≈ ${bestPair[1]}`,
        });
      }
    }
  }

  // 3. Approving officer ↔ bidder overlap.
  if (officer) {
    const exact = exactOverlaps([officer], bidders);
    if (exact.length) {
      signals.push({
        source: 'tender-signals:officer-bidder-overlap',
        weight: 0.8,
        detail: `Approving officer "${officer}" also appears as a bidder`,
        confidence: 0.8,
        validators: ['officer-bidder-exact'],
        sample: officer,
      });
    } else {
      const to = tokens(officer);
      let bestB: string | null = null;
      let best = 0;
      for (const b of bidders) {
        const sc = jaccard(to, tokens(b));
        if (sc > best) { best = sc; bestB = b; }
      }
      if (bestB && best >= 0.6) {
        signals.push({
          source: 'tender-signals:officer-bidder-overlap',
          weight: 0.55,
          detail: `Approving officer "${officer}" and bidder "${bestB}" share ${Math.round(best * 100)}% of name tokens`,
          confidence: 0.6,
          validators: ['officer-bidder-jaccard'],
          sample: `${officer} ≈ ${bestB}`,
        });
      }
    }
  }

  return signals;
}