/**
 * Conflict-of-interest signals — Phase 1 lexical only. Detects names that
 * appear in BOTH the evaluator/scrutiny list and the bidder list (a
 * revolving-door / self-evaluation shape). Real conflict detection needs
 * director/ownership linkage against a registry — that's vendor-graph.ts,
 * Phase 2.
 */
import type { RiskSignal } from '../shared/types.js';
import type { TenderDescriptor } from './tender-parser.js';

function normalize(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9\s]/g, '').trim();
}

export function conflictSignals(d: TenderDescriptor): RiskSignal[] {
  const evaluators = (d.evaluatorNames ?? []).map(normalize).filter(Boolean);
  const bidders = (d.bidderNames ?? []).map(normalize).filter(Boolean);
  if (!evaluators.length || !bidders.length) return [];

  const bidderSet = new Set(bidders);
  const overlaps = evaluators.filter((e) => bidderSet.has(e));
  if (!overlaps.length) return [];

  return [
    {
      source: 'tender-signals:evaluator-bidder-overlap',
      weight: 0.85,
      detail: `Name(s) appear in both evaluator and bidder lists: ${overlaps.slice(0, 3).join(', ')}`,
      confidence: 0.8,
      validators: ['name-overlap'],
      sample: overlaps[0],
    },
  ];
}