/**
 * Shared scoring math for detector packs. A pack's job is to emit `RiskSignal`s
 * with honest `weight` (severity) and `confidence` (how sure the detector is).
 * This module combines them into a single 0..1 finding score and maps it to a
 * recommended action using FIXED pack-level thresholds. `scan()` then re-gates
 * the case-level action against the policy-mode thresholds (veto / approval),
 * so packs stay mode-agnostic.
 *
 * Combination is noisy-OR over `weight * confidence`: it respects multiple
 * independent signals (two 0.5 signals → 0.75, not 0.5) while never letting any
 * single signal exceed its own effective strength. A floor of `max(weight *
 * confidence)` is enforced so one strong signal can't be diluted by absent
 * ones.
 */
import { DecisionAction } from '@jak-shield/shared';
import type { RiskSignal } from './types.js';

export function clamp(v: number, lo = 0, hi = 1): number {
  // NaN must collapse to the floor, not propagate. Without this, a detector
  // emitting weight/confidence NaN would sail through noisy-OR and
  // `actionFromScore(NaN)` (all `>=` checks false) → silently ALLOW.
  if (Number.isNaN(v)) return lo;
  return Math.max(lo, Math.min(hi, v));
}

export function combineSignals(signals: RiskSignal[]): number {
  if (!signals.length) return 0;
  const effective = signals.map((s) => clamp(s.weight) * clamp(s.confidence));
  const noisyOr = 1 - effective.reduce((acc, e) => acc * (1 - e), 1);
  const floor = Math.max(...effective);
  return clamp(Math.max(noisyOr, floor));
}

/** Pack-level thresholds. `scan()` re-gates against policy-mode thresholds. */
const PACK_BLOCK = 0.85;
const PACK_APPROVAL = 0.5;

export function actionFromScore(score: number): DecisionAction {
  if (score >= PACK_BLOCK) return DecisionAction.BLOCK;
  if (score >= PACK_APPROVAL) return DecisionAction.REQUIRES_APPROVAL;
  return DecisionAction.ALLOW;
}