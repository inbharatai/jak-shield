import { describe, it, expect } from 'vitest';
import { clamp, combineSignals, actionFromScore } from '../score.js';
import { DecisionAction } from '@jak-shield/shared';
import type { RiskSignal } from '../types.js';

const sig = (weight: number, confidence = 1): RiskSignal => ({
  source: 'test',
  weight,
  confidence,
  detail: 'd',
  validators: [],
});

describe('clamp', () => {
  it('clamps to [0,1]', () => {
    expect(clamp(-1)).toBe(0);
    expect(clamp(2)).toBe(1);
    expect(clamp(0.5)).toBe(0.5);
  });

  // Regression — previously clamp(NaN) returned NaN (Math.max(0, Math.min(1, NaN)) === NaN),
  // which propagated through noisy-OR into actionFromScore(NaN) → ALLOW. NaN must collapse to the floor.
  it('collapses NaN to the floor (regression for silent-ALLOW-on-NaN)', () => {
    expect(clamp(NaN)).toBe(0);
    expect(Number.isFinite(clamp(NaN))).toBe(true);
  });
});

describe('combineSignals', () => {
  it('returns 0 for no signals', () => {
    expect(combineSignals([])).toBe(0);
  });

  it('respects the floor: one strong signal is not diluted by absent ones', () => {
    expect(combineSignals([sig(0.9, 0.9)])).toBeCloseTo(0.81, 5);
  });

  it('noisy-OR combines independent signals (two 0.5 → 0.75)', () => {
    expect(combineSignals([sig(0.5, 1), sig(0.5, 1)])).toBeCloseTo(0.75, 5);
  });

  // Regression — a NaN weight/confidence used to poison the reduction and yield NaN → ALLOW.
  it('NaN-weighted signal collapses to 0, never yields NaN', () => {
    const score = combineSignals([sig(NaN, 1)]);
    expect(Number.isFinite(score)).toBe(true);
    expect(score).toBe(0);
    expect(actionFromScore(score)).toBe(DecisionAction.ALLOW);
  });

  it('a NaN signal does not downgrade a real signal', () => {
    const score = combineSignals([sig(NaN, 1), sig(0.9, 0.9)]);
    expect(Number.isFinite(score)).toBe(true);
    expect(score).toBeCloseTo(0.81, 5);
  });
});

describe('actionFromScore', () => {
  it('BLOCK at >= 0.85, REQUIRES_APPROVAL at >= 0.5, else ALLOW', () => {
    expect(actionFromScore(0.85)).toBe(DecisionAction.BLOCK);
    expect(actionFromScore(0.5)).toBe(DecisionAction.REQUIRES_APPROVAL);
    expect(actionFromScore(0.49)).toBe(DecisionAction.ALLOW);
  });
});