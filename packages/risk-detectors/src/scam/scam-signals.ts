/**
 * Scam / social-engineering signals for email/message-style artifacts. These
 * are lexical + structural heuristics: urgency, advance-fee, overpayment,
 * impersonation, gift-card demands, "wire before funds clear", OTP/credential
 * harvests. Confidence is calibrated conservatively — a single weak phrase
 * should not on its own block; a cluster should.
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';

interface ScamPattern {
  pattern: RegExp;
  source: string;
  detail: string;
  weight: number;
  confidence: number;
}

const PATTERNS: ScamPattern[] = [
  { pattern: /\b(?:urgent|immediately|within\s+\d+\s*hours?|final\s+(?:notice|warning|reminder)|act now|before it'?s too late)\b/i, source: 'scam:urgency', detail: 'High-urgency / pressure language', weight: 0.45, confidence: 0.6 },
  { pattern: /\b(?:advance[\s-]?fee|processing fee|clearance fee|release fee|upfront fee)\b/i, source: 'scam:advance-fee', detail: 'Advance-fee request (pay to unlock a larger sum)', weight: 0.85, confidence: 0.85 },
  { pattern: /\b(?:over?pay(?:ment)?|refund you.*(?:excess|overpay)|accidental.{0,20}transfer)\b/i, source: 'scam:overpayment', detail: 'Overpayment / refund-overpayment shape', weight: 0.8, confidence: 0.8 },
  { pattern: /\b(?:gift card|apple gift|google play card|steam card|itunes card|buy .* cards? for)\b/i, source: 'scam:gift-card', detail: 'Gift-card payment demand (classic scam tell)', weight: 0.8, confidence: 0.85 },
  { pattern: /\b(?:wire|transfer|send).{0,40}(?:before.{0,30}clear|clears?|funds? settle)\b/i, source: 'scam:wire-before-clearance', detail: 'Asked to wire/transfer before funds clear', weight: 0.85, confidence: 0.8 },
  { pattern: /\b(?:OTP|one[\s-]?time password|verification code|CVV|full card details)\b/i, source: 'scam:credential-harvest', detail: 'Requests OTP / verification code / card security code', weight: 0.85, confidence: 0.85 },
  { pattern: /\b(?:kindly|dear (?:sir|madam|beneficiary)|i am (?:a )?(?:diplomat|barrister|auditor|prince|widow)|\bnext of kin\b)\b/i, source: 'scam:impersonation-419', detail: 'Classic 419 / advance-fraud impersonation phrasing', weight: 0.75, confidence: 0.8 },
  { pattern: /\b(?:lottery|sweepstake|won a (?:prize|jackpot)|unclaimed (?:funds?|prize))\b/i, source: 'scam:lottery', detail: 'Lottery / sweepstakes notification', weight: 0.75, confidence: 0.8 },
  { pattern: /\b(?:bitcoin|crypto|usdt|eth).{0,40}(?:double|guaranteed return|investment|mining)\b/i, source: 'scam:crypto-investment', detail: 'Crypto "guaranteed return" investment pitch', weight: 0.7, confidence: 0.75 },
  { pattern: /\b(?:resume|buyer|personal assistant|data entry).{0,40}(?:send.{0,10}check|wire|gift card)\b/i, source: 'scam:job-scam', detail: 'Job-scam shape (fake role → send/transfer money)', weight: 0.75, confidence: 0.75 },
  { pattern: /\b(?:do not tell|keep this confidential|don'?t (?:inform|tell) (?:anyone|your family|the bank))\b/i, source: 'scam:secrecy', detail: 'Demand for secrecy / bypass of normal channels', weight: 0.55, confidence: 0.7 },
];

const URL_RE = /\bhttps?:\/\/[^\s"'<>)]+/gi;

export function scamSignals(artifact: ArtifactRef): RiskSignal[] {
  const text = artifact.content ?? '';
  if (!text) return [];
  const signals: RiskSignal[] = [];
  for (const p of PATTERNS) {
    const m = text.match(p.pattern);
    if (m) {
      signals.push({
        source: p.source,
        weight: p.weight,
        detail: p.detail,
        confidence: p.confidence,
        validators: ['regex'],
        sample: m[0].slice(0, 60),
      });
    }
  }
  return signals;
}

/** Extract URLs present in the artifact so the scam pack can fold URL reputation in. */
export function extractUrls(artifact: ArtifactRef): string[] {
  const text = artifact.content ?? '';
  if (!text) return [];
  const out = text.match(URL_RE);
  return out ? [...new Set(out)] : [];
}