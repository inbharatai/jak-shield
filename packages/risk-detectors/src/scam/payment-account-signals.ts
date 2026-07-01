/**
 * Payment-account signals: payment instructions pointing at a watchlisted
 * suspicious account, an EMD / security deposit demanded to a private
 * (non-government) account, or round-figure "first-time payee" demands.
 * Read from injected watchlists — pure function of (artifact, watchlists).
 */
import type { RiskSignal } from '../shared/types.js';
import type { ScanContext } from '../shared/registry.js';
import type { ArtifactRef } from '../shared/types.js';

export function paymentAccountSignals(artifact: ArtifactRef, ctx: ScanContext): RiskSignal[] {
  const text = artifact.content ?? '';
  if (!text) return [];
  const signals: RiskSignal[] = [];

  // Watchlisted suspicious account mentioned.
  for (const acct of ctx.watchlists.suspiciousPaymentAccounts) {
    if (acct && text.toLowerCase().includes(acct.toLowerCase())) {
      signals.push({
        source: 'scam:watchlisted-account',
        weight: 0.9,
        detail: `Payment routed to a watchlisted suspicious account: ${acct}`,
        confidence: 0.9,
        validators: ['watchlist-match'],
      });
      break;
    }
  }

  // EMD / security deposit to a private account (not a government/treasury account).
  if (/\b(?:EMD|earnest money|security deposit|tender fee|bid security)\b/i.test(text)) {
    const privateAccount = /\b(?:personal account|private account|payee:?|to:?)\s*(?:[A-Z][a-z]+\s?){1,3}/i.test(text)
      || /\b(?:UPI|IBAN|sort code)\b/i.test(text);
    const govtHint = /\b(?:treasury|government|dept\.?\s+of|director|commissioner|public account)\b/i.test(text);
    if (privateAccount && !govtHint) {
      signals.push({
        source: 'scam:emd-private-account',
        weight: 0.85,
        detail: 'EMD / security deposit directed to a private (non-government) account',
        confidence: 0.8,
        validators: ['keyword', 'account-shape'],
      });
    }
  }

  // Round-figure "first-time payee" demand with urgency.
  if (/\b(?:pay|transfer|send)\b/i.test(text) && /\b(?:\d{4,})\b/.test(text) && /00\b/.test(text)) {
    const amount = text.match(/\b(\d{4,}00)\b/);
    if (amount && /\b(?:urgent|immediately|today|now)\b/i.test(text)) {
      signals.push({
        source: 'scam:round-figure-urgent',
        weight: 0.5,
        detail: `Urgent round-figure payment demand (~${amount[0]}) to a first-time payee`,
        confidence: 0.6,
        validators: ['amount-regex', 'urgency-keyword'],
      });
    }
  }

  return signals;
}