/**
 * Tender-risk signals — lexical procurement-fraud signals that run on every
 * tender scan with no external data needed. Detects: short submission window,
 * EMD to a private account, over-specific / tailored eligibility, department vs
 * contact-domain mismatch, recently-edited PDF metadata, round-figure estimated
 * value, single-bidder lexical shape, and urgency in deadline language. All
 * signals carry confidence + validators so a reviewer can see exactly what fired.
 *
 * Companion engines (both real, not stubs): `vendor-graph.ts` adds lexical
 * cross-references always + corporate-registry director linkage when a
 * `CorporateRegistryProvider` is injected (honestly NOT-ASSESSED otherwise);
 * `bid-patterns.ts` adds per-tenant historical bid-collusion detection that
 * accumulates over time (weight-0 "bid-history-accumulating" on first scan,
 * never a false "no-collusion"). `conflict-signals.ts` gives lexical
 * revolving-door coverage when no registry is configured.
 */
import type { RiskSignal } from '../shared/types.js';
import type { TenderDescriptor } from './tender-parser.js';
import { gstinSignals } from './gstin-validation.js';

const FREE_EMAIL_PROVIDERS = ['gmail.', 'yahoo.', 'outlook.', 'hotmail.', 'rediffmail.', 'live.', 'protonmail.'];
const HOURS = 24 * 60 * 60 * 1000;

function deadlineWindowDays(d: TenderDescriptor): number | undefined {
  if (!d.deadlineISO) return undefined;
  const deadline = new Date(d.deadlineISO).getTime();
  if (Number.isNaN(deadline)) return undefined;
  const start = d.publishedISO ? new Date(d.publishedISO).getTime() : Date.now();
  if (Number.isNaN(start)) return undefined;
  return Math.max(0, (deadline - start) / HOURS);
}

export function tenderSignals(d: TenderDescriptor): RiskSignal[] {
  const signals: RiskSignal[] = [];

  // Short submission window.
  const windowDays = deadlineWindowDays(d);
  if (windowDays !== undefined) {
    if (windowDays < 1) {
      signals.push({
        source: 'tender-signals:very-short-deadline',
        weight: 0.9,
        detail: `Submission window is under 24h (~${Math.round(windowDays * 24)}h)`,
        confidence: 0.9,
        validators: ['deadline-date'],
      });
    } else if (windowDays < 3) {
      signals.push({
        source: 'tender-signals:short-deadline',
        weight: 0.7,
        detail: `Submission window is unusually short (~${Math.round(windowDays)} day(s))`,
        confidence: 0.8,
        validators: ['deadline-date'],
      });
    }
  }
  if (/within\s+\d+\s*hours?|today\b|by tonight/i.test(d.rawText)) {
    signals.push({
      source: 'tender-signals:urgency-language',
      weight: 0.5,
      detail: 'Urgency language in the submission window',
      confidence: 0.65,
      validators: ['urgency-keyword'],
    });
  }

  // EMD / security deposit to a private account.
  if (d.emdAccountType === 'private') {
    signals.push({
      source: 'tender-signals:emd-private-account',
      weight: 0.9,
      detail: `EMD / security deposit directed to a private account${d.emdPayee ? ` (${d.emdPayee})` : ''}`,
      confidence: 0.85,
      validators: ['account-type'],
    });
  }

  // Department vs contact-domain mismatch (free-mail provider for a govt contact).
  if (d.contactDomain && d.department) {
    const isFreeMail = FREE_EMAIL_PROVIDERS.some((p) => d.contactDomain!.startsWith(p));
    const deptLooksGovt = /\b(?:ministry|department|govt|commission|board|corporation|nigam|mandal)\b/i.test(d.department);
    if (isFreeMail && deptLooksGovt) {
      signals.push({
        source: 'tender-signals:domain-mismatch',
        weight: 0.8,
        detail: `Government-looking department ("${d.department}") lists a free-mail contact domain (${d.contactDomain})`,
        confidence: 0.8,
        validators: ['domain-shape', 'department-keyword'],
      });
    }
  } else if (d.contactDomain && FREE_EMAIL_PROVIDERS.some((p) => d.contactDomain!.startsWith(p))) {
    signals.push({
      source: 'tender-signals:free-mail-contact',
      weight: 0.45,
      detail: `Tender contact uses a free-mail provider (${d.contactDomain})`,
      confidence: 0.6,
      validators: ['domain-shape'],
    });
  }

  // Over-specific / tailored eligibility.
  if (d.eligibility) {
    const e = d.eligibility;
    const tailored =
      /\bmust have executed\s+(?:a\s+)?(?:specific |named |the )/i.test(e)
      || /\bonly\s+(?:vendors?|companies?|bidders?)\b/i.test(e)
      || /\bmodel no\.?\s*[A-Z0-9-]+/i.test(e)
      || /\b(?:OEM|make)\s+[:"]\s*[A-Z]/i.test(e)
      || (e.length > 120 && /\b(?:only|exclusively|specifically)\b/i.test(e));
    if (tailored) {
      signals.push({
        source: 'tender-signals:tailored-eligibility',
        weight: 0.75,
        detail: 'Eligibility clause appears tailored (named project / OEM / model no. / "only")',
        confidence: 0.7,
        validators: ['eligibility-keyword'],
        sample: e.slice(0, 80),
      });
    }
  }

  // Recently-edited PDF metadata (only knowable if caller passed the flag).
  if (d.pdfMetadataEditedRecently) {
    signals.push({
      source: 'tender-signals:pdf-metadata-edited',
      weight: 0.6,
      detail: 'PDF metadata shows recent edits after the stated publish date',
      confidence: 0.7,
      validators: ['pdf-metadata'],
    });
  }

  // Round-figure estimated value (often a placeholder / inflated anchor).
  if (d.estimatedValue && d.estimatedValue >= 100000 && d.estimatedValue % 100000 === 0) {
    signals.push({
      source: 'tender-signals:round-figure-value',
      weight: 0.35,
      detail: `Estimated value is a clean round figure (${d.estimatedValue.toLocaleString()})`,
      confidence: 0.5,
      validators: ['amount-regex'],
    });
  }

  // Single-bidder lexical shape (Phase 2 will add real bid-history analysis).
  if (d.bidderNames && d.bidderNames.length === 1) {
    signals.push({
      source: 'tender-signals:single-bidder',
      weight: 0.6,
      detail: `Only one bidder named: ${d.bidderNames[0]}`,
      confidence: 0.6,
      validators: ['bidder-count'],
    });
  }

  // Real GSTIN validation (offline, free) — a quoted GSTIN that fails the
  // official mod-36 checksum / structure is a computable fraud indicator.
  // Honest: a GSTIN that PASSES emits no signal here (structural validity ≠
  // active registration — see the pack disclaimer).
  for (const s of gstinSignals(d.rawText)) signals.push(s);

  return signals;
}