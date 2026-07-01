/**
 * Tender parser — normalizes an artifact into a `TenderDescriptor`. Phase 1
 * accepts either a JSON string (structured fields a caller/PDF extractor
 * provides) or free text (regex extraction of deadline, amounts, contact
 * domain). Real PDF/Excel/BOQ extraction arrives in Phase 2 (pdf-parse/xlsx);
 * the descriptor shape is already what those extractors will populate.
 */
import type { ArtifactRef } from '../shared/types.js';

export interface TenderDescriptor {
  rawText: string;
  department?: string;
  contactDomain?: string;
  deadlineISO?: string;
  publishedISO?: string;
  emdAccountType?: 'government' | 'private';
  emdPayee?: string;
  eligibility?: string;
  vendorName?: string;
  evaluatorNames?: string[];
  bidderNames?: string[];
  /** Approving / signing authority (officer). Used for officer↔bidder conflict. */
  approvingOfficer?: string;
  pdfMetadataEditedRecently?: boolean;
  estimatedValue?: number;
  attachments?: string[];
}

const FREE_EMAIL_RE = /@((?:gmail|yahoo|outlook|hotmail|rediffmail|yahoo\.co\.in|live|protonmail)\b[\w.]*)/i;
const ISO_DATE_RE = /(\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2})?)/;
const AMOUNT_RE = /(?:₹|Rs\.?|INR|USD|\$)\s?(\d[\d,]{2,})/g;

function tryJson(content: string): Partial<TenderDescriptor> | null {
  try {
    const v = JSON.parse(content);
    if (v && typeof v === 'object') return v as Partial<TenderDescriptor>;
  } catch {
    /* not JSON — fall through to free-text extraction */
  }
  return null;
}

export function parseTender(artifact: ArtifactRef): TenderDescriptor {
  const content = artifact.content ?? '';
  const base: TenderDescriptor = { rawText: content };

  const json = tryJson(content);
  if (json) {
    // Merge JSON-provided fields with raw text for any lexical fallbacks.
    return { ...base, ...json, rawText: typeof json.rawText === 'string' ? json.rawText : content };
  }

  // Free-text extraction.
  const text = content;
  const deadlineMatch = text.match(/(?:deadline|last date|due by|closing date|submission window)[:\s]+([^\n.;]{4,40})/i);
  let deadlineISO: string | undefined;
  if (deadlineMatch) {
    const iso = deadlineMatch[1]!.match(ISO_DATE_RE);
    if (iso) deadlineISO = iso[1];
    else {
      const d = new Date(deadlineMatch[1]!);
      if (!Number.isNaN(d.getTime())) deadlineISO = d.toISOString();
    }
  } else {
    const iso = text.match(ISO_DATE_RE);
    if (iso) deadlineISO = iso[1];
  }

  const emailMatch = text.match(FREE_EMAIL_RE);
  const contactDomain = emailMatch ? emailMatch[1]!.toLowerCase() : undefined;

  const deptMatch = text.match(/(?:department|ministry|govt\.? of|on behalf of)[:\s]+([A-Z][A-Za-z&.\s]{3,60})/);
  const department = deptMatch ? deptMatch[1]!.trim() : undefined;

  const amounts = [...text.matchAll(AMOUNT_RE)].map((m) => Number(m[1]!.replace(/,/g, '')));
  const estimatedValue = amounts.length ? Math.max(...amounts) : undefined;

  const emdAccountType: TenderDescriptor['emdAccountType'] = /\b(?:private account|personal account|UPI)\b/i.test(text)
    ? 'private'
    : /\b(?:treasury|public account|govt account)\b/i.test(text)
      ? 'government'
      : undefined;

  const eligibilityMatch = text.match(/(?:eligibility|pre[\s-]?qualification criteria|technical requirements?)[:\s]+([^\n]{20,})/i);
  const eligibility = eligibilityMatch ? eligibilityMatch[1]!.trim() : undefined;

  const officerMatch = text.match(/(?:approved by|signing authority|submitted by|tendering officer|name of officer)[:\s]+([A-Z][A-Za-z.\s]{4,50})/);
  const approvingOfficer = officerMatch ? officerMatch[1]!.trim().replace(/\s+(on behalf|for)$/i, '') : undefined;

  return {
    ...base,
    deadlineISO,
    contactDomain,
    department,
    estimatedValue,
    emdAccountType,
    eligibility,
    approvingOfficer,
  };
}