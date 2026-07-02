/**
 * Tender parser — normalizes an artifact into a `TenderDescriptor`. REAL
 * document extraction: PDF (unpdf / pdf.js) + Excel/BOQ (xlsx), no stubs.
 * Falls back to JSON (a caller-provided structured descriptor) or free-text
 * regex extraction for plain-text tenders.
 *
 * Binary handling: a PDF/XLSX arrives as base64 in `artifact.content` (with
 * `artifact.mimeType` set, or auto-detected by magic bytes after base64
 * decode). The parser decodes, extracts real text, then runs the same lexical
 * extraction over the recovered text. It also pulls REAL PDF metadata
 * (CreationDate / ModDate) to set `pdfMetadataEditedRecently` — no longer a
 * caller-only flag.
 *
 * Honest-fail: any parse error (corrupt/encrypted PDF, bad zip) falls back to
 * the lexical extractor over the raw content — it never claims "parsed clean"
 * when it didn't parse. Returns `extractionMethod` so callers + the case
 * disclaimer can say exactly how the text was recovered.
 */
import type { ArtifactRef } from '../shared/types.js';
import type { Bidder } from './bid-history.js';

export interface TenderDescriptor {
  rawText: string;
  /** How rawText was recovered: 'pdf' | 'xlsx' | 'json' | 'text'. */
  extractionMethod: 'pdf' | 'xlsx' | 'json' | 'text';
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
  /** Bidders with best-effort contact info (name + phone/email). Populated from
   *  a JSON descriptor (reliable) or extracted from text (best-effort proximity
   *  association). Feeds the bid-pattern collusion engine. */
  bidders?: Bidder[];
  /** Approving / signing authority (officer). Used for officer↔bidder conflict. */
  approvingOfficer?: string;
  /** Computed from real PDF metadata (ModDate != CreationDate). */
  pdfMetadataEditedRecently?: boolean;
  pdfCreationDateISO?: string;
  pdfModDateISO?: string;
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
    /* not JSON */
  }
  return null;
}

/** Decode a base64 string to a Buffer; return null if not valid base64. */
function tryBase64(s: string): Buffer | null {
  const trimmed = s.trim();
  // base64 alphabet (+,/,=). Reject strings with whitespace/newlines mid-content
  // that would indicate plain text, not a wire-format binary blob.
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length < 16) return null;
  try {
    const buf = Buffer.from(trimmed, 'base64');
    // Round-trip check (base64 of arbitrary text can still decode — so also
    // require a known binary magic below).
    return buf;
  } catch {
    return null;
  }
}

function isPdf(buf: Buffer): boolean {
  return buf.length > 4 && buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46; // %PDF
}
function isZip(buf: Buffer): boolean {
  return buf.length > 3 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05); // PK\x03/\x05
}

/** Normalize a PDF date to ISO. Tolerant of the forms the upstream `unpdf`
 *  metadata path can return: a `Date` (when `parseDates: true` — the common
 *  case), a pre-parsed ISO string, a raw PDF date (`D:20240115120000+05'30'`),
 *  or anything unparseable → undefined. */
function pdfDateToISO(d?: unknown): string | undefined {
  if (d instanceof Date && !Number.isNaN(d.getTime())) return d.toISOString().slice(0, 19);
  if (typeof d !== 'string') return undefined;
  const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.exec(d);
  if (iso) return d.slice(0, 19); // trim milliseconds / zone for stable compare
  const m = /^D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?/.exec(d);
  if (!m) return undefined;
  const [, y, mo, da, h = '00', mi = '00', se = '00'] = m;
  return `${y}-${mo}-${da}T${h}:${mi}:${se}`;
}

/** Extract text + real PDF metadata via `unpdf` (a maintained wrapper around a
 *  serverless build of pdf.js — the old `pdf-parse` bundles pdf.js v1.10.100,
 *  which throws at module load on Node >= 20). One proxy is created and reused
 *  for both `extractText` and `getMeta` so the buffer is transferred to the pdf.js
 *  worker exactly once (a second transfer triggers a Node 24 DataCloneError).
 *  Throws on failure so the caller can fall back to lexical extraction. */
async function extractPdf(buf: Buffer): Promise<{ text: string; createdISO?: string; modISO?: string; edited?: boolean }> {
  const { getDocumentProxy, extractText, getMeta } = await import('unpdf');
  const proxy = await getDocumentProxy(new Uint8Array(buf));
  const { text } = await extractText(proxy, { mergePages: true });
  const meta = await getMeta(proxy, { parseDates: true });
  const info = (meta.info ?? {}) as Record<string, unknown>;
  const createdISO = pdfDateToISO(info.CreationDate);
  const modISO = pdfDateToISO(info.ModDate);
  // Real edit signal: the PDF was modified after it was created (ModDate !=
  // CreationDate). Both dates come from the document's own Info dictionary.
  const edited = createdISO !== undefined && modISO !== undefined && modISO !== createdISO;
  return { text: text ?? '', createdISO, modISO, edited };
}

/** Extract text from a real XLSX/Excel via xlsx (SheetJS). Throws on failure. */
async function extractXlsx(buf: Buffer): Promise<string> {
  const XLSX = await import('xlsx');
  const wb = XLSX.read(buf, { type: 'buffer' });
  return wb.SheetNames.map((n) => XLSX.utils.sheet_to_csv(wb.Sheets[n]!)).join('\n');
}

/** Free-text lexical extraction over a plain-text tender. */
function extractFreeText(text: string): Omit<TenderDescriptor, 'rawText' | 'extractionMethod'> {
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

  const deptMatch = text.match(/(?:department|ministry|govt\.? of|on behalf of)[:\s]+([A-Z][A-Za-z&. ]{3,60})/i);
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

  const bidders = extractBidders(text);

  return {
    deadlineISO,
    contactDomain,
    department,
    estimatedValue,
    emdAccountType,
    eligibility,
    approvingOfficer,
    bidders,
    bidderNames: bidders.map((b) => b.name),
  };
}

/** Extract declared bidders from tender text, with best-effort phone/email
 *  association by proximity (the window after the bidder name, up to the next
 *  "bidder" keyword or 200 chars). Honest: a bidder with no detectable contact
 *  still records its name; contact-based signals only fire when a contact is
 *  actually found. */
function extractBidders(text: string): Bidder[] {
  const out: Bidder[] = [];
  const re = /\bbidder\s*(?:no\.?\s*)?(?:\d+)?\s*[:\-)]\s*([^\n,;]{3,60})/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const name = m[1]!.trim().replace(/\s+(?:ph|phone|email|mob|mobile|contact).*$/i, '').trim();
    if (!name || name.length < 3) continue;
    const start = m.index + m[0].length;
    const after = text.slice(start, start + 200);
    const nextBidder = after.search(/\bbidder\b/i);
    const block = nextBidder >= 0 ? after.slice(0, nextBidder) : after;
    const phone = block.match(/\b(?:\+91[-\s]?)?(\d{5}\s?\d{5}|\d{10})\b/)?.[0];
    const email = block.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i)?.[0];
    out.push({ name, phone, email });
  }
  const seen = new Set<string>();
  return out.filter((b) => {
    const k = b.name.toLowerCase();
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** Derive `bidderNames` from `bidders` when a caller supplied rich bidder
 *  records but no legacy name list, so the conflict + vendor-graph engines
 *  (which read `bidderNames`) keep working. */
function withDerivedBidderNames(d: TenderDescriptor): TenderDescriptor {
  if (d.bidders?.length && !d.bidderNames?.length) {
    return { ...d, bidderNames: d.bidders.map((b) => b.name) };
  }
  return d;
}

/** Parse a tender artifact into a descriptor, extracting real text from
 *  PDF / Excel when the content is a binary document. */
export async function parseTender(artifact: ArtifactRef): Promise<TenderDescriptor> {
  const content = artifact.content ?? '';
  const base: TenderDescriptor = { rawText: content, extractionMethod: 'text' };

  // 1. JSON structured descriptor (a caller / pre-extracted fields).
  const json = tryJson(content);
  if (json) {
    return withDerivedBidderNames({ ...base, ...json, rawText: typeof json.rawText === 'string' ? json.rawText : content, extractionMethod: 'json' });
  }

  // 2. Binary PDF / XLSX delivered as base64.
  const buf = tryBase64(content);
  if (buf && isPdf(buf)) {
    try {
      const { text, createdISO, modISO, edited } = await extractPdf(buf);
      return withDerivedBidderNames({ ...base, rawText: text || content, extractionMethod: 'pdf', ...extractFreeText(text || ''),
        pdfCreationDateISO: createdISO, pdfModDateISO: modISO, pdfMetadataEditedRecently: edited });
    } catch {
      /* corrupt/encrypted → fall through to lexical on raw content */
    }
  }
  if (buf && isZip(buf)) {
    try {
      const text = await extractXlsx(buf);
      return withDerivedBidderNames({ ...base, rawText: text || content, extractionMethod: 'xlsx', ...extractFreeText(text || '') });
    } catch {
      /* bad zip → fall through */
    }
  }

  // 3. Plain-text / free-text extraction.
  return withDerivedBidderNames({ ...base, extractionMethod: 'text', ...extractFreeText(content) });
}