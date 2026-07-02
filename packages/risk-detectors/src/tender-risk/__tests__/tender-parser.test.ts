/**
 * Tender-parser real document-extraction tests. Builds a tiny valid PDF (with a
 * computed xref table + an Info dict carrying CreationDate/ModDate) and a real
 * XLSX (via SheetJS) at runtime, base64-encodes both, and asserts the parser
 * extracts real text + real metadata — no mocks, no stub fixtures.
 */
import { describe, it, expect } from 'vitest';
import * as XLSX from 'xlsx';
import { parseTender } from '../tender-parser.js';
import type { ArtifactRef } from '../../shared/types.js';

/** Build a minimal valid single-page PDF with one text line + Info metadata.
 *  xref offsets are computed, so the output is a structurally valid PDF. */
function buildMinimalPdf(text: string, creation: string, mod: string): Buffer {
  const escaped = text.replace(/([()\\])/g, '\\$1');
  const stream = `BT /F1 12 Tf 100 700 Td (${escaped}) Tj ET`;
  const objs: string[] = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`,
    `<< /Creator (jak-shield-test) /CreationDate (${creation}) /ModDate (${mod}) >>`,
  ];
  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [];
  for (let i = 0; i < objs.length; i++) {
    offsets.push(Buffer.byteLength(pdf, 'latin1'));
    pdf += `${i + 1} 0 obj\n${objs[i]}\nendobj\n`;
  }
  const xrefStart = Buffer.byteLength(pdf, 'latin1');
  pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) pdf += String(off).padStart(10, '0') + ' 00000 n \n';
  pdf += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R /Info 6 0 R >>\nstartxref\n${xrefStart}\n%%EOF`;
  return Buffer.from(pdf, 'latin1');
}

function buildXlsx(cellValue: string): Buffer {
  const ws = XLSX.utils.aoa_to_sheet([[cellValue]]);
  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, ws, 'BOQ');
  return XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' }) as Buffer;
}

const b64 = (b: Buffer): string => b.toString('base64');

describe('parseTender — real document extraction', () => {
  it('extracts text + CreationDate/ModDate from a real PDF and sets editedRecently', async () => {
    const pdf = buildMinimalPdf('Tender deadline 2024-12-01 emd to UPI private account', 'D:20240101120000', 'D:20240201120000');
    const desc = await parseTender({ kind: 'tender', content: b64(pdf) } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('pdf');
    expect(desc.rawText).toContain('Tender deadline');
    expect(desc.pdfCreationDateISO).toBe('2024-01-01T12:00:00');
    expect(desc.pdfModDateISO).toBe('2024-02-01T12:00:00');
    expect(desc.pdfMetadataEditedRecently).toBe(true);
    // Free-text extraction ran over the recovered text too.
    expect(desc.deadlineISO).toContain('2024-12-01');
    expect(desc.emdAccountType).toBe('private');
  });

  it('flags pdfMetadataEditedRecently=false when Creation==Mod', async () => {
    const pdf = buildMinimalPdf('plain tender body', 'D:20240101120000', 'D:20240101120000');
    const desc = await parseTender({ kind: 'tender', content: b64(pdf) } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('pdf');
    expect(desc.pdfMetadataEditedRecently).toBe(false);
  });

  it('extracts a real XLSX/BOQ sheet to CSV text', async () => {
    const xlsx = buildXlsx('EMD payable Rs. 5,00,000 to treasury account');
    const desc = await parseTender({ kind: 'tender', content: b64(xlsx) } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('xlsx');
    expect(desc.rawText).toContain('EMD payable');
    expect(desc.estimatedValue).toBe(500000);
    expect(desc.emdAccountType).toBe('government'); // "treasury account"
  });

  it('parses a JSON structured descriptor (caller-supplied fields)', async () => {
    const content = JSON.stringify({
      department: 'Ministry of Roads',
      contactDomain: 'gmail.com',
      deadlineISO: '2024-12-01T10:00',
      bidderNames: ['ABC Constructions'],
    });
    const desc = await parseTender({ kind: 'tender', content } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('json');
    expect(desc.department).toBe('Ministry of Roads');
    expect(desc.bidderNames).toEqual(['ABC Constructions']);
  });

  it('falls back to free-text extraction for plain-text tenders', async () => {
    const content = 'Department: Ministry of Power\nDeadline: 2024-11-15\nEMD to private account.\nEstimate Rs. 10,00,000';
    const desc = await parseTender({ kind: 'tender', content } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('text');
    expect(desc.department).toBe('Ministry of Power');
    expect(desc.deadlineISO).toContain('2024-11-15');
    expect(desc.emdAccountType).toBe('private');
    expect(desc.estimatedValue).toBe(1000000);
  });

  it('does not mistake plain text for base64 binary', async () => {
    const content = 'This is just a plain tender notice with words and spaces.';
    const desc = await parseTender({ kind: 'tender', content } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('text');
  });

  it('extracts declared bidders + best-effort phone from plain text', async () => {
    const content = [
      'Department: Ministry of Roads',
      'Bidder 1: ABC Constructions, ph 9876543210',
      'Bidder 2: XYZ Builders, email owner@xyz.in',
    ].join('\n');
    const desc = await parseTender({ kind: 'tender', content } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('text');
    const names = desc.bidders?.map((b) => b.name) ?? [];
    expect(names).toEqual(expect.arrayContaining(['ABC Constructions', 'XYZ Builders']));
    expect(desc.bidderNames).toEqual(expect.arrayContaining(['ABC Constructions', 'XYZ Builders']));
    const abc = desc.bidders?.find((b) => b.name === 'ABC Constructions');
    expect(abc?.phone).toBe('9876543210');
    const xyz = desc.bidders?.find((b) => b.name === 'XYZ Builders');
    expect(xyz?.email).toBe('owner@xyz.in');
  });

  it('derives bidderNames from a JSON bidders array', async () => {
    const content = JSON.stringify({
      department: 'Ministry of Roads',
      bidders: [{ name: 'ABC Constructions', phone: '9876543210' }, { name: 'XYZ Builders' }],
    });
    const desc = await parseTender({ kind: 'tender', content } satisfies ArtifactRef);
    expect(desc.extractionMethod).toBe('json');
    expect(desc.bidders).toHaveLength(2);
    expect(desc.bidderNames).toEqual(['ABC Constructions', 'XYZ Builders']);
  });
});