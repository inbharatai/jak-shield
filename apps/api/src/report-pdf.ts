/**
 * Risk-case evidence report → PDF renderer (pdfkit).
 *
 * Produces a self-contained, printable evidence PDF: case header with
 * signature status, artifact reference, cumulative score + recommended action,
 * per-pack findings with every signal (source/weight/confidence/citation),
 * safe-alternative guidance, linked human reviews, and the honesty disclaimer.
 * Raw artifact bytes are never embedded (the report builder already strips
 * `content`).
 */
import PDFDocument from 'pdfkit';
import type { RiskReport } from '@jak-shield/risk-detectors';

const MARGIN = 50;
const WIDTH = 595.28 - MARGIN * 2; // A4 width pt minus margins

export async function renderRiskReportPdf(report: RiskReport): Promise<Buffer> {
  const doc = new PDFDocument({ size: 'A4', margins: { top: MARGIN, bottom: MARGIN, left: MARGIN, right: MARGIN } });
  const chunks: Buffer[] = [];
  doc.on('data', (c: Buffer) => chunks.push(c));
  const done = new Promise<Buffer>((resolve) => doc.on('end', () => resolve(Buffer.concat(chunks))));

  const h1 = (t: string) => { doc.font('Helvetica-Bold').fontSize(16).text(t); doc.moveDown(0.5); };
  const h2 = (t: string) => { doc.font('Helvetica-Bold').fontSize(12).fillColor('#111').text(t); doc.moveDown(0.3); };
  const body = (t: string, opts?: { color?: string; size?: number }) => {
    doc.font('Helvetica').fontSize(opts?.size ?? 10).fillColor(opts?.color ?? '#222').text(t, { width: WIDTH });
  };
  const kv = (k: string, v: string) => {
    doc.font('Helvetica-Bold').fontSize(10).fillColor('#444').text(`${k}: `, { continued: true });
    doc.font('Helvetica').fillColor('#222').text(v);
  };

  h1('JAK Shield — Risk Case Report');
  kv('Case ID', report.caseId);
  kv('Generated', report.generatedAtISO);
  kv('Signature', report.signatureValid ? 'VALID (tamper-evident)' : 'INVALID — possible tampering');
  kv('Artifact', `${report.artifact.kind}${report.artifact.name ? ` — ${report.artifact.name}` : ''}${report.artifact.url ? ` (${report.artifact.url})` : ''}`);
  kv('Score', `${report.score.toFixed(3)}   (risk: ${report.risk})`);
  kv('Recommended action', String(report.recommendedAction));
  if (report.safeAlternative) kv('Safe alternative', report.safeAlternative);
  if (report.compliance.length) kv('Compliance', report.compliance.join(', '));
  doc.moveDown(0.5);

  for (const f of report.findings) {
    h2(`[${f.detectorPack}]  score ${f.score.toFixed(3)} → ${f.recommendedAction}`);
    if (f.safeAlternative) body(`Safe alternative: ${f.safeAlternative}`, { color: '#0a7' });
    for (const s of f.signals) {
      body(`• ${s.source}  (w=${s.weight.toFixed(2)}, conf=${s.confidence.toFixed(2)})`, { size: 9 });
      body(`   ${s.detail}`, { size: 9, color: '#444' });
      if (s.citation) body(`   citation: ${s.citation}`, { size: 9, color: '#666' });
    }
    body(`disclaimer: ${f.disclaimer}`, { size: 8, color: '#666' });
    doc.moveDown(0.4);
  }

  if (report.reviews.length) {
    h2('Human reviews');
    for (const r of report.reviews) {
      body(`• ${r.reviewId} [${r.decision}] by ${r.reviewer} (${r.createdAtISO})${r.note ? ` — ${r.note}` : ''}`, { size: 9 });
    }
    doc.moveDown(0.4);
  }

  h2('Disclaimer');
  body(report.disclaimer, { size: 8, color: '#666' });

  doc.end();
  return done;
}