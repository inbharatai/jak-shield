import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = { title: 'Features — JAK Shield' };

const FEATURES = [
  ['MCP security gateway', 'Every tool call your agent makes crosses JAK Shield before it reaches the tool.'],
  ['Tool-call inspection & risk scoring', 'A 10-stage decision pipeline (plus post-processing) scores each call by risk class and intent.'],
  ['Prompt-injection detection', '6 detection stages, 89 patterns (24 standard + 65 extended), 13 non-English languages + English, unicode/encoding/structural attacks.'],
  ['Sensitive-data detection', '27 PII floor types with cryptographic checksum validation (SSN, Aadhaar, PAN, IBAN, card, …) + 4 NER-only types via the optional Presidio booster + 12 secret types.'],
  ['Human approvals', 'Risky external actions are paused and surfaced for one-click approve / reject.'],
  ['Security levels', 'Standard, Strict, and Lockdown — plus granular floodgate controls under Advanced.'],
  ['Audit log', 'Tamper-evident, HMAC-signed decisions; local, durable activity history.'],
  ['Local-first', 'Runs on your machine. No cloud account, no telemetry to a hosted backend.'],
];

export default function FeaturesPage() {
  return (
    <div className="jak-landing">
      <section className="block">
        <h1>Features</h1>
        <ul className="feature-list">
          {FEATURES.map(([t, d]) => (
            <li key={t}>
              <strong>{t}.</strong> {d}
            </li>
          ))}
        </ul>
        <p className="muted small">
          See the <Link href="/jak-shield">overview</Link> or <Link href="/jak-shield/download">download</Link>.
        </p>
      </section>
    </div>
  );
}