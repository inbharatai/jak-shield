import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = { title: 'FAQ — JAK Shield' };

const FAQ: { q: string; a: string }[] = [
  {
    q: 'Does JAK Shield send my data to the cloud?',
    a: 'No. The protection engine runs locally on your computer. There is no cloud account and no telemetry to a hosted backend in the personal/local install. Approvals, activity, and your security level are stored in a local data directory you control.',
  },
  {
    q: 'Do I need Node.js, Docker, or Postgres?',
    a: 'No. The Windows installer bundles the runtime. End users never touch Node, pnpm, environment variables, JSON config, Docker, or a database.',
  },
  {
    q: 'Which tools are supported in the first release?',
    a: 'Windows + Claude Desktop. Cursor, VS Code, the browser extension, and custom MCP tools are planned for later releases. The engine already supports them; the auto-configuration UX is what is being staged.',
  },
  {
    q: 'Can an agent override JAK Shield when it is sure a call is safe?',
    a: 'Only for non-critical blocks, and only with a single-use, signed capability token that opens heightened scrutiny. Destructive shell, dangerous SQL, payments, production deploys, and prompt-injection blocks are never overridable and never pausable.',
  },
  {
    q: 'What are the security modes?',
    a: 'Standard (block the dangerous, allow the safe, ask before risky external actions), Strict (escalate high-risk actions for approval), and Lockdown (floodgate: every write / external action is blocked, read-only only).',
  },
  {
    q: 'What happens if I uninstall?',
    a: 'JAK Shield restores Claude Desktop to its pre-JAK-Shield configuration. The local data directory is removed.',
  },
  {
    q: 'Is JAK Shield certified (SOC 2, pentest)?',
    a: 'Not yet. It is an early-tester product. See the honest limitations section of the GitHub README.',
  },
];

export default function FaqPage() {
  return (
    <div className="jak-landing">
      <section className="block">
        <h1>Frequently asked questions</h1>
        <dl className="faq">
          {FAQ.map((f) => (
            <div key={f.q} className="faq-item">
              <dt>{f.q}</dt>
              <dd>{f.a}</dd>
            </div>
          ))}
        </dl>
        <p className="muted small">
          More in the <Link href="/jak-shield/docs">docs</Link> and the <a href="https://github.com/inbharatai/jak-shield#readme">GitHub README</a>.
        </p>
      </section>
    </div>
  );
}