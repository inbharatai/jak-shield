import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'JAK Shield — Antivirus for AI Agents',
  description:
    'A local-first security firewall for AI agents and MCP tools. Install, connect Claude Desktop, and protect it in under two minutes. No cloud account required.',
};

const SUPPORTED = [
  { name: 'Claude Desktop', category: 'AI Assistant', status: 'First release' },
  { name: 'Cursor', category: 'Code Editor', status: 'Planned' },
  { name: 'VS Code / Copilot', category: 'Code Editor', status: 'Planned' },
  { name: 'OpenAI Agents SDK', category: 'AI Agent', status: 'Planned' },
  { name: 'Browser extension', category: 'Browser', status: 'Planned' },
  { name: 'Custom MCP tool', category: 'Custom', status: 'Planned' },
];

const MODES = [
  { name: 'Standard', desc: 'Block the dangerous, allow the safe, ask before risky external actions.' },
  { name: 'Strict', desc: 'Escalate high-risk actions for approval even when they would normally be allowed.' },
  { name: 'Lockdown', desc: 'Floodgate: every write / external action is blocked. Read-only operations only.' },
];

// This array is demonstration data for the product preview below. It is NOT
// live status — JAK Shield marketing pages never show fake live state.
const DEMO_EVENTS = [
  { actor: 'Claude', text: 'attempted to send Aadhaar information to an external email address. JAK Shield paused the action and requested approval.', outcome: 'Approval required' },
  { actor: 'Claude', text: 'tried to run `rm -rf /`. JAK Shield blocked it — this rule cannot be overridden.', outcome: 'Blocked' },
  { text: 'A risky tool call was allowed after the user approved it in the dashboard.', outcome: 'Allowed' },
];

export default function JakShieldLanding() {
  return (
    <div className="jak-landing">
      {/* Hero */}
      <section className="hero">
        <h1>Antivirus for AI Agents</h1>
        <p className="lede">
          A local-first security firewall for AI agents and MCP tools. Install it on your computer,
          connect Claude Desktop, and protect it in under two minutes. Your data stays on your machine.
        </p>
        <div className="hero-cta">
          <Link href="/jak-shield/download" className="btn btn-primary">
            Download for Windows
          </Link>
          <Link href="/jak-shield/docs" className="btn">
            Read the docs
          </Link>
          <a
            href="https://github.com/inbharatai/jak-shield"
            className="btn"
            rel="noreferrer"
            target="_blank"
          >
            View GitHub
          </a>
        </div>
        <p className="release-status">
          <strong>Current release:</strong> v0.6.0 engine · Windows early-tester build in progress · No cloud account required
        </p>
      </section>

      {/* How it works */}
      <section className="block">
        <h2>How it works</h2>
        <ol className="steps">
          <li>
            <strong>Install</strong> — Download JAK Shield for Windows and run the installer.
          </li>
          <li>
            <strong>Select what to protect</strong> — Choose AI Assistant, then Claude Desktop.
          </li>
          <li>
            <strong>Connect</strong> — JAK Shield detects Claude Desktop and configures it automatically.
          </li>
          <li>
            <strong>Protection ON</strong> — Every tool call your agent makes is inspected, scored, and gated locally.
          </li>
        </ol>
      </section>

      {/* Supported tools */}
      <section className="block">
        <h2>Supported tools</h2>
        <table className="supported">
          <thead>
            <tr>
              <th>Tool</th>
              <th>Category</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {SUPPORTED.map((s) => (
              <tr key={s.name}>
                <td>{s.name}</td>
                <td>{s.category}</td>
                <td>{s.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* Local-first privacy */}
      <section className="block">
        <h2>Local-first privacy</h2>
        <p>
          The protection engine runs on your computer. There is no cloud account, no telemetry to a
          hosted backend, and no dependency on a database server for the personal install. Approvals,
          activity, and your security level are stored in a local data directory you control. Uninstalling
          JAK Shield restores Claude Desktop to its original configuration.
        </p>
      </section>

      {/* Security modes */}
      <section className="block">
        <h2>Security modes</h2>
        <div className="modes">
          {MODES.map((m) => (
            <div key={m.name} className="mode-card">
              <h3>{m.name}</h3>
              <p>{m.desc}</p>
            </div>
          ))}
        </div>
        <p className="muted small">
          Internally JAK Shield also exposes <code>paranoid</code> and granular floodgate controls under
          Advanced settings. Critical, non-overridable rules (destructive shell, dangerous SQL, payments,
          production deploys, prompt injection) are never bypassable.
        </p>
      </section>

      {/* Real risk examples — clearly labelled demonstration data */}
      <section className="block">
        <h2>Real risk examples</h2>
        <p className="demo-label">Demonstration — illustrative events, not live status</p>
        <ul className="events">
          {DEMO_EVENTS.map((e, i) => (
            <li key={i} className="event">
              <p>
                {e.actor ? <strong>{e.actor} </strong> : null}
                {e.text}
              </p>
              <span className="outcome">{e.outcome}</span>
            </li>
          ))}
        </ul>
      </section>

      {/* System requirements */}
      <section className="block">
        <h2>System requirements</h2>
        <ul className="reqs">
          <li>Windows 10/11 (64-bit). macOS and Linux are planned.</li>
          <li>Claude Desktop installed (for the first release).</li>
          <li>~150 MB disk for the desktop app and local data.</li>
          <li>No Node.js, Docker, or Postgres required for end users — the installer bundles the runtime.</li>
        </ul>
      </section>

      {/* Footer CTAs */}
      <section className="block cta-block">
        <h2>Get started</h2>
        <div className="hero-cta">
          <Link href="/jak-shield/download" className="btn btn-primary">
            Download for Windows
          </Link>
          <Link href="/jak-shield/faq" className="btn">
            Read the FAQ
          </Link>
          <Link href="/jak-shield/docs" className="btn">
            Installation guide
          </Link>
        </div>
        <p className="muted small">
          Early testers welcome · Enterprise support:{' '}
          <a href="mailto:info@inbharat.ai">info@inbharat.ai</a>
        </p>
      </section>
    </div>
  );
}