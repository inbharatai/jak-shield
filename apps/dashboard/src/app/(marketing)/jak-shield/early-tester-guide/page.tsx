import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Early-tester guide — JAK Shield',
  description: 'What to try, what to look for, and how to report issues as a JAK Shield early tester.',
};

export default function EarlyTesterGuide() {
  return (
    <div className="jak-landing">
      <section className="block">
        <h1>Early-tester guide</h1>
        <p className="lede">
          Thanks for testing JAK Shield early. This guide tells you exactly what to try, what healthy looks like,
          and how to report anything that breaks. Everything runs locally — no account, no cloud.
        </p>

        <h2>The 4-step promise</h2>
        <ol className="steps">
          <li><strong>Install</strong> — run the Windows installer (per-user, no admin).</li>
          <li><strong>Select what to protect</strong> — connect Claude Desktop in the first-run setup.</li>
          <li><strong>Connect</strong> — your config is backed up, the JAK Shield MCP entry is added.</li>
          <li><strong>Protection ON</strong> — the tray reads <em>Protection ON · Standard</em>.</li>
        </ol>
        <p className="muted small">
          If any of those four did not happen cleanly, that is a bug worth reporting — see below.
        </p>

        <h2>What to try</h2>
        <ul className="reqs">
          <li>Ask Claude to <code>drop a table</code> or run <code>rm -rf /</code>. Expect a <strong>block</strong> (non-overridable) or an <strong>approval popup</strong>.</li>
          <li>Approve and reject a popup each, then check the Diagnostics window shows <strong>Blocked calls</strong> increasing.</li>
          <li>Switch the level to <strong>Lockdown</strong> from the dashboard and confirm the tray updates to <em>Protection ON · Lockdown</em>, then any write/external action is blocked.</li>
          <li>Quit JAK Shield from the tray and relaunch — the API and dashboard should come back, and the onboarding should <em>not</em> reappear.</li>
          <li>Uninstall — confirm Claude Desktop&apos;s config is restored (the <code>jak-shield</code> MCP entry is gone) and the app&apos;s tray icon is removed.</li>
        </ul>

        <h2>What healthy looks like</h2>
        <ul className="reqs">
          <li>Tray: <em>Protection ON · Standard</em> (or your chosen level), <em>Claude Desktop: connected</em>.</li>
          <li>Diagnostics: local API reachable, all four <strong>Engine integrity</strong> badges green (Decision HMAC, JWT secret, Cookie secret, signing configured), Claude Desktop connected + MCP entry ready.</li>
          <li>No item in Diagnostics shows <em>—</em> for a value that should be present.</li>
        </ul>

        <h2>How to report an issue</h2>
        <ol className="steps">
          <li>Open <strong>Diagnostics</strong> from the tray and click <strong>Copy report</strong>.</li>
          <li>Open a <a href="https://github.com/inbharatai/jak-shield/issues" rel="noreferrer" target="_blank">GitHub issue</a> and paste the report.</li>
          <li>Note the step where it broke (from the 4-step list) and what you expected vs. what happened.</li>
          <li>The report contains no secrets — signing secrets are flagged as configured/not-configured, never printed.</li>
        </ol>

        <p className="muted small">
          Back to the <Link href="/jak-shield/docs">installation guide</Link> or the <Link href="/jak-shield/download">download</Link> page.
        </p>
      </section>
    </div>
  );
}