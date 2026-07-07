import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = { title: 'Download — JAK Shield' };

export default function DownloadPage() {
  return (
    <div className="jak-landing">
      <section className="block">
        <h1>Download JAK Shield</h1>
        <p>
          The Windows early-tester build is in progress. Once ready it will be attached to the
          latest GitHub release as an installer. JAK Shield itself runs locally — there is no
          cloud account to sign up for.
        </p>
        <div className="hero-cta">
          <a
            href="https://github.com/inbharatai/jak-shield/releases"
            className="btn btn-primary"
            rel="noreferrer"
            target="_blank"
          >
            Go to releases
          </a>
          <Link href="/jak-shield/docs" className="btn">
            Installation guide
          </Link>
        </div>
        <h2>System requirements</h2>
        <ul className="reqs">
          <li>Windows 10/11 (64-bit). macOS and Linux are planned.</li>
          <li>Claude Desktop installed (for the first release).</li>
          <li>~150 MB disk. No Node.js, Docker, or Postgres required — a portable
            Node and the entire security engine ship inside the installer.</li>
        </ul>
        <h2>Install — four steps to protection on</h2>
        <ol className="steps">
          <li><strong>Install.</strong> Run the Windows installer. No admin needed (per-user install).</li>
          <li><strong>Select what to protect.</strong> The first-run setup detects Claude Desktop and, with one click, connects JAK Shield (your existing config is backed up first).</li>
          <li><strong>Choose a level.</strong> Standard, Strict, or Lockdown (Lockdown asks for a reason). The engine runs locally the moment you finish.</li>
          <li><strong>Protection on.</strong> The tray shows <em>Protection ON</em>. Every dangerous tool call is blocked or routed to an approval popup — decisions are signed and audited on your machine.</li>
        </ol>
        <p className="reversible-note">
          Reversible: uninstalling restores your Claude Desktop config from the backup JAK Shield made.
          Your approval/audit history is preserved unless you delete it.
        </p>
      </section>
    </div>
  );
}