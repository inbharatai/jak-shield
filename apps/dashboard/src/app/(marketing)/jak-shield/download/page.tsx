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
          <li>~150 MB disk. No Node.js, Docker, or Postgres required.</li>
        </ul>
        <h2>Install</h2>
        <ol className="steps">
          <li>Download the Windows installer from the latest release.</li>
          <li>Run it. JAK Shield opens its dashboard.</li>
          <li>Choose <strong>AI Assistant → Claude Desktop</strong> and click Connect.</li>
          <li>Restart Claude Desktop if prompted. Protection is on.</li>
        </ol>
      </section>
    </div>
  );
}