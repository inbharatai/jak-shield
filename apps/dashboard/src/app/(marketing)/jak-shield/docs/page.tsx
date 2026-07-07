import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = { title: 'Docs — JAK Shield' };

export default function DocsPage() {
  return (
    <div className="jak-landing">
      <section className="block">
        <h1>Installation guide</h1>
        <ol className="steps">
          <li>Make sure <a href="https://claude.ai/download">Claude Desktop</a> is installed and signed in once.</li>
          <li>Download the JAK Shield Windows installer from the <Link href="/jak-shield/download">download</Link> page.</li>
          <li>Run the installer (no admin needed). JAK Shield starts and shows its first-run setup.</li>
          <li>The setup checks the engine is healthy, then offers to <strong>protect Claude Desktop</strong>. Click <strong>Connect</strong> — JAK Shield backs up your existing Claude config and adds the JAK Shield MCP entry.</li>
          <li>Pick a security level: <strong>Standard</strong>, <strong>Strict</strong>, or <strong>Lockdown</strong> (Lockdown asks for a reason). Finish.</li>
          <li>Fully quit Claude Desktop (right-click the tray icon → Quit) and reopen it.</li>
          <li>In a new chat, ask: &quot;What MCP tools do you have from jak-shield?&quot; You should see the shield tools listed. The tray icon reads <strong>Protection ON</strong>.</li>
        </ol>
        <h2>Uninstall</h2>
        <p>
          Uninstalling JAK Shield restores Claude Desktop&apos;s configuration from the backup it made
          (<code>claude_desktop_config.json.pre-jak-shield</code>), so your machine returns to its pre-JAK-Shield
          state. Your local approval/audit history is <strong>preserved</strong> by default (in the JAK Shield
          data directory); delete that folder manually if you want a full wipe.
        </p>
        <h2>Troubleshooting</h2>
        <ul className="reqs">
          <li>If Claude Desktop does not show the shield tools, fully quit and reopen it (the tray icon, not just the window).</li>
          <li>Open <strong>Diagnostics</strong> from the tray menu to see real state: local API reachable, engine integrity (signing secrets configured), Claude Desktop connected, MCP entry ready, and the recent API log tail. Use <strong>Copy report</strong> to share a redacted snapshot.</li>
          <li>If protection shows OFF, check the API log in Diagnostics and restart JAK Shield from the tray.</li>
          <li>The full developer reference lives in the <a href="https://github.com/inbharatai/jak-shield#readme">GitHub README</a>.</li>
        </ul>
        <p className="muted small">
          Early-tester? See the <Link href="/jak-shield/early-tester-guide">early-tester guide</Link> for what to try, what to look for, and how to report issues.
        </p>
      </section>
    </div>
  );
}