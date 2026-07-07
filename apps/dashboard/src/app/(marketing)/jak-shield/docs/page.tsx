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
          <li>Run the installer. JAK Shield opens its dashboard automatically.</li>
          <li>On the first-run screen, choose <strong>AI Assistant</strong>, then <strong>Claude Desktop</strong>, and click <strong>Connect</strong>.</li>
          <li>JAK Shield detects Claude Desktop, backs up its existing configuration, and adds the JAK Shield MCP entry.</li>
          <li>Fully quit Claude Desktop (right-click the tray icon → Quit) and reopen it.</li>
          <li>In a new chat, ask: &quot;What MCP tools do you have from jak-shield?&quot; You should see the shield tools listed.</li>
        </ol>
        <h2>Uninstall</h2>
        <p>
          Uninstalling JAK Shield restores Claude Desktop&apos;s configuration to the state it was in before
          JAK Shield was connected. Your local activity log is removed with the data directory.
        </p>
        <h2>Troubleshooting</h2>
        <ul className="reqs">
          <li>If Claude Desktop does not show the shield tools, fully quit and reopen it (the tray icon, not just the window).</li>
          <li>Use the in-app Diagnostics page to check the local API, MCP server, and Claude configuration health.</li>
          <li>The full developer reference lives in the <a href="https://github.com/inbharatai/jak-shield#readme">GitHub README</a>.</li>
        </ul>
      </section>
    </div>
  );
}