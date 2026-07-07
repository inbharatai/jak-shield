// Diagnostics page logic. Loaded as an EXTERNAL script so the page CSP can stay
// script-src 'self' (no 'unsafe-inline'). The preload exposes window.jakShield
// via contextBridge, which is available to external same-origin scripts too.
const api = window.jakShield;
let last = null;

function statusBadge(ok, yes='yes', no='no') {
  return `<span class="pill ${ok ? 'ok' : 'bad'}">${ok ? yes : no}</span>`;
}
function row(label, value) {
  return `<dt>${label}</dt><dd>${value === undefined || value === null || value === '' ? '<span class="warn">—</span>' : value}</dd>`;
}

async function render() {
  const body = document.getElementById('body');
  body.className = 'loading';
  body.textContent = 'Gathering…';
  try {
    const d = await api.diagnostics();
    last = d;
    const apiOk = d.api.reachable;
    const cd = d.claudeDesktop;
    const eng = d.engine || {};
    const svc = d.services || {};
    body.className = '';
    body.innerHTML = `
      <section>
        <h2>App</h2>
        <dl>
          ${row('Version', d.app.version)}
          ${row('Packaged', statusBadge(d.app.packaged))}
          ${row('Electron', d.app.electron)}
          ${row('Node', d.app.node)}
        </dl>
      </section>
      <section>
        <h2>OS</h2>
        <dl>${row('Platform', d.os.platform)}${row('Arch', d.os.arch)}${row('Release', d.os.release)}</dl>
      </section>
      <section>
        <h2>Services</h2>
        <dl>
          ${row('API', statusBadge(svc.api === 'running', 'running', svc.api))}
          ${row('Dashboard', statusBadge(svc.dashboard === 'running', 'running', svc.dashboard))}
          ${row('API port', svc.apiPort)}
          ${row('Dashboard port', svc.dashboardPort)}
        </dl>
      </section>
      <section>
        <h2>Local API</h2>
        <dl>
          ${row('Reachable', statusBadge(apiOk))}
          ${row('API version', d.api.apiVersion)}
          ${row('Security level', d.api.level)}
          ${row('Locked (floodgate)', statusBadge(d.api.locked, 'yes', 'no'))}
          ${row('Available levels', (d.api.availableLevels || []).join(', '))}
          ${row('Blocked calls', d.api.blockedCallCount)}
          ${row('DB mode', d.api.db)}
          ${row('Auth mode', d.api.authMode)}
          ${row('Uptime', d.api.uptimeMs ? Math.round(d.api.uptimeMs/1000) + 's' : '—')}
        </dl>
      </section>
      <section>
        <h2>Recent blocked calls</h2>
        ${(d.api.recentBlockedCalls && d.api.recentBlockedCalls.length)
          ? `<dl>${d.api.recentBlockedCalls.map(b => row(
              escapeHtml(b.at ? new Date(b.at).toLocaleTimeString() : ''),
              escapeHtml(`${b.toolName || ''} <span class="warn">(${b.rule || ''})</span> — ${b.reason || ''}`)
            )).join('')}</dl>`
          : '<dt>—</dt><dd>none while the floodgate has been closed</dd>'}
      </section>
      <section>
        <h2>Engine integrity</h2>
        <dl>
          ${row('Decision HMAC', statusBadge(eng.decisionHmacConfigured))}
          ${row('JWT secret', statusBadge(eng.jwtSecretConfigured))}
          ${row('Cookie secret', statusBadge(eng.cookieSecretConfigured))}
          ${row('ML classifier', statusBadge(eng.classifierConfigured, 'configured', 'off (rules-only)'))}
        </dl>
      </section>
      <section>
        <h2>Claude Desktop</h2>
        <dl>
          ${row('Installed', statusBadge(cd.installed))}
          ${row('JAK Shield connected', statusBadge(cd.connected))}
          ${row('MCP entry ready', statusBadge(cd.mcpEntryReady))}
        </dl>
      </section>
      <section>
        <h2>Paths</h2>
        <dl>
          ${row('userData', d.paths.userData)}
          ${row('dataDir', d.paths.dataDir)}
          ${row('MCP stdio', d.paths.mcpStdio)}
          ${row('API server', d.paths.apiServer)}
        </dl>
      </section>
      <section>
        <h2>Logs</h2>
        <dl>${(d.logs||[]).map(l => row(l.name, l.bytes + ' B')).join('') || '<dt>—</dt><dd>none</dd>'}</dl>
        <h2 style="margin-top:10px">Recent API log tail</h2>
        <pre>${escapeHtml(d.logTail || '(empty)')}</pre>
      </section>`;
    document.getElementById('sub').textContent =
      apiOk ? `Local API reachable · level ${d.api.level || '?'} · ${d.claudeDesktop.connected ? 'Claude Desktop connected' : 'Claude Desktop not connected'}` : 'Local API NOT reachable — start JAK Shield and retry.';
  } catch (e) {
    body.className = '';
    body.innerHTML = `<span class="bad">Failed to gather diagnostics: ${escapeHtml(String(e && e.message || e))}</span>`;
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>]/g, c => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;' }[c]));
}

document.getElementById('refresh').addEventListener('click', render);
document.getElementById('copy').addEventListener('click', async () => {
  if (!last) return;
  const report = 'JAK Shield diagnostics report\nGenerated: ' + new Date().toISOString() + '\n\n' + JSON.stringify(last, null, 2);
  await navigator.clipboard.writeText(report);
  const b = document.getElementById('copy'); const t = b.textContent; b.textContent = 'Copied!';
  setTimeout(() => { b.textContent = t; }, 1200);
});
render();