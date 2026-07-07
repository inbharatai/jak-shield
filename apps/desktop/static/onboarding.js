// First-run onboarding logic. External script so CSP stays script-src 'self'.
const api = window.jakShield;
let chosenLevel = 'normal';
let connectedClaude = false;

function setBadge(id, state, text) {
  const b = document.getElementById(id);
  b.className = 'badge ' + state;
  b.textContent = text;
}

// Step 1: engine health.
(async () => {
  for (let i = 0; i < 30; i++) {
    const h = await api.health();
    if (h && h.ok) {
      setBadge('b-engine', 'done', '✓');
      document.getElementById('t-engine').textContent = 'Local engine is running.';
      refreshClaude();
      return;
    }
    await new Promise(r => setTimeout(r, 500));
  }
  setBadge('b-engine', 'todo', '!');
  document.getElementById('t-engine').textContent = 'Engine not reachable yet. You can continue — it will retry.';
  document.getElementById('m-engine').className = 'meta err';
  refreshClaude();
})();

async function refreshClaude() {
  const conn = await api.connections();
  const btn = document.getElementById('btn-connect');
  const t = document.getElementById('t-claude');
  const m = document.getElementById('m-claude');
  if (!conn.claudeDesktop.installed) {
    t.textContent = 'Claude Desktop not detected.';
    m.textContent = 'Install Claude Desktop and open it once, then click Connect. Or skip — you can connect later from the dashboard.';
    btn.disabled = true;
  } else if (conn.claudeDesktop.connected) {
    connectedClaude = true;
    setBadge('b-claude', 'done', '✓');
    t.textContent = 'Claude Desktop is protected.';
    m.textContent = 'JAK Shield is wired into Claude Desktop. New agent actions are gated.';
    btn.textContent = 'Connected';
    btn.disabled = true;
    maybeEnableFinish();
  } else {
    t.textContent = 'Claude Desktop detected — not yet connected.';
    m.textContent = conn.mcpEntryReady
      ? 'One click connects it (your existing config is backed up first).'
      : 'The JAK Shield MCP entry is not built yet. Run the build, then Connect.';
    btn.disabled = !conn.mcpEntryReady;
    btn.textContent = 'Connect & protect';
  }
}

document.getElementById('btn-connect').onclick = async () => {
  const btn = document.getElementById('btn-connect');
  btn.disabled = true; btn.textContent = 'Connecting…';
  const res = await api.connectClaudeDesktop();
  if (res && res.ok) {
    await refreshClaude();
  } else {
    document.getElementById('m-claude').textContent = 'Failed: ' + (res?.error || 'unknown error');
    document.getElementById('m-claude').className = 'meta err';
    btn.disabled = false; btn.textContent = 'Connect & protect';
  }
};

document.getElementById('btn-skip-claude').onclick = () => {
  setBadge('b-claude', 'todo', '2');
  document.getElementById('t-claude').textContent = 'Skipped — connect later from the dashboard.';
  maybeEnableFinish();
};

// Step 3: mode selection.
document.querySelectorAll('#modes .mode').forEach(el => {
  el.onclick = () => {
    document.querySelectorAll('#modes .mode').forEach(m => m.classList.remove('sel'));
    el.classList.add('sel');
    chosenLevel = el.dataset.level;
  };
});

function maybeEnableFinish() {
  // Enable finish once the engine badge is resolved OR skipped-claude path taken.
  document.getElementById('btn-finish').disabled = false;
}

document.getElementById('btn-finish').onclick = async () => {
  const btn = document.getElementById('btn-finish');
  btn.disabled = true;
  const reason = document.getElementById('reason').value.trim();
  if (chosenLevel === 'floodgate' && reason.length < 8) {
    document.getElementById('finish-msg').textContent = 'Lockdown needs a reason (≥8 chars).';
    document.getElementById('finish-msg').className = 'err';
    btn.disabled = false;
    return;
  }
  const res = await api.setSecurityLevel(chosenLevel, reason || undefined);
  if (!res || !res.ok) {
    document.getElementById('finish-msg').textContent = 'Could not set mode: ' + (res?.error || 'unknown');
    document.getElementById('finish-msg').className = 'err';
    btn.disabled = false;
    return;
  }
  await api.completeOnboarding(connectedClaude, chosenLevel);
  document.getElementById('finish-msg').textContent = 'Protection is ON. Opening dashboard…';
  document.getElementById('finish-msg').className = 'ok';
  // main opens the dashboard window when this window closes.
  setTimeout(() => window.close(), 600);
};