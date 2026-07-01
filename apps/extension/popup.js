/**
 * JAK Shield extension popup — shows the active tab's verdict + top signals,
 * with on-demand "Scan page text" (scans the rendered text via the API) and
 * "Verify signature" (calls /api/risk/verify to confirm the case is
 * tamper-evident). Pure client of the API — never claims to detect itself.
 */
import { scanArtifact, verifyCase, verdictBadge, topSignals, getSettings } from './api.js';

const tab = await chrome.tabs.query({ active: true, currentWindow: true }).then((t) => t[0]);
const content = document.getElementById('content');
const hostEl = document.getElementById('host');
if (tab?.url) {
  try {
    hostEl.textContent = new URL(tab.url).hostname;
  } catch {
    hostEl.textContent = '';
  }
} else {
  hostEl.textContent = '';
}

// Render from the session-cached verdict if present (set by the background scan).
const cacheKey = `tab:${tab?.id}`;
const { [cacheKey]: entry } = await chrome.storage.session.get(cacheKey);
if (entry?.riskCase) {
  render(entry.riskCase);
} else if (tab?.url && !tab.url.startsWith('chrome://')) {
  try {
    const rc = await scanArtifact({ kind: 'url', url: tab.url });
    render(rc);
  } catch (err) {
    content.innerHTML = `<p class="err">Scan unavailable: ${escapeHtml(err.message)}</p>
      <p class="muted">Is the JAK Shield API running? Set its URL in <a href="#" id="opts">Options</a>.</p>`;
    document.getElementById('opts')?.addEventListener('click', () => chrome.runtime.openOptionsPage());
  }
} else {
  content.innerHTML = '<p class="muted">No page to scan on this tab.</p>';
}

function render(riskCase) {
  const badge = verdictBadge(riskCase);
  const sigs = topSignals(riskCase, 8);
  const signalsHtml = sigs.length
    ? `<ul class="signals">${sigs.map((s) =>
        `<li><span class="src">${escapeHtml(s.source)}</span> <span class="muted">(w=${s.weight.toFixed(2)})</span><br/>${escapeHtml(s.detail)}</li>`
      ).join('')}</ul>`
    : '<p class="muted">No signals raised.</p>';
  content.innerHTML = `
    <div class="verdict"><span class="label" style="color:${badge.color}">${badge.label}</span>
      <span class="score">score ${riskCase.score?.toFixed?.(3) ?? riskCase.score} · case ${escapeHtml(riskCase.caseId ?? '')}</span></div>
    ${signalsHtml}
    <div class="actions">
      <button id="scan-text">Scan page text</button>
      <button id="verify">Verify signature</button>
      <button id="opts">Options</button>
    </div>
    <p class="muted" id="verify-out"></p>
  `;
  document.getElementById('scan-text')?.addEventListener('click', scanPageText);
  document.getElementById('verify')?.addEventListener('click', verify);
  document.getElementById('opts')?.addEventListener('click', () => chrome.runtime.openOptionsPage());
}

async function scanPageText() {
  if (!tab?.id) return;
  try {
    // Inject a function that grabs the page's visible text, then scan it.
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => document.body ? document.body.innerText.slice(0, 20000) : '',
    });
    const rc = await scanArtifact({ kind: 'document', content: result || '' });
    render(rc);
  } catch (err) {
    content.insertAdjacentHTML('beforeend', `<p class="err">Page-text scan failed: ${escapeHtml(err.message)}</p>`);
  }
}

async function verify() {
  const out = document.getElementById('verify-out');
  if (!out) return;
  out.textContent = 'Verifying…';
  const { [cacheKey]: entry } = await chrome.storage.session.get(`tab:${tab?.id}`);
  const rc = entry?.riskCase;
  if (!rc) { out.textContent = 'No case to verify.'; return; }
  try {
    const { valid } = await verifyCase(rc);
    out.textContent = valid ? 'Signature VALID — case is tamper-evident.' : 'Signature INVALID — possible tampering.';
    out.style.color = valid ? '#27ae60' : '#c0392b';
  } catch (err) {
    out.textContent = `Verify failed: ${err.message}`;
    out.style.color = '#c0392b';
  }
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

void getSettings; // referenced for future per-mode UI; kept imported.