/**
 * JAK Shield extension API client (shared ES module).
 *
 * The extension is a THIN CLIENT of the JAK Shield REST API — detectors run
 * server-side and return a SIGNED RiskCase. The extension never claims to
 * detect anything itself; it surfaces the server's signals + recommended
 * action + signature status. Configure the API base URL + optional API key in
 * the options page (stored in chrome.storage.sync).
 */

const DEFAULTS = { apiBaseUrl: 'http://localhost:4100', apiKey: '', policyMode: 'general', blockNavigations: false };

export async function getSettings() {
  const s = await chrome.storage.sync.get(DEFAULTS);
  return s;
}

/** POST /api/risk/scan → a signed RiskCase for the artifact. */
export async function scanArtifact(artifact) {
  const { apiBaseUrl, apiKey, policyMode } = await getSettings();
  const res = await fetch(`${apiBaseUrl}/api/risk/scan`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify({ artifact, policyMode }),
  });
  if (!res.ok) throw new Error(`scan failed: ${res.status} ${await res.text().catch(() => '')}`);
  return await res.json();
}

/** POST /api/risk/verify → { valid } signature check for a RiskCase. */
export async function verifyCase(riskCase) {
  const { apiBaseUrl, apiKey } = await getSettings();
  const res = await fetch(`${apiBaseUrl}/api/risk/verify`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify(riskCase),
  });
  if (!res.ok) throw new Error(`verify failed: ${res.status}`);
  return await res.json();
}

/** Derive a short badge + color from a RiskCase's recommendedAction. */
export function verdictBadge(riskCase) {
  const a = String(riskCase?.recommendedAction ?? 'allow');
  if (a === 'block') return { text: '🛑', color: '#c0392b', label: 'BLOCK' };
  if (a === 'requires_approval') return { text: '⚠', color: '#b9770e', label: 'REVIEW' };
  if (a === 'redact') return { text: '⬩', color: '#7f8c8d', label: 'REDACT' };
  return { text: '✓', color: '#27ae60', label: 'ALLOW' };
}

/** Flatten the top signals across a RiskCase's findings (highest weight first). */
export function topSignals(riskCase, limit = 6) {
  const out = [];
  for (const f of riskCase?.findings ?? []) {
    for (const s of f.signals ?? []) out.push({ pack: f.detectorPack, source: s.source, weight: s.weight, detail: s.detail });
  }
  out.sort((a, b) => b.weight - a.weight);
  return out.slice(0, limit);
}