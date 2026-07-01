'use client';

import { useState } from 'react';

// All risk routes are public (no resolveAuth), so we call them through the
// Next proxy as relative paths with credentials — consistent with the rest
// of the app and auth-safe if they ever gain a preHandler.
async function postRaw(path: string, body: unknown, init?: RequestInit) {
  return fetch(path, {
    method: 'POST',
    credentials: 'include',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    ...init,
  });
}

type RiskCase = {
  caseId: string;
  artifactId: string;
  score: number;
  recommendedAction: string;
  risk: string;
  compliance: string[];
  safeAlternative?: string;
  provenance?: { decidedBy?: string; evidence?: { source: string; weight: number; confidence: number; detail?: string; validators?: string[] }[] };
  findings?: { detectorPack: string; score: number; recommendedAction: string; disclaimer: string; signals: { source: string; weight: number; confidence: number; detail: string; validators: string[]; sample?: string }[] }[];
  signature?: string;
};

const KINDS = ['tender', 'email', 'code', 'url', 'document', 'image', 'deepfake'] as const;
const MODES = ['general', 'procurement', 'regulated', 'strict'] as const;

const actionColor: Record<string, string> = {
  block: '#b91c1c',
  requires_approval: '#b45309',
  redact: '#6d28d9',
  allow: '#15803d',
};

export default function RiskCasesPage() {
  const [kind, setKind] = useState<(typeof KINDS)[number]>('tender');
  const [content, setContent] = useState('');
  const [mode, setMode] = useState<(typeof MODES)[number]>('general');
  const [blocked, setBlocked] = useState(''); // comma-separated blocked domains
  const [result, setResult] = useState<RiskCase | null>(null);
  const [verified, setVerified] = useState<boolean | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [reporting, setReporting] = useState(false);

  async function runScan() {
    setLoading(true);
    setError(null);
    setVerified(null);
    try {
      const res = await postRaw('/api/risk/scan', {
        artifact: { kind, content },
        policyMode: mode,
        watchlists: { trustedVendors: [], blockedDomains: blocked.split(',').map((s) => s.trim()).filter(Boolean), suspiciousPaymentAccounts: [] },
      });
      if (!res.ok) throw new Error(`scan failed: ${res.status} ${await res.text()}`);
      setResult((await res.json()) as RiskCase);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setResult(null);
    } finally {
      setLoading(false);
    }
  }

  async function verify() {
    if (!result) return;
    const res = await postRaw('/api/risk/verify', result);
    setVerified((await res.json()).valid === true);
  }

  async function downloadReport(format: 'pdf' | 'json' | 'text') {
    if (!result) return;
    setReporting(true);
    setError(null);
    try {
      const res = await postRaw('/api/risk/report', { risk_case: result, format });
      if (!res.ok) throw new Error(`report failed: ${res.status} ${await res.text()}`);
      const blob = await res.blob();
      const ext = format === 'pdf' ? 'pdf' : format === 'text' ? 'txt' : 'json';
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `jak-shield-${result.caseId}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setReporting(false);
    }
  }

  return (
    <div>
      <h1>Risk scanner</h1>
      <p className="muted">
        Universal risk detection across tenders, emails, code, URLs, and media. Each scan returns a
        <strong> signed RiskCase</strong> with per-signal evidence. Policy mode + watchlists are applied per request.
      </p>

      <div className="card" style={{ display: 'grid', gap: 12, maxWidth: 720 }}>
        <label>
          Artifact kind
          <select value={kind} onChange={(e) => setKind(e.target.value as (typeof KINDS)[number])}>
            {KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
          </select>
        </label>
        <label>
          Content
          <textarea value={content} onChange={(e) => setContent(e.target.value)} rows={6} placeholder="Tender text, email body, source code, raw URL…" style={{ fontFamily: 'monospace' }} />
        </label>
        <div style={{ display: 'flex', gap: 12 }}>
          <label style={{ flex: 1 }}>
            Policy mode
            <select value={mode} onChange={(e) => setMode(e.target.value as (typeof MODES)[number])}>
              {MODES.map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>
          <label style={{ flex: 1 }}>
            Blocked domains <span className="muted">(comma-separated)</span>
            <input value={blocked} onChange={(e) => setBlocked(e.target.value)} placeholder="phish.example, evil.com" />
          </label>
        </div>
        <button className="btn" onClick={runScan} disabled={loading || !content.trim()}>
          {loading ? 'Scanning…' : 'Scan artifact'}
        </button>
      </div>

      {error && <div className="empty" style={{ color: '#b91c1c' }}>{error}</div>}

      {result && (
        <div style={{ marginTop: 24 }}>
          <div className="card" style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
            <span className="badge" style={{ background: actionColor[result.recommendedAction] ?? '#333', color: '#fff', padding: '4px 10px', borderRadius: 6 }}>
              {result.recommendedAction.toUpperCase()}
            </span>
            <span>score <strong>{result.score.toFixed(2)}</strong></span>
            <span>risk <strong>{result.risk}</strong></span>
            <span className="muted">decidedBy <code>{result.provenance?.decidedBy ?? '—'}</code></span>
            {result.compliance.length > 0 && <span>compliance {result.compliance.map((c) => <code key={c} style={{ marginRight: 4 }}>{c}</code>)}</span>}
            <div style={{ marginLeft: 'auto', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <button className="btn" onClick={verify}>Verify signature</button>
              {verified !== null && <span className={verified ? 'muted' : ''} style={{ color: verified ? '#15803d' : '#b91c1c' }}>{verified ? '✓ valid' : '✗ invalid'}</span>}
              <span className="muted" style={{ fontSize: 12 }}>report:</span>
              <button className="btn" disabled={reporting} onClick={() => downloadReport('pdf')}>PDF</button>
              <button className="btn" disabled={reporting} onClick={() => downloadReport('json')}>JSON</button>
              <button className="btn" disabled={reporting} onClick={() => downloadReport('text')}>Text</button>
            </div>
          </div>

          {result.safeAlternative && (
            <div className="card" style={{ marginTop: 12 }}>
              <strong>Safe alternative:</strong> {result.safeAlternative}
            </div>
          )}

          {result.findings?.map((f) => (
            <div key={f.detectorPack} className="card" style={{ marginTop: 12 }}>
              <h3 style={{ margin: '0 0 4px' }}>{f.detectorPack} <span className="muted">· score {f.score.toFixed(2)} · {f.recommendedAction}</span></h3>
              <p className="muted" style={{ fontSize: 12, margin: '0 0 8px' }}>{f.disclaimer}</p>
              <table>
                <thead>
                  <tr><th>signal</th><th>weight</th><th>conf</th><th>detail</th><th>validators</th></tr>
                </thead>
                <tbody>
                  {f.signals.map((s) => (
                    <tr key={s.source}>
                      <td><code>{s.source}</code></td>
                      <td>{s.weight.toFixed(2)}</td>
                      <td>{s.confidence.toFixed(2)}</td>
                      <td>{s.detail}{s.sample ? <div className="muted" style={{ fontSize: 11 }}>“{s.sample.slice(0, 60)}”</div> : null}</td>
                      <td>{s.validators.join(', ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}

          <details className="card" style={{ marginTop: 12 }}>
            <summary style={{ cursor: 'pointer' }}>Signature &amp; case ids</summary>
            <pre style={{ fontSize: 11, overflow: 'auto' }}>{result.signature ?? '(no signature)'}</pre>
            <div className="muted" style={{ fontSize: 11 }}>caseId: {result.caseId} · artifactId: {result.artifactId}</div>
          </details>
        </div>
      )}
    </div>
  );
}