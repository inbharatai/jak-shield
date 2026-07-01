'use client';

import { useEffect, useState, useCallback } from 'react';
import { api } from '@/lib/api';

type PolicyModeCfg = { mode: string; approvalThreshold: number; blockThreshold: number; sensitivity: number };
type Watchlists = { trustedVendors: string[]; blockedDomains: string[]; suspiciousPaymentAccounts: string[] };
type Review = {
  reviewId: string;
  caseId: string;
  artifactKind: string;
  decision: string;
  reviewer: string;
  signatureValid: boolean;
  caseScore: number;
  caseRecommendedAction: string;
  note?: string;
  createdAtISO: string;
};

const MODES = ['general', 'procurement', 'regulated', 'strict'] as const;
const LISTS: { key: keyof Watchlists; label: string; hint: string }[] = [
  { key: 'trustedVendors', label: 'Trusted vendors', hint: 'vendors known-good — suppresses conflict signals' },
  { key: 'blockedDomains', label: 'Blocked domains', hint: 'URLs always flagged BLOCK' },
  { key: 'suspiciousPaymentAccounts', label: 'Suspicious payment accounts', hint: 'accounts flagged in scam scans' },
];

const decisionColor: Record<string, string> = {
  block: '#b91c1c',
  defer: '#b45309',
  approve: '#15803d',
};

export default function RiskSettingsPage() {
  const [cfg, setCfg] = useState<PolicyModeCfg | null>(null);
  const [watchlists, setWatchlists] = useState<Watchlists | null>(null);
  const [reviews, setReviews] = useState<Review[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [savingMode, setSavingMode] = useState(false);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [modeCfg, wl, revs] = await Promise.all([
        api.get<PolicyModeCfg>('/api/risk/policy-mode'),
        api.get<Watchlists>('/api/risk/watchlists'),
        api.get<{ reviews: Review[] }>('/api/risk/reviews'),
      ]);
      setCfg(modeCfg);
      setWatchlists(wl);
      setReviews(revs.reviews ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  async function setMode(mode: string) {
    setSavingMode(true);
    setError(null);
    try {
      const next = await api.post<PolicyModeCfg>('/api/risk/policy-mode', { mode });
      setCfg(next);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingMode(false);
    }
  }

  async function addToList(key: keyof Watchlists, values: string[]) {
    if (!values.length) return;
    setError(null);
    try {
      const res = await api.post<{ current: string[] }>('/api/risk/watchlists', { list: key, values });
      setWatchlists((w) => (w ? { ...w, [key]: res.current } : w));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function removeFromList(key: keyof Watchlists, value: string) {
    if (!watchlists) return;
    const next = watchlists[key].filter((v) => v !== value);
    setError(null);
    try {
      const res = await api.put<{ current: string[] }>('/api/risk/watchlists', { list: key, values: next });
      setWatchlists((w) => (w ? { ...w, [key]: res.current } : w));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div>
      <h1>Risk settings</h1>
      <p className="muted">
        The control layer behind the universal risk detectors. Policy mode tunes sensitivity + thresholds per
        scan; watchlists persist trusted vendors, blocked domains, and suspicious accounts; reviews are the
        human triage records logged against signed cases.
      </p>

      {error && <div className="empty" style={{ color: '#b91c1c' }}>{error}</div>}

      <div className="card" style={{ display: 'grid', gap: 12, maxWidth: 720 }}>
        <h3 style={{ margin: 0 }}>Policy mode</h3>
        {cfg ? (
          <>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {MODES.map((m) => (
                <button
                  key={m}
                  className="btn"
                  disabled={savingMode || cfg.mode === m}
                  style={cfg.mode === m ? { background: '#238636', color: '#fff' } : undefined}
                  onClick={() => setMode(m)}
                >
                  {m}
                </button>
              ))}
            </div>
            <div className="muted" style={{ fontSize: 12 }}>
              approval ≥ <strong>{cfg.approvalThreshold}</strong> · block ≥ <strong>{cfg.blockThreshold}</strong> · sensitivity <strong>{cfg.sensitivity}</strong>
            </div>
          </>
        ) : (
          <div className="muted">loading…</div>
        )}
      </div>

      <div style={{ marginTop: 24, display: 'grid', gap: 16, maxWidth: 720 }}>
        {LISTS.map((list) => (
          <WatchlistCard
            key={list.key}
            label={list.label}
            hint={list.hint}
            entries={watchlists ? watchlists[list.key] : []}
            onAdd={(values) => addToList(list.key, values)}
            onRemove={(v) => removeFromList(list.key, v)}
          />
        ))}
      </div>

      <div className="card" style={{ marginTop: 24, maxWidth: 900 }}>
        <h3 style={{ margin: '0 0 8px' }}>Case reviews <span className="muted">({reviews.length})</span></h3>
        {reviews.length === 0 ? (
          <div className="muted">No persisted reviews yet. Triage a signed case via the API or MCP <code>shield.review_case</code> tool.</div>
        ) : (
          <table>
            <thead>
              <tr><th>review</th><th>case</th><th>decision</th><th>score</th><th>reviewer</th><th>sig</th><th>note</th><th>at</th></tr>
            </thead>
            <tbody>
              {reviews.map((r) => (
                <tr key={r.reviewId}>
                  <td><code>{r.reviewId.slice(0, 14)}</code></td>
                  <td><code>{r.caseId.slice(0, 14)}</code> <span className="muted">{r.artifactKind}</span></td>
                  <td><span className="badge" style={{ background: decisionColor[r.decision] ?? '#333', color: '#fff', padding: '2px 8px', borderRadius: 4 }}>{r.decision}</span></td>
                  <td>{r.caseScore.toFixed(2)}</td>
                  <td>{r.reviewer}</td>
                  <td style={{ color: r.signatureValid ? '#15803d' : '#b91c1c' }}>{r.signatureValid ? '✓' : '✗'}</td>
                  <td className="muted" style={{ fontSize: 12 }}>{r.note ?? '—'}</td>
                  <td className="muted" style={{ fontSize: 11 }}>{r.createdAtISO.slice(0, 19).replace('T', ' ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function WatchlistCard(props: {
  label: string;
  hint: string;
  entries: string[];
  onAdd: (values: string[]) => void;
  onRemove: (value: string) => void;
}) {
  const [input, setInput] = useState('');
  const { label, hint, entries, onAdd, onRemove } = props;

  function submit() {
    const values = input.split(',').map((s) => s.trim()).filter(Boolean);
    if (values.length) onAdd(values);
    setInput('');
  }

  return (
    <div className="card" style={{ display: 'grid', gap: 8 }}>
      <div>
        <strong>{label}</strong> <span className="muted" style={{ fontSize: 12 }}>· {hint}</span>
      </div>
      <div style={{ display: 'flex', gap: 8 }}>
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="comma-separated values…"
          onKeyDown={(e) => { if (e.key === 'Enter') submit(); }}
          style={{ flex: 1 }}
        />
        <button className="btn" onClick={submit}>Add</button>
      </div>
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
        {entries.length === 0 ? (
          <span className="muted" style={{ fontSize: 12 }}>(empty)</span>
        ) : (
          entries.map((v) => (
            <span key={v} className="pill" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <code style={{ fontSize: 12 }}>{v}</code>
              <button
                onClick={() => onRemove(v)}
                aria-label={`remove ${v}`}
                style={{ background: 'none', border: 'none', color: '#9aa4af', cursor: 'pointer', padding: 0, lineHeight: 1 }}
              >×</button>
            </span>
          ))
        )}
      </div>
    </div>
  );
}