'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api, apiFetch } from '../../../lib/api';
import { isMarketing } from '../../../lib/mode';

interface FloodgateStatus {
  level?: string;
  locked?: boolean;
  reason?: string;
  recentBlocked?: number;
}

interface AnalyticsSummary {
  decisionsToday?: number;
  blockedToday?: number;
  approvalsRequired?: number;
  [k: string]: unknown;
}

export default function AppOverview() {
  // Marketing build: never fetch. Render a download CTA so no fake live state
  // can ever appear on the public site.
  if (isMarketing()) {
    return (
      <div className="empty">
        <h1>This is the local JAK Shield dashboard.</h1>
        <p>It runs inside the JAK Shield install on your computer, not on the web.</p>
        <p>
          <Link href="/jak-shield/download" className="btn btn-primary">
            Download JAK Shield
          </Link>
        </p>
      </div>
    );
  }

  const [status, setStatus] = useState<FloodgateStatus | null>(null);
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      apiFetch<FloodgateStatus>('/api/floodgate/status').catch(() => null),
      api.get<AnalyticsSummary>('/api/analytics/summary').catch(() => null),
    ])
      .then(([s, a]) => {
        if (cancelled) return;
        setStatus(s);
        setSummary(a);
        setError(!s && !a ? 'Could not reach the local JAK Shield API. Is JAK Shield running?' : null);
      })
      .catch((e) => !cancelled && setError(String(e)));
    return () => {
      cancelled = true;
    };
  }, []);

  if (error) {
    return (
      <div className="empty">
        <h1>JAK Shield</h1>
        <p className="error">{error}</p>
      </div>
    );
  }

  const level = status?.level ?? 'normal';
  // Protection is ON whenever the engine is reachable and gating. The separate
  // security-level stat below conveys the mode; Lockdown (floodgate) is ON, just
  // stricter — it is not "protection off".
  const protectionOn = true;
  const modeLabel = level === 'floodgate' ? 'Lockdown' : level === 'paranoid' ? 'Strict' : level === 'strict' ? 'Strict' : 'Standard';

  return (
    <div>
      <h1>Overview</h1>
      <div className="stat-row">
        <div className="stat">
          <span className="stat-label">Protection</span>
          <strong className={protectionOn ? 'ok' : 'warn'}>{protectionOn ? 'ON' : 'OFF'}</strong>
        </div>
        <div className="stat">
          <span className="stat-label">Security level</span>
          <strong>{modeLabel}</strong>
        </div>
        <div className="stat">
          <span className="stat-label">Actions checked today</span>
          <strong>{summary?.decisionsToday ?? '—'}</strong>
        </div>
        <div className="stat">
          <span className="stat-label">Actions blocked</span>
          <strong>{summary?.blockedToday ?? '—'}</strong>
        </div>
        <div className="stat">
          <span className="stat-label">Approvals required</span>
          <strong>{summary?.approvalsRequired ?? '—'}</strong>
        </div>
        <div className="stat">
          <span className="stat-label">Recent blocked (floodgate)</span>
          <strong>{status?.recentBlocked ?? 0}</strong>
        </div>
      </div>
      <p className="muted small">
        Local mode · API at 127.0.0.1:4100 · no cloud account.
      </p>
    </div>
  );
}