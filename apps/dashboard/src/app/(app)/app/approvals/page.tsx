'use client';

import { useEffect, useState, useCallback } from 'react';
import Link from 'next/link';
import { api } from '../../../../lib/api';
import { isMarketing } from '../../../../lib/mode';

interface ApprovalRecord {
  id: string;
  tenantId: string;
  toolName: string;
  argsRedacted: Record<string, unknown>;
  reason: string;
  risk: string;
  status: string;
  requestedAt: string;
  expiresAt?: string;
  decidedAt?: string;
  decidedBy?: string;
}

function humanizeArgs(a: Record<string, unknown>): string {
  const entries = Object.entries(a);
  if (entries.length === 0) return '(no arguments)';
  return entries.map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`).join(', ');
}

export default function ApprovalsPage() {
  if (isMarketing()) {
    return (
      <div className="empty">
        <h1>Approvals</h1>
        <Link href="/jak-shield/download" className="btn btn-primary">
          Download JAK Shield
        </Link>
      </div>
    );
  }

  const [pending, setPending] = useState<ApprovalRecord[]>([]);
  const [recent, setRecent] = useState<ApprovalRecord[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const p = await api.get<ApprovalRecord[]>('/api/approvals?status=PENDING&limit=50');
      const r = await api.get<ApprovalRecord[]>('/api/approvals?limit=20');
      setPending(p);
      setRecent(r);
      setError(null);
    } catch (e) {
      setError(`Could not reach the local JAK Shield API: ${String(e)}`);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const t = setInterval(refresh, 5000); // live-ish polling; the SSE stream is the longer-term path
    return () => clearInterval(t);
  }, [refresh]);

  async function decide(id: string, status: 'APPROVED' | 'REJECTED') {
    setBusy(`${id}:${status}`);
    try {
      await api.post(`/api/approvals/${id}/decide`, { decidedBy: 'local-user', status });
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  }

  if (error && pending.length === 0) {
    return (
      <div className="empty">
        <h1>Approvals</h1>
        <p className="error">{error}</p>
      </div>
    );
  }

  return (
    <div>
      <h1>Approvals</h1>
      <p className="muted small">
        Risky external actions are paused here. Approving lets the agent proceed; rejecting cancels it.
      </p>

      <h2>Pending ({pending.length})</h2>
      {pending.length === 0 ? (
        <p className="muted">Nothing waiting on you.</p>
      ) : (
        <ul className="approval-list">
          {pending.map((a) => (
            <li key={a.id} className="approval-item">
              <div className="approval-head">
                <strong>{a.toolName}</strong>
                <span className={`badge risk-${a.risk.toLowerCase()}`}>{a.risk}</span>
                <span className="muted small">{new Date(a.requestedAt).toLocaleString()}</span>
              </div>
              <p className="approval-reason">{a.reason}</p>
              <p className="muted small">Arguments: {humanizeArgs(a.argsRedacted)}</p>
              <div className="connector-actions">
                <button onClick={() => decide(a.id, 'APPROVED')} disabled={busy === `${a.id}:APPROVED`} className="btn btn-primary">
                  {busy === `${a.id}:APPROVED` ? 'Working…' : 'Approve'}
                </button>
                <button onClick={() => decide(a.id, 'REJECTED')} disabled={busy === `${a.id}:REJECTED`} className="btn btn-danger">
                  {busy === `${a.id}:REJECTED` ? 'Working…' : 'Reject'}
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}

      <h2>Recent</h2>
      {recent.length === 0 ? (
        <p className="muted">No approvals yet.</p>
      ) : (
        <ul className="approval-list">
          {recent.map((a) => (
            <li key={a.id} className="approval-item compact">
              <strong>{a.toolName}</strong>
              <span className={`badge status-${a.status.toLowerCase()}`}>{a.status}</span>
              <span className="muted small">{new Date(a.requestedAt).toLocaleString()}</span>
            </li>
          ))}
        </ul>
      )}
      {error && <p className="error">{error}</p>}
    </div>
  );
}