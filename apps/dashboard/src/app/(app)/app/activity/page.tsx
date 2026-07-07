'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api } from '../../../../lib/api';
import { isMarketing } from '../../../../lib/mode';

interface AuditEntry {
  id: string;
  tenantId: string;
  action: string;
  severity: string;
  resource?: string;
  details: Record<string, unknown>;
  timestamp: string;
}

// Map machine-facing audit actions to the human-readable phrasing the product
// requires. Anything unmapped falls back to the raw action so nothing is hidden.
function humanize(e: AuditEntry): string {
  const a = e.action;
  const res = e.resource ?? 'a tool';
  switch (a) {
    case 'TOOL_CALL_BLOCKED':
      return `An agent action was blocked: ${res}.`;
    case 'APPROVAL_REQUESTED':
      return `An agent action requires your approval: ${res}.`;
    case 'PII_DETECTED':
      return `Sensitive data was detected in an agent request to ${res}.`;
    case 'PII_REDACTED':
      return `Sensitive data was redacted before reaching ${res}.`;
    case 'TOOL_CALL_ALLOWED':
      return `An agent action was allowed: ${res}.`;
    case 'FLOODGATE_BLOCKED_CALL':
      return `Lockdown blocked an action: ${res}.`;
    case 'SECURITY_LEVEL_CHANGED':
      return `Security level changed.`;
    case 'CONNECTOR_CONFIG_CHANGED':
      return `A protected connector was connected or disconnected: ${res}.`;
    default:
      return a.replace(/_/g, ' ').toLowerCase();
  }
}

export default function ActivityPage() {
  if (isMarketing()) {
    return (
      <div className="empty">
        <h1>Activity</h1>
        <Link href="/jak-shield/download" className="btn btn-primary">
          Download JAK Shield
        </Link>
      </div>
    );
  }

  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .get<AuditEntry[]>('/api/audit?limit=100')
      .then((e) => {
        if (!cancelled) setEntries(e);
      })
      .catch((e) => !cancelled && setError(`Could not reach the local JAK Shield API: ${String(e)}`));
    return () => {
      cancelled = true;
    };
  }, []);

  if (error) {
    return (
      <div className="empty">
        <h1>Activity</h1>
        <p className="error">{error}</p>
      </div>
    );
  }

  return (
    <div>
      <h1>Activity</h1>
      <p className="muted small">Local activity log. Persists across restarts when a data directory is configured.</p>
      {entries.length === 0 ? (
        <p className="muted">No activity yet. Use an agent protected by JAK Shield to see events here.</p>
      ) : (
        <ul className="activity-list">
          {entries.map((e) => (
            <li key={e.id} className="activity-item">
              <div className="activity-main">
                <span className={`sev sev-${e.severity.toLowerCase()}`}>{e.severity}</span>
                <span className="activity-text">{humanize(e)}</span>
              </div>
              <span className="muted small">{new Date(e.timestamp).toLocaleString()}</span>
              {showRaw && (
                <details>
                  <summary className="muted small">Technical details</summary>
                  <pre className="raw">{JSON.stringify(e, null, 2)}</pre>
                </details>
              )}
            </li>
          ))}
        </ul>
      )}
      <button onClick={() => setShowRaw((v) => !v)} className="btn">
        {showRaw ? 'Hide technical details' : 'Show technical details'}
      </button>
    </div>
  );
}