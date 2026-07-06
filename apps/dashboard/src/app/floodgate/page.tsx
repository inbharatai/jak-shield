'use client';

import { useCallback, useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { useMe } from '@/lib/session';

type SecurityLevel = 'normal' | 'strict' | 'paranoid' | 'floodgate';

interface BlockedCall {
  toolName: string;
  riskClass: string;
  rule: string;
  tenantId: string;
  reason: string;
  at: string;
}

interface AuditEvent {
  id: string;
  action: string;
  severity: string;
  timestamp: string;
  actor?: string;
  details?: Record<string, unknown>;
  signature: string;
}

interface FloodgateStatus {
  level: SecurityLevel;
  locked: boolean;
  entered_at: string | null;
  floodgate_closed_at: string | null;
  reason: string | null;
  changed_by: string | null;
  tenant_id: string;
  blocked_call_count: number;
  recent_blocked_calls: BlockedCall[];
  audit_trail: AuditEvent[];
  audit_signature_valid: boolean;
  audit_invalid_signatures: number;
  available_levels: SecurityLevel[];
}

const LEVEL_LABEL: Record<SecurityLevel, string> = {
  normal: 'Normal',
  strict: 'Strict',
  paranoid: 'Paranoid',
  floodgate: 'Floodgate',
};

const LEVEL_DESC: Record<SecurityLevel, string> = {
  normal: 'No decision-layer hardening. The deterministic engine runs as-is.',
  strict: 'HIGH / CRITICAL ALLOWs escalate to REQUIRES_APPROVAL.',
  paranoid: 'DESTRUCTIVE hard-blocked. WRITE / EXTERNAL ALLOWs escalate to approval.',
  floodgate: 'Every non-read-only path is hard-blocked. Reads still pass.',
};

function levelBadgeClass(level: SecurityLevel): string {
  switch (level) {
    case 'floodgate':
      return 'badge badge-critical';
    case 'paranoid':
      return 'badge badge-high';
    case 'strict':
      return 'badge badge-medium';
    default:
      return 'badge badge-allow';
  }
}

const ADMIN_ROLES = ['TENANT_ADMIN'];

export default function FloodgatePage() {
  const { me } = useMe();
  const [status, setStatus] = useState<FloodgateStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState('');
  const [reopenTarget, setReopenTarget] = useState<SecurityLevel>('paranoid');
  const [pickLevel, setPickLevel] = useState<SecurityLevel>('strict');

  const refresh = useCallback(async () => {
    try {
      const s = await api.get<FloodgateStatus>('/api/floodgate/status');
      setStatus(s);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  const isAdmin = !!me && ADMIN_ROLES.includes(me.auth.role);

  async function post(action: string, path: string, body: Record<string, unknown>) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.post(path, body);
      await refresh();
    } catch (err) {
      setError(`${action} failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function closeFloodgate() {
    const r = reason.trim();
    if (r.length < 8) {
      setError('Close reason must be at least 8 characters.');
      return;
    }
    await post('Close floodgate', '/api/floodgate/close', { reason: r });
    setReason('');
  }

  async function reopenFloodgate() {
    const r = reason.trim();
    if (r.length < 8) {
      setError('Reopen reason must be at least 8 characters.');
      return;
    }
    await post('Reopen floodgate', '/api/floodgate/reopen', { reason: r, target: reopenTarget });
    setReason('');
  }

  async function applyLevel() {
    const r = reason.trim();
    if ((pickLevel === 'floodgate' || status?.level === 'floodgate') && r.length < 8) {
      setError('A reason (>=8 chars) is required to enter or exit floodgate mode.');
      return;
    }
    await post('Set security level', '/api/floodgate/level', { level: pickLevel, reason: r || null });
    setReason('');
  }

  return (
    <div>
      <h1>Floodgate &amp; security level</h1>
      <p className="muted">
        Decision-layer hardening for JAK Shield. Critical rules are never disableable, pausable, or
        overridable. The floodgate persists across restarts.
      </p>

      {error && <div className="pill pill-error">{error}</div>}

      {/* Status card */}
      <div className="card" style={{ marginTop: 16 }}>
        <div className="row" style={{ alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <div className="muted" style={{ fontSize: 11 }}>CURRENT LEVEL</div>
            <span className={levelBadgeClass(status?.level ?? 'normal')}>
              {LEVEL_LABEL[status?.level ?? 'normal']}
            </span>
          </div>
          <div>
            <div className="muted" style={{ fontSize: 11 }}>FLOODGATE</div>
            {status?.locked ? (
              <span className="pill pill-error">LOCKED</span>
            ) : (
              <span className="pill pill-ok">OPEN</span>
            )}
          </div>
          <div>
            <div className="muted" style={{ fontSize: 11 }}>BLOCKED CALLS</div>
            <div style={{ fontSize: 20, fontWeight: 700 }}>{status?.blocked_call_count ?? 0}</div>
          </div>
          <div>
            <div className="muted" style={{ fontSize: 11 }}>AUDIT SIGNATURES</div>
            {status?.audit_signature_valid ? (
              <span className="pill pill-ok">VALID</span>
            ) : (
              <span className="pill pill-error">{status?.audit_invalid_signatures ?? 0} INVALID</span>
            )}
          </div>
        </div>

        {status?.reason && (
          <div className="kv" style={{ marginTop: 12 }}>
            <span className="muted">Reason:</span> <strong>{status.reason}</strong>
            <span className="muted" style={{ marginLeft: 12 }}>by</span> <code>{status.changed_by ?? '—'}</code>
            {status.floodgate_closed_at && (
              <span className="muted" style={{ marginLeft: 12 }}>
                closed {new Date(status.floodgate_closed_at).toLocaleString()}
              </span>
            )}
          </div>
        )}
        <p className="muted" style={{ marginTop: 8, marginBottom: 0 }}>
          {status ? LEVEL_DESC[status.level] : ''}
        </p>
      </div>

      {/* Security level control */}
      <div className="card" style={{ marginTop: 16 }}>
        <h3 style={{ marginTop: 0 }}>Security level control</h3>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          {(status?.available_levels ?? ['normal', 'strict', 'paranoid', 'floodgate']).map((lvl) => (
            <button
              key={lvl}
              className={`btn ${lvl === 'floodgate' ? 'btn-danger' : ''} ${pickLevel === lvl ? 'btn-primary' : ''}`}
              onClick={() => setPickLevel(lvl)}
              disabled={busy}
            >
              {LEVEL_LABEL[lvl]}
            </button>
          ))}
        </div>
        <div className="form-row" style={{ marginTop: 12 }}>
          <input
            type="text"
            placeholder="Reason (>=8 chars, required for floodgate enter/exit)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            style={{ flex: 1 }}
          />
          <button className="btn btn-primary" onClick={applyLevel} disabled={busy}>
            Apply level
          </button>
        </div>
      </div>

      {/* Emergency controls */}
      <div className="card" style={{ marginTop: 16 }}>
        <h3 style={{ marginTop: 0 }}>Emergency</h3>
        {status?.locked ? (
          <>
            <div className="pill pill-warn" style={{ marginBottom: 12 }}>
              Floodgate is LOCKED. Reopening is admin-only and requires a reason.
            </div>
            <div className="form-row">
              <input
                type="text"
                placeholder="All-clear reason (>=8 chars)"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                style={{ flex: 1 }}
              />
              <select value={reopenTarget} onChange={(e) => setReopenTarget(e.target.value as SecurityLevel)}>
                <option value="paranoid">→ Paranoid</option>
                <option value="strict">→ Strict</option>
                <option value="normal">→ Normal</option>
              </select>
              <button
                className="btn btn-primary"
                onClick={reopenFloodgate}
                disabled={busy || !isAdmin}
                title={isAdmin ? 'Reopen the floodgate' : 'Admin (TENANT_ADMIN) only'}
              >
                Reopen floodgate
              </button>
            </div>
            {!isAdmin && <div className="muted" style={{ fontSize: 11 }}>Your role ({me?.auth.role ?? '—'}) cannot reopen. Ask a tenant admin.</div>}
          </>
        ) : (
          <>
            <div className="danger" style={{ marginBottom: 12 }}>
              Closing the floodgate immediately hard-blocks every non-read-only execution path: shell
              destructive commands, database mutation, payment, production deploy, credential export,
              mass email, external write, connector write, social publish, and exfiltration-like flows.
              Reads still pass. The lockdown persists across restarts.
            </div>
            <div className="form-row">
              <input
                type="text"
                placeholder="Incident reason (>=8 chars)"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                style={{ flex: 1 }}
              />
              <button className="btn btn-danger" onClick={closeFloodgate} disabled={busy}>
                Close floodgate
              </button>
            </div>
          </>
        )}
      </div>

      {/* Recent blocked calls */}
      <div className="card" style={{ marginTop: 16 }}>
        <h3 style={{ marginTop: 0 }}>Recent blocked calls</h3>
        {(status?.recent_blocked_calls?.length ?? 0) === 0 ? (
          <div className="empty">No calls have been blocked under the floodgate.</div>
        ) : (
          <table>
            <thead>
              <tr><th>Time</th><th>Tool</th><th>Risk class</th><th>Reason</th></tr>
            </thead>
            <tbody>
              {(status?.recent_blocked_calls ?? []).map((c, i) => (
                <tr key={i}>
                  <td>{new Date(c.at).toLocaleString()}</td>
                  <td><code>{c.toolName}</code></td>
                  <td><code>{c.riskClass}</code></td>
                  <td>{c.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Audit trail */}
      <div className="card" style={{ marginTop: 16 }}>
        <h3 style={{ marginTop: 0 }}>
          Signed audit trail{' '}
          {status?.audit_signature_valid ? (
            <span className="pill pill-ok" style={{ fontSize: 11 }}>signatures valid</span>
          ) : (
            <span className="pill pill-error" style={{ fontSize: 11 }}>invalid signatures</span>
          )}
        </h3>
        {(status?.audit_trail?.length ?? 0) === 0 ? (
          <div className="empty">No floodgate audit events yet.</div>
        ) : (
          <table>
            <thead>
              <tr><th>Time</th><th>Action</th><th>Severity</th><th>Actor</th><th>Details</th></tr>
            </thead>
            <tbody>
              {(status?.audit_trail ?? []).map((e) => (
                <tr key={e.id}>
                  <td>{new Date(e.timestamp).toLocaleString()}</td>
                  <td><code>{e.action}</code></td>
                  <td>{e.severity}</td>
                  <td><code>{e.actor ?? '—'}</code></td>
                  <td className="muted" style={{ fontSize: 11 }}>{JSON.stringify(e.details ?? {})}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}