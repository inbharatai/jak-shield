'use client';

import { useEffect, useState, useCallback } from 'react';
import Link from 'next/link';
import { api } from '../../../../lib/api';
import { isMarketing } from '../../../../lib/mode';

interface ConnectionsState {
  claudeDesktop: {
    installed: boolean;
    connected: boolean;
    preJakShieldBackup: boolean;
    mcpServerCount?: number;
    configPath: string | null;
  };
  jakShieldMcpEntry: string | null;
  mcpEntryReady: boolean;
}

type Status =
  | { kind: 'connected' }
  | { kind: 'needs-attention'; reason: string }
  | { kind: 'not-connected' };

function connectionStatus(s: ConnectionsState | null): Status {
  if (!s) return { kind: 'not-connected' };
  const cd = s.claudeDesktop;
  if (cd.connected && s.mcpEntryReady) return { kind: 'connected' };
  if (!cd.installed) return { kind: 'needs-attention', reason: 'Claude Desktop not detected. Install it and open it once.' };
  if (!s.mcpEntryReady) return { kind: 'needs-attention', reason: 'JAK Shield MCP entry is not built. Reinstall or repair JAK Shield.' };
  return { kind: 'not-connected' };
}

export default function ConnectionsPage() {
  if (isMarketing()) {
    return (
      <div className="empty">
        <h1>Connections</h1>
        <p>This is the local JAK Shield dashboard. It runs inside the JAK Shield install on your computer.</p>
        <Link href="/jak-shield/download" className="btn btn-primary">
          Download JAK Shield
        </Link>
      </div>
    );
  }

  const [state, setState] = useState<ConnectionsState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    setBusy(true);
    try {
      const s = await api.get<ConnectionsState>('/api/local/connections');
      setState(s);
      setError(null);
    } catch (e) {
      setError(`Could not reach the local JAK Shield API: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const status = connectionStatus(state);

  async function connect() {
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ ok: boolean; error?: string }>('/api/local/claude-desktop/connect');
      if (!res.ok) setError(res.error ?? 'Connect failed');
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function disconnect() {
    setBusy(true);
    setError(null);
    try {
      await api.del('/api/local/claude-desktop');
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <h1>Connections</h1>
      <p className="muted small">Real status from your machine. Claude Desktop first.</p>

      <div className="connector-card">
        <div className="connector-head">
          <strong>Claude Desktop</strong>
          <span className="category">AI Assistant</span>
        </div>
        <div className="connector-status">
          {status.kind === 'connected' && <span className="badge ok">Connected · Protected</span>}
          {status.kind === 'not-connected' && <span className="badge muted">Not connected</span>}
          {status.kind === 'needs-attention' && <span className="badge warn">Needs attention</span>}
        </div>
        <div className="connector-meta">
          {state?.claudeDesktop?.configPath && (
            <p className="muted small">Config: {state.claudeDesktop.configPath}</p>
          )}
          {status.kind === 'needs-attention' && <p className="muted small">{status.reason}</p>}
          {state?.claudeDesktop?.connected && state.claudeDesktop.preJakShieldBackup && (
            <p className="muted small">Backup saved. Uninstall will restore Claude Desktop to its original config.</p>
          )}
        </div>
        <div className="connector-actions">
          {status.kind === 'connected' ? (
            <button onClick={disconnect} disabled={busy} className="btn btn-danger">
              {busy ? 'Working…' : 'Disconnect'}
            </button>
          ) : (
            <button onClick={connect} disabled={busy || status.kind === 'needs-attention'} className="btn btn-primary">
              {busy ? 'Working…' : 'Connect'}
            </button>
          )}
          <button onClick={refresh} disabled={busy} className="btn">
            Recheck
          </button>
        </div>
        {error && <p className="error">{error}</p>}
      </div>
    </div>
  );
}