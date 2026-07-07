'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api } from '../../../../lib/api';
import { isMarketing } from '../../../../lib/mode';

type UserMode = 'Standard' | 'Strict' | 'Lockdown';

interface FloodgateStatus {
  level?: string;
  locked?: boolean;
  reason?: string;
}

function levelToMode(level: string | undefined): UserMode {
  if (level === 'floodgate') return 'Lockdown';
  if (level === 'strict' || level === 'paranoid') return 'Strict';
  return 'Standard';
}

function modeToLevel(mode: UserMode): string {
  if (mode === 'Lockdown') return 'floodgate';
  if (mode === 'Strict') return 'strict';
  return 'normal';
}

export default function SettingsPage() {
  if (isMarketing()) {
    return (
      <div className="empty">
        <h1>Settings</h1>
        <Link href="/jak-shield/download" className="btn btn-primary">
          Download JAK Shield
        </Link>
      </div>
    );
  }

  const [status, setStatus] = useState<FloodgateStatus | null>(null);
  const [mode, setMode] = useState<UserMode>('Standard');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  async function refresh() {
    try {
      const s = await api.get<FloodgateStatus>('/api/floodgate/status');
      setStatus(s);
      setMode(levelToMode(s.level));
    } catch (e) {
      setError(`Could not reach the local JAK Shield API: ${String(e)}`);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function apply() {
    setBusy(true);
    setError(null);
    setInfo(null);
    const target = modeToLevel(mode);
    // Entering/exiting Lockdown requires a reason (>=8 chars) per the engine.
    if (target === 'floodgate' && reason.trim().length < 8) {
      setError('Lockdown requires a reason (at least 8 characters) before it can be enabled.');
      setBusy(false);
      return;
    }
    try {
      const payload: Record<string, unknown> = { level: target };
      if (target === 'floodgate' || status?.level === 'floodgate') payload.reason = reason.trim() || 'user toggle';
      await api.post('/api/floodgate/level', payload);
      setInfo(`Security level set to ${mode}.`);
      setReason('');
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  const MODES: { mode: UserMode; desc: string }[] = [
    { mode: 'Standard', desc: 'Block the dangerous, allow the safe, ask before risky external actions.' },
    { mode: 'Strict', desc: 'Escalate high-risk actions for approval.' },
    { mode: 'Lockdown', desc: 'Floodgate: every write / external action is blocked. Read-only only.' },
  ];

  return (
    <div>
      <h1>Settings</h1>

      <section className="block">
        <h2>Security mode</h2>
        <div className="modes">
          {MODES.map((m) => (
            <label key={m.mode} className={`mode-card ${mode === m.mode ? 'selected' : ''}`}>
              <input type="radio" name="mode" checked={mode === m.mode} onChange={() => setMode(m.mode)} />
              <h3>{m.mode}</h3>
              <p>{m.desc}</p>
            </label>
          ))}
        </div>
        {mode === 'Lockdown' && (
          <p className="muted small">
            Lockdown maps to the engine&apos;s floodgate. Critical, non-overridable rules remain enforced regardless of mode.
          </p>
        )}
        <input
          type="text"
          placeholder="Reason (required for Lockdown)"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          className="text-input"
        />
        <div className="connector-actions">
          <button onClick={apply} disabled={busy} className="btn btn-primary">
            {busy ? 'Working…' : 'Apply'}
          </button>
          <button onClick={refresh} disabled={busy} className="btn">
            Recheck
          </button>
        </div>
        {info && <p className="ok">{info}</p>}
        {error && <p className="error">{error}</p>}
      </section>

      <section className="block">
        <h2>Advanced</h2>
        <p className="muted small">
          Granular security levels (normal / strict / paranoid / floodgate), watchlists, policy mode, and connector
          credentials are available via the developer API and the hosted SaaS dashboard. The local install keeps the
          interface to the three user-facing modes above.
        </p>
      </section>
    </div>
  );
}