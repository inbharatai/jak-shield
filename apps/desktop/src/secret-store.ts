/**
 * Local secret store for the desktop install.
 *
 * The local JAK Shield API requires `JAK_SHIELD_DECISION_HMAC` to sign
 * decisions (assertSigningSecretReady() fails boot without it). For a local
 * install there is no operator to set it, so the desktop shell generates a
 * 32-byte random secret on first run, persists it in the per-user data dir,
 * and passes it to the spawned API on every launch.
 *
 * The secret never leaves the machine, is never logged, and is never shipped
 * with the installer. File permissions are tightened best-effort.
 */
import { app } from 'electron';
import { join } from 'node:path';
import { existsSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

function secretPath(): string {
  return join(app.getPath('userData'), 'shield-secret.json');
}

let cached: string | null = null;

export function loadOrCreateSecret(): string {
  if (cached) return cached;
  const p = secretPath();
  try {
    if (existsSync(p)) {
      const raw = JSON.parse(readFileSync(p, 'utf8')) as { hmac?: string };
      if (raw.hmac && typeof raw.hmac === 'string' && raw.hmac.length >= 64) {
        cached = raw.hmac;
        return cached;
      }
    }
  } catch {
    // Corrupt or unreadable — regenerate.
  }
  cached = randomBytes(32).toString('hex');
  writeFileSync(p, JSON.stringify({ hmac: cached, createdAt: new Date().toISOString() }), { mode: 0o600 });
  try {
    chmodSync(p, 0o600);
  } catch {
    // Windows ignores POSIX modes; best-effort. The file is in userData (per-user).
  }
  return cached;
}