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
import { hkdfSync, randomBytes } from 'node:crypto';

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

/**
 * HKDF-SHA256 subkey derivation for the local install.
 *
 * The desktop shell persists ONE high-entropy secret (above) and derives an
 * INDEPENDENT 32-byte subkey per signing concern: decision HMAC, JWT, cookie,
 * audit stream, capability-token HMAC. HKDF gives domain separation — a leak of
 * one derived key does not yield the others, and none equals the raw root secret.
 *
 * This is a self-contained copy of the pure implementation in
 * `packages/core/src/local-secrets.ts` (the desktop app is a standalone packaged
 * shell and does not depend on `@jak-shield/core`). The salt + info labels MUST
 * stay byte-identical to the core version so the two produce the same keys for a
 * given root secret. Keep them in sync if either changes.
 */
export const LOCAL_SECRET_HKDF_SALT = 'jak-shield-local-v1';

// P1-22 versioning — MUST stay byte-identical to the core version
// (`packages/core/src/local-secrets.ts`). A v2 bump derives different subkeys
// from the same root secret, forcing a clean rotation. See the core module.
export const LOCAL_SECRET_LABEL_VERSION = 'v1';

export interface LocalSecrets {
  decisionHmac: string;
  jwtSecret: string;
  cookieSecret: string;
  auditHmac: string;
  capTokenSecret: string;
}

export function deriveLocalSecrets(rootSecret: string): LocalSecrets {
  const ikm = Buffer.from(rootSecret, 'utf8');
  const derive = (label: string): string =>
    Buffer.from(hkdfSync('sha256', ikm, LOCAL_SECRET_HKDF_SALT, `jak-shield/${LOCAL_SECRET_LABEL_VERSION}/${label}`, 32)).toString('hex');
  return {
    decisionHmac: derive('decision-hmac'),
    jwtSecret: derive('jwt-secret'),
    cookieSecret: derive('cookie-secret'),
    auditHmac: derive('audit-hmac'),
    capTokenSecret: derive('cap-token-secret'),
  };
}