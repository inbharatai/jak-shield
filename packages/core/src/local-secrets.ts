/**
 * P1-22: derive cryptographically independent signing subkeys from a single
 * high-entropy root secret via HKDF-SHA256.
 *
 * The local JAK Shield install persists ONE random secret (per-user, mode 0600,
 * never shipped). Previously that one raw secret was fed directly to every
 * signing concern — decision HMAC, JWT, cookie, the audit stream, and the
 * capability-token HMAC — so a leak of the (shared) key would forge any of
 * them and the audit stream was not distinct from the decision stream. This
 * module derives a separate 32-byte subkey per concern so each stream has its
 * own key, while remaining deterministic (a restart re-derives the same keys
 * and existing signatures / tokens still verify).
 *
 * Pure + dependency-free (Node `crypto.hkdfSync` is a 22 LTS builtin) so it can
 * be unit-tested without the Electron `app` module the desktop shell uses to
 * persist the root secret.
 */
import { hkdfSync } from 'node:crypto';

/** The five per-concern signing subkeys derived from one root secret. */
export interface LocalSecrets {
  decisionHmac: string;
  jwtSecret: string;
  cookieSecret: string;
  auditHmac: string;
  capTokenSecret: string;
}

/** Fixed HKDF salt — an app-purpose string so the keys are scoped to JAK Shield. */
export const LOCAL_SECRET_HKDF_SALT = 'jak-shield-local-v1';

/**
 * P1-22 versioning: the HKDF `info` label is versioned (`jak-shield/v1/<label>`)
 * so a future key-rotation / canonical change can be distinguished from v1. A v2
 * bump derives DIFFERENT subkeys from the same root secret — forcing a clean
 * rotation of every signed artifact rather than silently mixing versions. The
 * version is part of the `info` string (not just the salt) so two versions
 * derive independent keys even with the same salt.
 */
export const LOCAL_SECRET_LABEL_VERSION = 'v1';

/**
 * Derive five independent 32-byte (64-hex-char) subkeys from `rootSecret`.
 * The `info` label per concern is what separates the keys within the HKDF.
 * Deterministic: the same root secret always yields the same five keys.
 */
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