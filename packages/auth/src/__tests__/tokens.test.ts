/**
 * Real behavior tests for the JWT session primitives.
 *
 * Proves: sign→verify round-trips the claims; a tampered token is rejected;
 * a token signed with a different secret is rejected; a token without the
 * `type: 'session'` claim is rejected; an expired token is rejected; the
 * claims (sub, email, tenantId, role) survive the round-trip.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import jwt from 'jsonwebtoken';
import { UserRole } from '@jak-shield/shared';
import { signSession, verifySession } from '../tokens.js';

const ORIGINAL_SECRET = process.env.JAK_SHIELD_JWT_SECRET;

beforeEach(() => {
  // Pin a known secret for deterministic verification tests.
  process.env.JAK_SHIELD_JWT_SECRET = 'test-jwt-secret-very-long-and-random';
});

afterEach(() => {
  if (ORIGINAL_SECRET === undefined) delete process.env.JAK_SHIELD_JWT_SECRET;
  else process.env.JAK_SHIELD_JWT_SECRET = ORIGINAL_SECRET;
});

const CLAIMS = {
  sub: 'usr_abc',
  email: 'admin@jakshield.ai',
  tenantId: 'ten_xyz',
  role: UserRole.TENANT_ADMIN,
};

describe('session tokens (JWT)', () => {
  it('sign→verify round-trips the claims', () => {
    // signSession reads SECRET at call time.
    const token = signSession(CLAIMS);
    const decoded = verifySession(token);
    expect(decoded).not.toBeNull();
    expect(decoded!.sub).toBe('usr_abc');
    expect(decoded!.email).toBe('admin@jakshield.ai');
    expect(decoded!.tenantId).toBe('ten_xyz');
    expect(decoded!.role).toBe(UserRole.TENANT_ADMIN);
    expect(decoded!.type).toBe('session');
  });

  it('rejects a tampered token (payload modified after signing)', () => {
    const token = signSession(CLAIMS);
    // Flip the role inside the JWT payload. JWT structure: header.payload.sig
    const [header, payloadB64, sig] = token.split('.');
    const payload = JSON.parse(Buffer.from(payloadB64!, 'base64url').toString('utf8')) as Record<string, unknown>;
    payload.role = UserRole.OPERATOR; // tamper: change role after signing
    const tamperedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const tampered = `${header}.${tamperedPayload}.${sig}`;
    expect(verifySession(tampered)).toBeNull();
  });

  it('rejects a token signed with a different secret', () => {
    const token = jwt.sign({ ...CLAIMS, type: 'session' }, 'a-different-secret', {
      issuer: 'jak-shield',
      expiresIn: 3600,
    });
    expect(verifySession(token)).toBeNull();
  });

  it('rejects a token whose type is not "session"', () => {
    const token = jwt.sign({ ...CLAIMS, type: 'api-key' }, process.env.JAK_SHIELD_JWT_SECRET!, {
      issuer: 'jak-shield',
      expiresIn: 3600,
    });
    expect(verifySession(token)).toBeNull();
  });

  it('rejects an expired token', () => {
    // Sign with a negative expiry so it is already expired at issuance.
    const token = jwt.sign({ ...CLAIMS, type: 'session' }, process.env.JAK_SHIELD_JWT_SECRET!, {
      issuer: 'jak-shield',
      expiresIn: -1,
    });
    expect(verifySession(token)).toBeNull();
  });

  it('rejects garbage input without throwing', () => {
    expect(verifySession('not-a-jwt')).toBeNull();
    expect(verifySession('')).toBeNull();
  });
});