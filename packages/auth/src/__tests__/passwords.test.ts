/**
 * Real behavior tests for the password primitives (bcrypt).
 *
 * Proves: min-length enforcement, correct-password verifies, wrong-password
 * fails, hashes are salted (two hashes of the same password differ), and the
 * plaintext never appears in the hash.
 */
import { describe, it, expect } from 'vitest';
import { hashPassword, verifyPassword } from '../passwords.js';

describe('passwords (bcrypt)', () => {
  it('rejects passwords shorter than 8 characters', async () => {
    await expect(hashPassword('')).rejects.toThrow(/at least 8 characters/);
    await expect(hashPassword('1234567')).rejects.toThrow(/at least 8 characters/);
  });

  it('hashes a valid password and verifies it against the correct plaintext', async () => {
    const hash = await hashPassword('correct horse battery staple');
    expect(hash).not.toBe('correct horse battery staple');
    expect(await verifyPassword('correct horse battery staple', hash)).toBe(true);
  }, 30000);

  it('rejects the wrong password', async () => {
    const hash = await hashPassword('correct horse battery staple');
    expect(await verifyPassword('wrong password', hash)).toBe(false);
  }, 30000);

  it('salts: two hashes of the same password differ but both verify', async () => {
    const a = await hashPassword('same-password-1');
    const b = await hashPassword('same-password-1');
    expect(a).not.toBe(b); // bcrypt random salt
    expect(await verifyPassword('same-password-1', a)).toBe(true);
    expect(await verifyPassword('same-password-1', b)).toBe(true);
  }, 30000);

  it('the plaintext never appears in the hash', async () => {
    const pw = 'supersecret-password-9';
    const hash = await hashPassword(pw);
    expect(hash).not.toContain(pw);
  }, 30000);

  it('verifyPassword returns false for empty inputs (no throw)', async () => {
    const hash = await hashPassword('a-valid-pw-1');
    expect(await verifyPassword('', hash)).toBe(false); // empty plaintext
    expect(await verifyPassword('a-valid-pw-1', '')).toBe(false); // empty hash
  }, 30000);
});