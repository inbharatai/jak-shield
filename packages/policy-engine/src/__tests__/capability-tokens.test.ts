import { beforeEach, describe, expect, test } from 'vitest';
import {
  hashArgsV1,
  hashArgsV2,
  issueCapability,
  verifyCapability,
  resetTokenConsumptionStore,
} from '../capability-tokens.js';

describe('capability tokens', () => {
  beforeEach(() => {
    process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'test-cap-secret';
    // Isolate the burn ledger per test (review item 8 made it a module-global
    // store; reset so one test's burn cannot affect another).
    resetTokenConsumptionStore();
  });

  test('round-trip: issue + verify with matching tenant/tool/args', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x@y.com' } });
    const v = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x@y.com' } });
    expect(v.ok).toBe(true);
  });

  test('single-use: second verify burns', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    const first = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    expect(first.ok).toBe(true);
    const second = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    expect(second.ok).toBe(false);
    expect(second.reason).toBe('already used');
  });

  test('wrong tenant rejected', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    const v = await verifyCapability(token, { tenantId: 't2', toolName: 'gmail.send_email', args: { to: 'x' } });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe('tenant mismatch');
  });

  test('wrong tool rejected', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'x' } });
    const v = await verifyCapability(token, { tenantId: 't1', toolName: 'shell.run', args: { to: 'x' } });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe('tool mismatch');
  });

  test('different args rejected', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'a@y.com' } });
    const v = await verifyCapability(token, { tenantId: 't1', toolName: 'gmail.send_email', args: { to: 'b@y.com' } });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe('args mismatch');
  });

  test('expired token rejected', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'x', args: {}, ttlSeconds: 1 });
    await new Promise((r) => setTimeout(r, 2100));
    const v = await verifyCapability(token, { tenantId: 't1', toolName: 'x', args: {} });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe('expired');
  });

  test('tampered token rejected', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'x', args: {} });
    const tampered = token.slice(0, -3) + 'AAA';
    const v = await verifyCapability(tampered, { tenantId: 't1', toolName: 'x', args: {} });
    expect(v.ok).toBe(false);
  });

  test('args hash is stable across key order (v1 + v2 canonicalize)', () => {
    // The args-binding digest must canonicalize object key order so the same
    // logical args hash identically regardless of serialization order. Both
    // the legacy v1 (64-bit, non-domain-separated) and the current v2
    // (256-bit, domain-separated) digests canonicalize via stableStringify.
    const v1a = hashArgsV1({ a: 1, b: 2 });
    const v1b = hashArgsV1({ b: 2, a: 1 });
    expect(v1a).toBe(v1b);
    const v2a = hashArgsV2({ tenantId: 't1', toolName: 'x', args: { a: 1, b: 2 } });
    const v2b = hashArgsV2({ tenantId: 't1', toolName: 'x', args: { b: 2, a: 1 } });
    expect(v2a).toBe(v2b);
  });
});