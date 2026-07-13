/**
 * Stage 2 item 5 — capability-token args-binding is full-width + domain-separated,
 * and legacy v1 tokens are rejected by default (no silent reinterpretation).
 *
 * v1 bound the token only to `sha256(canonicalArgs).slice(0,16)` — 64 bits, no
 * tenant/tool/protocol binding at the digest layer (a birthday collision ~2^32
 * could let a token minted for args A be replayed for args B with the same `ah`,
 * and the digest could collide with the unrelated @jak-shield/core action hash).
 *
 * v2 binds the digest to "jak-shield:capability-action:v2\0"+tenant+"\0"+tool+
 * "\0"+connectorId+"\0"+canonicalArgs with the FULL 256-bit SHA-256. The HMAC
 * signature over the token remains the anti-forgery control; this digest is the
 * anti-replay / anti-substitution binding.
 *
 * Migration: a v1 token (no `v` claim) is REJECTED by default so old tokens are
 * never silently reinterpreted under the stronger binding. `JAK_SHIELD_CAP_TOKEN_
 * ACCEPT_V1=1` opts into a short migration window (the 60s TTL bounds it to one
 * rolling deploy) during which v1 tokens verify with the legacy 64-bit digest.
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { createHash } from 'node:crypto';
import {
  issueCapability,
  verifyCapability,
  hashArgsV1,
  hashArgsV2,
  __issueCapabilityV1ForTests,
  resetTokenConsumptionStore,
} from '@jak-shield/policy-engine';

const prevSecret = process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
const prevAcceptV1 = process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1;

beforeEach(() => {
  process.env.JAK_SHIELD_CAP_TOKEN_SECRET = 'cap-hash-strength-test-secret-aaa';
  delete process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1; // default: v1 REJECTED
  resetTokenConsumptionStore();
});

afterEach(() => {
  resetTokenConsumptionStore();
  if (prevSecret === undefined) delete process.env.JAK_SHIELD_CAP_TOKEN_SECRET;
  else process.env.JAK_SHIELD_CAP_TOKEN_SECRET = prevSecret;
  if (prevAcceptV1 === undefined) delete process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1;
  else process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1 = prevAcceptV1;
});

const ARGS = { repo: 'octocat/Hello-World', title: 'ship', labels: ['x', 'release'] };

describe('Stage 2 item 5 — cap-token v2 args binding (full-width + domain-separated)', () => {
  test('v2 `ah` is the full 256-bit SHA-256 (64 hex chars), not the 64-bit v1 slice', () => {
    const ah = hashArgsV2({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(ah).toMatch(/^[0-9a-f]{64}$/); // full 256-bit
    expect(ah).not.toBe(hashArgsV1(ARGS)); // not the legacy 16-char slice
  });

  test('v2 `ah` is domain-separated: differs by tenant, tool, and args', () => {
    const base = hashArgsV2({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(base).not.toBe(hashArgsV2({ tenantId: 't2', toolName: 'github.create_issue', args: ARGS })); // tenant
    expect(base).not.toBe(hashArgsV2({ tenantId: 't1', toolName: 'github.create_issue_other', args: ARGS })); // tool
    expect(base).not.toBe(hashArgsV2({ tenantId: 't1', toolName: 'github.create_issue', args: { ...ARGS, title: 'other' } })); // args
    expect(base).not.toBe(hashArgsV2({ tenantId: 't1', toolName: 'github.create_issue', connectorId: 'inst-7', args: ARGS })); // connectorId slot
  });

  test('v2 `ah` is NOT a bare sha256 of the args (cross-protocol confusion prevented)', () => {
    const bare = createHash('sha256').update(JSON.stringify(ARGS)).digest('hex');
    const ah = hashArgsV2({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(ah).not.toBe(bare);
    // And the v2 digest is stable (deterministic canonicalization).
    expect(ah).toBe(hashArgsV2({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS }));
  });

  test('a v2 token round-trips: issue → verify ok; replay → already used', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    const v1 = await verifyCapability(token, { tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(v1.ok).toBe(true);
    expect(v1.claims?.v).toBe(2);
    const v2 = await verifyCapability(token, { tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(v2.ok).toBe(false);
    expect(v2.reason).toBe('already used');
  });

  test('a v2 token binds tenant + tool + args (cross-context → mismatch, NOT executed/burned)', async () => {
    const token = issueCapability({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect((await verifyCapability(token, { tenantId: 't2', toolName: 'github.create_issue', args: ARGS })).reason).toBe('tenant mismatch');
    // token not burned by the rejected attempts → still usable in the right context
    const ok = await verifyCapability(token, { tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(ok.ok).toBe(true);
  });
});

describe('Stage 2 item 5 — v1 tokens are rejected by default, accepted only via the migration flag', () => {
  test('a v1 token is REJECTED by default (no silent reinterpretation under the stronger binding)', async () => {
    const v1Token = __issueCapabilityV1ForTests({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    const r = await verifyCapability(v1Token, { tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain('unsupported token version');
    // The rejected v1 token is NOT burned — re-presenting it later (with the flag
    // on) still works, proving the reject was a policy check, not a consumption.
    process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1 = '1';
    const r2 = await verifyCapability(v1Token, { tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(r2.ok).toBe(true);
  });

  test('with JAK_SHIELD_CAP_TOKEN_ACCEPT_V1=1, a v1 token verifies with the legacy digest + is single-use', async () => {
    process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1 = '1';
    const v1Token = __issueCapabilityV1ForTests({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    const ok = await verifyCapability(v1Token, { tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(ok.ok).toBe(true);
    // single-use still enforced on the v1 path
    const replay = await verifyCapability(v1Token, { tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    expect(replay.ok).toBe(false);
    expect(replay.reason).toBe('already used');
  });

  test('a v1 token with tampered args fails the legacy digest (args mismatch), not a false accept', async () => {
    process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1 = '1';
    const v1Token = __issueCapabilityV1ForTests({ tenantId: 't1', toolName: 'github.create_issue', args: ARGS });
    const r = await verifyCapability(v1Token, { tenantId: 't1', toolName: 'github.create_issue', args: { ...ARGS, title: 'DIFFERENT' } });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('args mismatch');
  });
});