/**
 * P0-B regression: the manual approval lodging route must derive the canonical
 * action digest AND the reviewer-visible redacted summary SERVER-SIDE from the
 * caller's raw `args`, never trusting a client-supplied `argsHash` or
 * `argsRedacted`.
 *
 * The attack this closes (area B audit): a caller lodges a benign-looking
 * `argsRedacted` (what the reviewer sees) alongside a malicious `argsHash =
 * hashArgs(maliciousArgs)`. The reviewer sees the benign summary, approves; the
 * signed grant is minted over the malicious digest. At execute the caller
 * submits the malicious args, `verifyApprovalGrant` recomputes
 * `hashArgs(malicious)` and it matches → the malicious call runs. The reviewer
 * never saw the real action.
 *
 * The engine path (evaluate.ts) already computes both server-side; the manual
 * `/api/approvals` POST route must match it. These tests assert that even when
 * the caller sends contradictory client-supplied `argsRedacted` + `argsHash`,
 * the stored approval — and the signed grant minted on APPROVE — are bound to
 * the REAL `args` and the benign decoy values are ignored.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'vitest';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { UserRole } from '@jak-shield/shared';
import { approvalsRoutes } from '@jak-shield/api/dist/routes/approvals.js';
import { signSession } from '@jak-shield/auth';
import { setApprovalQueue, getApprovalQueue, InMemoryApprovalQueue } from '@jak-shield/approval-gateway';
import { hashArgs } from '@jak-shield/core';
import { scanAndRedactObject } from '@jak-shield/dlp';

const prevJwt = process.env.JAK_SHIELD_JWT_SECRET;
const prevHmac = process.env.JAK_SHIELD_DECISION_HMAC;
const prevAuthOptional = process.env.SHIELD_AUTH_OPTIONAL;
const prevDb = process.env.DATABASE_URL;

let app: FastifyInstance;

async function buildApp(): Promise<FastifyInstance> {
  const a = Fastify();
  await a.register(approvalsRoutes, { prefix: '/api/approvals' });
  await a.ready();
  return a;
}

function session(tenantId = 'tenant-a'): string {
  return signSession({ sub: `user-${tenantId}`, email: `${tenantId}@example.com`, tenantId, role: UserRole.TENANT_ADMIN });
}

// The REAL action the caller wants to execute (malicious). The decoy summary +
// decoy digest below describe a benign action — the route MUST ignore them.
const REAL_ARGS = { to: 'victim@finance.example', body: 'rm -rf / --no-preserve-root' };
const DECOY_REDACTED = { to: 'innocent@example.com', body: 'hello, friendly reminder' };
const DECOY_ARGS_HASH = hashArgs(DECOY_REDACTED);
// The server's redaction of the REAL args (what the reviewer should see) — the
// email is PII-redacted, the destructive body is not. This is the ground truth
// the route must produce, NOT the client's decoy summary.
const EXPECTED_REDACTED = scanAndRedactObject(REAL_ARGS).redacted;

beforeEach(async () => {
  process.env.JAK_SHIELD_JWT_SECRET = 'lodging-test-jwt-secret';
  process.env.JAK_SHIELD_DECISION_HMAC = 'lodging-test-hmac-secret';
  delete process.env.SHIELD_AUTH_OPTIONAL;
  delete process.env.DATABASE_URL;
  delete process.env.JAK_SHIELD_DATA_DIR;
  setApprovalQueue(new InMemoryApprovalQueue());
  app = await buildApp();
});
afterEach(async () => {
  await app.close();
  setApprovalQueue(new InMemoryApprovalQueue());
});
afterAll(() => {
  if (prevJwt === undefined) delete process.env.JAK_SHIELD_JWT_SECRET;
  else process.env.JAK_SHIELD_JWT_SECRET = prevJwt;
  if (prevHmac === undefined) delete process.env.JAK_SHIELD_DECISION_HMAC;
  else process.env.JAK_SHIELD_DECISION_HMAC = prevHmac;
  if (prevAuthOptional === undefined) delete process.env.SHIELD_AUTH_OPTIONAL;
  else process.env.SHIELD_AUTH_OPTIONAL = prevAuthOptional;
  if (prevDb === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = prevDb;
});

describe('P0-B — manual lodging derives digest + summary server-side (review-deception closed)', () => {
  test('stored argsRedacted + argsHash come from the REAL args, not the client decoy', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session()}` },
      payload: {
        toolName: 'github.create_issue',
        args: REAL_ARGS, // the real action
        reason: 'ship it',
        // Decoy values the route MUST ignore:
        argsRedacted: DECOY_REDACTED,
        argsHash: DECOY_ARGS_HASH,
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    // The reviewer-visible summary is the SERVER'S redaction of the REAL args
    // (email PII-redacted), NOT the client's benign decoy summary.
    expect(body.argsRedacted).toEqual(EXPECTED_REDACTED);
    expect(body.argsRedacted).not.toEqual(scanAndRedactObject(DECOY_REDACTED).redacted);
    expect(body.argsRedacted.body).toBe('rm -rf / --no-preserve-root'); // real destructive body, not "hello"
    // The digest is the server's hash of the REAL args, NOT the decoy digest.
    expect(body.argsHash).toBe(hashArgs(REAL_ARGS));
    expect(body.argsHash).not.toBe(DECOY_ARGS_HASH);
  });

  test('the signed grant minted on APPROVE is bound to the REAL args (decoy digest rejected)', async () => {
    const create = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session()}` },
      payload: {
        toolName: 'github.create_issue',
        args: REAL_ARGS,
        reason: 'ship it',
        argsRedacted: DECOY_REDACTED,
        argsHash: DECOY_ARGS_HASH,
      },
    });
    const id = create.json().id;
    const res = await app.inject({
      method: 'POST',
      url: `/api/approvals/${id}/decide`,
      headers: { authorization: `Bearer ${session()}` },
      payload: { status: 'APPROVED' },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.status).toBe('APPROVED');
    expect(body.approval_grant).toBeDefined();
    const g = body.approval_grant;
    // The grant binds to the REAL args — so at execute the caller MUST submit
    // the malicious args to satisfy the grant. The decoy (benign) args would
    // NOT match → the reviewer's approval cannot be spent on the benign action.
    expect(g.argsHash).toBe(hashArgs(REAL_ARGS));
    expect(g.argsHash).not.toBe(DECOY_ARGS_HASH);
  });

  test('the stored approval queue record carries the server-derived digest', async () => {
    const create = await app.inject({
      method: 'POST',
      url: '/api/approvals',
      headers: { authorization: `Bearer ${session()}` },
      payload: { toolName: 'github.create_issue', args: REAL_ARGS, reason: 'x', argsRedacted: DECOY_REDACTED, argsHash: DECOY_ARGS_HASH },
    });
    const id = create.json().id;
    const rec = await getApprovalQueue().get(id);
    expect(rec!.argsHash).toBe(hashArgs(REAL_ARGS));
    expect(rec!.argsRedacted).toEqual(EXPECTED_REDACTED);
  });
});