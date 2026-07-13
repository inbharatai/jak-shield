/**
 * Capability tokens — short-lived, scoped tokens that authorize ONE specific
 * tool call with ONE specific args hash. Even if the token is intercepted,
 * the attacker cannot use it for any other call. Single-use: after the
 * connector validates and runs, the token is burned.
 *
 * Format: jks-cap.<base64url(header)>.<base64url(payload)>.<base64url(hmac)>
 *
 * Payload claims:
 *   v:   token/format version (current = 2; v1 = legacy 64-bit digest, rejected
 *        by default — see verifyCapability)
 *   tid: tenant id
 *   tn:  tool name
 *   ah:  args-binding digest (v2: full 256-bit domain-separated SHA-256 over
 *        "jak-shield:capability-action:v2\0"+tid+"\0"+tn+"\0"+connectorId+"\0"+
 *        canonicalArgs; v1: 64-bit sha256 of canonicalized args)
 *   jti: single-use id (uuid-ish)
 *   exp: unix epoch seconds — defaults to now+60
 *   iat: unix epoch seconds
 *   iss: 'jak-shield'
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const ISSUER = 'jak-shield';
const DEFAULT_TTL_SEC = 60;
const SECRET = (): Buffer => {
  const env = process.env.JAK_SHIELD_CAP_TOKEN_SECRET ?? process.env.JAK_SHIELD_JWT_SECRET ?? 'dev-cap-secret-change-me';
  return Buffer.from(env, 'utf8');
};

/**
 * Durable, atomic single-use burn ledger (review item 8). The capability token
 * is single-use: a presented-but-valid token must be burned exactly once, and a
 * replay (same jti) must be rejected. Previously this was an in-memory `Map`,
 * so a process restart lost the burn ledger → a burned token became reusable
 * after a reboot, and two concurrent verify calls could both burn (TOCTOU).
 *
 * `consumeOnce(jti, expiresAt, tenantId)` is the atomic primitive: it returns
 * `true` iff THIS caller is the first to burn `jti` (the winner), and `false`
 * if `jti` is already burned (replay). Implementations MUST be atomic across
 * concurrent callers (in-process: no await between check-and-set; durable: a
 * single conditional DB insert whose unique-jti constraint makes a replay
 * insert fail). Implementations SHOULD prune entries past `expiresAt`.
 *
 * The default `InMemoryTokenConsumptionStore` preserves the prior single-process
 * behavior (plus pruning). Hosted deployments swap in a durable store at boot
 * via `setTokenConsumptionStore` (see PrismaTokenConsumptionStore in
 * @jak-shield/approval-gateway, wired when DATABASE_URL is present).
 */
export interface TokenConsumptionStore {
  consumeOnce(jti: string, expiresAt: number, tenantId: string): Promise<boolean>;
}

export class InMemoryTokenConsumptionStore implements TokenConsumptionStore {
  private burned = new Map<string, number>(); // jti → expiresAt (unix seconds)
  private lastPrune = 0;
  private readonly pruneIntervalMs: number;

  constructor(pruneIntervalMs = 60_000) {
    this.pruneIntervalMs = pruneIntervalMs;
  }

  async consumeOnce(jti: string, expiresAt: number, _tenantId: string): Promise<boolean> {
    const now = Date.now();
    if (now - this.lastPrune >= this.pruneIntervalMs) {
      for (const [j, exp] of this.burned.entries()) if (exp * 1000 < now) this.burned.delete(j);
      this.lastPrune = now;
    }
    // Atomic within one event loop: no await between the has-check and the set.
    if (this.burned.has(jti)) return false;
    this.burned.set(jti, expiresAt);
    return true;
  }
}

let tokenConsumptionStore: TokenConsumptionStore = new InMemoryTokenConsumptionStore();

/** Swap the burn ledger (e.g. to a Prisma-backed store at boot in hosted mode). */
export function setTokenConsumptionStore(store: TokenConsumptionStore): void {
  tokenConsumptionStore = store;
}

/** Reset to the in-memory default — used by tests to isolate the burn ledger. */
export function resetTokenConsumptionStore(): void {
  tokenConsumptionStore = new InMemoryTokenConsumptionStore();
}

function stripBase64Padding(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 61) end--;
  return end === value.length ? value : value.slice(0, end);
}

function b64url(buf: Buffer | string): string {
  const encoded = (Buffer.isBuffer(buf) ? buf : Buffer.from(buf)).toString('base64');
  return stripBase64Padding(encoded.replaceAll('+', '-').replaceAll('/', '_'));
}

function b64urlDecode(s: string): Buffer {
  const pad = s.length % 4;
  let str = s.replaceAll('-', '+').replaceAll('_', '/');
  if (pad === 2) str += '==';
  else if (pad === 3) str += '=';
  else if (pad === 1) throw new Error('invalid base64url');
  return Buffer.from(str, 'base64');
}

/**
 * Capability-token args-binding hash (Stage 2 item 5 — full-width + domain-separated).
 *
 * v2 binds the digest to the FULL calling context — a domain separator naming the
 * protocol + version, the tenant, the tool, and (optionally) the connector
 * instance — followed by the canonical args, and emits the FULL 256-bit SHA-256.
 * The prior v1 `slice(0, 16)` was only 64 bits (a birthday-collision risk for a
 * security binding: ~2^32 before a same-`ah` collision lets a token minted for
 * args A be replayed for args B). The domain separator also prevents
 * cross-protocol confusion — e.g. this digest cannot collide with the
 * `@jak-shield/core` action hash over the same args — and binds the token to its
 * tenant+tool at the digest layer. The HMAC signature over the token remains the
 * anti-forgery control; this digest is the anti-replay / anti-substitution binding.
 *
 * `connectorId` defaults to `""` — current callers have no separate connector
 * instance id (the tool name is already connector-qualified, e.g.
 * `gmail.send_issue`); the slot is reserved so a future caller can strengthen the
 * binding without re-versioning the format.
 */
const CAP_TOKEN_DOMAIN = 'jak-shield:capability-action:v2';
const SEP = '\0';

export function hashArgsV2(input: {
  tenantId: string;
  toolName: string;
  connectorId?: string;
  args: unknown;
}): string {
  const data =
    CAP_TOKEN_DOMAIN + SEP +
    input.tenantId + SEP +
    input.toolName + SEP +
    (input.connectorId ?? '') + SEP +
    stableStringify(input.args);
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

/** v1 args-binding (64-bit, NO domain separation) — retained ONLY for the opt-in
 *  v1-accept migration window. Do NOT use for new tokens. */
export function hashArgsV1(args: unknown): string {
  return createHash('sha256').update(stableStringify(args)).digest('hex').slice(0, 16);
}

function stableStringify(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(',')}]`;
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

export interface CapabilityClaims {
  v: number;
  tid: string;
  tn: string;
  ah: string;
  jti: string;
  exp: number;
  iat: number;
  iss: string;
}

export interface IssueCapabilityInput {
  tenantId: string;
  toolName: string;
  connectorId?: string;
  args: unknown;
  ttlSeconds?: number;
}

export function issueCapability(input: IssueCapabilityInput): string {
  const header = { alg: 'HS256', typ: 'JKS-CAP' };
  const now = Math.floor(Date.now() / 1000);
  const claims: CapabilityClaims = {
    v: 2,
    tid: input.tenantId,
    tn: input.toolName,
    ah: hashArgsV2({ tenantId: input.tenantId, toolName: input.toolName, connectorId: input.connectorId, args: input.args }),
    jti: `cap_${randomBytes(8).toString('hex')}`,
    exp: now + (input.ttlSeconds ?? DEFAULT_TTL_SEC),
    iat: now,
    iss: ISSUER,
  };
  const headerEnc = b64url(JSON.stringify(header));
  const payloadEnc = b64url(JSON.stringify(claims));
  const sig = createHmac('sha256', SECRET()).update(`${headerEnc}.${payloadEnc}`).digest();
  return `${headerEnc}.${payloadEnc}.${b64url(sig)}`;
}

export interface VerifyResult {
  ok: boolean;
  reason?: string;
  claims?: CapabilityClaims;
}

export async function verifyCapability(
  token: string,
  expected: { tenantId: string; toolName: string; connectorId?: string; args: unknown },
): Promise<VerifyResult> {
  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, reason: 'malformed token' };
  try {
    const sig = b64urlDecode(parts[2]!);
    const expectedSig = createHmac('sha256', SECRET())
      .update(`${parts[0]}.${parts[1]}`)
      .digest();
    if (sig.length !== expectedSig.length || !timingSafeEqual(sig, expectedSig)) {
      return { ok: false, reason: 'bad signature' };
    }
    const claims = JSON.parse(b64urlDecode(parts[1]!).toString('utf8')) as CapabilityClaims;
    const now = Math.floor(Date.now() / 1000);
    if (claims.iss !== ISSUER) return { ok: false, reason: 'wrong issuer' };
    if (claims.exp <= now) return { ok: false, reason: 'expired' };
    if (claims.tid !== expected.tenantId) return { ok: false, reason: 'tenant mismatch' };
    if (claims.tn !== expected.toolName) return { ok: false, reason: 'tool mismatch' };
    // Stage 2 item 5 — versioned args binding. v2 (current) uses the full-width
    // domain-separated digest. A v1 token (no `v` claim, or v<2) is REJECTED by
    // default so old tokens are never silently reinterpreted under the new
    // (stronger) binding — "do not silently reinterpret old tokens".
    // `JAK_SHIELD_CAP_TOKEN_ACCEPT_V1=1` opts into a SHORT migration window: the
    // 60s token TTL bounds it to one rolling deploy, during which v1 tokens are
    // verified with the legacy 64-bit (non-domain-separated) digest. The HMAC
    // signature already verified above (over the actual header.payload), so this
    // is a policy/version check, not a forgery check.
    const version = claims.v ?? 1;
    if (version >= 2) {
      if (
        claims.ah !==
        hashArgsV2({ tenantId: expected.tenantId, toolName: expected.toolName, connectorId: expected.connectorId, args: expected.args })
      ) {
        return { ok: false, reason: 'args mismatch' };
      }
    } else {
      if (process.env.JAK_SHIELD_CAP_TOKEN_ACCEPT_V1 !== '1') {
        return { ok: false, reason: 'unsupported token version (v1); set JAK_SHIELD_CAP_TOKEN_ACCEPT_V1=1 during migration' };
      }
      if (claims.ah !== hashArgsV1(expected.args)) {
        return { ok: false, reason: 'args mismatch' };
      }
    }
    // Atomic single-use burn (review item 8): the store is the single source of
    // truth — exactly one of N concurrent callers wins (returns true); a replay
    // or a token burned before a restart returns false → 'already used'. This
    // closes both the in-process TOCTOU and the restart-lost-burn-ledger gap.
    const consumed = await tokenConsumptionStore.consumeOnce(claims.jti, claims.exp, claims.tid);
    if (!consumed) return { ok: false, reason: 'already used' };
    return { ok: true, claims };
  } catch (err) {
    return { ok: false, reason: `parse error: ${(err as Error).message}` };
  }
}

export function isCapabilityToken(s: string): boolean {
  return typeof s === 'string' && s.split('.').length === 3 && s.startsWith('eyJ'); // header always starts {"alg"
}

/**
 * P1-18: the capability-token enforcement default. Returns whether a high-risk
 * connector (DESTRUCTIVE / EXTERNAL_SIDE_EFFECT) reached via a plain ALLOW must
 * present a scoped, single-use capability token before it executes.
 *
 *   - An explicit per-call override (`enforceCapabilityTokens` option) wins.
 *   - In production (`NODE_ENV === 'production'`) enforcement is DEFAULT-ON so a
 *     deployed Shield fails closed: a destructive connector with no token BLOCKS.
 *     `JAK_SHIELD_ENFORCE_CAP_TOKENS=0` is an explicit opt-out escape hatch.
 *   - Outside production (local CLI / tests) enforcement is OPT-IN via
 *     `JAK_SHIELD_ENFORCE_CAP_TOKENS=1`, preserving the pre-existing behavior so
 *     flows that execute high-risk connectors without a token are unaffected.
 *
 * Pure + deterministic; the caller (`evaluate.ts`) passes its per-call override.
 */
export function decideCapTokenEnforcement(perCallOverride?: boolean): boolean {
  if (perCallOverride !== undefined) return perCallOverride;
  const flag = process.env.JAK_SHIELD_ENFORCE_CAP_TOKENS;
  if (flag === '0') return false;
  if (flag === '1') return true;
  return process.env.NODE_ENV === 'production';
}

/**
 * P1-18: boot-time validation. Call from each service entrypoint alongside
 * `assertSigningSecretReady`. In production, if capability-token enforcement is
 * ON (the default) AND the capability-token HMAC secret is the dev default, the
 * process REFUSES to start — otherwise tokens would be signed with a guessable
 * dev secret and an attacker could mint valid single-use tokens. This makes the
 * capability policy "fail closed when invalid or missing" rather than silently
 * running with a weak secret. An operator who wants to run production WITHOUT
 * capability enforcement must set `JAK_SHIELD_ENFORCE_CAP_TOKENS=0` explicitly
 * (and separately ensure they are not relying on cap tokens for safety).
 */
export function assertCapabilityPolicyReady(): void {
  const env = process.env.NODE_ENV ?? 'development';
  if (env !== 'production') return;
  if (!decideCapTokenEnforcement()) return; // operator explicitly opted out
  const secret = process.env.JAK_SHIELD_CAP_TOKEN_SECRET ?? process.env.JAK_SHIELD_JWT_SECRET;
  if (!secret || secret.startsWith('dev-')) {
    throw new Error(
      'JAK Shield production boot: capability-token enforcement is ON (the production default) ' +
        'but JAK_SHIELD_CAP_TOKEN_SECRET is not set (or is the dev default). Refusing to start — ' +
        'tokens would be signed with a guessable secret. Either set JAK_SHIELD_CAP_TOKEN_SECRET to a ' +
        'high-entropy secret, or set JAK_SHIELD_ENFORCE_CAP_TOKENS=0 to explicitly opt out of enforcement.',
    );
  }
}

/**
 * TEST ONLY — mint a legacy v1 token (64-bit `ah`, no `v` claim) to exercise
 * the v1-reject / v1-accept migration window in `verifyCapability`. NOT for
 * production use: new tokens are always v2 (full-width, domain-separated).
 */
export function __issueCapabilityV1ForTests(input: {
  tenantId: string;
  toolName: string;
  args: unknown;
  ttlSeconds?: number;
}): string {
  const header = { alg: 'HS256', typ: 'JKS-CAP' };
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    tid: input.tenantId,
    tn: input.toolName,
    ah: hashArgsV1(input.args),
    jti: `cap_${randomBytes(8).toString('hex')}`,
    exp: now + (input.ttlSeconds ?? DEFAULT_TTL_SEC),
    iat: now,
    iss: ISSUER,
  };
  const headerEnc = b64url(JSON.stringify(header));
  const payloadEnc = b64url(JSON.stringify(claims));
  const sig = createHmac('sha256', SECRET()).update(`${headerEnc}.${payloadEnc}`).digest();
  return `${headerEnc}.${payloadEnc}.${b64url(sig)}`;
}
