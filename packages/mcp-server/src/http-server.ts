/**
 * MCP HTTP gateway — library surface (review items 8, 13, 14).
 *
 * The HTTP transport's boot, request handling, and tenant/scope/role/body-size
 * gates live here as IMPORTABLE functions so the live-HTTP isolation test (item
 * 14) can boot the real handler on an ephemeral port without spawning a
 * process. The CLI entry (`./http.ts`) is a thin wrapper that resolves config,
 * validates it, builds the server, and listens.
 *
 * Hardening over the original (items 13 + prior 8):
 *  - default bind is LOOPBACK (127.0.0.1), not 0.0.0.0; refuse to boot an
 *    unauthenticated gateway on all interfaces (validateBootConfig).
 *  - request body is capped (readCappedBody) → 413 + socket destroy on overflow.
 *  - methods restricted (POST on /mcp, GET on /health); non-JSON content-types
 *    with a body → 415.
 *  - slow-client guards: headersTimeout / requestTimeout / keepAliveTimeout.
 *  - per-tenant transport cache is bounded + TTL-expired (DoS guard against
 *    unbounded /mcp/<tenant> growth in local mode).
 *  - tenant context propagated via withTenantContext (storage.run) instead of
 *    the imperative set/clear pair — the context is scoped to the request's
 *    async tree and cannot leak across concurrent requests sharing a tick.
 */
import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createShieldServer, bootSettings } from './server.js';
import { createLogger, UserRole } from '@jak-shield/shared';
import { assertSigningSecretReady } from '@jak-shield/core';
import { assertCapabilityPolicyReady, setTokenConsumptionStore } from '@jak-shield/policy-engine';
import { PrismaTokenConsumptionStore } from '@jak-shield/approval-gateway';
import { hasScope, validateApiKey, roleFromScopes } from '@jak-shield/auth';
import { withTenantContext, type TenantContext } from './tenant-context.js';

const log = createLogger('mcp-http');

export interface McpHttpConfig {
  host: string;
  port: number;
  requireAuth: boolean;
  maxBodyBytes: number;
  maxTransports: number;
  transportTtlMs: number;
  headersTimeoutMs: number;
  requestTimeoutMs: number;
  keepAliveMs: number;
}

/**
 * Resolve the HTTP gateway config from env (with safe defaults), allowing
 * per-field overrides. Exported so tests (and the boot validator) can build a
 * config without touching process.env for every field.
 */
export function resolveMcpHttpConfig(overrides: Partial<McpHttpConfig> = {}): McpHttpConfig {
  return {
    // Review item 13 — default to LOOPBACK. Binding 0.0.0.0 exposed the MCP
    // gateway on every interface by default; in local mode (auth disabled) that
    // is an open policy-evaluation endpoint. Loopback is the safe default.
    host: overrides.host ?? process.env.SHIELD_MCP_HTTP_HOST ?? '127.0.0.1',
    port: overrides.port ?? Number(process.env.PORT ?? process.env.SHIELD_MCP_HTTP_PORT ?? 4101),
    requireAuth: overrides.requireAuth ?? (process.env.SHIELD_MCP_REQUIRE_AUTH !== '0'),
    // Default 1 MiB — a generously large MCP request is a few KiB; tools that
    // return big data stream via SSE, not inbound bodies.
    maxBodyBytes: overrides.maxBodyBytes ?? Number(process.env.SHIELD_MCP_MAX_BODY_BYTES ?? 1 * 1024 * 1024),
    // Bound + expire the per-tenant transport cache so a local-mode attacker
    // hitting /mcp/<arbitrary-tenant> cannot grow the map without limit.
    maxTransports: overrides.maxTransports ?? Number(process.env.SHIELD_MCP_MAX_TRANSPORTS ?? 256),
    transportTtlMs: overrides.transportTtlMs ?? Number(process.env.SHIELD_MCP_TRANSPORT_TTL_MS ?? 30 * 60 * 1000),
    headersTimeoutMs: overrides.headersTimeoutMs ?? Number(process.env.SHIELD_MCP_HEADERS_TIMEOUT_MS ?? 10_000),
    requestTimeoutMs: overrides.requestTimeoutMs ?? Number(process.env.SHIELD_MCP_REQUEST_TIMEOUT_MS ?? 30_000),
    keepAliveMs: overrides.keepAliveMs ?? Number(process.env.SHIELD_MCP_KEEPALIVE_MS ?? 5_000),
  };
}

/**
 * Review item 13 — refuse to boot an UNAUTHENTICATED gateway on all interfaces.
 * 0.0.0.0 + auth-off is an open policy endpoint anyone on the network can hit.
 * Require the operator to bind loopback, enable auth, or explicitly acknowledge
 * the risk via SHIELD_MCP_ALLOW_OPEN_UNAUTH=1 (documented escape hatch for a
 * strictly-isolated lab network, never a default). Throwing (rather than
 * process.exit) keeps this unit-testable; the CLI entry turns the throw into an exit.
 */
export function validateBootConfig(cfg: McpHttpConfig): void {
  // G8 — IPv6 all-interfaces wildcards ('::' / '::0') are equivalent to 0.0.0.0.
  // The original guard only matched the IPv4 wildcard, so SHIELD_MCP_HTTP_HOST=::
  // with auth disabled silently booted an open policy endpoint on every interface.
  const allInterfaces = cfg.host === '0.0.0.0' || cfg.host === '::' || cfg.host === '::0';
  if (allInterfaces && !cfg.requireAuth && process.env.SHIELD_MCP_ALLOW_OPEN_UNAUTH !== '1') {
    throw new Error(
      'Refusing to start: SHIELD_MCP_HTTP_HOST=' + cfg.host + ' with auth disabled ' +
        '(SHIELD_MCP_REQUIRE_AUTH=0) is an open policy endpoint. Bind loopback ' +
        '(the default), enable auth, or set SHIELD_MCP_ALLOW_OPEN_UNAUTH=1 to ' +
        'acknowledge the risk.',
    );
  }
}

interface TransportEntry {
  transport: StreamableHTTPServerTransport;
  tenantId: string;
  lastUsed: number;
}

/**
 * G3 — per-transport session IDs are UUIDv4 from node:crypto's CSPRNG, not the
 * old `sess_${Date.now()}_${Math.random()}` concat. The old scheme was
 * predictable inside a tight time window and used Math.random() (non-crypto),
 * so an attacker who could observe one session id could narrow the next.
 * Exported so the regression test can assert format + uniqueness without
 * booting the full server.
 */
export function generateSessionId(): string {
  return randomUUID();
}

/** Drop transports idle longer than the TTL. O(n) but n is bounded by maxTransports. */
function sweepIdleTransports(transports: Map<string, TransportEntry>, ttlMs: number): void {
  if (ttlMs <= 0) return;
  const cutoff = Date.now() - ttlMs;
  for (const [id, entry] of transports) {
    if (entry.lastUsed < cutoff) transports.delete(id);
  }
}

function makeTransportFactory(cfg: McpHttpConfig, transports: Map<string, TransportEntry>) {
  return async function getOrCreateTransport(tenantId: string): Promise<StreamableHTTPServerTransport> {
    sweepIdleTransports(transports, cfg.transportTtlMs);
    const existing = transports.get(tenantId);
    if (existing) {
      existing.lastUsed = Date.now();
      return existing.transport;
    }
    // Bound the cache: if at capacity, evict the least-recently-used entry before
    // adding a new one. A fresh transport + session for the evicted tenant is
    // created on its next request (stateless apart from the once-booted settings).
    if (transports.size >= cfg.maxTransports) {
      let oldestKey: string | null = null;
      let oldestTime = Infinity;
      for (const [id, entry] of transports) {
        if (entry.lastUsed < oldestTime) {
          oldestTime = entry.lastUsed;
          oldestKey = id;
        }
      }
      if (oldestKey) transports.delete(oldestKey);
    }
    const server = createShieldServer();
    const transport = new StreamableHTTPServerTransport({
      // Per-transport session id (the SDK keeps it internal); UUIDv4 from the
      // CSPRNG — unique and non-predictable (G3).
      sessionIdGenerator: generateSessionId,
    });
    await server.connect(transport);
    transports.set(tenantId, { transport, tenantId, lastUsed: Date.now() });
    return transport;
  };
}

/**
 * Read the request body with a hard byte cap. Resolves with the UTF-8 string, or
 * rejects with `BodyTooLargeError` once the cap is exceeded. We stop
 * accumulating at the cap (subsequent chunks are ignored) and let the handler
 * write the 413 response; the socket is NOT destroyed here so the client
 * receives the response instead of a "socket closed" error. Node's socket read
 * buffer bounds the unconsumed body via backpressure.
 */
export class BodyTooLargeError extends Error {
  constructor() {
    super('request body exceeds size limit');
    this.name = 'BodyTooLargeError';
  }
}

async function readCappedBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let received = 0;
    let aborted = false;
    req.on('data', (c: Buffer) => {
      if (aborted) return;
      received += c.length;
      if (received > maxBytes) {
        // Stop accumulating; the handler will write the 413 response. We do NOT
        // destroy the socket here — that would tear the connection down before
        // the response can be written (the client would see "socket closed"
        // instead of a 413). Subsequent chunks are ignored (`aborted`); Node's
        // socket read buffer bounds the unconsumed body via backpressure.
        aborted = true;
        reject(new BodyTooLargeError());
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!aborted) resolve(Buffer.concat(chunks).toString('utf-8'));
    });
    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });
}

/** True if a content-type header is `application/json` (allowing `; charset=`). */
function isJsonContentType(header: string | undefined): boolean {
  if (!header) return false;
  return /^application\/json\s*(;|$)/i.test(header.trim());
}

const MAX_AUTH_HEADER_LENGTH = 16_384;

function extractBearerToken(header: string): string | null {
  if (!header || header.length > MAX_AUTH_HEADER_LENGTH) return null;
  const separator = header.indexOf(' ');
  if (separator <= 0 || header.slice(0, separator).toLowerCase() !== 'bearer') return null;
  const token = header.slice(separator + 1).trim();
  return token || null;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) return;
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

let booted = false;
/** Run the boot asserts + settings hydration + durable cap-token store once. */
async function bootOnce(): Promise<void> {
  if (booted) return;
  // G1 — only latch `booted` on SUCCESS. The original set booted=true BEFORE the
  // asserts; if assertSigningSecretReady / assertCapabilityPolicyReady / bootSettings
  // threw, the latch stayed true and every later request skipped boot entirely → the
  // gateway served requests with un-booted (default/dev) settings and the
  // production fail-closed asserts never re-ran. On throw we leave booted=false so
  // a retry re-attempts boot (the asserts can then succeed once env is fixed).
  // P1-18: fail closed in production if the signing secret or the capability-token
  // policy is missing/invalid. No-ops outside production.
  assertSigningSecretReady();
  assertCapabilityPolicyReady();
  await bootSettings();
  // Review item 8: swap the in-memory cap-token burn ledger for a durable
  // Postgres-backed store when hosted, so a burned single-use token stays burned
  // across a restart (the in-memory Map was lost on reboot → replayable token).
  if (process.env.DATABASE_URL) {
    setTokenConsumptionStore(new PrismaTokenConsumptionStore());
    log.info('Using PrismaTokenConsumptionStore (DATABASE_URL configured) — durable cap-token burn');
  }
  booted = true;
}

/** Reset the boot-once latch (test-only: lets a suite re-boot under fresh env). */
export function __resetHttpBootForTests(): void {
  booted = false;
}

/** Inspect the boot-once latch (test-only: proves a failed boot does not latch). */
export function __isHttpBootedForTests(): boolean {
  return booted;
}

/**
 * Build (but do not listen on) the MCP HTTP gateway server. Exported so the
 * live-HTTP isolation test (review item 14) can boot the real handler on an
 * ephemeral port and exercise the tenant / scope / role / body-size / method
 * gates over real HTTP without spawning a process. `validateApiKey` is the only
 * external dependency the test mocks (it needs Postgres; its own behavior is
 * unit-tested elsewhere — this test is about the HTTP transport layer).
 */
export async function createMcpHttpServer(cfg: McpHttpConfig): Promise<Server> {
  await bootOnce();
  const transports = new Map<string, TransportEntry>();
  const getOrCreateTransport = makeTransportFactory(cfg, transports);

  const httpServer = createServer(async (req, res) => {
    const method = req.method ?? 'GET';

    if (req.url === '/health') {
      if (method !== 'GET') { sendJson(res, 405, { error: 'method_not_allowed' }); return; }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'jak-shield-mcp', tenants: transports.size }));
      return;
    }

    // /mcp                 → uses the default tenant
    // /mcp/:tenantId       → routes to that tenant
    const url = new URL(req.url ?? '/', 'http://localhost');
    const m = url.pathname.match(/^\/mcp(?:\/([^/]+))?\/?$/);
    if (!m) {
      sendJson(res, 404, { error: 'not_found', hint: 'POST /mcp or /mcp/:tenantId for the MCP gateway.' });
      return;
    }

    // Review item 13 — restrict methods. The MCP streamable-HTTP transport is a
    // POST JSON-RPC endpoint (responses may stream via SSE on the same POST).
    // Reject PUT/DELETE/PATCH/etc. up front so they never reach the transport.
    if (method !== 'POST') {
      sendJson(res, 405, { error: 'method_not_allowed', allowed: ['POST'] });
      return;
    }
    // Reject non-JSON content-types with a body so a form/cbor/raw upload cannot
    // reach the JSON-RPC parser. An empty body (MCP notification) is permitted.
    const ct = req.headers['content-type'];
    if (ct !== undefined && !isJsonContentType(ct)) {
      sendJson(res, 415, { error: 'unsupported_media_type', expected: 'application/json' });
      return;
    }

    let tenantId = m[1] ?? process.env.SHIELD_DEFAULT_TENANT_ID ?? 'local';
    // P0-5: the RBAC role is derived from the AUTHENTICATED API key's scopes, not
    // a hardcoded OPERATOR for every caller. The RBAC gate (enforceToolRole at
    // server.ts:90) reads this ambient role: an `admin`-scoped key reaches the
    // TENANT_ADMIN-gated tools (issue_capability_token, reopen_floodgate), and a
    // non-admin invoke key stays OPERATOR (still correctly barred from admin-only
    // tools). When auth is disabled (local mode), OPERATOR is the safe default.
    let role: UserRole = UserRole.OPERATOR;
    let apiKeyId: string | undefined;

    if (cfg.requireAuth) {
      const authHeader = req.headers['authorization'];
      const apiKey =
        (typeof authHeader === 'string' ? extractBearerToken(authHeader) : null) ??
        (typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'] : null);
      if (!apiKey) {
        sendJson(res, 401, { error: 'unauthorized', hint: 'Pass Authorization: Bearer jks_...' });
        return;
      }
      const v = await validateApiKey(apiKey);
      if (!v.valid || !v.tenantId) {
        sendJson(res, 401, { error: 'invalid_api_key' });
        return;
      }
      if (m[1] && v.tenantId !== m[1]) {
        sendJson(res, 403, { error: 'wrong_tenant', expected: v.tenantId });
        return;
      }
      if (!v.scopes || !hasScope(v.scopes, 'mcp:invoke')) {
        sendJson(res, 403, { error: 'missing_scope', required: 'mcp:invoke' });
        return;
      }
      tenantId = v.tenantId;
      apiKeyId = v.apiKeyId;
      // The role comes from the key, never from the client-supplied context.
      role = v.role ?? roleFromScopes(v.scopes ?? []);
    }

    // Review item 13 — read the body with a hard byte cap BEFORE parsing, so a
    // huge payload cannot exhaust memory. 413 on overflow.
    let body: string;
    try {
      body = await readCappedBody(req, cfg.maxBodyBytes);
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        sendJson(res, 413, { error: 'payload_too_large', limit: cfg.maxBodyBytes });
        return;
      }
      log.error('body read failed', (err as Error).message);
      sendJson(res, 400, { error: 'bad_request' });
      return;
    }
    let parsed: unknown;
    try {
      parsed = body ? JSON.parse(body) : undefined;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }

    // Review item 13 — propagate the tenant context via storage.run (the correct
    // async-context boundary) instead of the imperative set/clear pair. The old
    // enterWith + clear pattern mutated the current context but did NOT scope it
    // to the request's async tree, so context could leak across concurrent
    // requests sharing a tick. withTenantContext runs the handler inside a fresh
    // ALS frame that is reclaimed automatically when the handler resolves.
    const ctx: TenantContext = { tenantId, role, apiKeyId };
    try {
      await withTenantContext(ctx, async () => {
        const transport = await getOrCreateTransport(tenantId);
        await transport.handleRequest(req, res, parsed);
      });
    } catch (err) {
      log.error('http handler failed', (err as Error).message);
      if (!res.headersSent) sendJson(res, 500, { error: (err as Error).message });
    }
  });

  // Review item 13 — guard against slow clients. headersTimeout caps how long
  // the server waits for headers (slowloris); requestTimeout caps total request
  // lifetime. Both tighter than Node's 5 min defaults.
  httpServer.headersTimeout = cfg.headersTimeoutMs;
  httpServer.requestTimeout = cfg.requestTimeoutMs;
  httpServer.keepAliveTimeout = cfg.keepAliveMs;
  return httpServer;
}