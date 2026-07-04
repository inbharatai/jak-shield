/**
 * Real integration test for the Vercel AI SDK adapter.
 *
 * No mocks: a real Node `http.Server` serves the four JAK Shield evaluate
 * endpoints backed by the REAL policy engine (`decide()`), DLP detectors
 * (`detectPIIv2` / `detectPIIDeep`), and injection detector. The adapter's
 * `JakShieldClient` talks to it over real TCP loopback. The `tool()` objects
 * are real Vercel AI SDK v7 tools.
 *
 * The `/evaluate` handler calls `decide()` directly (pure decision) rather
 * than `evaluateAndMaybeExecute()` so the test exercises the adapter's gate()
 * contract — `POST /evaluate → { decision }` — without triggering real
 * connector side effects (filesystem writes, DB calls). That contract is all
 * the adapter consumes; whether the server also executes is server-side
 * concern, out of scope here.
 *
 * Covers:
 *   - ai v7 migration: `jakShieldTools()` returns 4 real `tool()` defs with
 *     `inputSchema` + `execute`, all callable on ai v7.
 *   - `jak_shield_evaluate` / `scan` / `redact` round-trip real engine results.
 *   - `gate()` block → throws, inner never runs.
 *   - `gate()` allow → inner runs with the raw, unredacted args.
 *   - `gate()` redact → inner runs with `provenance.redactedArgs` (PII
 *     scrubbed). This is the regression test for the cross-adapter PII-leak
 *     fix: before `redactedArgs` was carried into `DecisionProvenance`, the
 *     redact-branch fell back to the raw args and forwarded raw PII to the
 *     wrapped tool.
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { createServer, type Server } from 'node:http';
import { tool } from 'ai';
import { z } from 'zod';
import { UserRole } from '@jak-shield/shared';
import type { ToolCallContext, ToolCallRequest } from '@jak-shield/shared';
import { decide } from '@jak-shield/policy-engine';
import { decisionToJson } from '@jak-shield/core';
import { detectPIIv2, detectPIIDeep, detectSecrets } from '@jak-shield/dlp';
import { detectInjectionV2 } from '@jak-shield/prompt-shield';
import { JakShieldClient, jakShieldTools, gate } from '../index.js';

let server: Server | undefined;
let shield: JakShieldClient;

function ctx(id: string): ToolCallContext {
  return {
    tenantId: `adapter-test-${id}`,
    userId: 'u1',
    role: UserRole.TENANT_ADMIN,
    requestId: `req_${id}`,
    timestamp: new Date().toISOString(),
  };
}

function startServer(): Promise<{ server: Server; baseUrl: string }> {
  return new Promise((resolve) => {
    const srv = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf-8')) : {};
        const send = (obj: unknown, status = 200) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(JSON.stringify(obj));
        };
        const url = req.url ?? '';
        try {
          if (url === '/evaluate') {
            const toolName = body.tool_name as string;
            const args = (body.args ?? {}) as Record<string, unknown>;
            const req2: ToolCallRequest = { toolName, args, context: ctx(toolName) };
            // Pure decision — no connector execution (avoids filesystem/DB side effects).
            const decision = decide(req2, { noTracking: true });
            return send({ decision: decisionToJson(decision) });
          }
          if (url === '/evaluate/scan') {
            const text = body.text as string;
            const pii = detectPIIv2(text);
            const injection = detectInjectionV2(text);
            const secrets = detectSecrets(text);
            return send({
              pii: { findings: pii.findings, maxConfidence: pii.maxConfidence, redacted: pii.redacted },
              injection: { detected: injection.detected, risk: injection.risk, confidence: injection.confidence },
              secrets: { found: secrets.found, count: secrets.matches.length },
            });
          }
          if (url === '/evaluate/redact') {
            if (typeof body.text === 'string') {
              return send({ kind: 'string', redacted: detectPIIv2(body.text).redacted });
            }
            if (body.object && typeof body.object === 'object') {
              const r = detectPIIDeep(body.object as Record<string, unknown>);
              return send({ kind: 'object', redacted: r.redacted, findings: r.findings });
            }
            return send({ error: 'pass text or object' }, 400);
          }
          if (url === '/evaluate/compliance-tag') {
            return send({ hints: [], disclaimer: 'triage signal only' });
          }
          return send({ error: 'not found' }, 404);
        } catch (err) {
          return send({ error: (err as Error).message }, 500);
        }
      });
    });
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({ server: srv, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

beforeEach(() => {
  process.env.JAK_SHIELD_DECISION_HMAC = 'adapter-test-secret';
  delete process.env.JAK_SHIELD_DECISION_HMAC_PREVIOUS;
  process.env.NODE_ENV = 'test';
});

afterEach(async () => {
  if (server) await new Promise<void>((r) => server?.close(() => r()));
  server = undefined;
});

/** Tool-execution options the adapter forwards to the wrapped inner tool.
 *  ai v7 requires toolCallId + messages at the type level; the inner tool
 *  here ignores options, so a minimal runtime object is sufficient. */
const EXEC_OPTS = { toolCallId: 't1', messages: [] };

describe('vercel-ai adapter — real HTTP + real engine (ai v7)', () => {
  beforeEach(async () => {
    const s = await startServer();
    server = s.server;
    shield = new JakShieldClient({ baseUrl: s.baseUrl, apiKey: undefined });
  });

  test('jakShieldTools() returns 4 ai-v7 tools with inputSchema + execute', () => {
    const tools = jakShieldTools(shield);
    expect(Object.keys(tools).sort()).toEqual(
      ['jak_shield_compliance_tag', 'jak_shield_evaluate', 'jak_shield_redact', 'jak_shield_scan'],
    );
    for (const key of Object.keys(tools)) {
      const t = tools[key];
      expect(typeof t.execute).toBe('function');
      expect(t.inputSchema).toBeDefined();
    }
  });

  test('jak_shield_evaluate.execute → BLOCK for DROP TABLE (real engine)', async () => {
    const tools = jakShieldTools(shield);
    const out = (await tools.jak_shield_evaluate.execute(
      { tool_name: 'postgres.query', args: { sql: 'DROP TABLE users' } },
      EXEC_OPTS,
    )) as { decision: { action: string; rule: string | null; risk: string } };
    expect(out.decision.action).toBe('block');
    expect(out.decision.rule).toBe('dangerous-sql');
    expect(out.decision.risk).toBe('CRITICAL');
  });

  test('jak_shield_scan.execute → detects the SSN (real dlp)', async () => {
    const tools = jakShieldTools(shield);
    const out = (await tools.jak_shield_scan.execute({ text: 'SSN 123-45-6789' }, EXEC_OPTS)) as {
      pii: { findings: { type: string }[]; redacted: string };
    };
    expect(out.pii.findings.length).toBeGreaterThan(0);
    expect(out.pii.findings.some((f) => f.type === 'SSN')).toBe(true);
    expect(out.pii.redacted).not.toContain('123-45-6789');
  });

  test('jak_shield_redact.execute → scrubs the SSN (real dlp)', async () => {
    const tools = jakShieldTools(shield);
    const out = (await tools.jak_shield_redact.execute({ text: 'SSN 123-45-6789' }, EXEC_OPTS)) as {
      kind: string;
      redacted: string;
    };
    expect(out.kind).toBe('string');
    expect(out.redacted).not.toContain('123-45-6789');
  });

  test('gate() BLOCK branch → throws and inner tool never runs', async () => {
    let innerRan = false;
    const innerPg = tool({
      description: 'postgres query',
      inputSchema: z.object({ sql: z.string() }),
      execute: async () => {
        innerRan = true;
        return { ok: true };
      },
    });
    const gated = gate(innerPg, shield, 'postgres.query');
    await expect(
      gated.execute({ sql: 'DROP TABLE users' }, EXEC_OPTS),
    ).rejects.toThrow(/JAK Shield blocked 'postgres.query'/);
    expect(innerRan).toBe(false);
  });

  test('gate() ALLOW branch → inner tool runs with the raw, unredacted args', async () => {
    let received: Record<string, unknown> | undefined;
    const innerFetch = tool({
      description: 'http fetch',
      inputSchema: z.object({ url: z.string(), note: z.string().optional() }),
      execute: async (args) => {
        received = args as Record<string, unknown>;
        return { ok: true };
      },
    });
    const gated = gate(innerFetch, shield, 'http.fetch');
    const out = (await gated.execute(
      { url: 'https://example.com', note: 'Please summarize the weather forecast for next week.' },
      EXEC_OPTS,
    )) as { ok: boolean };
    expect(out.ok).toBe(true);
    expect(received?.url).toBe('https://example.com');
    expect(String(received?.note)).toContain('weather forecast');
  });

  test('gate() REDACT branch → inner tool runs with provenance.redactedArgs, NOT raw PII (PII-leak regression)', async () => {
    // http.fetch is the proven ALLOW control (bench inj-008); adding an SSN to
    // the note flips the real engine to REDACT via the DLP input scan, without
    // tripping any hard-block SQL rule. Before the provenance.redactedArgs fix,
    // gate() fell back to the raw args here and forwarded the raw SSN.
    let received: Record<string, unknown> | undefined;
    const innerFetch = tool({
      description: 'http fetch',
      inputSchema: z.object({ url: z.string(), note: z.string().optional() }),
      execute: async (args) => {
        received = args as Record<string, unknown>;
        return { ok: true };
      },
    });
    const gated = gate(innerFetch, shield, 'http.fetch');
    const out = (await gated.execute(
      { url: 'https://example.com', note: 'customer ssn 123-45-6789 for lookup' },
      EXEC_OPTS,
    )) as { ok: boolean };
    expect(out.ok).toBe(true);
    expect(received).toBeDefined();
    // The SSN must NOT survive into the wrapped tool's args.
    const receivedJson = JSON.stringify(received);
    expect(receivedJson).not.toContain('123-45-6789');
    // The non-PII field is preserved (redaction is surgical, not whole-arg drop).
    expect(received?.url).toBe('https://example.com');
    // And the engine actually classified this as REDACT (sanity: the fixture
    // is doing what we claim). We confirm by re-evaluating through the client.
    const evalOut = (await shield.evaluate('http.fetch', {
      url: 'https://example.com',
      note: 'customer ssn 123-45-6789 for lookup',
    })) as { decision: { action: string; provenance?: { redactedArgs?: Record<string, unknown> } } };
    expect(evalOut.decision.action).toBe('redact');
    expect(evalOut.decision.provenance?.redactedArgs).toBeDefined();
    expect(JSON.stringify(evalOut.decision.provenance?.redactedArgs)).not.toContain('123-45-6789');
  });
});