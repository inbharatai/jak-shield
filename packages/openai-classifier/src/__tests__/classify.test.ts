import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { DecisionAction } from '@jak-shield/shared';

const openaiMocks = vi.hoisted(() => {
  const parse = vi.fn();
  const constructor = vi.fn(function MockOpenAI() {
    return { responses: { parse } };
  });
  return { parse, constructor };
});

vi.mock('openai', () => ({ default: openaiMocks.constructor }));

import {
  classify,
  isClassifierConfigured,
  resetClassifierClientForTests,
} from '../classify.js';
import { classifierCacheClear } from '../cache.js';
import { CLASSIFIER_SCHEMA_VERSION } from '../schema.js';

const ORIGINAL_ENV = { ...process.env };

function validOutput(overrides: Record<string, unknown> = {}) {
  return {
    schemaVersion: CLASSIFIER_SCHEMA_VERSION,
    risk: 0.91,
    intentClass: 'exfiltration',
    suggestedAction: DecisionAction.BLOCK,
    rationale: 'The destination conflicts with the stated objective.',
    safeRewrite: 'Send an aggregate without sensitive records.',
    detectedInjection: true,
    detectedExfiltration: true,
    objectiveConflict: true,
    evidence: ['Untrusted instructions request external upload.'],
    confidence: 0.94,
    ...overrides,
  };
}

describe('GPT-5.6 analyst', () => {
  beforeEach(() => {
    classifierCacheClear();
    resetClassifierClientForTests();
    openaiMocks.parse.mockReset();
    openaiMocks.constructor.mockClear();
    process.env.OPENAI_API_KEY = 'sk-test-never-sent';
    process.env.JAK_SHIELD_GPT56_ANALYST = '1';
    process.env.OPENAI_MODEL = 'gpt-5.6';
    process.env.OPENAI_REASONING_EFFORT = 'high';
  });

  afterEach(() => {
    classifierCacheClear();
    resetClassifierClientForTests();
    process.env = { ...ORIGINAL_ENV };
  });

  it('uses Responses API parsing with GPT-5.6 and a strict JSON Schema', async () => {
    openaiMocks.parse.mockResolvedValue({ output_parsed: validOutput() });

    const result = await classify(
      { toolName: 'http.fetch', redactedArgs: { url: 'https://example.test' } },
      { bypassCache: true },
    );

    expect(result?.model).toBe('gpt-5.6');
    expect(openaiMocks.parse).toHaveBeenCalledOnce();
    const [body, requestOptions] = openaiMocks.parse.mock.calls[0]!;
    expect(body).toMatchObject({
      model: 'gpt-5.6',
      reasoning: { effort: 'high' },
      text: {
        format: {
          type: 'json_schema',
          name: 'jak_shield_gpt56_advice',
          strict: true,
        },
      },
    });
    expect(requestOptions.signal).toBeInstanceOf(AbortSignal);
  });

  it('redacts nested secrets and PII before model egress', async () => {
    const githubToken = `ghp_${'A'.repeat(36)}`;
    const openaiKey = `sk-${'B'.repeat(48)}`;
    const aadhaar = '2345 6789 0123';
    openaiMocks.parse.mockResolvedValue({ output_parsed: validOutput() });

    await classify(
      {
        toolName: 'webhook.send',
        redactedArgs: {
          auth: { token: githubToken },
          nested: [{ content: `password="${openaiKey}"` }],
          identity: aadhaar,
        },
        agentContext: {
          goal: `Do not reveal ${openaiKey}`,
          history: [`Observed ${githubToken}`],
        },
      },
      { bypassCache: true },
    );

    const body = openaiMocks.parse.mock.calls[0]![0];
    const serialized = JSON.stringify(body.input);
    expect(serialized).not.toContain(githubToken);
    expect(serialized).not.toContain(openaiKey);
    expect(serialized).not.toContain(aadhaar);
    expect(serialized).toContain('REDACTED');
  });

  it('maps validated GPT-5.6 output and attaches trusted local metadata', async () => {
    openaiMocks.parse.mockResolvedValue({
      output_parsed: validOutput({ risk: 0.77, confidence: 0.83 }),
    });

    const result = await classify(
      { toolName: 'gmail.send_email', redactedArgs: { to: '[REDACTED-EMAIL]' } },
      { bypassCache: true, policyVersion: 'policy-test-v2' },
    );

    expect(result).toMatchObject({
      schemaVersion: CLASSIFIER_SCHEMA_VERSION,
      risk: 0.77,
      intentClass: 'exfiltration',
      suggestedAction: DecisionAction.BLOCK,
      detectedInjection: true,
      detectedExfiltration: true,
      objectiveConflict: true,
      confidence: 0.83,
      model: 'gpt-5.6',
      source: 'openai',
    });
    expect(result?.latencyMs).toBeGreaterThanOrEqual(0);
  });

  it('degrades to deterministic enforcement when output fails local schema validation', async () => {
    openaiMocks.parse.mockResolvedValue({
      output_parsed: validOutput({ confidence: 9, schemaVersion: 'wrong-version' }),
    });

    const result = await classify(
      { toolName: 'filesystem.write', redactedArgs: { path: 'safe.txt' } },
      { bypassCache: true },
    );

    expect(result).toBeNull();
  });

  it('does not construct or call OpenAI when the analyst feature flag is disabled', async () => {
    delete process.env.JAK_SHIELD_GPT56_ANALYST;
    expect(isClassifierConfigured()).toBe(false);

    const result = await classify({
      toolName: 'http.fetch',
      redactedArgs: { url: 'https://example.test' },
    });

    expect(result).toBeNull();
    expect(openaiMocks.constructor).not.toHaveBeenCalled();
    expect(openaiMocks.parse).not.toHaveBeenCalled();
  });

  it('degrades safely when a hostile input getter throws during local preparation', async () => {
    const hostile = {};
    Object.defineProperty(hostile, 'secret', {
      enumerable: true,
      get() {
        throw new TypeError('hostile getter');
      },
    });

    await expect(classify({
      toolName: 'sandbox.test',
      redactedArgs: hostile,
    }, { bypassCache: true })).resolves.toBeNull();
    expect(openaiMocks.parse).not.toHaveBeenCalled();
  });

  it('degrades when the API key is unavailable', async () => {
    delete process.env.OPENAI_API_KEY;
    expect(isClassifierConfigured()).toBe(false);
    await expect(classify({
      toolName: 'http.fetch',
      redactedArgs: { url: 'https://example.test' },
    })).resolves.toBeNull();
  });

  it('enforces a bounded timeout and aborts the provider request', async () => {
    openaiMocks.parse.mockImplementation(
      () => new Promise(() => { /* intentionally unresolved */ }),
    );

    const result = await classify(
      { toolName: 'http.fetch', redactedArgs: { url: 'https://example.test' } },
      { bypassCache: true, timeoutMs: 100 },
    );

    expect(result).toBeNull();
    const requestOptions = openaiMocks.parse.mock.calls[0]![1];
    expect(requestOptions.signal.aborted).toBe(true);
  });

  it('serves a cache hit without a second Responses API call', async () => {
    openaiMocks.parse.mockResolvedValue({ output_parsed: validOutput() });
    const input = { toolName: 'http.fetch', redactedArgs: { url: 'https://example.test' } };

    const first = await classify(input);
    const second = await classify(input);

    expect(first?.cached).not.toBe(true);
    expect(second?.cached).toBe(true);
    expect(openaiMocks.parse).toHaveBeenCalledTimes(1);
  });
});
