/**
 * Real behavior tests for the classifier entry point — the security-critical
 * edges that do NOT require network:
 *
 *   1. Graceful degrade: with no OPENAI_API_KEY, classify() returns null and
 *      never throws (the deterministic engine must keep working without the
 *      LLM advisor).
 *   2. Cache short-circuit: when a cached advice exists and bypassCache is
 *      false, classify() returns it WITHOUT constructing or calling the OpenAI
 *      client. We prove "no network" by setting a BOGUS API key + a 1ms timeout:
 *      if classify had called OpenAI it would error → null; instead it returns
 *      the cached advice, proving the short-circuit.
 *   3. bypassCache=true forces a real attempt (which, with no key, degrades to
 *      null rather than serving a stale hit).
 *   4. isClassifierConfigured tracks the env var.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { DecisionAction } from '@jak-shield/shared';
import { classify, isClassifierConfigured } from '../classify.js';
import { classifierCacheKey, classifierCacheSet, classifierCacheClear } from '../cache.js';

const ORIGINAL_KEY = process.env.OPENAI_API_KEY;

describe('classify() — graceful degrade + cache short-circuit (no network)', () => {
  beforeEach(() => {
    classifierCacheClear();
    delete process.env.OPENAI_API_KEY;
  });

  afterEach(() => {
    classifierCacheClear();
    if (ORIGINAL_KEY === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = ORIGINAL_KEY;
  });

  it('returns null and does not throw when OPENAI_API_KEY is unset', async () => {
    const result = await classify({ toolName: 'gmail.send_email', redactedArgs: { to: '[EMAIL]' } });
    expect(result).toBeNull();
  });

  it('isClassifierConfigured() tracks the env var', () => {
    expect(isClassifierConfigured()).toBe(false);
    process.env.OPENAI_API_KEY = 'sk-test-key';
    expect(isClassifierConfigured()).toBe(true);
  });

  it('serves a cached hit WITHOUT calling OpenAI (bogus key + 1ms timeout would fail otherwise)', async () => {
    // Plant a cached advice for this exact (tool, args).
    const args = { to: '[EMAIL]', body: 'hello' };
    const key = classifierCacheKey('gmail.send_email', args);
    classifierCacheSet(key, {
      risk: 0.9,
      intentClass: 'exfiltration',
      suggestedAction: DecisionAction.BLOCK,
      rationale: 'PII to external domain',
      source: 'openai',
      latencyMs: 100,
    });

    // A bogus key + 1ms timeout: if classify() reached the network it would
    // error and return null. Returning the cached advice proves the cache is
    // consulted BEFORE the client is constructed.
    process.env.OPENAI_API_KEY = 'sk-bogus-would-fail';
    const result = await classify(
      { toolName: 'gmail.send_email', redactedArgs: args },
      { timeoutMs: 1 },
    );
    expect(result).not.toBeNull();
    expect(result!.suggestedAction).toBe(DecisionAction.BLOCK);
    expect(result!.cached).toBe(true);
  });

  it('bypassCache=true does NOT serve the stale hit (degrades to null with no key)', async () => {
    const args = { url: 'https://example.com' };
    const key = classifierCacheKey('http.fetch', args);
    classifierCacheSet(key, {
      risk: 0.1,
      intentClass: 'legitimate',
      suggestedAction: DecisionAction.ALLOW,
      rationale: 'benign',
      source: 'openai',
      latencyMs: 50,
    });
    const result = await classify(
      { toolName: 'http.fetch', redactedArgs: args },
      { bypassCache: true },
    );
    // With no key, the forced refresh cannot produce advice → null, NOT the
    // cached ALLOW. This proves bypassCache actually bypasses.
    expect(result).toBeNull();
  });
});