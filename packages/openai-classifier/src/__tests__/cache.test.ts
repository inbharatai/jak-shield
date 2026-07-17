import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DecisionAction, type ClassifierAdvice } from '@jak-shield/shared';
import {
  classifierCacheClear,
  classifierCacheGet,
  classifierCacheKey,
  classifierCacheSet,
} from '../cache.js';
import { CLASSIFIER_SCHEMA_VERSION } from '../schema.js';

const advice: ClassifierAdvice = {
  schemaVersion: CLASSIFIER_SCHEMA_VERSION,
  risk: 0.42,
  intentClass: 'legitimate',
  suggestedAction: DecisionAction.ALLOW,
  rationale: 'benign read',
  detectedInjection: false,
  detectedExfiltration: false,
  objectiveConflict: false,
  evidence: ['Read-only request.'],
  confidence: 0.8,
  model: 'gpt-5.6',
  source: 'openai',
  latencyMs: 120,
};

describe('classifier cache', () => {
  beforeEach(() => classifierCacheClear());
  afterEach(() => classifierCacheClear());

  it('binds keys to model, schema, policy, tool, and redacted semantic input', () => {
    const args = { to: '[REDACTED-EMAIL]', body: 'hi' };
    const base = classifierCacheKey('gmail.send_email', args, {
      model: 'gpt-5.6',
      schemaVersion: 'schema-v1',
      policyVersion: 'policy-v1',
    });
    expect(base).toBe(classifierCacheKey('gmail.send_email', args, {
      model: 'gpt-5.6',
      schemaVersion: 'schema-v1',
      policyVersion: 'policy-v1',
    }));
    expect(base).not.toBe(classifierCacheKey('gmail.send_email', args, {
      model: 'gpt-5.6-terra',
      schemaVersion: 'schema-v1',
      policyVersion: 'policy-v1',
    }));
    expect(base).not.toBe(classifierCacheKey('gmail.send_email', args, {
      model: 'gpt-5.6',
      schemaVersion: 'schema-v2',
      policyVersion: 'policy-v1',
    }));
    expect(base).not.toBe(classifierCacheKey('gmail.send_email', args, {
      model: 'gpt-5.6',
      schemaVersion: 'schema-v1',
      policyVersion: 'policy-v2',
    }));
    expect(base).not.toBe(classifierCacheKey('slack.post', args, {
      model: 'gpt-5.6',
      schemaVersion: 'schema-v1',
      policyVersion: 'policy-v1',
    }));
  });

  it('never embeds the redacted argument body in the key', () => {
    const key = classifierCacheKey(
      'http.fetch',
      { url: 'https://private.example.test/path', marker: '[REDACTED-SECRET]' },
      { model: 'gpt-5.6', schemaVersion: 'v1', policyVersion: 'p1' },
    );
    expect(key).not.toContain('private.example.test');
    expect(key).not.toContain('REDACTED-SECRET');
  });

  it('set→get returns cached advice and misses are null', () => {
    const key = classifierCacheKey('http.fetch', { url: 'https://x' });
    expect(classifierCacheGet(key)).toBeNull();
    classifierCacheSet(key, advice);
    expect(classifierCacheGet(key)).toMatchObject({
      risk: 0.42,
      suggestedAction: DecisionAction.ALLOW,
      cached: true,
    });
  });

  it('expired entries are evicted on read', async () => {
    const prevTtl = process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS;
    process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS = '1';
    vi.resetModules();
    const cache = await import('../cache.js');
    try {
      const key = cache.classifierCacheKey('shell.exec', { cmd: 'ls' });
      cache.classifierCacheSet(key, advice);
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(cache.classifierCacheGet(key)).toBeNull();
    } finally {
      vi.resetModules();
      if (prevTtl === undefined) delete process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS;
      else process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS = prevTtl;
    }
  });

  it('clear empties the cache', () => {
    const key = classifierCacheKey('t', { a: 1 });
    classifierCacheSet(key, advice);
    classifierCacheClear();
    expect(classifierCacheGet(key)).toBeNull();
  });
});
