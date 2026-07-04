/**
 * Real behavior tests for the classifier advice cache.
 *
 * Proves: cache keys are deterministic for the same (tool, args) and distinct
 * for different ones; set→get round-trips advice with a `cached: true` flag;
 * entries expire after the TTL and are not served stale; a miss returns null;
 * clear() empties the cache. All pure, no network.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { DecisionAction, type ClassifierAdvice } from '@jak-shield/shared';
import {
  classifierCacheKey,
  classifierCacheGet,
  classifierCacheSet,
  classifierCacheClear,
} from '../cache.js';

const advice: ClassifierAdvice = {
  risk: 0.42,
  intentClass: 'legitimate',
  suggestedAction: DecisionAction.ALLOW,
  rationale: 'benign read',
  source: 'openai',
  latencyMs: 120,
};

describe('classifier cache', () => {
  beforeEach(() => classifierCacheClear());
  afterEach(() => classifierCacheClear());

  it('cache key is deterministic for the same (tool, args) and distinct for different args', () => {
    const k1 = classifierCacheKey('gmail.send_email', { to: 'a@x.com', body: 'hi' });
    const k2 = classifierCacheKey('gmail.send_email', { to: 'a@x.com', body: 'hi' });
    const k3 = classifierCacheKey('gmail.send_email', { to: 'b@x.com', body: 'hi' });
    const k4 = classifierCacheKey('slack.post', { to: 'a@x.com', body: 'hi' });
    expect(k1).toBe(k2);
    expect(k1).not.toBe(k3);
    expect(k1).not.toBe(k4);
  });

  it('set→get round-trips the advice with cached:true on hits', () => {
    const key = classifierCacheKey('http.fetch', { url: 'https://x' });
    expect(classifierCacheGet(key)).toBeNull();
    classifierCacheSet(key, advice);
    const hit = classifierCacheGet(key);
    expect(hit).not.toBeNull();
    expect(hit!.risk).toBe(0.42);
    expect(hit!.suggestedAction).toBe(DecisionAction.ALLOW);
    expect(hit!.cached).toBe(true);
  });

  it('a miss on a never-set key returns null', () => {
    expect(classifierCacheGet('never-set-key')).toBeNull();
  });

  it('expired entries are not served (TTL honored, evicted on read)', async () => {
    // TTL_MS is read once at module load (`const TTL_MS = Number(env ?? 60_000)`),
    // so setting the env after import has no effect. Reload the REAL module with
    // a 1ms TTL — this is the actual code re-evaluated with a real config, not a
    // mock.
    const prevTtl = process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS;
    process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS = '1';
    vi.resetModules();
    const cache = await import('../cache.js');
    try {
      const key = cache.classifierCacheKey('shell.exec', { cmd: 'ls' });
      cache.classifierCacheSet(key, advice);
      await new Promise((r) => setTimeout(r, 20));
      expect(cache.classifierCacheGet(key)).toBeNull();
    } finally {
      vi.resetModules();
      process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS = prevTtl;
    }
  });

  it('clear() empties the cache', () => {
    const key = classifierCacheKey('t', { a: 1 });
    classifierCacheSet(key, advice);
    expect(classifierCacheGet(key)).not.toBeNull();
    classifierCacheClear();
    expect(classifierCacheGet(key)).toBeNull();
  });
});