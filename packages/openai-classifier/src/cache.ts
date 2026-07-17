import { hashArgs } from '@jak-shield/core';
import type { ClassifierAdvice } from '@jak-shield/shared';
import { CLASSIFIER_SCHEMA_VERSION } from './schema.js';

interface CacheEntry {
  advice: ClassifierAdvice;
  expiresAt: number;
}

const TTL_MS = Number(process.env.SHIELD_CLASSIFIER_CACHE_TTL_MS ?? 60_000);
const MAX_ENTRIES = boundedPositiveInteger(process.env.SHIELD_CLASSIFIER_CACHE_MAX_ENTRIES, 500, 10_000);
const cache = new Map<string, CacheEntry>();

export interface ClassifierCacheIdentity {
  model?: string;
  schemaVersion?: string;
  policyVersion?: string;
}

export function classifierCacheKey(
  toolName: string,
  redactedArgs: unknown,
  identity: ClassifierCacheIdentity = {},
): string {
  const model = identity.model ?? process.env.OPENAI_MODEL ?? 'gpt-5.6';
  const schemaVersion = identity.schemaVersion ?? CLASSIFIER_SCHEMA_VERSION;
  const policyVersion = identity.policyVersion ?? process.env.JAK_SHIELD_POLICY_VERSION ?? 'jak-shield-policy-v1';

  // Only a digest is retained. Callers must pass already-redacted semantic
  // input; classify() enforces that ordering before this function is reached.
  return `jak-shield:gpt56-cache:v1::${hashArgs({
    model,
    schemaVersion,
    policyVersion,
    toolName,
    redactedArgs,
  })}`;
}

export function classifierCacheGet(key: string): ClassifierAdvice | null {
  const entry = cache.get(key);
  if (!entry) return null;
  if (entry.expiresAt < Date.now()) {
    cache.delete(key);
    return null;
  }
  return { ...entry.advice, cached: true };
}

export function classifierCacheSet(key: string, advice: ClassifierAdvice): void {
  if (cache.has(key)) cache.delete(key);
  while (cache.size >= MAX_ENTRIES) {
    const oldest = cache.keys().next().value as string | undefined;
    if (!oldest) break;
    cache.delete(oldest);
  }
  cache.set(key, { advice, expiresAt: Date.now() + TTL_MS });
}

export function classifierCacheClear(): void {
  cache.clear();
}

function boundedPositiveInteger(raw: string | undefined, fallback: number, max: number): number {
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0) return fallback;
  return Math.min(value, max);
}
