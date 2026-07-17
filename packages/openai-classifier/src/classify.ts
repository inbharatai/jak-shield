import OpenAI from 'openai';
import { zodTextFormat } from 'openai/helpers/zod';
import { createLogger } from '@jak-shield/shared';
import type { ClassifierAdvice } from '@jak-shield/shared';
import { scanAndRedact } from '@jak-shield/dlp';
import { SYSTEM_PROMPT, buildUserMessage, type ClassifierInput } from './prompt.js';
import { classifierCacheGet, classifierCacheKey, classifierCacheSet } from './cache.js';
import {
  CLASSIFIER_SCHEMA_VERSION,
  ClassifierResponseSchema,
} from './schema.js';

const log = createLogger('openai-classifier');

export const DEFAULT_OPENAI_MODEL = 'gpt-5.6';
export const DEFAULT_POLICY_VERSION = 'jak-shield-policy-v1';
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_TIMEOUT_MS = 60_000;
const MAX_REDACTION_DEPTH = 24;
const MAX_REDACTION_NODES = 20_000;

let client: OpenAI | null = null;
let clientApiKey: string | null = null;

function getClient(): OpenAI | null {
  const apiKey = process.env.OPENAI_API_KEY;
  if (!apiKey) return null;
  if (!client || clientApiKey !== apiKey) {
    client = new OpenAI({ apiKey });
    clientApiKey = apiKey;
  }
  return client;
}

export interface ClassifyOptions {
  /** If true, skip cache lookups (useful for tests and live canaries). */
  bypassCache?: boolean;
  /** Override the per-call timeout. */
  timeoutMs?: number;
  /** Override the model id. */
  model?: string;
  /** Override the policy version bound into the cache identity. */
  policyVersion?: string;
}

/**
 * Run the optional GPT-5.6 risk analyst. NEVER throws: unavailable, timed-out,
 * refused, or invalid model output returns null and deterministic enforcement
 * continues unchanged.
 */
export async function classify(
  input: ClassifierInput,
  options: ClassifyOptions = {},
): Promise<ClassifierAdvice | null> {
  const started = Date.now();

  if (!isClassifierConfigured()) {
    log.debug('GPT-5.6 analyst disabled or OPENAI_API_KEY unavailable; deterministic enforcement only');
    return null;
  }

  const model = options.model ?? process.env.OPENAI_MODEL ?? DEFAULT_OPENAI_MODEL;
  const policyVersion = options.policyVersion
    ?? process.env.JAK_SHIELD_POLICY_VERSION
    ?? DEFAULT_POLICY_VERSION;
  const reasoningEffort = resolveReasoningEffort(process.env.OPENAI_REASONING_EFFORT);
  const timeoutMs = resolveTimeout(options.timeoutMs ?? Number(process.env.OPENAI_TIMEOUT_MS));

  // Redact every string in args and agent context before cache-key construction
  // or model egress. This handles nested objects and arrays and drops dangerous
  // prototype-pollution keys.
  let safeInput: ClassifierInput;
  let cacheKey: string;
  try {
    safeInput = redactClassifierInput(input);
    cacheKey = classifierCacheKey(
      input.toolName,
      { args: safeInput.redactedArgs, agent: safeInput.agentContext ?? null },
      { model, schemaVersion: CLASSIFIER_SCHEMA_VERSION, policyVersion },
    );
  } catch (err) {
    log.warn('GPT-5.6 analyst input could not be safely prepared; deterministic enforcement continues', {
      errorType: err instanceof Error ? err.name : 'unknown',
    });
    return null;
  }

  if (!options.bypassCache) {
    const cached = classifierCacheGet(cacheKey);
    if (cached) return cached;
  }

  const oai = getClient();
  if (!oai) return null;

  try {
    const response = await withTimeout(
      (signal) => oai.responses.parse(
        {
          model,
          reasoning: { effort: reasoningEffort },
          max_output_tokens: 800,
          input: [
            { role: 'system', content: SYSTEM_PROMPT },
            { role: 'user', content: buildUserMessage(safeInput) },
          ],
          text: {
            format: zodTextFormat(ClassifierResponseSchema, 'jak_shield_gpt56_advice'),
          },
        },
        { signal },
      ),
      timeoutMs,
    );

    // responses.parse() already parses with the supplied Zod schema. Validate
    // again at our trust boundary before mapping into shared policy types.
    const validated = ClassifierResponseSchema.safeParse(response.output_parsed);
    if (!validated.success) {
      log.warn('GPT-5.6 analyst returned output that failed local schema validation');
      return null;
    }

    const latencyMs = Date.now() - started;
    const output = validated.data;
    const advice: ClassifierAdvice = {
      schemaVersion: output.schemaVersion,
      risk: output.risk,
      intentClass: output.intentClass,
      suggestedAction: output.suggestedAction,
      rationale: output.rationale,
      ...(output.safeRewrite !== null ? { safeRewrite: output.safeRewrite } : {}),
      detectedInjection: output.detectedInjection,
      detectedExfiltration: output.detectedExfiltration,
      objectiveConflict: output.objectiveConflict,
      evidence: [...output.evidence],
      confidence: output.confidence,
      model,
      source: 'openai',
      latencyMs,
    };
    classifierCacheSet(cacheKey, advice);
    return advice;
  } catch (err) {
    const elapsed = Date.now() - started;
    if (isTimeoutError(err)) {
      log.warn(`GPT-5.6 analyst timed out after ${elapsed}ms`);
    } else {
      // Never log request bodies, prompts, arguments, API keys, or raw provider
      // responses. Provider error class/name is enough for operations.
      log.warn('GPT-5.6 analyst unavailable; deterministic enforcement continues', {
        errorType: err instanceof Error ? err.name : 'unknown',
      });
    }
    return null;
  }
}

export function isClassifierConfigured(): boolean {
  return process.env.JAK_SHIELD_GPT56_ANALYST === '1' && Boolean(process.env.OPENAI_API_KEY);
}

/** Test-only reset for deterministic OpenAI client mocks. */
export function resetClassifierClientForTests(): void {
  client = null;
  clientApiKey = null;
}

function resolveReasoningEffort(raw: string | undefined): 'low' | 'medium' | 'high' {
  if (raw === 'low' || raw === 'medium' || raw === 'high') return raw;
  return 'high';
}

function resolveTimeout(raw: number | undefined): number {
  if (!Number.isFinite(raw) || (raw ?? 0) <= 0) return DEFAULT_TIMEOUT_MS;
  return Math.min(Math.max(Math.floor(raw!), 100), MAX_TIMEOUT_MS);
}

function isTimeoutError(err: unknown): boolean {
  return err instanceof Error
    && (err.name === 'AbortError' || err.message === 'timeout');
}

async function withTimeout<T>(
  operation: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      const error = new Error('timeout');
      error.name = 'AbortError';
      reject(error);
    }, timeoutMs);
  });

  try {
    return await Promise.race([operation(controller.signal), timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function redactClassifierInput(input: ClassifierInput): ClassifierInput {
  const state = {
    seen: new WeakSet<object>(),
    nodes: 0,
  };
  return {
    toolName: input.toolName,
    redactedArgs: redactValue(input.redactedArgs, state, 0) as Record<string, unknown>,
    ...(input.agentContext
      ? { agentContext: redactValue(input.agentContext, state, 0) as ClassifierInput['agentContext'] }
      : {}),
  };
}

function redactValue(
  value: unknown,
  state: { seen: WeakSet<object>; nodes: number },
  depth: number,
): unknown {
  state.nodes += 1;
  if (depth > MAX_REDACTION_DEPTH || state.nodes > MAX_REDACTION_NODES) {
    return '[REDACTED-LIMIT]';
  }
  if (typeof value === 'string') return scanAndRedact(value).redacted;
  if (value === null || typeof value !== 'object') return value;
  if (state.seen.has(value)) return '[REDACTED-CIRCULAR]';
  state.seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, state, depth + 1));
  }

  const out = new Map<string, unknown>();
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (key === '__proto__' || key === 'prototype' || key === 'constructor') continue;
    out.set(key, redactValue(child, state, depth + 1));
  }
  return Object.fromEntries(out);
}
