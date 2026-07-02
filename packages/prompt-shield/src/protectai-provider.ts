/**
 * ProtectAI DeBERTa prompt-injection booster.
 *
 * Wraps the open-weight `protectai/deberta-v3-base-prompt-injection-v2` model —
 * a DeBERTa-v3 fine-tune on prompt-injection corpora that catches semantic /
 * novel-phrasing injections the deterministic regex set misses — behind the
 * `PromptInjectionBooster` interface.
 *
 * The model is served via the HuggingFace Inference API by default; a
 * self-hosted endpoint (a local HF TGI / Optimum deployment, or ProtectAI's
 * own hosted inference) can be swapped via `SHIELD_INJECTION_BOOSTER_URL`.
 *
 * Env-gated + honest-null (mirrors the Open Corporates / RDAP provider pattern):
 *   - no token / no fetch / offline / timeout / non-ok / parse error → `null`
 *   - on `null`, `detectInjectionV2WithBooster` returns the deterministic
 *     6-stage result unchanged. The floor is never broken.
 *
 * This NEVER fakes a verdict. The booster can only RAISE confidence / add
 * `ml-booster` evidence; it cannot downgrade a heuristic HIGH (the merger uses
 * `Math.max`). The deterministic `decide()` path never calls it.
 *
 * Env vars:
 *   SHIELD_INJECTION_BOOSTER_TOKEN   — HuggingFace API token (or bearer token
 *                                       for a self-hosted endpoint).
 *   SHIELD_INJECTION_BOOSTER_MODEL   — model id (default
 *                                       protectai/deberta-v3-base-prompt-injection-v2).
 *   SHIELD_INJECTION_BOOSTER_URL     — base URL (default the HF Inference API).
 *   SHIELD_INJECTION_BOOSTER_ENABLE  — set to 0 to force-off even with a token.
 */
import type { InjectionEvidence } from './injection-detector-v2.js';
import type {
  PromptInjectionBooster,
  PromptInjectionBoosterInput,
  PromptInjectionBoosterResult,
} from './injection-provider.js';

export interface ProtectAiOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 4000 ms. */
  timeoutMs?: number;
  /** Inference endpoint base URL (the model id is appended). Default the HF
   *  Inference API (`https://api-inference.huggingface.co/models`) unless
   *  `SHIELD_INJECTION_BOOSTER_URL` is set. */
  baseUrl?: string;
  /** Model id. Default `SHIELD_INJECTION_BOOSTER_MODEL` or the ProtectAI model. */
  model?: string;
  /** Bearer token. Default `SHIELD_INJECTION_BOOSTER_TOKEN`. */
  apiToken?: string;
}

const DEFAULT_MODEL = 'protectai/deberta-v3-base-prompt-injection-v2';
const DEFAULT_BASE = 'https://api-inference.huggingface.co/models';

/** Create a ProtectAI DeBERTa `PromptInjectionBooster`. Score returns null
 *  (floor stands alone) until a token is configured. */
export function createProtectAiBooster(opts: ProtectAiOptions = {}): PromptInjectionBooster {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 4000;
  const baseUrl = (opts.baseUrl ?? process.env.SHIELD_INJECTION_BOOSTER_URL ?? DEFAULT_BASE).replace(/\/$/, '');
  const model = opts.model ?? process.env.SHIELD_INJECTION_BOOSTER_MODEL ?? DEFAULT_MODEL;
  const token = opts.apiToken ?? process.env.SHIELD_INJECTION_BOOSTER_TOKEN;

  return {
    name: 'protectai-deberta',
    async score(input: PromptInjectionBoosterInput): Promise<PromptInjectionBoosterResult | null> {
      if (!fetchImpl || !token) return null;
      const payload = (input.canonical || input.text).slice(0, 4000);
      if (!payload.trim()) return null;
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeoutMs);
        let res: Response;
        try {
          res = await fetchImpl(`${baseUrl}/${model}`, {
            method: 'POST',
            signal: ctrl.signal,
            headers: {
              authorization: `Bearer ${token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ inputs: payload }),
          });
        } finally {
          clearTimeout(timer);
        }
        if (!res.ok) return null; // 401/403/429/503 → honest null
        const json = (await res.json()) as
          | Array<{ label: string; score: number }>
          | { error?: string };
        if (!Array.isArray(json)) return null;
        // HF returns [{label:'SAFE',score:..},{label:'INJECTION',score:..}].
        const inj = json.find((x) => /injection/i.test(x.label ?? ''));
        const pInj = typeof inj?.score === 'number' ? Math.max(0, Math.min(1, inj.score)) : 0;
        const detected = pInj >= 0.5;
        if (!detected) return { detected: false, confidence: 0, evidence: [] };
        const evidence: InjectionEvidence[] = [
          {
            stage: 'ml-booster',
            pattern: `protectai-deberta: injection probability ${pInj.toFixed(2)}`,
            risk: pInj >= 0.85 ? 'HIGH' : 'LOW',
          },
        ];
        return { detected: true, confidence: pInj, evidence };
      } catch {
        // Offline / timeout / parse error → honest null; floor stands alone.
        return null;
      }
    },
  };
}

/** Shared singleton ProtectAI booster (used by the MCP/API layer when a token
 *  is configured + the booster is enabled). */
let shared: PromptInjectionBooster | null = null;
export function getProtectAiBooster(): PromptInjectionBooster {
  if (!shared) shared = createProtectAiBooster();
  return shared;
}

/** Whether the ProtectAI injection booster is active for the process. Requires
 *  a token AND not disabled. ON only when `SHIELD_INJECTION_BOOSTER_TOKEN` is
 *  set and `SHIELD_INJECTION_BOOSTER_ENABLE !== '0';` otherwise the
 *  deterministic 6-stage detector is the sole source of injection truth. */
export function injectionBoosterEnabled(): boolean {
  return (
    process.env.SHIELD_INJECTION_BOOSTER_ENABLE !== '0' &&
    Boolean((process.env.SHIELD_INJECTION_BOOSTER_TOKEN ?? '').trim())
  );
}