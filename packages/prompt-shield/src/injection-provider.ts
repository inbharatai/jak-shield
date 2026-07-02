/**
 * Pluggable prompt-injection ML booster provider.
 *
 * The deterministic 6-stage detector (`detectInjectionV2`) is the always-on
 * FLOOR — fast, offline, signed-reproducible, and what `decide()` runs on the
 * hot tool-call path. An ML booster (e.g. ProtectAI's DeBERTa prompt-injection
 * classifier) can be registered to RAISE accuracy on novel / semantic phrasings
 * the regex set misses — without ever downgrading the floor.
 *
 * Contract (`detectInjectionV2WithBooster` enforces it):
 *   - The booster result is merged with `Math.max`, so a heuristic HIGH stays
 *     HIGH regardless of booster output. The booster can only ADD evidence and
 *     RAISE confidence, never lower them.
 *   - Providers are async (they may call a hosted / local model HTTP endpoint)
 *     and return `null` when unavailable (no key, offline, timeout). The floor
 *     then stands alone — byte-identical to `detectInjectionV2`.
 *   - `decide()` never calls the booster; it runs only on the async scan
 *     surfaces (`shield.scan_input_v2`, REST `/api/evaluate/scan`) so the
 *     signed-reproducible, <50ms p95 gateway stays deterministic.
 *
 * Mirrors the `DeepfakeProvider` pluggability pattern in
 * `packages/risk-detectors/src/deepfake/provider.ts`: a module-level
 * `Map<string, Provider>` + a default slot, register / setDefault / get / list.
 */
import type { InjectionEvidence } from './injection-detector-v2.js';

export interface PromptInjectionBoosterInput {
  /** Original input text. */
  text: string;
  /** Canonicalized text (confusables / zero-width / spacing neutralized). */
  canonical: string;
  /** The heuristic detector's evidence, so a booster can avoid duplicating it. */
  heuristicEvidence: InjectionEvidence[];
}

export interface PromptInjectionBoosterResult {
  detected: boolean;
  /** 0..1 — merged with the heuristic confidence via `Math.max`. */
  confidence: number;
  /** Booster evidence; each item's `stage` MUST be `'ml-booster'`. */
  evidence?: InjectionEvidence[];
}

export interface PromptInjectionBooster {
  name: string;
  score(input: PromptInjectionBoosterInput): Promise<PromptInjectionBoosterResult | null>;
}

const providers = new Map<string, PromptInjectionBooster>();
let defaultProvider: PromptInjectionBooster | null = null;

export function registerInjectionBooster(provider: PromptInjectionBooster): void {
  providers.set(provider.name, provider);
  if (!defaultProvider) defaultProvider = provider;
}

export function setDefaultInjectionBooster(name: string | null): void {
  defaultProvider = name ? (providers.get(name) ?? null) : null;
}

export function getInjectionBooster(): PromptInjectionBooster | null {
  return defaultProvider;
}

export function listInjectionBoosters(): string[] {
  return [...providers.keys()];
}

export function clearInjectionBoosterRegistry(): void {
  providers.clear();
  defaultProvider = null;
}