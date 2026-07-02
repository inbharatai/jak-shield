/**
 * Pluggable PII NER (named-entity-recognition) booster.
 *
 * The deterministic `detectPIIv2` floor catches STRUCTURED PII via regex +
 * checksum validators (Aadhaar / IBAN / SSN / CPF / CNPJ / NRIC / TFN / EIN /
 * NHS / ...). It CANNOT catch UNSTRUCTURED PII — a person's name, a medical
 * condition, a street address — because those have no checksum. An NER booster
 * (e.g. Microsoft Presidio) fills that gap.
 *
 * Contract (`detectPIIv2WithNer` enforces it):
 *   - NER findings are merged ONLY where they do NOT overlap a deterministic
 *     finding — the floor always wins its spans.
 *   - NER confidence is CAPPED below the deterministic ceiling (0.85) so a
 *     checksum-confirmed finding (which can reach ~1.0) always outranks NER.
 *   - Providers are async (they may call a hosted Presidio HTTP service) and
 *     return `[]` when unavailable (no endpoint / offline / timeout). The floor
 *     then stands alone — byte-identical to `detectPIIv2`.
 *   - `decide()` never calls the booster; it runs only on the async scan
 *     surfaces (`shield.scan_input_v2`, REST `/api/evaluate/scan`), so the
 *     signed-reproducible, <50ms p95 gateway stays deterministic.
 *
 * Mirrors the `PromptInjectionBooster` pluggability pattern in
 * `packages/prompt-shield/src/injection-provider.ts`.
 */
import type { PIITypeV2 } from './pii-detector-v2.js';

export interface PiiNerFinding {
  /** Must be one of the NER-only PII types (PERSON_NAME / ORG_NAME /
   *  STREET_ADDRESS / MEDICAL_CONDITION) — structured types are owned by the
   *  deterministic floor. */
  type: PIITypeV2;
  sample: string;
  startIndex: number;
  endIndex: number;
  confidence: number;
  /** NER engine + model tag, e.g. `['ner-presidio']`. */
  validators: string[];
}

export interface PiiNerProvider {
  name: string;
  detect(text: string, field?: string): Promise<PiiNerFinding[]> | PiiNerFinding[];
}

const providers = new Map<string, PiiNerProvider>();
let defaultProvider: PiiNerProvider | null = null;

export function registerPiiNerProvider(provider: PiiNerProvider): void {
  providers.set(provider.name, provider);
  if (!defaultProvider) defaultProvider = provider;
}

export function setDefaultPiiNerProvider(name: string | null): void {
  defaultProvider = name ? (providers.get(name) ?? null) : null;
}

export function getPiiNerProvider(): PiiNerProvider | null {
  return defaultProvider;
}

export function listPiiNerProviders(): string[] {
  return [...providers.keys()];
}

export function clearPiiNerRegistry(): void {
  providers.clear();
  defaultProvider = null;
}