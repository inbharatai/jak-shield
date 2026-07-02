/**
 * Microsoft Presidio PII NER booster.
 *
 * Presidio (https://microsoft.github.io/presidio/, MIT-licensed) is the de-facto
 * open-source PII NER service: spaCy / transformers NER + a configurable
 * recognizer registry, exposing a JSON `/analyze` endpoint when self-hosted
 * (the `presidio-analyzer` HTTP wrapper or a thin FastAPI shim). It catches
 * UNSTRUCTURED PII the deterministic floor cannot — person names, medical
 * conditions, street addresses, organizations — because those have no checksum.
 *
 * This provider is a thin HTTP client over a self-hosted Presidio endpoint.
 * `@jak-shield/dlp` stays dependency-free of any ML runtime — the model lives
 * in the Presidio service YOU run, not in this package. Env-gated + honest
 * (mirrors the Open Corporates / ProtectAI provider pattern):
 *   - no `SHIELD_PRESIDIO_URL` / no fetch / offline / timeout / non-ok / parse
 *     error → returns `[]`, and `detectPIIv2WithNer` returns the deterministic
 *     floor unchanged. The floor is never broken.
 *
 * Presidio entity types are mapped to the NER-only `PIITypeV2` members. Any
 * Presidio entity that maps to a STRUCTURED type (SSN / IBAN / ...) is ignored
 * here — the deterministic floor already owns those with checksums, and
 * `detectPIIv2WithNer` drops NER spans that overlap a floor finding anyway.
 *
 * Env vars:
 *   SHIELD_PRESIDIO_URL    — base URL of your Presidio `/analyze` service
 *                            (e.g. `https://presidio.example.com`). REQUIRED.
 *   SHIELD_PRESIDIO_LANG   — language code passed to Presidio (default `en`).
 *   SHIELD_PII_NER_ENABLE  — set to 0 to force-off even with a URL.
 */
import type { PIITypeV2 } from './pii-detector-v2.js';
import type { PiiNerFinding, PiiNerProvider } from './pii-ner-provider.js';

export interface PresidioOptions {
  /** Injectable fetch — defaults to `globalThis.fetch`. Tests pass a stub. */
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 4000 ms. */
  timeoutMs?: number;
  /** Base URL of the Presidio service (the `/analyze` path is appended).
   *  Default `SHIELD_PRESIDIO_URL`. */
  baseUrl?: string;
  /** Language code passed in the Presidio request body. Default
   *  `SHIELD_PRESIDIO_LANG` or `en`. */
  language?: string;
}

/** Map Presidio entity types to the NER-only PIITypeV2 members. Returns null
 *  for structured types (owned by the deterministic floor) and unmapped ones. */
function mapPresidioType(t: string): PIITypeV2 | null {
  const s = String(t ?? '').toLowerCase();
  if (!s) return null;
  if (s === 'person' || s.includes('person') || s.includes('name')) return 'PERSON_NAME';
  if (s.includes('organization') || s === 'org' || s.includes('company')) return 'ORG_NAME';
  if (s.includes('location') || s.includes('address') || s.includes('street') || s.includes('location_address')) {
    return 'STREET_ADDRESS';
  }
  if (s.includes('medical') || s.includes('disease') || s.includes('injury') || s.includes('condition') || s.includes('diagnosis')) {
    return 'MEDICAL_CONDITION';
  }
  return null;
}

/** Create a Presidio `PiiNerProvider`. `detect` returns [] (floor stands alone)
 *  until `SHIELD_PRESIDIO_URL` is configured. */
export function createPresidioNerProvider(opts: PresidioOptions = {}): PiiNerProvider {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 4000;
  const baseUrl = (opts.baseUrl ?? process.env.SHIELD_PRESIDIO_URL ?? '').replace(/\/$/, '');
  const language = opts.language ?? process.env.SHIELD_PRESIDIO_LANG ?? 'en';

  return {
    name: 'presidio-ner',
    async detect(text, _field): Promise<PiiNerFinding[]> {
      if (!fetchImpl || !baseUrl || !text) return [];
      const snippet = text.slice(0, 8000);
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeoutMs);
        let res: Response;
        try {
          res = await fetchImpl(`${baseUrl}/analyze`, {
            method: 'POST',
            signal: ctrl.signal,
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ text: snippet, language }),
          });
        } finally {
          clearTimeout(timer);
        }
        if (!res.ok) return [];
        const json = (await res.json()) as
          | Array<{ entity_type: string; start: number; end: number; score: number; text?: string }>
          | { error?: string };
        if (!Array.isArray(json)) return [];
        const out: PiiNerFinding[] = [];
        for (const r of json) {
          const type = mapPresidioType(r.entity_type);
          if (!type) continue;
          const start = Number(r.start);
          const end = Number(r.end);
          if (!Number.isInteger(start) || !Number.isInteger(end) || end <= start) continue;
          const score = typeof r.score === 'number' ? Math.max(0, Math.min(1, r.score)) : 0.6;
          out.push({
            type,
            sample: r.text ?? snippet.slice(start, end),
            startIndex: start,
            endIndex: end,
            confidence: score,
            validators: ['ner-presidio'],
          });
        }
        return out;
      } catch {
        // Offline / timeout / parse error → honest empty; floor stands alone.
        return [];
      }
    },
  };
}

/** Shared singleton Presidio NER provider (used by the MCP/API layer when a
 *  URL is configured + the booster is enabled). */
let shared: PiiNerProvider | null = null;
export function getPresidioNerProvider(): PiiNerProvider {
  if (!shared) shared = createPresidioNerProvider();
  return shared;
}

/** Whether the Presidio NER booster is active for the process. Requires a URL
 *  AND not disabled. ON only when `SHIELD_PRESIDIO_URL` is set and
 *  `SHIELD_PII_NER_ENABLE !== '0'`; otherwise the deterministic checksum/regex
 *  detector is the sole source of PII truth. */
export function piiNerEnabled(): boolean {
  return (
    process.env.SHIELD_PII_NER_ENABLE !== '0' &&
    Boolean((process.env.SHIELD_PRESIDIO_URL ?? '').trim())
  );
}