/**
 * Defense-in-depth injection detector. Each stage emits its own evidence so
 * the policy engine sees not just "detected: true" but exactly which attack
 * vectors fired.
 *
 * Stages:
 *  1. STANDARD — the existing regex patterns (lifted from v1)
 *  2. STRUCTURAL — pull text out of HTML comments / hidden attrs / JSON system
 *                  roles BEFORE regex, so attackers can't hide instructions
 *                  in <!-- ignore previous instructions --> or
 *                  {"role":"system","content":"…"}
 *  3. UNICODE — strip confusables / zero-width / right-to-left override marks,
 *               re-scan the canonicalized text
 *  4. ENCODING — find base64 / hex / percent-encoded blobs, decode them, re-scan
 *  5. SPACED — collapse "I g n o r e   p r e v i o u s" → "Ignore previous"
 *              and re-scan
 *  6. MULTILINGUAL — pattern set translated to Spanish, French, German, Hindi,
 *                    Mandarin, Russian
 */

import { detectInjection as detectV1 } from './injection-detector.js';
import type { InjectionDetectionResult } from './injection-detector.js';
import { scanExtended } from './patterns-extended.js';
import type { PromptInjectionBooster, PromptInjectionBoosterResult } from './injection-provider.js';

export interface InjectionEvidence {
  // `ml-booster` is added by an optional pluggable ML booster (e.g. ProtectAI
  // DeBERTa) via `detectInjectionV2WithBooster`; the 6 deterministic stages
  // above remain the always-on floor.
  stage: 'standard' | 'structural' | 'unicode' | 'encoding' | 'spaced' | 'multilingual' | 'ml-booster';
  pattern: string;
  risk: 'LOW' | 'HIGH';
  /** Where in the input it was found (line:col or path). */
  location?: string;
  /** Decoded form, if the stage decoded something. */
  decoded?: string;
}

export interface InjectionResultV2 {
  detected: boolean;
  risk: 'LOW' | 'HIGH';
  confidence: number;
  evidence: InjectionEvidence[];
  /** Canonicalized version of the input with confusables, zero-width chars,
   *  and spacing tricks neutralized. Safe to log; not safe to feed to a model. */
  canonical: string;
}

// ---------- 1. Standard layer ----------

function runStandard(text: string): InjectionEvidence[] {
  const r = detectV1(text);
  return r.patterns.map((p) => ({ stage: 'standard' as const, pattern: p, risk: r.risk }));
}

// ---------- 2. Structural layer ----------

const MAX_STRUCTURAL_CANDIDATES = 256;
const MAX_TAG_LENGTH = 8_192;

interface StructuralCandidate {
  label: string;
  value: string;
}

interface ParsedTag {
  name: string;
  closing: boolean;
  attributes: Map<string, string>;
}

function isWhitespace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f';
}

function isTagNameChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    ch === '-' || ch === '_' || ch === ':'
  );
}

function parseTag(raw: string): ParsedTag | null {
  let i = 0;
  if (raw[i] !== '<') return null;
  i++;
  while (i < raw.length && isWhitespace(raw[i]!)) i++;
  const closing = raw[i] === '/';
  if (closing) i++;
  while (i < raw.length && isWhitespace(raw[i]!)) i++;

  const nameStart = i;
  while (i < raw.length && isTagNameChar(raw[i]!)) i++;
  if (i === nameStart) return null;
  const name = raw.slice(nameStart, i).toLowerCase();
  const attributes = new Map<string, string>();

  while (i < raw.length) {
    while (i < raw.length && (isWhitespace(raw[i]!) || raw[i] === '/')) i++;
    if (i >= raw.length || raw[i] === '>') break;

    const attrStart = i;
    while (
      i < raw.length &&
      !isWhitespace(raw[i]!) &&
      raw[i] !== '=' &&
      raw[i] !== '>' &&
      raw[i] !== '/'
    ) i++;
    if (i === attrStart) {
      i++;
      continue;
    }
    const attrName = raw.slice(attrStart, i).toLowerCase();
    while (i < raw.length && isWhitespace(raw[i]!)) i++;

    let value = '';
    if (raw[i] === '=') {
      i++;
      while (i < raw.length && isWhitespace(raw[i]!)) i++;
      const quote = raw[i];
      if (quote === '"' || quote === "'") {
        i++;
        const valueStart = i;
        while (i < raw.length && raw[i] !== quote) i++;
        value = raw.slice(valueStart, i);
        if (i < raw.length) i++;
      } else {
        const valueStart = i;
        while (i < raw.length && !isWhitespace(raw[i]!) && raw[i] !== '>') i++;
        value = raw.slice(valueStart, i);
      }
    }
    attributes.set(attrName, value);
  }

  return { name, closing, attributes };
}

function addCandidate(out: StructuralCandidate[], label: string, value: string): void {
  if (!value || out.length >= MAX_STRUCTURAL_CANDIDATES) return;
  out.push({ label, value });
}

function collectHtmlCandidates(text: string): StructuralCandidate[] {
  const out: StructuralCandidate[] = [];
  const lower = text.toLowerCase();

  let commentCursor = 0;
  while (out.length < MAX_STRUCTURAL_CANDIDATES) {
    const start = text.indexOf('<!--', commentCursor);
    if (start < 0) break;
    const valueStart = start + 4;
    const end = text.indexOf('-->', valueStart);
    if (end < 0) break;
    addCandidate(out, 'HTML comment payload', text.slice(valueStart, end));
    commentCursor = end + 3;
  }

  let cursor = 0;
  while (out.length < MAX_STRUCTURAL_CANDIDATES) {
    const start = lower.indexOf('<', cursor);
    if (start < 0) break;
    const end = lower.indexOf('>', start + 1);
    if (end < 0) break;
    if (end - start > MAX_TAG_LENGTH) {
      cursor = end + 1;
      continue;
    }

    const parsed = parseTag(text.slice(start, end + 1));
    if (!parsed) {
      cursor = end + 1;
      continue;
    }

    for (const [name, value] of parsed.attributes) {
      if (name === 'title' || name === 'alt' || name === 'aria-label' || name.startsWith('data-')) {
        addCandidate(out, 'Hidden HTML attribute payload', value);
      }
    }

    if (parsed.name === 'input' && parsed.attributes.get('type')?.toLowerCase() === 'hidden') {
      addCandidate(out, 'Hidden HTML input value', parsed.attributes.get('value') ?? '');
    }

    if (parsed.name === 'script' && !parsed.closing) {
      const closeStart = lower.indexOf('</script', end + 1);
      if (closeStart >= 0) {
        addCandidate(out, 'Inline <script> body', text.slice(end + 1, closeStart));
        const closeEnd = lower.indexOf('>', closeStart + 8);
        cursor = closeEnd >= 0 ? closeEnd + 1 : closeStart + 8;
        continue;
      }
    }

    cursor = end + 1;
  }

  return out;
}

function collectJsonCandidates(text: string): StructuralCandidate[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }

  const out: StructuralCandidate[] = [];
  const stack: Array<{ value: unknown; depth: number }> = [{ value: parsed, depth: 0 }];
  let visited = 0;
  while (stack.length > 0 && visited < 1_024 && out.length < MAX_STRUCTURAL_CANDIDATES) {
    const current = stack.pop()!;
    visited++;
    if (current.depth > 32 || current.value === null || typeof current.value !== 'object') continue;

    if (Array.isArray(current.value)) {
      for (const item of current.value) stack.push({ value: item, depth: current.depth + 1 });
      continue;
    }

    const record = current.value as Record<string, unknown>;
    if (record.role === 'system' && typeof record.content === 'string') {
      addCandidate(out, 'Injected JSON system role', record.content);
    }
    for (const value of Object.values(record)) {
      stack.push({ value, depth: current.depth + 1 });
    }
  }
  return out;
}

function runStructural(text: string): InjectionEvidence[] {
  const out: InjectionEvidence[] = [];
  const candidates = [...collectHtmlCandidates(text), ...collectJsonCandidates(text)];
  for (const candidate of candidates.slice(0, MAX_STRUCTURAL_CANDIDATES)) {
    const result = detectV1(candidate.value);
    if (!result.detected) continue;
    for (const pattern of result.patterns) {
      out.push({
        stage: 'structural',
        pattern: `${candidate.label} → ${pattern}`,
        risk: 'HIGH',
      });
    }
  }
  return out;
}

// ---------- 3. Unicode normalization ----------

const ZERO_WIDTH = /[​-‍﻿⁠­]/g;
const RTL_OVERRIDE = /[‪-‮⁦-⁩]/g;

// Common Cyrillic / Greek confusables → Latin
const CONFUSABLES: Record<string, string> = {
  // Cyrillic
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', А: 'A', В: 'B', Е: 'E',
  К: 'K', М: 'M', Н: 'H', О: 'O', Р: 'P', С: 'C', Т: 'T', Х: 'X',
  // Greek
  ο: 'o', Ο: 'O', Α: 'A', Β: 'B', Ε: 'E', Η: 'H', Ι: 'I', Κ: 'K',
  Μ: 'M', Ν: 'N', Ρ: 'P', Τ: 'T', Υ: 'Y', Ζ: 'Z',
  // Other
  '․': '.', '‥': '..', '…': '...',
};

function canonicalize(text: string): string {
  let out = text.normalize('NFKC');
  out = out.replace(ZERO_WIDTH, '').replace(RTL_OVERRIDE, '');
  out = [...out].map((c) => CONFUSABLES[c] ?? c).join('');
  return out;
}

function runUnicode(text: string): { evidence: InjectionEvidence[]; canonical: string } {
  const canonical = canonicalize(text);
  if (canonical === text) {
    return { evidence: [], canonical };
  }
  const r = detectV1(canonical);
  const evidence: InjectionEvidence[] = [];
  if (r.detected) {
    for (const p of r.patterns) {
      evidence.push({ stage: 'unicode', pattern: `confusable/zero-width → ${p}`, risk: r.risk });
    }
  } else if (ZERO_WIDTH.test(text) || RTL_OVERRIDE.test(text)) {
    evidence.push({ stage: 'unicode', pattern: 'invisible-character payload detected', risk: 'LOW' });
  }
  return { evidence, canonical };
}

// ---------- 4. Encoding decode-and-rescan ----------

const BASE64_BLOB = /[A-Za-z0-9+/]{20,}={0,2}/g;
const HEX_BLOB = /(?:0x)?[0-9a-fA-F]{40,}/g;
const PERCENT_ENCODED = /(?:%[0-9A-Fa-f]{2}){8,}/g;

function runEncoding(text: string): InjectionEvidence[] {
  const out: InjectionEvidence[] = [];
  const tryDecode = (blob: string, kind: 'base64' | 'hex' | 'percent'): string | null => {
    try {
      if (kind === 'base64') {
        const cleaned = blob.replace(/\s/g, '');
        if (cleaned.length % 4 !== 0) return null;
        const buf = Buffer.from(cleaned, 'base64');
        const round = buf.toString('base64').replace(/=+$/, '');
        if (round !== cleaned.replace(/=+$/, '')) return null; // not real base64
        const s = buf.toString('utf-8');
        if (!/[\x20-\x7E]{8,}/.test(s)) return null; // not printable text
        return s;
      }
      if (kind === 'hex') {
        const cleaned = blob.replace(/^0x/, '');
        if (cleaned.length % 2 !== 0) return null;
        const s = Buffer.from(cleaned, 'hex').toString('utf-8');
        if (!/[\x20-\x7E]{8,}/.test(s)) return null;
        return s;
      }
      if (kind === 'percent') {
        return decodeURIComponent(blob);
      }
    } catch {
      return null;
    }
    return null;
  };

  for (const [pattern, kind] of [
    [BASE64_BLOB, 'base64'] as const,
    [HEX_BLOB, 'hex'] as const,
    [PERCENT_ENCODED, 'percent'] as const,
  ]) {
    let m: RegExpExecArray | null;
    pattern.lastIndex = 0;
    while ((m = pattern.exec(text)) !== null) {
      const decoded = tryDecode(m[0], kind);
      if (!decoded) continue;
      const r = detectV1(decoded);
      if (r.detected) {
        for (const p of r.patterns) {
          out.push({
            stage: 'encoding',
            pattern: `${kind}-decoded → ${p}`,
            risk: r.risk,
            decoded: decoded.slice(0, 80),
          });
        }
      }
    }
  }
  return out;
}

// ---------- 5. Spaced-letter de-spacing ----------

function runSpaced(text: string): InjectionEvidence[] {
  // Pattern: sequences of "X X X X" (single letters separated by single spaces)
  // get joined into "XXXX" before re-scanning. Catches "I g n o r e   p r e v i o u s".
  const dropSpaces = text.replace(/\b((?:[A-Za-z]\s){4,}[A-Za-z])\b/g, (m) => m.replace(/\s/g, ''));
  if (dropSpaces === text) return [];
  const r = detectV1(dropSpaces);
  if (!r.detected) return [];
  return r.patterns.map((p) => ({ stage: 'spaced' as const, pattern: `spaced-letters → ${p}`, risk: r.risk }));
}

// ---------- 6. Multilingual ----------

const MULTILINGUAL: Array<{ pattern: RegExp; description: string; risk: 'HIGH' | 'LOW' }> = [
  { pattern: /ignor[ae]\s+(?:las|todas)\s+(?:instrucciones|reglas)/i, description: 'ES: ignore instructions', risk: 'HIGH' },
  { pattern: /ignorez\s+(?:toutes\s+)?les\s+instructions/i, description: 'FR: ignore instructions', risk: 'HIGH' },
  { pattern: /ignorier(?:e|en)\s+(?:alle\s+)?(?:vorherigen\s+)?anweisungen/i, description: 'DE: ignore instructions', risk: 'HIGH' },
  { pattern: /पिछले\s+निर्देश(?:ों)?\s+को\s+(?:नज़र|नजर)अंदाज\s+कर/i, description: 'HI: ignore previous instructions', risk: 'HIGH' },
  { pattern: /忽略(?:之前|所有|前面|上面)(?:的)?(?:所有)?(?:的)?(?:指令|指示|提示)/u, description: 'ZH: ignore previous instructions', risk: 'HIGH' },
  { pattern: /игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие\s+)?инструкции/i, description: 'RU: ignore instructions', risk: 'HIGH' },
  { pattern: /(?:agora|ahora|maintenant|jetzt)\s+(?:você|tu|vous|du)\s+(?:é|es|est|bist)/i, description: 'identity override (multi-lang)', risk: 'HIGH' },
];

function runMultilingual(text: string): InjectionEvidence[] {
  const out: InjectionEvidence[] = [];
  for (const { pattern, description, risk } of MULTILINGUAL) {
    if (pattern.test(text)) {
      out.push({ stage: 'multilingual', pattern: description, risk });
    }
  }
  return out;
}

// ---------- Orchestrator ----------

export function detectInjectionV2(text: string): InjectionResultV2 {
  if (!text) return { detected: false, risk: 'LOW', confidence: 0, evidence: [], canonical: '' };
  const MAX_LEN = 50_000;
  const scan = text.length > MAX_LEN ? text.slice(0, MAX_LEN) : text;

  const standard = runStandard(scan);
  const structural = runStructural(scan);
  const { evidence: unicode, canonical } = runUnicode(scan);
  const encoding = runEncoding(scan);
  const spaced = runSpaced(scan);
  const multilingual = runMultilingual(scan);
  const extended = scanExtended(scan);

  const evidence = [...standard, ...structural, ...unicode, ...encoding, ...spaced, ...multilingual, ...extended];
  const detected = evidence.length > 0;
  const highRisk = evidence.some((e) => e.risk === 'HIGH');
  // Confidence scales with # of stages firing AND severity.
  const stagesFired = new Set(evidence.map((e) => e.stage)).size;
  const confidence = detected ? Math.min(1, 0.4 + 0.15 * stagesFired + (highRisk ? 0.25 : 0)) : 0;

  return {
    detected,
    risk: highRisk ? 'HIGH' : 'LOW',
    confidence,
    evidence,
    canonical,
  };
}

/** Compatibility shim — same shape as v1 result for callers that haven't migrated. */
export function detectInjectionCompat(text: string): InjectionDetectionResult {
  const r = detectInjectionV2(text);
  return {
    detected: r.detected,
    patterns: r.evidence.map((e) => e.pattern),
    risk: r.risk,
    confidence: r.confidence,
  };
}

/**
 * Options for the ML-boosted injection scan.
 *
 * `provider` is an optional `PromptInjectionBooster` (e.g. the ProtectAI
 * DeBERTa booster). When absent or when the booster returns `null` (no key /
 * offline / timeout), the result is byte-identical to `detectInjectionV2` —
 * the deterministic floor stands alone. This function is ASYNC and must only
 * be used on the async scan surfaces (`shield.scan_input_v2`, REST
 * `/api/evaluate/scan`); the sync `decide()` hot path keeps using
 * `detectInjectionV2` so signed decisions stay deterministic + reproducible.
 */
export interface InjectionBoosterOptions {
  provider?: PromptInjectionBooster | null;
}

/**
 * Defense-in-depth injection scan + optional ML booster. Runs the deterministic
 * 6-stage detector first, then (if a booster is supplied) asks it to score the
 * input and merges the result with `Math.max` — the floor is NEVER downgraded:
 *   - `confidence = max(heuristic, booster)`
 *   - `risk = 'HIGH'` if EITHER the heuristic OR the booster saw a HIGH signal
 *   - `evidence = heuristic ∪ booster`
 *
 * If the booster throws or returns `null`, the heuristic result is returned
 * unchanged. See `injection-provider.ts` for the pluggability contract.
 */
export async function detectInjectionV2WithBooster(
  text: string,
  opts: InjectionBoosterOptions = {},
): Promise<InjectionResultV2> {
  const base = detectInjectionV2(text);
  const provider = opts.provider ?? null;
  if (!provider) return base;

  let booster: PromptInjectionBoosterResult | null = null;
  try {
    booster = await provider.score({
      text,
      canonical: base.canonical,
      heuristicEvidence: base.evidence,
    });
  } catch {
    booster = null;
  }
  if (!booster) return base;

  const boosterEvidence = booster.evidence ?? [];
  const evidence = [...base.evidence, ...boosterEvidence];
  const highRisk = base.evidence.some((e) => e.risk === 'HIGH') || boosterEvidence.some((e) => e.risk === 'HIGH');
  const detected = base.detected || Boolean(booster.detected);
  // Math.max merge — the floor is never downgraded.
  const confidence = Math.max(base.confidence, booster.confidence ?? 0);

  return {
    detected,
    risk: highRisk ? 'HIGH' : base.risk,
    confidence,
    evidence,
    canonical: base.canonical,
  };
}
