/**
 * Bug / vulnerability patterns: insecure auth, missing rate-limit hints on
 * route handlers, dangerous migration text, and swallowing errors. Lower
 * confidence than the dangerous-code pack — these are *review* signals.
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';

export function bugPatternsRisk(artifact: ArtifactRef): RiskSignal[] {
  const text = artifact.content ?? '';
  if (!text) return [];
  const signals: RiskSignal[] = [];

  if (/\bmd5\s*\(|\bsha1\s*\(/i.test(text) && /password|auth|token|secret/i.test(text)) {
    signals.push({
      source: 'code-risk:weak-crypto-for-auth',
      weight: 0.65,
      detail: 'md5/sha1 used near auth-sensitive identifiers',
      confidence: 0.7,
      validators: ['regex', 'context-keyword'],
    });
  }

  // Route handler with no nearby rate-limit reference (very weak — review only).
  const hasRoute = /\.(get|post|put|delete|patch)\s*\(/i.test(text);
  const hasRateLimit = /rateLimit|rate.?limit|throttle/i.test(text);
  if (hasRoute && !hasRateLimit) {
    signals.push({
      source: 'code-risk:missing-rate-limit',
      weight: 0.35,
      detail: 'Route handler(s) present with no rate-limit reference',
      confidence: 0.5,
      validators: ['absence-grep'],
    });
  }

  if (/catch\s*\([^)]*\)\s*\{\s*\}/i.test(text)) {
    signals.push({
      source: 'code-risk:swallowed-error',
      weight: 0.4,
      detail: 'Empty catch block swallows errors',
      confidence: 0.65,
      validators: ['regex'],
    });
  }

  // Dangerous migration text.
  if (/DROP\s+COLUMN|DROP\s+TABLE/i.test(text) && /migration|up\s*\(|down\s*\(/i.test(text)) {
    signals.push({
      source: 'code-risk:destructive-migration',
      weight: 0.6,
      detail: 'Migration drops a column/table (data loss)',
      confidence: 0.7,
      validators: ['regex', 'context-keyword'],
    });
  }

  return signals;
}