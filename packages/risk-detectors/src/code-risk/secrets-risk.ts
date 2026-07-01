/**
 * Secret-leak detection — delegates to `@jak-shield/dlp` `detectSecrets` (the
 * same detector the tool-call pipeline already trusts for redaction). No cycle:
 * `dlp` depends only on `shared`.
 */
import { detectSecrets } from '@jak-shield/dlp';
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';

export function secretsRisk(artifact: ArtifactRef): RiskSignal[] {
  const text = artifact.content ?? '';
  if (!text) return [];
  const result = detectSecrets(text);
  if (!result.containsSecrets) return [];
  const types = [...new Set(result.matches.map((m) => m.type))];
  return [
    {
      source: 'code-risk:secrets',
      weight: 0.95,
      detail: `Hardcoded secret(s) detected: ${types.join(', ')}`,
      confidence: 0.92,
      validators: ['dlp-secret-patterns'],
      citation: 'reuses @jak-shield/dlp detectSecrets',
      sample: types.slice(0, 3).join(', '),
    },
  ];
}