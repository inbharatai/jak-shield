/**
 * Dependency risk — Phase 1 is lexical/insecure-transport only (flag deps
 * resolved over plain http / git+http, and unpinned floating majors for
 * security-sensitive packages). A real CVE feed is a Phase 2 integration.
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';

const SENSITIVE_PACKAGES = ['express', 'fastify', 'next', 'react', 'axios', 'node'];

export function dependencyRisk(artifact: ArtifactRef): RiskSignal[] {
  const text = artifact.content ?? '';
  if (!text) return [];
  const signals: RiskSignal[] = [];

  if (/(git\+)?https?:\/\/[^"]*\.git/i.test(text)) {
    signals.push({
      source: 'code-risk:insecure-git-transport',
      weight: 0.5,
      detail: 'Dependency resolved over plain HTTP / git+http (tamperable in transit)',
      confidence: 0.7,
      validators: ['url-regex'],
    });
  }

  // Floating majors (e.g. "^1.2.3" → caret is fine, but "*" or "" is not) for
  // sensitive packages — only flag the truly unpinned forms.
  for (const pkg of SENSITIVE_PACKAGES) {
    const re = new RegExp(`"${pkg}"\\s*:\\s*("|\\*)`, 'i');
    if (re.test(text)) {
      signals.push({
        source: 'code-risk:unpinned-sensitive-dep',
        weight: 0.45,
        detail: `Security-sensitive package "${pkg}" is unpinned ("*" or empty)`,
        confidence: 0.6,
        validators: ['json-keyword'],
      });
      break;
    }
  }

  return signals;
}