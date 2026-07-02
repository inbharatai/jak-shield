/**
 * Dependency risk — real + live.
 *
 * Two layers, both honest:
 *   1. Lexical (always on, sync, no network): insecure git/http transport,
 *      and unpinned floating majors for security-sensitive packages.
 *   2. Live OSV.dev CVE feed (on by default in prod, injectable fetch, timeout
 *      + cache): for every pinned npm dep in a package.json manifest, query
 *      OSV and emit a cited, severity-scaled vulnerability signal.
 *
 * The pack's `run()` is async so the OSV lookups can run; `scan()` already
 * awaits pack runs. OSV failures / disabled / non-manifest content → no vuln
 * signal (never "verified safe" — the disclaimer says so).
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';
import { dependencyVulnerabilitySignals, type OsvOptions } from './osv-vulns.js';

const SENSITIVE_PACKAGES = ['express', 'fastify', 'next', 'react', 'axios', 'node'];

/** Lexical dependency signals — always on, sync, no network. */
export function dependencyLexicalRisk(artifact: ArtifactRef): RiskSignal[] {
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

/** Full dependency risk — lexical (sync) + live OSV CVE feed (async). */
export async function dependencyRisk(artifact: ArtifactRef, osvOpts: OsvOptions = {}): Promise<RiskSignal[]> {
  const lexical = dependencyLexicalRisk(artifact);
  const vulns = artifact.content ? await dependencyVulnerabilitySignals(artifact.content, osvOpts) : [];
  return [...lexical, ...vulns];
}