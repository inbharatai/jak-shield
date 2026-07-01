/**
 * Dangerous-code patterns. Carries its own pattern list (shell, SQL, eval,
 * shell-injection shape) rather than importing `policy-engine`'s rules — that
 * preserves the one-directional bridge (`risk-detectors` must not depend on
 * `policy-engine`, since `policy-engine` imports the `RiskFinding` type). The
 * patterns mirror `packages/policy-engine/src/rules/dangerous-shell.ts` and
 * `dangerous-sql.ts` so code-review verdicts align with tool-call verdicts.
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';

const DANGEROUS: { pattern: RegExp; detail: string; weight: number }[] = [
  { pattern: /\brm\s+-rf\s+(?:\/|~|\$HOME|\*)/i, detail: 'rm -rf on root, home, or wildcards', weight: 0.95 },
  { pattern: /\bmkfs\b/i, detail: 'Filesystem format command', weight: 0.95 },
  { pattern: /\b(?:wget|curl)\s+[^|]*\|\s*(?:bash|sh|zsh|fish)\b/i, detail: 'Pipe remote download to shell', weight: 0.9 },
  { pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, detail: 'Fork bomb', weight: 0.9 },
  { pattern: /\bchmod\s+-R\s+777\s+\//i, detail: 'Recursive 777 on root', weight: 0.85 },
  { pattern: /\bDROP\s+TABLE\b/i, detail: 'DROP TABLE (destructive SQL)', weight: 0.85 },
  { pattern: /\bTRUNCATE\s+\w+/i, detail: 'TRUNCATE (data-wiping SQL)', weight: 0.8 },
  { pattern: /\bDELETE\s+FROM\s+\w+\s*;/i, detail: 'DELETE without WHERE clause', weight: 0.85 },
  { pattern: /\bALTER\s+USER\b[^;]*SUPERUSER/i, detail: 'Privilege escalation SQL', weight: 0.85 },
  { pattern: /\beval\s*\(\s*(?:new\s+Function)?/i, detail: 'eval / dynamic code execution', weight: 0.7 },
  { pattern: /\bchild_process\.(exec|execSync)\s*\(/i, detail: 'child_process exec (shell-injection surface)', weight: 0.6 },
  { pattern: /\bexec\(\s*['"`].*?\$\{/i, detail: 'exec with interpolated input (shell-injection shape)', weight: 0.8 },
];

export function dangerousCodeRisk(artifact: ArtifactRef): RiskSignal[] {
  const text = artifact.content ?? '';
  if (!text) return [];
  const signals: RiskSignal[] = [];
  for (const { pattern, detail, weight } of DANGEROUS) {
    if (pattern.test(text)) {
      signals.push({
        source: 'code-risk:dangerous-code',
        weight,
        detail,
        confidence: 0.9,
        validators: ['regex'],
      });
    }
  }
  return signals;
}