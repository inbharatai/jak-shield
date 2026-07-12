import { createHash } from 'node:crypto';

/**
 * Return the full SHA-256 digest of a canonical JSON-compatible representation.
 *
 * Approval grants, capability tokens, and audit records use this value as an
 * integrity boundary. Truncating the digest weakens collision resistance and
 * must not be used for authorization decisions.
 */
export function hashArgs(args: unknown): string {
  const stable = stableStringify(args);
  return createHash('sha256').update(stable, 'utf8').digest('hex');
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    const encoded = JSON.stringify(value);
    return encoded === undefined ? 'undefined' : encoded;
  }
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}
