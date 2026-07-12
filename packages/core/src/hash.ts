import { createHash } from 'node:crypto';

/**
 * Return a full SHA-256 digest over a deterministic JSON representation.
 *
 * Approval and capability bindings are security boundaries. Truncating their
 * digest needlessly reduces collision resistance, so callers always receive
 * the complete 256-bit value.
 */
export function hashArgs(args: unknown): string {
  return createHash('sha256').update(stableStringify(args)).digest('hex');
}

function stableStringify(value: unknown, seen = new Set<object>()): string {
  if (value === null) return 'null';

  switch (typeof value) {
    case 'string':
    case 'boolean':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) {
        throw new TypeError('Cannot hash non-finite numbers');
      }
      return JSON.stringify(value);
    case 'undefined':
    case 'function':
    case 'symbol':
    case 'bigint':
      throw new TypeError(`Cannot hash unsupported value type: ${typeof value}`);
    case 'object': {
      const objectValue = value as object;
      if (seen.has(objectValue)) {
        throw new TypeError('Cannot hash cyclic structures');
      }
      seen.add(objectValue);

      try {
        if (Array.isArray(value)) {
          return `[${value.map((entry) => stableStringify(entry, seen)).join(',')}]`;
        }

        const obj = value as Record<string, unknown>;
        const keys = Object.keys(obj).sort();
        return `{${keys
          .map((key) => `${JSON.stringify(key)}:${stableStringify(obj[key], seen)}`)
          .join(',')}}`;
      } finally {
        seen.delete(objectValue);
      }
    }
  }
}