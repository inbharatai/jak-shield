import { createHash } from 'node:crypto';

/**
 * Return a full SHA-256 digest over a deterministic JSON representation.
 *
 * Tool arguments are security-sensitive: the same logical JSON object must
 * always hash identically regardless of key insertion order, while malformed
 * or non-JSON values must fail closed instead of being silently dropped or
 * coerced. The full 256-bit digest is retained; truncation weakens collision
 * resistance for approval grants, capability tokens, and cache keys.
 */
export function hashArgs(args: unknown): string {
  const stable = stableStringify(args, new Set<object>());
  return createHash('sha256').update(stable, 'utf8').digest('hex');
}

function stableStringify(value: unknown, seen: Set<object>): string {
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
      throw new TypeError(`Cannot hash non-JSON value of type ${typeof value}`);
    case 'object':
      break;
    default:
      throw new TypeError('Cannot hash unsupported value');
  }

  const objectValue = value as object;
  if (seen.has(objectValue)) {
    throw new TypeError('Cannot hash cyclic structures');
  }
  seen.add(objectValue);

  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => stableStringify(item, seen)).join(',')}]`;
    }

    const obj = value as Record<string, unknown>;
    const prototype = Object.getPrototypeOf(obj);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError('Cannot hash non-plain objects');
    }

    const keys = Object.keys(obj).sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${stableStringify(obj[key], seen)}`)
      .join(',')}}`;
  } finally {
    seen.delete(objectValue);
  }
}
