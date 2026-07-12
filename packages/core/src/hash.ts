import { createHash } from 'node:crypto';

const ACTION_HASH_DOMAIN = 'jak-shield:action:v1\n';

/**
 * Produce the canonical SHA-256 digest used to bind approvals, capability
 * tokens, and later execution to one exact JSON-compatible action payload.
 *
 * The digest is intentionally the full 256-bit value. Canonicalisation sorts
 * object keys recursively while preserving array order, rejects ambiguous or
 * non-JSON values, normalises negative zero, and detects cycles. This prevents
 * equivalent object key orderings from producing different approvals and
 * prevents unsupported runtime values from being silently omitted or coerced.
 */
export function hashArgs(args: unknown): string {
  const canonical = canonicalJson(args, new Set<object>());
  return createHash('sha256').update(ACTION_HASH_DOMAIN).update(canonical).digest('hex');
}

function canonicalJson(value: unknown, ancestors: Set<object>): string {
  if (value === null) return 'null';

  switch (typeof value) {
    case 'string':
    case 'boolean':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) {
        throw new TypeError('Action arguments must contain only finite JSON numbers');
      }
      return Object.is(value, -0) ? '0' : JSON.stringify(value);
    case 'undefined':
    case 'function':
    case 'symbol':
    case 'bigint':
      throw new TypeError(`Action arguments contain unsupported ${typeof value} value`);
    case 'object':
      break;
    default:
      throw new TypeError('Action arguments contain an unsupported value');
  }

  const objectValue = value as object;
  if (ancestors.has(objectValue)) {
    throw new TypeError('Action arguments must not contain cyclic references');
  }
  ancestors.add(objectValue);

  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalJson(item, ancestors)).join(',')}]`;
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError('Action arguments must contain only plain JSON objects');
    }

    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(obj[key], ancestors)}`)
      .join(',')}}`;
  } finally {
    ancestors.delete(objectValue);
  }
}
