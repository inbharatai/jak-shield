import { describe, expect, it } from 'vitest';
import { detectPIIDeep } from '../pii-detector-v2.js';
import { scanAndRedactObject } from '../redactor.js';

describe('deep redaction prototype-pollution safety', () => {
  it('drops forbidden object keys without changing Object.prototype', () => {
    const payload = JSON.parse('{"__proto__":{"polluted":"yes"},"constructor":{"prototype":{"polluted":"yes"}},"safe":"test@example.com"}') as Record<string, unknown>;

    const legacy = scanAndRedactObject(payload);
    const v2 = detectPIIDeep(payload);

    expect(({} as { polluted?: string }).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(legacy.redacted, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(v2.redacted, '__proto__')).toBe(false);
    expect(legacy.redacted.safe).toBe('[REDACTED_EMAIL]');
    expect(v2.redacted.safe).toBe('[REDACTED-EMAIL]');
  });
});
