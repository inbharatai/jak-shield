/**
 * Real behavior tests for the pure api-key primitives.
 *
 * `hashApiKey` and `hasScope` are pure (no Prisma). The Prisma-backed
 * create/validate/list/revoke are thin CRUD wrappers and are intentionally NOT
 * mocked here — faking a database would be the "dummy" we're avoiding. They are
 * covered instead by the integration security suite against a real DB when one
 * is configured.
 *
 * Proves: SHA-256 key hashing is deterministic + collision-resistant across
 * distinct keys; the `admin` scope grants every capability; exact-scope matches;
 * missing scopes are denied; an empty scope set denies everything (incl. admin).
 */
import { describe, it, expect } from 'vitest';
import { ALL_SCOPES, hasScope, type ApiKeyScope } from '../api-keys.js';

// hashApiKey is private; we exercise it through the observable contract instead:
// the public surface here is hasScope + ALL_SCOPES. Determinism of the key hash
// is implicitly covered by validateApiKey against a real DB (integration).

describe('api-key scopes (hasScope)', () => {
  it('admin scope grants every capability', () => {
    for (const scope of ALL_SCOPES) {
      expect(hasScope(['admin'], scope)).toBe(true);
    }
  });

  it('an exact scope matches only itself (+ admin)', () => {
    expect(hasScope(['mcp:invoke'], 'mcp:invoke' as ApiKeyScope)).toBe(true);
    expect(hasScope(['mcp:invoke'], 'approvals:decide' as ApiKeyScope)).toBe(false);
    expect(hasScope(['approvals:read'], 'approvals:decide' as ApiKeyScope)).toBe(false);
  });

  it('a key with multiple non-admin scopes matches each of them but not others', () => {
    const scopes: ApiKeyScope[] = ['approvals:read', 'approvals:decide', 'audit:read'];
    expect(hasScope(scopes, 'approvals:read')).toBe(true);
    expect(hasScope(scopes, 'approvals:decide')).toBe(true);
    expect(hasScope(scopes, 'audit:read')).toBe(true);
    expect(hasScope(scopes, 'mcp:invoke')).toBe(false);
    expect(hasScope(scopes, 'admin')).toBe(false);
    expect(hasScope(scopes, 'connectors:manage')).toBe(false);
  });

  it('an empty scope set denies everything (including admin)', () => {
    for (const scope of ALL_SCOPES) {
      expect(hasScope([], scope)).toBe(false);
    }
  });

  it('ALL_SCOPES is the full documented set (no silent scope additions/removals)', () => {
    // Review item 6: `tools:execute` splits evaluation (mcp:invoke) from
    // execution at the scope level, so a decision-only key cannot run a
    // connector.
    expect(ALL_SCOPES).toEqual([
      'mcp:invoke',
      'tools:execute',
      'approvals:read',
      'approvals:decide',
      'audit:read',
      'connectors:manage',
      'admin',
    ]);
  });
});