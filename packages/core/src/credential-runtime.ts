/**
 * Per-tenant connector credential runtime (P0-8) + token-cache tenant keying.
 *
 * Connectors (slack / github / gmail / …) need per-tenant secrets: tenant A's
 * `SLACK_BOT_TOKEN` is not tenant B's. The old `withTenantCredentials` in
 * `@jak-shield/auth` materialized the tenant's secrets into the global
 * `process.env` for the duration of a connector call and restored them
 * afterwards. That is unsafe under concurrency: two tenants running connectors
 * at the same time share one `process.env`, so tenant B's token can overwrite
 * tenant A's (or A's `finally` restore can clobber B's value) — a cross-tenant
 * credential leak.
 *
 * This module replaces that with an async-scoped credential runtime:
 *   - `withCredentialScope(creds, fn)` runs `fn` with `creds` (a map of
 *     secret-name → plaintext) held in an `AsyncLocalStorage`. Concurrent
 *     scopes are isolated — each async chain sees its own map.
 *   - `getConnectorCredential(name)` is what connectors call instead of
 *     `process.env[name]`. It returns the scoped value when inside a
 *     `withCredentialScope`. When there is NO scope (local / CLI mode, where
 *     secrets legitimately live in the process environment) it falls back to
 *     `process.env[name]`. When a scope IS active but does not contain `name`,
 *     it returns `undefined` — it does NOT fall back to `process.env`. That is
 *     the hosted-tenant isolation guarantee: a tenant that has not configured a
 *     secret cannot silently use the platform operator's process-wide secret.
 *
 * Token-cache tenant keying (review item 1): OAuth connectors (gmail, gdrive)
 * cache access tokens. Those caches MUST be keyed by tenant + credentials so
 * tenant B never receives tenant A's cached token. `withTenantId` binds the
 * active tenant id on the same async chain as the credential scope, and
 * `getActiveTenantId()` lets connectors include it in their cache key. In local
 * mode (no scope, no tenant id) the key falls back to `"local"`.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

type CredentialScope = Map<string, string>;

const credentialStore = new AsyncLocalStorage<CredentialScope>();
const tenantIdStore = new AsyncLocalStorage<string>();

/**
 * Run `fn` with `creds` as the active per-tenant credential scope. Connectors
 * invoked (directly or transitively) inside `fn` resolve their secrets via
 * `getConnectorCredential`, which reads this scope. Replaces the
 * `withTenantCredentials` process.env mutation.
 */
export async function withCredentialScope<T>(creds: CredentialScope, fn: () => Promise<T>): Promise<T> {
  return credentialStore.run(creds, fn);
}

/**
 * Run `fn` with `tenantId` bound as the active tenant on this async chain.
 * Used together with `withCredentialScope` (typically via `withTenantCredentials`)
 * so connectors can derive a tenant-scoped token-cache key via `getActiveTenantId()`
 * and never hand tenant A's cached OAuth token to tenant B. The tenant id lives
 * on the SAME async chain as the credential scope, so concurrent tenants are
 * isolated.
 */
export async function withTenantId<T>(tenantId: string, fn: () => Promise<T>): Promise<T> {
  return tenantIdStore.run(tenantId, fn);
}

/**
 * Resolve a connector credential by name.
 *
 * - Inside a `withCredentialScope`: return the scoped value, or `undefined` if
 *   the scope does not contain `name`. There is NO `process.env` fallback inside
 *   an active scope — a hosted tenant that has not configured a secret cannot
 *   silently reuse the platform operator's process-wide secret (review item 2).
 * - Outside any scope (local / CLI mode): return `process.env[name]`.
 *
 * Connectors MUST use this instead of reading `process.env` directly so
 * concurrent tenants do not cross-leak secrets.
 */
export function getConnectorCredential(name: string): string | undefined {
  const scope = credentialStore.getStore();
  if (scope) return scope.get(name);
  return process.env[name];
}

/** Whether a per-tenant credential scope is active on this async chain. */
export function hasCredentialScope(): boolean {
  return credentialStore.getStore() !== undefined;
}

/**
 * The tenant id bound on this async chain (via `withTenantId`), or `undefined`
 * in local / CLI mode. Connectors use this to key per-tenant caches (e.g. the
 * Gmail/Drive OAuth access-token cache) so tenant A's cached token is never
 * returned to tenant B.
 */
export function getActiveTenantId(): string | undefined {
  return tenantIdStore.getStore();
}