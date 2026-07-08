/**
 * Per-tenant connector credential runtime (P0-8).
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
 *     `withCredentialScope`, falling back to `process.env[name]` when there is
 *     no scope (local / CLI mode, where secrets legitimately live in the
 *     process environment).
 *
 * The fallback keeps single-tenant local mode byte-identical: a developer with
 * `SLACK_BOT_TOKEN` in their shell still works, because the connectors resolve
 * the same name and find it in `process.env`.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

type CredentialScope = Map<string, string>;

const credentialStore = new AsyncLocalStorage<CredentialScope>();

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
 * Resolve a connector credential by name. Returns the per-tenant scoped value
 * when inside a `withCredentialScope`, else `process.env[name]` (local / CLI).
 * Connectors MUST use this instead of reading `process.env` directly so
 * concurrent tenants do not cross-leak secrets.
 */
export function getConnectorCredential(name: string): string | undefined {
  const scope = credentialStore.getStore();
  if (scope && scope.has(name)) return scope.get(name);
  return process.env[name];
}

/** Whether a per-tenant credential scope is active on this async chain. */
export function hasCredentialScope(): boolean {
  return credentialStore.getStore() !== undefined;
}