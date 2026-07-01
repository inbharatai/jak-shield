/**
 * In-memory watchlist store for the control layer (`shield.create_watchlist`,
 * dashboard). Production deployments back this with the persisted store; the
 * detector packs receive the lists via `ScanOptions.watchlists` so they remain
 * pure functions of (artifact, watchlists) and trivially testable.
 */
import type { Watchlists } from './types.js';

const store: Watchlists = {
  trustedVendors: [],
  blockedDomains: [],
  suspiciousPaymentAccounts: [],
};

export function getWatchlists(): Watchlists {
  return {
    trustedVendors: [...store.trustedVendors],
    blockedDomains: [...store.blockedDomains],
    suspiciousPaymentAccounts: [...store.suspiciousPaymentAccounts],
  };
}

export function setWatchlists(lists: Watchlists): void {
  store.trustedVendors = [...new Set(lists.trustedVendors.map((s) => s.toLowerCase()))];
  store.blockedDomains = [...new Set(lists.blockedDomains.map((s) => s.toLowerCase()))];
  store.suspiciousPaymentAccounts = [...new Set(lists.suspiciousPaymentAccounts)];
}

export function addToWatchlist(kind: keyof Watchlists, values: string[]): void {
  const normalized = kind === 'suspiciousPaymentAccounts' ? values : values.map((v) => v.toLowerCase());
  store[kind] = [...new Set([...store[kind], ...normalized])];
}

export function isTrustedVendor(name: string): boolean {
  return store.trustedVendors.includes(name.toLowerCase());
}

export function isBlockedDomain(domain: string): boolean {
  return store.blockedDomains.includes(domain.toLowerCase());
}

export function isSuspiciousAccount(account: string): boolean {
  return store.suspiciousPaymentAccounts.includes(account);
}

export function resetWatchlists(): void {
  store.trustedVendors = [];
  store.blockedDomains = [];
  store.suspiciousPaymentAccounts = [];
}