/**
 * Pluggable deepfake / media-forensics provider interface.
 *
 * Phase 2 ships a real LOCAL forensics provider (metadata + JPEG ELA +
 * perceptual hash + Content Credentials). A hosted NEURAL provider (better
 * recall on generation-provenance) can be registered the same way in Phase 3
 * without touching the pack — swap the default provider and the pack's evidence
 * pipeline is unchanged.
 *
 * Providers return `RiskSignal[]` with honest confidence; the pack wraps them
 * into a signed `RiskFinding` via the shared scoring combiner.
 */
import type { RiskSignal } from '../shared/types.js';

export interface DeepfakeProviderInput {
  /** Raw image bytes (JPEG or PNG). */
  bytes: Uint8Array;
  /** Declared MIME (compared against magic-byte sniffing for a mismatch signal). */
  mimeType?: string;
  /** Optional curated known-deepfake perceptual-hash bank (hex strings). */
  knownBank?: string[];
}

export interface DeepfakeProvider {
  name: string;
  analyze(input: DeepfakeProviderInput): Promise<RiskSignal[]> | RiskSignal[];
}

const providers = new Map<string, DeepfakeProvider>();
let defaultProvider: DeepfakeProvider | null = null;

export function registerDeepfakeProvider(provider: DeepfakeProvider): void {
  providers.set(provider.name, provider);
  if (!defaultProvider) defaultProvider = provider;
}

export function setDefaultDeepfakeProvider(name: string | null): void {
  defaultProvider = name ? (providers.get(name) ?? null) : null;
}

export function getDeepfakeProvider(): DeepfakeProvider | null {
  return defaultProvider;
}

export function listDeepfakeProviders(): string[] {
  return [...providers.keys()];
}