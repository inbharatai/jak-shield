/**
 * Policy-mode resolver. A mode tunes detector sensitivity + the
 * approval/block thresholds used by `scan()` aggregation. Modes map to the
 * product's control-center presets:
 *   general     — balanced defaults for everyday agent + content scanning
 *   procurement — tightened for tender/RFP review (lower thresholds)
 *   regulated   — HIPAA/GDPR/DPDP-style: high sensitivity, low block threshold
 *   strict      — everything is suspect: max sensitivity, veto at 0.8
 *
 * The active mode is cached in `store.ts` and write-throughed to the durable
 * sink, so `shield.set_policy_mode` persists across restarts. Reads stay sync.
 */
import type { PolicyMode, PolicyModeConfig } from './types.js';
import { getCurrentPolicyMode, setCurrentPolicyMode as setStorePolicyMode } from './store.js';

const MODE_CONFIGS: Record<PolicyMode, PolicyModeConfig> = {
  general: { mode: 'general', approvalThreshold: 0.7, blockThreshold: 0.9, sensitivity: 1.0 },
  procurement: { mode: 'procurement', approvalThreshold: 0.5, blockThreshold: 0.85, sensitivity: 1.15 },
  regulated: { mode: 'regulated', approvalThreshold: 0.55, blockThreshold: 0.8, sensitivity: 1.25 },
  strict: { mode: 'strict', approvalThreshold: 0.4, blockThreshold: 0.8, sensitivity: 1.4 },
};

export function resolvePolicyMode(mode: PolicyMode): PolicyModeConfig {
  return MODE_CONFIGS[mode] ?? MODE_CONFIGS.general;
}

export const POLICY_MODES: PolicyMode[] = ['general', 'procurement', 'regulated', 'strict'];

export { getCurrentPolicyMode } from './store.js';

/**
 * Set the active policy mode. Updates the sync cache + write-throughs to the
 * durable sink; returns the resolved thresholds (preserving the existing
 * `shield.set_policy_mode` return contract). */
export function setCurrentPolicyMode(mode: PolicyMode): PolicyModeConfig {
  setStorePolicyMode(mode);
  return resolvePolicyMode(mode);
}