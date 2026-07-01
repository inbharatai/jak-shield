/**
 * Policy-mode resolver. A mode tunes detector sensitivity + the
 * approval/block thresholds used by `scan()` aggregation. Modes map to the
 * product's control-center presets:
 *   general     — balanced defaults for everyday agent + content scanning
 *   procurement — tightened for tender/RFP review (lower thresholds)
 *   regulated   — HIPAA/GDPR/DPDP-style: high sensitivity, low block threshold
 *   strict      — everything is suspect: max sensitivity, veto at 0.8
 */
import type { PolicyMode, PolicyModeConfig } from './types.js';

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

/** Per-process current mode (set by `shield.set_policy_mode` / dashboard). */
let currentMode: PolicyMode = 'general';

export function getCurrentPolicyMode(): PolicyMode {
  return currentMode;
}

export function setCurrentPolicyMode(mode: PolicyMode): PolicyModeConfig {
  currentMode = mode;
  return resolvePolicyMode(mode);
}