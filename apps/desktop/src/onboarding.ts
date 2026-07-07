/**
 * First-run onboarding.
 *
 * A sentinel file in the per-user data dir records that onboarding completed.
 * Until it exists, the desktop shows the onboarding window on launch:
 *   Welcome → protect Claude Desktop (detect + connect) → pick a security
 *   mode → confirm Protection ON → sentinel written → main dashboard opens.
 *
 * Onboarding is OPTIONAL: the user can skip connect / mode selection and the
 * engine still runs. The sentinel records what was done so we never nag again.
 */
import { app } from 'electron';
import { join } from 'node:path';
import { existsSync, writeFileSync, readFileSync } from 'node:fs';
import { dataDir } from './paths.js';

interface OnboardingState {
  completed: boolean;
  connectedClaudeDesktop: boolean;
  securityLevel: string;
  completedAt?: string;
}

function sentinelPath(): string {
  return join(dataDir(), 'onboarding.json');
}

export function getOnboardingState(): OnboardingState {
  const p = sentinelPath();
  if (!existsSync(p)) return { completed: false, connectedClaudeDesktop: false, securityLevel: 'normal' };
  try {
    const raw = JSON.parse(readFileSync(p, 'utf8')) as OnboardingState;
    return { completed: true, connectedClaudeDesktop: raw.connectedClaudeDesktop, securityLevel: raw.securityLevel ?? 'normal', completedAt: raw.completedAt };
  } catch {
    return { completed: false, connectedClaudeDesktop: false, securityLevel: 'normal' };
  }
}

export function completeOnboarding(opts: { connectedClaudeDesktop: boolean; securityLevel: string }): void {
  const state: OnboardingState = {
    completed: true,
    connectedClaudeDesktop: opts.connectedClaudeDesktop,
    securityLevel: opts.securityLevel,
    completedAt: new Date().toISOString(),
  };
  writeFileSync(sentinelPath(), JSON.stringify(state, null, 2));
}

export { dataDir, app };