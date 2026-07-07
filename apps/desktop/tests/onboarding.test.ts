import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({
  get app() { return fe.app; },
}));

describe('onboarding sentinel', () => {
  beforeEach(() => { fe = makeFakeElectron(); });
  afterEach(() => cleanup(fe));

  it('reports not completed before the sentinel exists', async () => {
    const { getOnboardingState } = await import('../src/onboarding.js');
    const s = getOnboardingState();
    expect(s.completed).toBe(false);
  });

  it('records completion and reads it back', async () => {
    const { completeOnboarding, getOnboardingState } = await import('../src/onboarding.js');
    completeOnboarding({ connectedClaudeDesktop: true, securityLevel: 'strict' });
    const s = getOnboardingState();
    expect(s.completed).toBe(true);
    expect(s.connectedClaudeDesktop).toBe(true);
    expect(s.securityLevel).toBe('strict');
    expect(s.completedAt).toBeTruthy();
  });

  it('does not nag after completion: state is sticky', async () => {
    const { completeOnboarding, getOnboardingState } = await import('../src/onboarding.js');
    completeOnboarding({ connectedClaudeDesktop: false, securityLevel: 'normal' });
    expect(getOnboardingState().completed).toBe(true);
    expect(getOnboardingState().completed).toBe(true);
  });

  it('recovers from a corrupt sentinel by treating as not completed', async () => {
    const { writeFileSync, mkdirSync } = await import('node:fs');
    const { join } = await import('node:path');
    const dataDir = join(fe._userData, 'data');
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(join(dataDir, 'onboarding.json'), '{ not valid json');
    const { getOnboardingState } = await import('../src/onboarding.js');
    expect(getOnboardingState().completed).toBe(false);
  });
});