import { afterEach, describe, expect, test } from 'vitest';
import { registerAllConnectors } from '@jak-shield/connectors-bundle';
import { clearConnectorRegistry, getConnectorTool } from '@jak-shield/connectors-registry';

async function executeShell() {
  clearConnectorRegistry();
  registerAllConnectors();
  const tool = getConnectorTool('shell.run');
  expect(tool).not.toBeNull();
  return tool!.execute({ command: 'echo', args: ['should-not-run'] });
}

describe('shell disable flag normalization', () => {
  afterEach(() => {
    clearConnectorRegistry();
    delete process.env.SHIELD_SHELL_ENABLED;
  });

  test.each(['false', 'FALSE', 'False', ' false ', '\tFALSE\n'])(
    'SHIELD_SHELL_ENABLED=%j disables shell.run before process execution',
    async (value) => {
      process.env.SHIELD_SHELL_ENABLED = value;
      const result = await executeShell();
      expect((result as { success: boolean }).success).toBe(false);
      expect(String((result as { error?: string }).error)).toContain('disabled');
    },
  );
});
