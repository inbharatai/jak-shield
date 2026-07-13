/**
 * Shell connector child-env sanitization (review item H7).
 *
 * execFile inherits the FULL parent env by default. The parent (API / MCP /
 * CLI) holds JAK_SHIELD_*_SECRET, DATABASE_URL, third-party API keys, tokens
 * in its own process.env. An operator who extends SHIELD_SHELL_ALLOWLIST to a
 * command that prints its own environment (`env`, `printenv`, `python -c …`,
 * `node -e …`) would let an agent dump every secret the parent holds.
 *
 * The fix inherits an ALLOWLIST of non-secret, execution-required vars only.
 * This regression proves it end-to-end by allowlisting `node` and running a
 * script through the REAL connector: the child must not see any secret-bearing
 * env var the parent holds. (A denylist would miss future secret names, so the
 * control is an allowlist — the test asserts no secret name leaks, not just
 * that one named secret is hidden.)
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { registerAllConnectors } from '@jak-shield/connectors-bundle';
import { clearConnectorRegistry, getConnectorTool } from '@jak-shield/connectors-registry';

const SECRET_VARS = {
  SHELL_LEAK_TEST_SECRET: 'parent-holds-this-secret',
  DATABASE_URL: 'postgres://user:pw@host/db',
  JAK_SHIELD_CAP_TOKEN_SECRET: 'cap-hmac-secret',
  OPENAI_API_KEY: 'sk-test-openai',
  SUPABASE_SERVICE_ROLE_KEY: 'sb-service-role',
};
const SECRET_NAMES = Object.keys(SECRET_VARS);

const saved: Record<string, string | undefined> = {};

beforeEach(() => {
  for (const [k, v] of Object.entries(SECRET_VARS)) {
    saved[k] = process.env[k];
    process.env[k] = v;
  }
});

afterEach(() => {
  for (const name of SECRET_NAMES) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name];
  }
  delete process.env.SHIELD_SHELL_ALLOWLIST;
  clearConnectorRegistry();
});

async function runNode(script: string): Promise<string> {
  process.env.SHIELD_SHELL_ALLOWLIST = 'node';
  clearConnectorRegistry();
  registerAllConnectors();
  const tool = getConnectorTool('shell.run');
  expect(tool).not.toBeNull();
  const res = await tool!.execute({ command: 'node', args: ['-e', script] });
  expect((res as { success: boolean }).success).toBe(true);
  return String((res as { data?: string }).data).trim();
}

describe('shell connector child-env sanitization', () => {
  test('a real child cannot read a specific parent secret', async () => {
    const out = await runNode("process.stdout.write(String(process.env.SHELL_LEAK_TEST_SECRET ?? 'absent'))");
    expect(out).toBe('absent');
  });

  test('no secret-bearing env var name leaks to the child', async () => {
    // The child emits the subset of its own env-var names that appear in the
    // parent's secret set. NONE may leak — the allowlist must drop them all.
    // (JSON.stringify of the name list keeps the arg free of shell
    // metacharacters so the connector's own pre-flight guard doesn't reject it.)
    const script =
      'process.stdout.write(JSON.stringify(Object.keys(process.env).filter(function(k){return ' +
      JSON.stringify(SECRET_NAMES) +
      '.includes(k)})))';
    const out = await runNode(script);
    expect(JSON.parse(out || '[]')).toEqual([]);
  });
});