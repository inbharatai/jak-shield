import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { ToolRiskClass } from '@jak-shield/shared';
import type { ToolExecutionResult } from '@jak-shield/shared';
import { defineTool, registerConnectorTool, type ConnectorTool } from '@jak-shield/connectors-registry';

const exec = promisify(execFile);

// Review item 11 — `cat` removed from the DEFAULT allowlist: it is the classic
// file-exfiltration primitive (`cat /etc/passwd`, `cat /proc/self/environ`).
// Operators who genuinely need it can restore it via SHIELD_SHELL_ALLOWLIST.
const ALLOWLIST = (process.env.SHIELD_SHELL_ALLOWLIST ?? 'echo,ls,pwd,whoami,hostname,date,uptime,df,du,uname')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const TIMEOUT_MS = Number(process.env.SHIELD_SHELL_TIMEOUT_MS ?? 10_000);

// Review item 11 — allow the desktop default profile to DISABLE the shell
// connector entirely. The desktop profile sets SHIELD_SHELL_ENABLED=false so
// an agent running on a user's machine cannot spawn processes at all. Default
// is enabled so the CLI / hosted path and the existing tests are unaffected.
// Read at execute time (not module load) so a profile/env change takes effect
// without a restart and is unit-testable per-test. Normalize casing and
// surrounding whitespace so common deployment values such as `FALSE` and
// ` false ` cannot accidentally bypass the disable control.
function shellEnabled(): boolean {
  return process.env.SHIELD_SHELL_ENABLED?.trim().toLowerCase() !== 'false';
}

// Review item 11 — a fixed sandbox cwd the connector may run inside. When set,
// the cwd is FORCED (a caller-supplied cwd is still rejected); when unset the
// process cwd is inherited. The connector NEVER honours a caller-supplied cwd.
const SANDBOX_CWD = process.env.SHIELD_SHELL_SANDBOX_CWD || undefined;

const METACHAR_RE = /[;&|`$<>]/;
// Absolute path (unix `/`, windows drive `C:\`, UNC `\\`) or a `..` path
// segment anywhere in the arg. Flags (`-l`, `--all`) and relative filenames
// (`./log.txt`) pass; `../secret`, `/etc/passwd`, `C:\Windows\SAM` do not.
const UNSAFE_PATH_RE = /(^|[\/\\])\.\.([\/\\]|$)|^\/|^[A-Za-z]:[\\/]|^\\\\/;

function isUnsafeArg(a: string): boolean {
  if (METACHAR_RE.test(a)) return true;
  if (UNSAFE_PATH_RE.test(a)) return true;
  return false;
}

const runTool: ConnectorTool = {
  metadata: defineTool('shell.run', 'Run an allowlisted shell command (argv style; no metacharacters, absolute paths, or .. traversal in args)', ToolRiskClass.EXTERNAL_SIDE_EFFECT, {
    type: 'object',
    properties: {
      command: { type: 'string', description: 'Program name (must be on the allowlist)' },
      args: { type: 'array', items: { type: 'string' } },
    },
    required: ['command'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    if (!shellEnabled()) {
      return { success: false, error: 'shell.run is disabled on this profile (SHIELD_SHELL_ENABLED=false)' };
    }
    const cmd = String(args['command'] ?? '');
    const argv = Array.isArray(args['args']) ? (args['args'] as unknown[]).map((a) => String(a)) : [];

    // Review item 11 — reject a caller-supplied working directory. An agent
    // must not escape the sandbox by `cd`-ing to /etc / /proc / a tenant dir;
    // the cwd is either the forced SANDBOX_CWD or the inherited process cwd.
    if (args['cwd'] !== undefined || args['workdir'] !== undefined || args['dir'] !== undefined) {
      return { success: false, error: 'Caller-supplied working directory is not permitted' };
    }

    if (!ALLOWLIST.includes(cmd)) {
      return { success: false, error: `Command '${cmd}' is not on the allowlist (${ALLOWLIST.join(', ')})` };
    }
    const bad = argv.find((a) => isUnsafeArg(a));
    if (bad !== undefined) {
      return {
        success: false,
        error: METACHAR_RE.test(bad)
          ? 'Argument contains shell metacharacters; refusing to run'
          : 'Argument is an absolute path or contains a .. traversal segment; refusing to run',
      };
    }

    try {
      const { stdout, stderr } = await exec(cmd, argv, {
        timeout: TIMEOUT_MS,
        maxBuffer: 1024 * 1024,
        ...(SANDBOX_CWD ? { cwd: SANDBOX_CWD } : {}),
      });
      return { success: true, data: stderr ? `${stdout}\n--stderr--\n${stderr}` : stdout };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  },
};

export function registerShellConnector(): void {
  registerConnectorTool(runTool);
}
