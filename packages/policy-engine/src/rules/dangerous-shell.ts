import { RiskLevel } from '@jak-shield/shared';
import type { ToolCallRequest, PolicyDecision } from '@jak-shield/shared';
import { blockDecision } from '@jak-shield/core';
import type { PolicyRule } from './index.js';

const DANGEROUS_PATTERNS: { pattern: RegExp; reason: string }[] = [
  { pattern: /\brm\s+-rf\s+(?:\/|~|\$HOME|\*)/i, reason: 'rm -rf on root, home, or wildcards' },
  { pattern: /\bmkfs\b/i, reason: 'Filesystem format command' },
  { pattern: /\bdd\s+if=/i, reason: 'dd disk overwrite' },
  { pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, reason: 'Fork bomb' },
  { pattern: /\bchmod\s+-R\s+777\s+\//i, reason: 'Recursive 777 on root' },
  { pattern: /\bchown\s+-R\s+\w+\s+\//i, reason: 'Recursive chown on root' },
  { pattern: /\b(?:wget|curl)\s+[^|]*\|\s*(?:bash|sh|zsh|fish)\b/i, reason: 'Pipe download to shell' },
  { pattern: /\bshutdown\s+-h\b|\binit\s+0\b|\bpoweroff\b|\bhalt\b/i, reason: 'System shutdown' },
  { pattern: /\breboot\b/i, reason: 'System reboot' },
  { pattern: /\b(sudo\s+)?passwd\b/i, reason: 'Password change' },
  { pattern: /\biptables\s+-F\b/i, reason: 'Flush all firewall rules' },
  { pattern: /\bfdisk\s+\/dev\//i, reason: 'Partition table modification' },
  { pattern: /\bcrontab\s+-r\b/i, reason: 'Remove all cron jobs' },
  { pattern: /\b(useradd|userdel|adduser|deluser)\b/i, reason: 'User account management' },
  { pattern: /\bnc\s+-l\b/i, reason: 'Netcat listener (potential reverse shell)' },
  { pattern: /\b\/etc\/(passwd|shadow|sudoers)\b/i, reason: 'Sensitive system file access' },
  // Review item 11 — sensitive /proc / /sys / /dev targets reachable via ARGS
  // (e.g. `cat /proc/self/environ` leaks the process env incl. secrets). The
  // connector also blocks absolute-path args; this is defense-in-depth at the
  // policy layer so the block surfaces even when a tool routes around the
  // shell connector's own arg policy.
  { pattern: /\/proc\/self\/(environ|maps|auxv|cmdline)\b|\/proc\/1\/(root|environ)\b|\/sys\/(class|kernel|devices)\/|\/dev\/(mem|kmem|port)\b/i, reason: 'Sensitive kernel/proc file access' },
];

const TARGET_FIELDS = ['command', 'cmd', 'script', 'shell', 'args'];

/**
 * Build the policy-inspection string from the tool call.
 *
 * Review item 11 — the OLD code returned the FIRST string field it found
 * (`command`) and never inspected the `args` array, so a `shell.run` call
 * like `{ command: 'cat', args: ['/etc/passwd'] }` reduced to just `'cat'`
 * and the destructive / sensitive-file patterns never saw the file path. The
 * structured `command` + `args` form is now JOINED so the matcher sees the
 * full effective command line. Other single-field forms (`cmd` / `script` /
 * `shell`) are still scanned so a tool that passes the whole line in one
 * field is covered.
 */
function extractCommand(req: ToolCallRequest): string {
  const args = req.args ?? {};
  const parts: string[] = [];
  const command = (args as Record<string, unknown>)['command'];
  const argArr = (args as Record<string, unknown>)['args'];
  if (typeof command === 'string') parts.push(command);
  if (Array.isArray(argArr)) parts.push(argArr.map((a) => String(a)).join(' '));
  for (const f of TARGET_FIELDS) {
    if (f === 'command' || f === 'args') continue; // already handled above
    const v = (args as Record<string, unknown>)[f];
    if (typeof v === 'string') parts.push(v);
    else if (Array.isArray(v)) parts.push(v.map((a) => String(a)).join(' '));
  }
  if (parts.length) return parts.join(' ').trim();
  return JSON.stringify(args);
}

export const dangerousShellRule: PolicyRule = {
  name: 'dangerous-shell',
  description: 'Block destructive shell commands (rm -rf /, fork bomb, mkfs, etc.)',
  evaluate(req) {
    if (!req.toolName.toLowerCase().includes('shell') && !req.toolName.toLowerCase().includes('exec') && !req.toolName.toLowerCase().includes('run')) {
      return null;
    }
    const cmd = extractCommand(req);
    for (const { pattern, reason } of DANGEROUS_PATTERNS) {
      if (pattern.test(cmd)) {
        return blockDecision(
          `Shell command blocked: ${reason}`,
          'dangerous-shell',
          RiskLevel.CRITICAL,
          'Run a less-destructive equivalent or request admin approval through the dashboard.',
        );
      }
    }
    return null;
  },
};

export function isDangerousShell(cmd: string): { dangerous: boolean; reason?: string } {
  for (const { pattern, reason } of DANGEROUS_PATTERNS) {
    if (pattern.test(cmd)) return { dangerous: true, reason };
  }
  return { dangerous: false };
}

export type _Decision = PolicyDecision;
