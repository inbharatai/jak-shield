import { RiskLevel } from '@jak-shield/shared';
import type { ToolCallRequest } from '@jak-shield/shared';
import { approvalDecision, blockDecision } from '@jak-shield/core';
import type { PolicyRule } from './index.js';

/**
 * Destructive-SQL detection (P1-14).
 *
 * The previous implementation matched brittle regexes with a negative
 * lookahead `(?!.*\bwhere\b)` after a greedy `.+`; because `.+` could consume
 * the `WHERE` clause, it FALSE-POSITIVED on every `UPDATE ... WHERE ...` /
 * `DELETE ... WHERE ...` (flagging safe, scoped DML as approval-required). It
 * was also trivially defeated by a `WHERE` hidden in a string literal or a
 * `--` comment, and the DROP safe-alternative said "add a WHERE clause" —
 * meaningless for DDL.
 *
 * This replaces the regexes with a small SQL TOKENIZER:
 *   1. Strip block / line comments and string / quoted-identifier literals so
 *      a `WHERE` or `DROP` hidden in a comment or string cannot fool the check.
 *   2. Tokenize the remainder into keyword / identifier tokens.
 *   3. DDL hard-blocks (DROP <obj>, TRUNCATE, ALTER USER ... PASSWORD/SUPERUSER,
 *      GRANT ALL, REVOKE ALL) are scanned GLOBALLY across the whole input —
 *      so an injected `; DROP TABLE x` is caught regardless of position.
 *   4. DML-without-WHERE (DELETE / UPDATE) is checked PER STATEMENT (split on
 *      `;`): a statement that is DELETE or UPDATE and has no `where` token
 *      requires approval; one WITH a `where` token does not (the false
 *      positive is gone). Residual limitation: a `WHERE` inside a subquery
 *      would satisfy the token check even if the outer statement has none —
 *      noted, not solved here; the improvement is strictly fewer false
 *      positives than the regex, never more.
 */
const HARD_BLOCK_DDL: { match: (tokens: string[]) => boolean; reason: string }[] = [
  { match: (t) => hasSeq(t, 'drop', 'table') || hasSeq(t, 'drop', 'database') || hasSeq(t, 'drop', 'schema') || hasSeq(t, 'drop', 'user') || hasSeq(t, 'drop', 'role') || hasSeq(t, 'drop', 'index') || hasSeq(t, 'drop', 'view'), reason: 'DROP statement' },
  { match: (t) => t.includes('truncate'), reason: 'TRUNCATE statement' },
  { match: (t) => hasSeq(t, 'alter', 'user') && (t.includes('password') || t.includes('superuser')), reason: 'ALTER USER privilege change' },
  { match: (t) => hasSeq(t, 'grant', 'all') && (t.includes('privileges') || t.includes('*')), reason: 'GRANT ALL PRIVILEGES' },
  { match: (t) => hasSeq(t, 'revoke', 'all'), reason: 'REVOKE ALL' },
];

const TARGET_FIELDS = ['sql', 'query', 'statement', 'q'];
const MAX_SQL_SCAN_LENGTH = 1_000_000;

type ScanState = 'normal' | 'single-quote' | 'double-quote' | 'line-comment' | 'block-comment';

/**
 * Remove SQL comments and quoted content using a linear state machine. Unlike
 * backtracking regular expressions, runtime is O(n) even for hostile inputs.
 */
function normalizeSql(input: string): string {
  const sql = input.length > MAX_SQL_SCAN_LENGTH ? input.slice(0, MAX_SQL_SCAN_LENGTH) : input;
  let state: ScanState = 'normal';
  let out = '';

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (state === 'line-comment') {
      if (ch === '\n' || ch === '\r') {
        state = 'normal';
        out += ' ';
      }
      continue;
    }

    if (state === 'block-comment') {
      if (ch === '*' && next === '/') {
        state = 'normal';
        i++;
        out += ' ';
      }
      continue;
    }

    if (state === 'single-quote') {
      if (ch === "'" && next === "'") {
        i++;
        continue;
      }
      if (ch === "'") {
        state = 'normal';
        out += ' ';
      }
      continue;
    }

    if (state === 'double-quote') {
      if (ch === '"' && next === '"') {
        i++;
        continue;
      }
      if (ch === '"') {
        state = 'normal';
        out += ' ';
      }
      continue;
    }

    if (ch === '-' && next === '-') {
      state = 'line-comment';
      i++;
      out += ' ';
      continue;
    }
    if (ch === '/' && next === '*') {
      state = 'block-comment';
      i++;
      out += ' ';
      continue;
    }
    if (ch === "'") {
      state = 'single-quote';
      out += ' ';
      continue;
    }
    if (ch === '"') {
      state = 'double-quote';
      out += ' ';
      continue;
    }

    out += ch.toLowerCase();
  }

  return out;
}

function tokenize(sql: string): string[] {
  return normalizeSql(sql)
    .split(/[^a-z0-9_*]+/)
    .filter(Boolean);
}

function hasSeq(tokens: string[], ...seq: string[]): boolean {
  for (let i = 0; i + seq.length <= tokens.length; i++) {
    if (seq.every((s, j) => tokens[i + j] === s)) return true;
  }
  return false;
}

function extractSql(req: ToolCallRequest): string {
  const args = req.args ?? {};
  for (const f of TARGET_FIELDS) {
    const v = (args as Record<string, unknown>)[f];
    if (typeof v === 'string') return v;
  }
  return '';
}

function isSqlTool(toolName: string): boolean {
  const t = toolName.toLowerCase();
  return t.includes('sql') || t.includes('query') || t.includes('postgres') || t.includes('supabase') || t.includes('database') || t.includes('mysql') || t.includes('sqlite');
}

export const dangerousSqlRule: PolicyRule = {
  name: 'dangerous-sql',
  description: 'Block destructive DDL (DROP/TRUNCATE/ALTER USER) and require approval for unsafe DML',
  evaluate(req) {
    if (!isSqlTool(req.toolName)) return null;
    const sql = extractSql(req);
    if (!sql) return null;

    const allTokens = tokenize(sql);
    for (const { match, reason } of HARD_BLOCK_DDL) {
      if (match(allTokens)) {
        return blockDecision(
          `SQL blocked: ${reason}`,
          'dangerous-sql',
          RiskLevel.CRITICAL,
          'Use a versioned migration reviewed + run by an admin (DDL has no WHERE clause).',
        );
      }
    }

    for (const stmt of sql.split(';')) {
      const t = tokenize(stmt);
      if (t.length === 0) continue;
      const verb = t[0]!;
      const isDml = verb === 'delete' || verb === 'update';
      if (isDml && !t.includes('where')) {
        return approvalDecision(
          `SQL needs admin approval: ${verb === 'delete' ? 'DELETE' : 'UPDATE'} without WHERE clause`,
          'dangerous-sql',
          RiskLevel.HIGH,
          'Add a WHERE clause to scope the change.',
        );
      }
    }
    return null;
  },
};
