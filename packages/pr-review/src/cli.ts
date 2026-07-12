#!/usr/bin/env node
/**
 * JAK Shield — GitHub PR risk-review CLI (`jak-shield-pr-review`).
 *
 * Scans the ADDED lines of a pull request with the `code-risk` detector pack
 * (hardcoded secrets, dangerous shell/SQL/eval, insecure auth, destructive
 * migrations, etc.), builds a per-file + aggregate signed verdict, and posts a
 * markdown review comment back to the PR. Powers the
 * `jak-shield-pr-review` GitHub Action (`.github/workflows/jak-shield-pr-review.yml`).
 *
 * Usage:
 *   jak-shield-pr-review --repo owner/name --pr 42 --github-token ghp_…
 *   jak-shield-pr-review --diff path/to/pr.diff        # local, no API
 *   jak-shield-pr-review --diff -                      # read diff from stdin
 *
 * Env fallbacks: GITHUB_REPOSITORY (owner/name), GITHUB_REF (refs/pull/N/merge
 * → N), GITHUB_TOKEN / GH_TOKEN, JAK_SHIELD_DECISION_HMAC (required to sign).
 *
 * --fail-on=block|approval|none  exit non-zero when the aggregate action meets
 *                                the bar (default: none — comment only).
 * --no-post-comment              skip posting the comment (just print the report).
 * --mode=general|procurement|regulated|strict  policy mode (default general).
 */
import { readFileSync } from 'node:fs';
import { scan, parsePullDiff, scannableFiles, buildRiskReport, riskReportToText } from '@jak-shield/risk-detectors';
import type { RiskCase, PolicyMode } from '@jak-shield/risk-detectors';

interface Args {
  repo?: string;
  pr?: string;
  'github-token'?: string;
  'jak-shield-decision-hmac'?: string;
  diff?: string;
  'fail-on'?: string;
  'no-post-comment'?: boolean;
  mode?: PolicyMode;
}

function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const hmac = args['jak-shield-decision-hmac'] ?? process.env.JAK_SHIELD_DECISION_HMAC;
  if (!hmac) {
    console.error('JAK_SHIELD_DECISION_HMAC is required to sign risk cases.');
    process.exit(2);
  }
  process.env.JAK_SHIELD_DECISION_HMAC = hmac;

  const repo = args.repo ?? process.env.GITHUB_REPOSITORY;
  const prNumber = args.pr ?? parsePrFromRef(process.env.GITHUB_REF);
  const token = args['github-token'] ?? process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN;
  const failOn = args['fail-on'] ?? 'none';
  const postComment = args['no-post-comment'] !== true;
  const mode = args.mode ?? 'general';

  return run({ repo, prNumber, token, diff: args.diff, failOn, postComment, mode });
}

async function run(opts: {
  repo?: string; prNumber?: string; token?: string; diff?: string;
  failOn: string; postComment: boolean; mode: PolicyMode;
}): Promise<void> {
  let diffText: string | undefined;
  if (opts.diff) {
    diffText = opts.diff === '-' ? await readStdin() : readFileSync(opts.diff, 'utf8');
  } else {
    if (!opts.repo || !opts.prNumber) {
      console.error('--repo (owner/name) and --pr (number) are required when --diff is not given.');
      console.error('  (Got repo=%s pr=%s)', opts.repo, opts.prNumber);
      process.exit(2);
    }
    if (!opts.token) {
      console.error('A GitHub token is required to fetch the PR diff (GITHUB_TOKEN / GH_TOKEN / --github-token).');
      process.exit(2);
    }
    diffText = await fetchPrDiff(opts.repo, opts.prNumber, opts.token);
    if (!diffText) {
      console.error('No diff returned for PR #%s in %s', opts.prNumber, opts.repo);
      process.exit(2);
    }
  }

  const files = scannableFiles(parsePullDiff(diffText));
  if (!files.length) {
    console.log('jak-shield: no scannable code additions in this PR (binary/generated/lock/empty files only).');
    if (opts.postComment && opts.repo && opts.prNumber && opts.token) {
      await postCommentToPr(opts.repo, opts.prNumber, opts.token, noScannableFilesBody());
    }
    process.exit(0);
  }

  const cases: Array<{ path: string; riskCase: RiskCase }> = [];
  for (const f of files) {
    const rc = await scan(
      { kind: 'code', name: f.path, content: f.addedText },
      { packs: ['code-risk'], policyMode: opts.mode, watchlists: { trustedVendors: [], blockedDomains: [], suspiciousPaymentAccounts: [] } },
    );
    cases.push({ path: f.path, riskCase: rc });
  }

  const aggregate = aggregateVerdict(cases);
  const markdown = buildMarkdownComment(aggregate, cases);

  if (opts.postComment && opts.repo && opts.prNumber && opts.token) {
    const url = await postCommentToPr(opts.repo, opts.prNumber, opts.token, markdown);
    console.log('jak-shield: posted review comment → %s', url ?? '(no url returned)');
  } else {
    console.log('(comment not posted — no token/pr or --no-post-comment)');
  }
  console.log('\n%s', riskReportToText(buildRiskReport(aggregate.topCase)));

  const fail =
    (opts.failOn === 'block' && aggregate.action === 'block') ||
    (opts.failOn === 'approval' && (aggregate.action === 'block' || aggregate.action === 'requires_approval'));
  process.exit(fail ? 1 : 0);
}

interface Aggregate { action: string; topCase: RiskCase }

function aggregateVerdict(cases: Array<{ path: string; riskCase: RiskCase }>): Aggregate {
  const first = cases[0];
  let topCase: RiskCase = first!.riskCase;
  let action = 'allow';
  const precedence: Record<string, number> = { block: 3, requires_approval: 2, redact: 1, allow: 0 };
  for (const c of cases) {
    const a = String(c.riskCase.recommendedAction);
    if ((precedence[a] ?? 0) > (precedence[action] ?? 0)) action = a;
    if (c.riskCase.score > topCase.score) topCase = c.riskCase;
  }
  return { action, topCase };
}

function escapeMarkdownCell(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('|', '&#124;')
    .replaceAll('`', '&#96;')
    .replaceAll('\r\n', '<br>')
    .replaceAll('\n', '<br>')
    .replaceAll('\r', '<br>');
}

function buildMarkdownComment(agg: Aggregate, cases: Array<{ path: string; riskCase: RiskCase }>): string {
  const emoji = agg.action === 'block' ? '🛑' : agg.action === 'requires_approval' ? '⚠️' : '✅';
  const lines: string[] = [];
  lines.push(`## ${emoji} JAK Shield — PR Risk Review`);
  lines.push('');
  lines.push(`**Aggregate verdict:** \`${agg.action}\`  (highest per-file score: **${agg.topCase.score.toFixed(3)}**)`);
  lines.push('');
  lines.push('| File | Score | Action | Signals |');
  lines.push('|------|-------|--------|---------|');
  for (const c of cases) {
    const f = c.riskCase.findings[0];
    const sigCount = f?.signals?.length ?? 0;
    lines.push(`| \`${c.path}\` | ${c.riskCase.score.toFixed(3)} | ${c.riskCase.recommendedAction} | ${sigCount} |`);
  }
  lines.push('');
  const topSignals: Array<{ path: string; source: string; detail: string; weight: number }> = [];
  for (const c of cases) {
    for (const f of c.riskCase.findings) {
      for (const s of f.signals) topSignals.push({ path: c.path, source: s.source, detail: s.detail, weight: s.weight });
    }
  }
  topSignals.sort((a, b) => b.weight - a.weight);
  if (topSignals.length) {
    lines.push('**Top signals:**');
    for (const s of topSignals.slice(0, 10)) {
      lines.push(`- \`${s.path}\` — **${s.source}** (w=${s.weight.toFixed(2)}): ${escapeMarkdownCell(s.detail)}`);
    }
  }
  lines.push('');
  lines.push(`> JAK Shield records detector **signals**, not an authoritative verdict. A clean review is not a security audit; review flagged items before merging. Case ID \`${agg.topCase.caseId}\`.`);
  return lines.join('\n');
}

function noScannableFilesBody(): string {
  return [
    '## ✅ JAK Shield — PR Risk Review',
    '',
    'No scannable code additions in this PR (only binary / generated / lock / empty files).',
    '',
    '> JAK Shield did not assess deletions or non-code files.',
  ].join('\n');
}

async function fetchPrDiff(repo: string, pr: string, token: string): Promise<string | undefined> {
  const url = `https://api.github.com/repos/${repo}/pulls/${pr}`;
  const res = await fetch(url, {
    headers: {
      Accept: 'application/vnd.github.v3.diff',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': '2022-11-28',
    },
  });
  if (!res.ok) {
    console.error('GitHub API GET %s → %s %s', url, res.status, await res.text().catch(() => ''));
    return undefined;
  }
  return await res.text();
}

async function postCommentToPr(repo: string, pr: string, token: string, body: string): Promise<string | null> {
  const url = `https://api.github.com/repos/${repo}/issues/${pr}/comments`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': '2022-11-28',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ body }),
  });
  if (!res.ok) {
    console.error('GitHub API POST %s → %s %s', url, res.status, await res.text().catch(() => ''));
    return null;
  }
  const json = (await res.json().catch(() => ({}))) as { html_url?: string };
  return json.html_url ?? null;
}

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => { data += c; });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
  });
}

function parsePrFromRef(ref?: string): string | undefined {
  if (!ref) return undefined;
  const m = /refs\/pull\/(\d+)\/(merge|head)/.exec(ref);
  return m?.[1];
}

function parseArgs(argv: string[]): Args {
  const out: Args = {};
  const BOOL_FLAGS = new Set(['no-post-comment']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const m = /^--([\w-]+)(?:=(.*))?$/.exec(a);
    if (!m || !m[1]) continue;
    const key = m[1] as keyof Args;
    if (m[2] !== undefined) {
      (out as Record<string, unknown>)[key] = m[2];
      continue;
    }
    // No `=value` form: either a boolean flag, or consume the next argv as the value.
    if (BOOL_FLAGS.has(key)) {
      (out as Record<string, unknown>)[key] = true;
    } else {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        (out as Record<string, unknown>)[key] = next;
        i++;
      } else {
        (out as Record<string, unknown>)[key] = true;
      }
    }
  }
  return out;
}

void main().catch((err) => {
  console.error('jak-shield pr-review fatal:', err);
  process.exit(2);
});