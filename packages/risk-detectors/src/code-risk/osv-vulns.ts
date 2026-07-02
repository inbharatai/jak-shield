/**
 * Real dependency vulnerability feed — the OSV.dev public API.
 *
 * OSV (https://osv.dev) is a free, open, unauthenticated aggregation of
 * vulnerability databases (GHSA, CVE, npm advisories, …). `POST /v1/query`
 * with `{ package: { ecosystem, name }, version }` returns the known vulns for
 * that exact version. This replaces the old "Phase 2 stub" with a live CVE
 * feed — no API key, no rate-limit friction for normal scan volumes.
 *
 * Design rules (mirror rdap.ts):
 *   - Injectable `fetch` (defaults to global fetch) so tests run no network.
 *   - Bounded timeout (default 3 s) + in-memory cache (1 h TTL) keyed by
 *     `ecosystem:name@version`, so a re-scan of the same manifest doesn't
 *     re-hit the network.
 *   - Concurrency cap (default 6) so a large package.json doesn't fan out
 *     unbounded.
 *   - Offline-fail-honest: any fetch/parse failure yields NO vuln signal for
 *     that dep — we never report "verified safe", we just say nothing.
 *   - ON by default in production; the benchmark + CI set `SHIELD_OSV_ENABLE=0`
 *     to stay offline/deterministic.
 *
 * HONESTY: a *vulnerability* signal here is a real, cited OSV finding. The
 * ABSENCE of a signal means "OSV returned no vulns for this version OR the
 * lookup failed" — it is never a security sign-off (a 0-day won't be in OSV
 * yet). The pack disclaimer says so.
 */
import type { RiskSignal } from '../shared/types.js';

export type Ecosystem = 'npm' | 'pypi' | 'maven' | 'go' | 'composer' | 'gem' | 'nuget';

export interface DepRef {
  name: string;
  version: string;
  ecosystem: Ecosystem;
}

export interface OsvOptions {
  fetchImpl?: typeof globalThis.fetch;
  timeoutMs?: number;
  baseUrl?: string;
  cacheTtlMs?: number;
  concurrency?: number;
}

interface CacheEntry {
  at: number;
  vulns: OsvVuln[] | null;
}

interface OsvVuln {
  id: string;
  summary?: string;
  /** Normalized severity bucket, when OSV provides one. */
  severity?: 'CRITICAL' | 'HIGH' | 'MODERATE' | 'MEDIUM' | 'LOW';
  /** CVSS v3 score, when present. */
  cvssScore?: number;
}

const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1 } as const;

/* CVSS v3 / 3.1 base-score computation — so an OSV entry that ships a CVSS
 * vector (but no database_specific.severity) still gets an honest severity
 * bucket. The vector does NOT embed the base score; it must be computed. */
const CVSS_METRICS: {
  AV: Record<string, number>;
  AC: Record<string, number>;
  UI: Record<string, number>;
  CIA: Record<string, number>;
  PR: { U: Record<string, number>; C: Record<string, number> };
} = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } },
};

function roundUp(x: number): number {
  // CVSS "Roundup" — round up to one decimal place (only if it changes value).
  const intPart = Math.floor(x * 10);
  const frac = x * 10 - intPart;
  return frac > 0 ? (intPart + 1) / 10 : intPart / 10;
}

/** Compute the CVSS v3 / 3.1 base score from a vector string like
 *  `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`. Returns null if malformed. */
export function cvss3BaseScore(vector: string): number | null {
  const parts = vector.split('/');
  if (parts.length < 8) return null;
  const map: Record<string, string> = {};
  for (const p of parts.slice(1)) {
    const [k, v] = p.split(':');
    if (k && v) map[k] = v;
  }
  const scopeChanged = map['S'] === 'C';
  const av = CVSS_METRICS.AV[map['AV'] ?? ''];
  const ac = CVSS_METRICS.AC[map['AC'] ?? ''];
  const ui = CVSS_METRICS.UI[map['UI'] ?? ''];
  const prSet = CVSS_METRICS.PR[scopeChanged ? 'C' : 'U'];
  const pr = prSet[map['PR'] ?? ''];
  const c = CVSS_METRICS.CIA[map['C'] ?? ''];
  const i = CVSS_METRICS.CIA[map['I'] ?? ''];
  const a = CVSS_METRICS.CIA[map['A'] ?? ''];
  if (av === undefined || ac === undefined || ui === undefined || pr === undefined || c === undefined || i === undefined || a === undefined) return null;

  const exploitability = 8.22 * av * ac * pr * ui;
  const isc = 1 - (1 - c) * (1 - i) * (1 - a);
  const iscBase = scopeChanged ? 7.52 * (isc - 0.029) - 3.25 * Math.pow(isc - 0.02, 15) : 6.42 * isc;
  if (iscBase <= 0) return 0;
  return roundUp(Math.min(exploitability + iscBase, 10));
}

function bucketFromScore(score: number | undefined): OsvVuln['severity'] {
  if (score === undefined) return undefined;
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MODERATE';
  return 'LOW';
}

/** Parse an OSV response into a normalized vuln list. Tolerant of dynamic JSON. */
export function parseOsvResponse(json: any): OsvVuln[] {
  const raw: any[] = Array.isArray(json?.vulns) ? json.vulns : [];
  return raw.map((v) => {
    const id = typeof v?.id === 'string' ? v.id : 'unknown';
    let severity: OsvVuln['severity'];
    let cvssScore: number | undefined;
    const sevArr: any[] = Array.isArray(v?.severity) ? v.severity : [];
    for (const s of sevArr) {
      if (typeof s?.score === 'string') {
        const score = s.score as string;
        const computed = cvss3BaseScore(score);
        if (computed !== null) cvssScore = computed;
        else if (/^[0-9]+(\.[0-9]+)?$/.test(score.trim())) cvssScore = Number(score.trim());
      }
    }
    const dbSev = v?.database_specific?.severity;
    if (typeof dbSev === 'string') severity = dbSev.toUpperCase() as OsvVuln['severity'];
    else severity = bucketFromScore(cvssScore);
    return { id, summary: typeof v?.summary === 'string' ? v.summary : undefined, severity, cvssScore };
  });
}

/** Whether the OSV feed is enabled for the process. ON by default in prod; the
 *  bench + CI set `SHIELD_OSV_ENABLE=0` to stay deterministic + offline. */
export function osvEnabled(): boolean {
  return process.env.SHIELD_OSV_ENABLE !== '0';
}

/** Extract a `package.json`-style dependency list from artifact text. Returns
 *  [] when the content isn't a parseable npm manifest. */
export function extractNpmDeps(content: string): DepRef[] {
  let pkg: any;
  try {
    pkg = JSON.parse(content);
  } catch {
    return [];
  }
  if (!pkg || typeof pkg !== 'object') return [];
  const out: DepRef[] = [];
  for (const block of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    const deps = pkg[block];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, version] of Object.entries(deps)) {
      if (typeof version !== 'string') continue;
      // Resolve only exact / caret / tilde pins to a concrete version; ranges
      // ("*", ">=1", "latest", "git+...") can't be queried by a single version.
      const exact = version.replace(/^[~^]/, '').trim();
      if (!exact || /[* >=<||@#:]/.test(exact) || /\b(git|file|http|https|workspace)\b/i.test(version)) continue;
      out.push({ name, version: exact, ecosystem: 'npm' });
    }
  }
  return out;
}

/** Create an OSV query client. Stateless except for the cache. */
export function createOsvClient(opts: OsvOptions = {}) {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 3000;
  const baseUrl = opts.baseUrl ?? 'https://api.osv.dev/v1/query';
  const cacheTtlMs = opts.cacheTtlMs ?? 3_600_000;
  const concurrency = opts.concurrency ?? 6;
  const cache = new Map<string, CacheEntry>();

  async function queryOne(dep: DepRef): Promise<OsvVuln[] | null> {
    const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
    const cached = cache.get(key);
    if (cached && Date.now() - cached.at < cacheTtlMs) return cached.vulns;
    if (!fetchImpl) { cache.set(key, { at: Date.now(), vulns: null }); return null; }
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetchImpl(baseUrl, {
          method: 'POST',
          signal: ctrl.signal,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ package: { ecosystem: dep.ecosystem, name: dep.name }, version: dep.version }),
        });
        if (!res.ok) { cache.set(key, { at: Date.now(), vulns: null }); return null; }
        const json = await res.json();
        const vulns = parseOsvResponse(json);
        cache.set(key, { at: Date.now(), vulns });
        return vulns;
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Offline / timeout / parse error → honest null (no signal, never "safe").
      cache.set(key, { at: Date.now(), vulns: null });
      return null;
    }
  }

  async function queryAll(deps: DepRef[]): Promise<Map<DepRef, OsvVuln[]>> {
    const out = new Map<DepRef, OsvVuln[]>();
    // Simple concurrency cap: run `concurrency` deps at a time.
    for (let i = 0; i < deps.length; i += concurrency) {
      const batch = deps.slice(i, i + concurrency);
      const results = await Promise.all(batch.map((d) => queryOne(d).then((v) => [d, v ?? []] as const)));
      for (const [d, v] of results) out.set(d, v);
    }
    return out;
  }

  return { queryOne, queryAll };
}

/** Map a single dep's OSV vulns to an honest `RiskSignal`, scaled by severity. */
export function vulnSignal(dep: DepRef, vulns: OsvVuln[]): RiskSignal | null {
  if (!vulns.length) return null;
  const top = vulns
    .slice()
    .sort((a, b) => (SEVERITY_RANK[b.severity ?? 'LOW'] ?? 1) - (SEVERITY_RANK[a.severity ?? 'LOW'] ?? 1))[0]!;
  const rank = SEVERITY_RANK[top.severity ?? 'LOW'] ?? 1;
  const weight = rank >= 3 ? 0.85 : rank === 2 ? 0.6 : 0.4;
  const conf = rank >= 3 ? 0.9 : 0.75;
  const cite = `https://osv.dev/vulnerability/${top.id}`;
  return {
    source: 'code-risk:dependency-vulnerability',
    weight,
    detail: `${dep.name}@${dep.version} has ${vulns.length} known OSV vuln(s) — top: ${top.id}${top.severity ? ` (${top.severity})` : ''}`,
    confidence: conf,
    validators: ['osv-live-lookup'],
    citation: cite,
    sample: top.id,
  };
}

/**
 * Build live vulnerability `RiskSignal`s for every npm dep in `content` (a
 * package.json manifest). Returns [] when content isn't a manifest, OSV is
 * disabled, or the lookup fails for every dep (honest: never "verified safe").
 */
export async function dependencyVulnerabilitySignals(
  content: string,
  opts: OsvOptions = {},
): Promise<RiskSignal[]> {
  if (!osvEnabled()) return [];
  const deps = extractNpmDeps(content);
  if (!deps.length) return [];
  const client = createOsvClient(opts);
  const results = await client.queryAll(deps);
  const signals: RiskSignal[] = [];
  for (const [dep, vulns] of results) {
    const s = vulnSignal(dep, vulns);
    if (s) signals.push(s);
  }
  return signals;
}