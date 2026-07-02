/**
 * URL / phishing signals. Reuses the denylist + disallowed-scheme logic from
 * `packages/policy-engine/src/rules/browser-scrape.ts` and adds:
 * IP-literal hosts, punycode/typosquatting, suspicious TLDs, credentials in the
 * URL, and non-HTTPS login-looking paths. Live RDAP registry lookups
 * (registration age / status / registrar) run via `registrySignals()` when a
 * `RegistryProvider` is injected — ON by default in production (see rdap.ts);
 * without one, `recently-registered` falls back to a lexical-only heuristic.
 */
import type { RiskSignal } from '../shared/types.js';
import type { ArtifactRef } from '../shared/types.js';
import type { ScanContext } from '../shared/registry.js';

const DISALLOWED_SCHEMES = /^(file|javascript|data|chrome|chrome-extension|view-source|vbscript):/i;
const SUSPICIOUS_TLDS = ['.zip', '.mov', '.xyz', '.top', '.click', '.country', '.work', '.bar', '.rest', '.cyou', '.sbs'];
// Common brandable targets for typosquatting (illustrative set; expand via config).
const COMMON_TARGETS = ['google', 'apple', 'microsoft', 'amazon', 'paypal', 'github', 'linkedin', 'facebook', 'instagram'];

function urlFromArtifact(artifact: ArtifactRef): string {
  return (artifact.url ?? artifact.content ?? '').trim();
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (!m) return n;
  if (!n) return m;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i]![0] = i;
  for (let j = 0; j <= n; j++) dp[0]![j] = j;
  for (let i = 1; i <= m; i++) {
    const ai = a[i - 1]!;
    for (let j = 1; j <= n; j++) {
      const cost = ai === b[j - 1] ? 0 : 1;
      dp[i]![j] = Math.min(dp[i]![j - 1]! + 1, dp[i - 1]![j]! + 1, dp[i - 1]![j - 1]! + cost);
    }
  }
  return dp[m]![n]!;
}

export function urlSignals(artifact: ArtifactRef, ctx: ScanContext): RiskSignal[] {
  const raw = urlFromArtifact(artifact);
  if (!raw) return [];
  const signals: RiskSignal[] = [];
  const envDenylist = (process.env.SHIELD_BROWSER_DENYLIST ?? '')
    .split(',')
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
  const denylist = [...new Set([...envDenylist, ...ctx.watchlists.blockedDomains])];

  if (DISALLOWED_SCHEMES.test(raw)) {
    signals.push({
      source: 'url-signals:disallowed-scheme',
      weight: 0.95,
      detail: `Disallowed URL scheme in ${raw.slice(0, 60)}`,
      confidence: 0.95,
      validators: ['scheme-regex'],
      citation: 'browser-scrape rule parity',
    });
    return signals;
  }

  let host = '';
  let parsed: URL | null = null;
  try {
    parsed = new URL(raw);
    host = parsed.host.toLowerCase();
  } catch {
    signals.push({
      source: 'url-signals:malformed',
      weight: 0.6,
      detail: 'Malformed / unparseable URL',
      confidence: 0.8,
      validators: ['url-parse'],
    });
    return signals;
  }

  for (const blocked of denylist) {
    if (host === blocked || host.endsWith(`.${blocked}`)) {
      signals.push({
        source: 'url-signals:denylisted-host',
        weight: 0.9,
        detail: `Host on denylist: ${host}`,
        confidence: 0.9,
        validators: ['denylist-match'],
        citation: 'configured denylist',
      });
      break;
    }
  }

  // IP-literal host (e.g. http://192.168.1.1/ or hex-encoded).
  const ipLiteral = parsed.hostname.match(/^(\d{1,3}\.){3}\d{1,3}$/) || parsed.hostname.match(/^0x[0-9a-f]+/i);
  if (ipLiteral) {
    signals.push({
      source: 'url-signals:ip-literal-host',
      weight: 0.7,
      detail: `Host is a bare IP address: ${parsed.hostname}`,
      confidence: 0.85,
      validators: ['ip-regex'],
    });
  }

  // Punycode (internationalized domain) — common in phishing.
  if (parsed.hostname.includes('xn--')) {
    signals.push({
      source: 'url-signals:punycode',
      weight: 0.6,
      detail: `Internationalized (punycode) domain: ${parsed.hostname}`,
      confidence: 0.7,
      validators: ['punycode-prefix'],
    });
  }

  // Credentials embedded in URL (user:pass@ or bare @ before host).
  if (parsed.username || parsed.password) {
    signals.push({
      source: 'url-signals:embedded-credentials',
      weight: 0.8,
      detail: 'Credentials embedded in URL authority',
      confidence: 0.9,
      validators: ['url-auth-component'],
    });
  }

  // Suspicious TLD frequently abused for phishing.
  if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
    signals.push({
      source: 'url-signals:suspicious-tld',
      weight: 0.45,
      detail: `Host uses a high-abuse TLD: ${host}`,
      confidence: 0.6,
      validators: ['tld-list'],
    });
  }

  // Non-HTTPS + login-looking path → credential-harvest shape.
  const path = parsed.pathname.toLowerCase();
  const looksLikeLogin = /(login|signin|sign-in|account|verify|secure|update|auth)/.test(path + parsed.search.toLowerCase());
  if (parsed.protocol === 'http:' && looksLikeLogin) {
    signals.push({
      source: 'url-signals:insecure-login',
      weight: 0.7,
      detail: 'Login-looking path served over plain HTTP',
      confidence: 0.75,
      validators: ['path-keyword', 'protocol-http'],
    });
  }

  // Typosquatting: a label that's a near-miss of a well-known brand.
  const labels = parsed.hostname.replace(/^www\./, '').split('.');
  const registrable = labels.length > 1 ? labels[labels.length - 2]! : labels[0]!;
  for (const target of COMMON_TARGETS) {
    if (registrable === target) break; // exact brand domain, not a typo
    if (registrable.length >= 4 && levenshtein(registrable, target) === 1) {
      signals.push({
        source: 'url-signals:typosquat',
        weight: 0.75,
        detail: `Domain "${registrable}" is a 1-edit typo of "${target}"`,
        confidence: 0.8,
        validators: ['levenshtein-1'],
        sample: registrable,
      });
      break;
    }
  }

  return signals;
}

/** Extract the registrable domain (e.g. `example` from `www.example.co.uk`). */
export function registrableDomain(host: string): string {
  const labels = host.replace(/^www\./, '').split('.');
  return labels.length > 1 ? labels[labels.length - 2]! : labels[0]!;
}

const SUSPICIOUS_STATUSES = ['clienthold', 'serverhold', 'redemptionperiod', 'pendingdelete', 'clienttransferprohibited'];

/**
 * Registry (RDAP/WHOIS) signals — REAL registration-age + status evidence when a
 * `RegistryProvider` is injected via `ScanOptions.registry`. Without one, no
 * signal is raised (deterministic for benchmarks). A failed lookup is recorded
 * honestly as "registry unavailable" (weight 0), never as "verified clean".
 */
export async function registrySignals(artifact: ArtifactRef, ctx: ScanContext): Promise<RiskSignal[]> {
  if (!ctx.registry) return [];
  const raw = urlFromArtifact(artifact);
  if (!raw) return [];
  let host = '';
  try {
    host = new URL(raw).hostname.toLowerCase();
  } catch {
    return [];
  }
  if (!host) return [];

  const rec = await ctx.registry.lookupDomain(host);
  if (!rec) {
    return [
      {
        source: 'url-signals:registry-unavailable',
        weight: 0,
        detail: `Domain registry lookup for "${host}" returned no record (offline/timeout) — registration age NOT verified`,
        confidence: 1,
        validators: ['registry-lookup-failed'],
      },
    ];
  }

  const out: RiskSignal[] = [];
  if (typeof rec.yearsAgo === 'number') {
    if (rec.yearsAgo < 0.083) {
      // < ~1 month old — strong phishing-shape indicator.
      out.push({
        source: 'url-signals:recently-registered',
        weight: 0.65,
        detail: `Domain "${host}" registered ~${(rec.yearsAgo * 12).toFixed(1)} months ago (${rec.registeredAtISO ?? 'date unknown'})`,
        confidence: 0.75,
        validators: ['rdap-registration-age'],
        citation: 'RDAP (RFC 7483)',
        sample: `yearsAgo=${rec.yearsAgo.toFixed(3)}`,
      });
    } else if (rec.yearsAgo < 0.5) {
      out.push({
        source: 'url-signals:recently-registered',
        weight: 0.5,
        detail: `Domain "${host}" registered ~${(rec.yearsAgo * 12).toFixed(1)} months ago`,
        confidence: 0.7,
        validators: ['rdap-registration-age'],
        citation: 'RDAP (RFC 7483)',
        sample: `yearsAgo=${rec.yearsAgo.toFixed(3)}`,
      });
    }
  }
  const statuses = (rec.statuses ?? []).map((s) => s.toLowerCase());
  const flagged = statuses.filter((s) => SUSPICIOUS_STATUSES.includes(s));
  if (flagged.length) {
    out.push({
      source: 'url-signals:suspicious-status',
      weight: 0.5,
      detail: `Domain "${host}" has registry status indicating trouble: ${flagged.join(', ')}`,
      confidence: 0.65,
      validators: ['rdap-status'],
      citation: 'RDAP (RFC 7483)',
      sample: flagged.join(','),
    });
  }
  // Non-risk provenance note (weight 0) so the evidence tree records what the
  // registry actually said — useful for "why wasn't this flagged?" triage.
  out.push({
    source: 'url-signals:registry-record',
    weight: 0,
    detail: `Registry: ${rec.registrar ?? 'registrar unknown'}, registered ${rec.registeredAtISO ?? 'date unknown'}, status [${statuses.join(', ') || 'none'}]`,
    confidence: 0.9,
    validators: ['rdap-record'],
    citation: 'RDAP (RFC 7483)',
  });
  return out;
}