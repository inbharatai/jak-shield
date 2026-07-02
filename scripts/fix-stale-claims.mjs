#!/usr/bin/env node
// One-shot: correct stale capability/perf claims across evergreen marketing
// templates (.github/launch/*.md) and living docs. Context-anchored regexes only —
// bare numbers that also appear in real config values (DM 20 makers, 32-dim
// MinHash, 24 hours, ≥32-char, 20/60s burst) are deliberately NOT touched.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = process.cwd();

// [regex, replacement] — order matters; longest/most-specific first.
const RULES = [
  // --- PII types: 28 → 26 (+4 NER-only via Presidio) ---
  [/28 PII types/g, '26 PII types (+4 NER-only via the Presidio booster)'],
  [/28 identifier types/g, '26 identifier types (+4 NER-only via the Presidio booster)'],
  [/PII detection across 28 types/g, 'PII detection across 26 floor types (+4 NER-only via the Presidio booster)'],
  [/PII detection across 28 types/g, 'PII detection across 26 floor types (+4 NER-only via the Presidio booster)'],
  [/Redact PII \(28 types/g, 'Redact PII (26 floor types + 4 NER'],
  [/redacts PII across 28 types/g, 'redacts PII across 26 floor types (+4 NER-only via the Presidio booster)'],
  [/28 PII types with cryptographic checksum validators/g, '26 PII floor types (+4 NER-only via the Presidio booster) with cryptographic/format validators'],
  [/28 types with cryptographic checksum validators/g, '26 floor types (+4 NER-only via the Presidio booster) with cryptographic/format validators'],
  [/28 types with Luhn/g, '26 floor types (+4 NER-only via the Presidio booster) with Luhn'],
  [/28 types and cryptographic checksum validators/g, '26 floor types (+4 NER-only via the Presidio booster) and cryptographic/format validators'],
  [/28 types incl\./g, '26 floor types incl.'],
  // --- attack-chain: 20 → 19 ---
  [/20 attack-chain patterns/g, '19 attack-chain patterns'],
  [/20 multi-step attack patterns/g, '19 multi-step attack patterns'],
  [/20 multi-step patterns/g, '19 multi-step patterns'],
  [/attack-chain detection\. 20 multi-step/g, 'attack-chain detection. 19 multi-step'],
  [/20 attack-chain patterns with data-flow/g, '19 attack-chain patterns with data-flow'],
  [/Cross-call attack-chain detection — 20 patterns/g, 'Cross-call attack-chain detection — 19 patterns'],
  [/20 attack-chain patterns\)/g, '19 attack-chain patterns)'],
  // --- benchmark: 45 → 56 ---
  [/45\/45 adversarial benchmark/g, '56/56 adversarial benchmark'],
  [/45\/45 on a labelled adversarial corpus/g, '56/56 on a labelled adversarial corpus'],
  [/45\/45 adversarial scenarios/g, '56/56 adversarial scenarios'],
  [/45-scenario adversarial benchmark/g, '56-scenario adversarial benchmark'],
  [/45-scenario adversarial bench/g, '56-scenario adversarial bench'],
  [/45 labeled scenarios/g, '56 labeled scenarios'],
  [/45 labeled scenarios across 25 attack categories/g, '56 labeled scenarios across 25 attack categories'],
  [/45 scenarios/g, '56 scenarios'],
  [/bench\/run-bench\.mjs — 45 scenarios/g, 'bench/run-bench.mjs — 56 scenarios'],
  // --- decision pipeline: 10-stage → 13-stage ---
  [/10-stage decision pipeline/g, '13-stage decision pipeline'],
  [/10-stage `decide\(\)`/g, '13-stage `decide()`'],
  [/deterministic 10-stage/g, 'deterministic 13-stage'],
  [/10 stage/g, '13-stage'],
  // --- tool counts → 37 ---
  [/23 shield primitives/g, '37 shield tools'],
  [/38 tools\b/g, '37 tools'],
  [/20 `shield\.\*` tools/g, '37 `shield.*` tools'],
  [/35 `shield\.\*` tools/g, '37 `shield.*` tools'],
  // --- connectors: 24 → 13 ---
  [/24 connectors/g, '13 connectors'],
  // --- packages: 32/29 → 37 ---
  [/32 packages in topo order/g, '37 packages in topo order'],
  [/32 packages\b/g, '37 packages'],
  [/29 packages\b/g, '37 packages'],
  // --- tests: 130 → 413 ---
  [/130 unit \+ security tests/g, '413 unit + security tests'],
  [/130 tests\b/g, '413 tests'],
  // --- perf: ~2.3 ms / < 1 ms / ~1 ms / 860 rps → honest ~10 ms p95, ~165 dec/sec ---
  [/p95 latency < 1 ms/g, 'p95 latency ~10 ms'],
  [/p95 latency-~2\.3ms/g, 'p95 latency-~10ms'],
  [/~2\.3 ms p95 latency/g, '~10 ms p95 latency'],
  [/~2\.3 ms p95/g, '~10 ms p95'],
  [/p95 latency ~2\.3 ms/g, 'p95 latency ~10 ms'],
  [/actual measured ~2\.3 ms/g, 'actual measured ~10 ms p95'],
  [/~2\.3 ms p95/g, '~10 ms p95'],
  [/< 1 ms per decision/g, '~10 ms p95 per decision'],
  [/< 1 ms\b/g, '~10 ms p95'],
  [/~860 dec\/second/g, '~165 dec/sec'],
  [/860 dec\/second/g, '165 dec/sec'],
  // --- version 0.3.0 latest → 0.4.0 (in any "latest is v0.3.0" prose) ---
  [/v0\.3\.0 latest/g, 'v0.4.0 latest'],
  [/latest release is v0\.3\.0/g, 'latest release is v0.4.0'],
  // --- second pass: broader safe forms that catch remaining phrasings ---
  [/45\/45/g, '56/56'], // bench pass count — never a real config value in launch copy
  [/45-scenario/g, '56-scenario'],
  [/~2\.3 ms/g, '~10 ms'], // perf claim — never real
  [/130 unit/g, '413 unit'],
  [/860 dec\/sec(ond)?/g, '165 dec/sec'],
];

const targets = [];
const launchDir = join(ROOT, '.github', 'launch');
for (const f of readdirSync(launchDir).filter((f) => f.endsWith('.md'))) {
  targets.push(join(launchDir, f));
}
// Also living docs already hand-edited are NOT re-processed here.

let totalChanges = 0;
for (const path of targets) {
  const orig = readFileSync(path, 'utf8');
  let out = orig;
  for (const [re, rep] of RULES) {
    out = out.replace(re, rep);
  }
  if (out !== orig) {
    writeFileSync(path, out);
    // count approximate diff
    const before = orig.length;
    const after = out.length;
    totalChanges++;
    console.log(`updated: ${path.split(/[\\/]/).pop()}  (${before} -> ${after} bytes)`);
  } else {
    console.log(`unchanged: ${path.split(/[\\/]/).pop()}`);
  }
}
console.log(`\n${totalChanges} file(s) updated.`);