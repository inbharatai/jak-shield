# OpenSSF Best Practices Badge — attestation draft (NOT yet submitted)

**Status:** DRAFT, prepared 2026-07-14. Nothing here is submitted. A human maintainer must
review every answer against the live repo, then register + submit at
<https://www.bestpractices.dev/en/projects> (sign in with GitHub → "enroll project" →
`inbharatai/jak-shield`). The CII-Best-Practices OpenSSF Scorecard check reads the badge tier
from the bestpractices.dev API by repo URL, so the README badge link is optional — the API
record is what Scorecard sees.

**Honesty rule:** mark anything not verifiably true as **Unmet / N/A / Verify** — never claim
"Met" for a criterion the project does not actually satisfy. A faked badge is worse than no
badge. The goal of this draft is to make submission a *review* task, not a research task.

## How Scorecard uses this

- No badge → `CII-Best-Practices` score **0** (current state, aggregate **7.5** as measured on `main` @ `01e9b0d`, 2026-07-14).
- "in_progress" tier → score **5** → aggregate ≈ 7.7–7.9.
- "passing" tier → score **10** → aggregate ≈ 8.0.
- "silver"/"gold" → also **10** (no further scorecard gain).

Reaching OpenSSF ≥ 8.0 honestly needs **at least "in_progress"** (ideally "passing"), combined
with re-enabling a real second approver (Branch-Protection/Code-Review). The remaining >9 levers
(repo age > 90d for Maintained, a second unaffiliated contributor org for Contributors, a
completed independent pentest for CII "passing", and SLSA-provenanced releases aging out the
locally-built v0.1.0–v0.5.0 for Signed-Releases → 10) are all time-/org-/human-gated owner
actions, not code. **> 9 is not honestly reachable this session.**

---

## Project registration fields

- **Project name:** JAK Shield
- **Project homepage URL:** <https://github.com/inbharatai/jak-shield> (repo is the homepage; add `https://jak-shield.in` only if/when the marketing site is live and accurate)
- **Repo URLs:** `https://github.com/inbharatai/jak-shield`
- **Organization:** Uni Guru Technologies LLP (DPIIT-recognized; see README)
- **License:** MIT (`LICENSE`, FSF/OSI-recognized — Scorecard License=10)
- **Implementation languages:** TypeScript / JavaScript (Node 22), plus Prisma schema
- **Program languages used in the project:** English
- **Project status:** Beta / early-tester (pre-1.0). Be truthful that it is not production-hardened.

---

## "Passing" tier criteria — draft answers

Status legend: ✅ Met · ⚠️ Partial / Verify · ❌ Unmet · N/A

### Basics

| # | Criterion (paraphrased) | Status | Evidence / note |
|---|---|---|---|
| B1 | Repo publicly available with a FLOSS license | ✅ | Public GitHub repo; `LICENSE` = MIT (FLOSS) |
| B2 | Project has a name | ✅ | "JAK Shield" |
| B3 | Project has a public description (what it does) | ✅ | README header + GitHub "About"; `manifest.json` description |
| B4 | Project website/results publicly available in English | ✅ | All docs/repo in English |
| B5 | Unique project / repo (not a fork-as-original) | ✅ | `fork: false` |
| B6 | Project has a public roadmap | ⚠️ Verify | README "Still open / release-blocking" + CHANGELOG act as a roadmap; consider adding an explicit `docs/ROADMAP.md`. If bestpractices accepts the README's stated direction as a roadmap, mark Met; else add a short ROADMAP.md first. |

### Change Control

| # | Criterion | Status | Evidence |
|---|---|---|---|
| C1 | Public version control (git) | ✅ | GitHub/git |
| C2 | Unique version-controlled repo | ✅ | single repo |
| C3 | Repo has a README describing the software | ✅ | `README.md` (575 lines) |
| C4 | Publicly describe who may contribute + how | ✅ | `CONTRIBUTING.md` (122 lines) + `CODE_OF_CONDUCT.md` |
| C5 | Publicly describe how changes are proposed/reviewed/merged | ⚠️ Verify | `CONTRIBUTING.md` + CI checks + branch protection; confirm CONTRIBUTING.md states the PR + required-checks + review flow explicitly. Main currently requires reviews (re-enabled this session) — describe that. |
| C6 | Publicly maintained version control | ✅ | active commits on `main` |
| C7 | Repository has a public release history | ✅ | `CHANGELOG.md` + tags v0.1.0–v0.6.0 |

### Reporting

| # | Criterion | Status | Evidence |
|---|---|---|---|
| R1 | Bug-report process publicly available | ✅ | GitHub Issues + `CONTRIBUTING.md` |
| R2 | Vulnerability reporting process + private channel | ✅ | `SECURITY.md` — private email `info@inbharat.ai`, "Do not open a public issue", supported-versions table |
| R3 | Vulnerability reporting process documented in repo | ✅ | `SECURITY.md` at repo root (GitHub auto-detects) |

### Quality

| # | Criterion | Status | Evidence |
|---|---|---|---|
| Q1 | Automated test suite for the majority of the code | ✅ | ~3000+ unit tests + security + workspace tests; `pnpm test` / vitest |
| Q2 | Automated test suite runs on every change / before merge | ✅ | `build-test-bench` required CI check (typecheck/lint/build/security tests/workspace tests/bench) gates merges |
| Q3 | CI system with automated tests | ✅ | GitHub Actions `.github/workflows/ci.yml` |
| Q4 | Test suite covers most code + branches | ⚠️ Verify | High coverage but not measured branch-%; run a coverage report and state the number honestly. Mark Met if ≥50% branches (CII SHOULD threshold) is true, else Partial. |
| Q5 | Static code analysis on every change | ✅ | `eslint --max-warnings=0` in CI + CodeQL (`codeql.yml`, security-extended) — Scorecard SAST=9 |
| Q6 | Dynamic code analysis (fuzzing) | ✅ | Property-based tests detected by Scorecard (Fuzzing=10): `tests/security/property-redaction.test.ts` (fast-check) |
| Q7 | All released code signed / verifiable provenance | ⚠️ Partial | v0.1.0/v0.3.0/v0.5.0 have sigstore attestations; **v0.6.0 has SLSA L3 build provenance** (`https://slsa.dev/provenance/v1`) published to GitHub's attestation store by `release-mcpb.yml` via the first-party `actions/attest-build-provenance` action (verify: `gh attestation verify jak-shield-0.6.0.mcpb --repo inbharatai/jak-shield`). Mark Partial until every release in the trailing window carries provenance (ages out over future releases). |

### Security

| # | Criterion | Status | Evidence |
|---|---|---|---|
| S1 | Project results are FLOSS | ✅ | MIT |
| S2 | Public vulnerability reporting | ✅ | `SECURITY.md` |
| S3 | Vulnerability response process + SLA documented | ⚠️ Verify | `SECURITY.md` has reporting; confirm it states a response-time expectation (CII asks for a maximum time-to-respond). If not stated, add a line ("we aim to acknowledge within X business days"). |
| S4 | Secure-by-default: hardening, least privilege | ✅ | fail-closed audit sink (#73), authenticated hosted routes (#65–#70), sanitized child env (#71), shell disabled on desktop (#72), least-privilege workflow tokens (Scorecard Token-Permissions=10) |
| S5 | Use of FLOSS crypto | ✅ | `node:crypto` (Node built-in, FLOSS); HKDF/SHA-256/HMAC via Node; no proprietary crypto |
| S6 | Static analysis for security | ✅ | CodeQL security-extended |
| S7 | Dynamic analysis for security | ⚠️ Verify | Property tests + security test suite; no dedicated runtime fuzzing harness. Mark Met if bestpractices accepts property-based + security tests, else add a simple fuzz step. |
| S8 | Hardening mechanism for security-relevant options | ✅ | Floodgate fail-closed (#67), per-tenant isolation, capability tokens (#68) |
| S9 | Application security verification | N/A / ⚠️ | CII "passing" asks for security verification of the most-recent release. We have `docs/PENTEST_SCOPE.md` but **no completed independent pentest** (README states this). Mark N/A only if the criterion allows it for a security-gateway project; otherwise Unmet and accept "in_progress" tier instead of "passing". **Be honest here — this is the most likely blocker for "passing".** |
| S10 | Published vulnerability disclosure / advisory mechanism | ✅ | `SECURITY.md` + GitHub Security Advisories |
| S11 | Crypto used is well-established | ✅ | HKDF-SHA-256, HMAC-SHA-256, SHA-256, Ed25519 — all standard |
| S12 | Crypto uses vetted libraries / standard implementations | ✅ | Node `crypto` + audited `@noble/*` where used |
| S13 | Crypto parameters are documented + correct | ✅ | README "HKDF domain-separated signing keys", 256-bit hashes, versioned labels |
| S14 | The system must have a mechanism to revoke/deactivate credentials | ✅ | API-key revocation (tenant-scoped), cap-token single-use burn (durable), invitation revocation |

### Accessibility (SHOULD — does not block "passing" if N/A)

| # | Criterion | Status | Evidence |
|---|---|---|---|
| A1 | Project has a VPAT / accessibility conformance | N/A | CLI/server library + desktop dashboard; if the dashboard is the "project UI", run an a11y audit. Likely N/A for the gateway core. |

### Internationalization (SHOULD)

| # | Criterion | Status | Evidence |
|---|---|---|---|
| I1 | Project supports internationalization | ⚠️ | Prompt-injection detection covers 13 non-English languages; user-facing strings are English-only. Likely N/A / SHOULD-met-partially. |

### Documentation

| # | Criterion | Status | Evidence |
|---|---|---|---|
| D1 | User documentation | ✅ | `README.md` + `docs/` (SECURITY_ENFORCEMENT_VERIFICATION, PENTEST_SCOPE, RELEASE_VM_TEST_RUNBOOK, PACKAGING, etc.) |
| D2 | Contributor documentation | ✅ | `CONTRIBUTING.md` |
| D3 | Public installation/run instructions | ✅ | README "Repository structure" + install sections + `docs/PACKAGING.md` + `.mcpb` install |
| D4 | Publicly document how to report a vulnerability | ✅ | `SECURITY.md` |

### Other

| # | Criterion | Status | Evidence |
|---|---|---|---|
| O1 | The project MUST have a publicly stated licence | ✅ | `LICENSE` (MIT), SPDX in package.json files |
| O2 | Bus factor / not sole developer | ❌ / N/A | **Single maintainer / single org** (Scorecard Contributors=3). CII "passing" has a SHOULD (not MUST) about ≥2 unaffiliated contributors — a SHOULD can be "N/A" with justification ("small early-stage project; documented"). Verify whether this SHOULD can be marked N/A; if bestpractices forces it, accept "in_progress". |
| O3 | The project MUST be post-announcement (not abandoned) | ✅ | active, recent commits |

---

## Expected outcome (honest)

- **Definitely Met:** most Basics/Change-Control/Reporting/Quality/Documentation + the
  crypto/security-defaults criteria — the project genuinely satisfies these.
- **Likely blockers for "passing":**
  1. **S9 application security verification** — no completed independent pentest (README is
     honest about this). This is the cleanest reason to submit at **"in_progress"** first
     (scorecard 7.7) and target "passing" after the independent pentest (`docs/PENTEST_SCOPE.md`
     scope exists; the test itself is an owner-funded human-run gate).
  2. **O2 bus factor** — single maintainer; mark N/A with justification if the tier allows.
- **Recommended submission:** submit **"in_progress"** now (honest, immediate → scorecard 7.7),
  then work toward **"passing"** (needs the pentest + a second contributor/approver, both
  owner actions). Even "in_progress" + the solo-merge reversal (Branch-Protection 4→higher)
  gets the aggregate to ~7.9–8.0.

## Before submitting, the human reviewer must

1. Open <https://www.bestpractices.dev/en/projects>, sign in with GitHub, enroll
   `inbharatai/jak-shield`.
2. Walk every row above, verify the evidence path exists and the claim is true today.
3. Resolve the ⚠️ Verify rows (add a ROADMAP.md if B6 requires it; add a response-SLA line to
   SECURITY.md if S3 requires it; decide S7/S9/O2 honestly).
4. Set the tier to what is *actually* true ("in_progress" is the honest default given S9/O2).
5. After the badge tier is live, re-run Scorecard (`workflow_dispatch` on `scorecard.yml`) and
   update the README OpenSSF paragraph with the actual new `CII-Best-Practices` score.