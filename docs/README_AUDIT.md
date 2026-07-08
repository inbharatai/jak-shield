# README Accuracy Audit — verification report

**Repository:** `inbharatai/jak-shield`
**Branch:** `docs/readme-accuracy-audit` (off `main` @ `efb4900`)
**Audit date:** 2026-07-08
**Auditor method:** evidence-based — every fact below was derived from the code or a recorded command run, not from the prior README.
**Scope:** README + repo documentation/metadata accuracy. **No security code was modified to make documentation claims true.** Security findings are recorded here with file:line evidence and a remediation plan; they are not fixed on this branch.

> Honest verdict carried into the README: **Ready for controlled early testing — not yet a production-secure universal gateway.** The desktop verdict stays "Ready for controlled early testing" until a clean Windows VM completes install → onboarding → restart → autostart → uninstall-and-restore.

---

## 1. Derived repository facts (verified from code)

| Fact | Value | Source |
|---|---|---|
| Version | `0.5.0` | `package.json` |
| Node engine | `>=20.0.0` (CI/build run on Node 22; bundled portable Node v22.23.1) | `package.json` engines; workflow |
| pnpm | `9.15.4` (`>=9.0.0`) | `package.json` packageManager |
| Electron | `^43` | `apps/desktop/package.json` |
| electron-builder | `^26` | `apps/desktop/package.json` |
| Next.js | `^15` | `apps/dashboard/package.json` |
| MCP SDK | `^1.29.0` (`@modelcontextprotocol/sdk`) | `packages/mcp-server/package.json` |
| Workspace packages | pnpm workspaces under `packages/*`, `apps/*`, `tests`, `bench` | `pnpm-workspace.yaml` |
| `shield.*` MCP tools | **41** | `node` count of `name: 'shield.'` in `packages/mcp-server/src/shield-tools.ts` |
| Connector families | **13** | `packages/connectors/*` directories |
| Connector operations | **24** registered via `defineTool()` | `packages/connectors/*/src/index.ts` |
| Deterministic rules | **8** | `packages/policy-engine/src/rules/index.ts` |
| Decision pipeline | **10 synchronous stages** + post-processing (security-level/Floodgate gate → pause/override/scrutiny → HMAC) — **not 13** | `packages/policy-engine/src/decide.ts` `decideInner` |
| Detector packs | **5** (tender-risk, scam, code-risk, url-risk, deepfake) | `packages/risk-detectors/src` |
| Security levels | **4** (normal, strict, paranoid, floodgate) | `packages/policy-engine/src/security-gate.ts` |
| PII types | **27 structured floor types** + **4 NER-only** (PERSON_NAME, ORG_NAME, STREET_ADDRESS, MEDICAL_CONDITION) via the optional Presidio booster | `packages/dlp/src/pii-detector-v2.ts` `PIITypeV2` (lines 40–75) |
| Secret types | **12** | `packages/dlp/src/secrets-detector.ts` `SecretType` enum |
| Prompt-injection patterns | **24 standard** + **65 extended** = 89; **10 offensive-cyber** | `injection-detector.ts`, `patterns-extended.ts`, `offensive-detector.ts` (counted) |
| Injection languages | **13 non-English** (es, fr, de, it, pt, ru, zh, ja, ko, hi, ar, tr, vi) + English | `patterns-extended.ts` header + `lang` fields |
| Attack-chain patterns | **19** | `packages/policy-engine/src/attack-chains.ts` `ATTACK_CHAINS` ids |
| Risk aggregation | Noisy-OR **within a pack**; **max + veto across packs at case level** | `packages/risk-detectors/src/shared/score.ts:29` (pack-level Noisy-OR); `shared/scan.ts` aggregate (max+veto) |
| MCP transports | stdio + Streamable HTTP | `packages/mcp-server/src/stdio.ts`, `http.ts` |
| REST API | Fastify, default port **4100**, binds **127.0.0.1** by default | `apps/api/src/server.ts:40` |
| MCP HTTP port | **4101** (separate process from REST) | `packages/mcp-server/src/http.ts` |
| Dashboard port | **3000** (Next.js dev) | `apps/dashboard` |
| Compliance tags | Hints (HIPAA, GDPR, DPDP, SOX, PCI_DSS, FERPA, CCPA) — **not certification** | `packages/shared` ComplianceTag |

### Latency — three distinct measurements (not merged)
- In-process `decide()`: p95 **1.46 ms** (1000 iter, ~1402 rps) — what the benchmark measures.
- HTTP loopback: not measured here.
- Full MCP round-trip: not measured here.
- README SLO "p95 below 50 ms" refers to the in-process decision path.

---

## 2. Gate commands (clean install, run 2026-07-08)

Node v24.13.0, pnpm 9.15.4, Windows 11. `corepack enable` + `corepack prepare pnpm@9.15.4 --activate` + `pnpm install --frozen-lockfile` + `pnpm --filter @jak-shield/approval-gateway prisma generate` first.

| Command | Exit | Result |
|---|---:|---|
| `pnpm --filter @jak-shield/approval-gateway prisma generate` | 0 | client generated |
| `pnpm typecheck` | 0 | **63/63** turbo tasks (FULL TURBO cache) |
| `pnpm lint` (`eslint . --ext .ts,.tsx --max-warnings=0`) | 0 | **0 warnings** |
| `pnpm build` | 0 | **35/35** turbo tasks (dashboard 32 routes, desktop tsc) |
| `pnpm test:unit` (`vitest run`) | 0 | **594 passing**, 72 test files, 0 failing (9.43s) |
| `pnpm --filter @jak-shield/tests test` | 0 | **45 passing**, 11 files (subset of 594 — not added) |
| `pnpm -r --filter '!@jak-shield/dashboard' test` | 0 | audit-log 14, auth 17, vercel-ai 7, social 10, mcp-server 12, tests 45 (all subsets of 594) |
| `pnpm bench` | 0 | **56/56 scenarios, 0 failures**; evidence depth avg 1.2 |
| `node apps/desktop/tests/install-e2e.mjs` | 0 | **21 PASS / 3 BLOCKED / 0 FAIL** |
| `pnpm audit` | 0 | **0 advisories** |
| `pnpm audit --prod` | 0 | **0 advisories** |
| `pnpm outdated -r` | — | informational only (not a gate) |

**Note on the 594 number:** the single root `pnpm test:unit` pass. The `@jak-shield/tests` security suite (45) and per-package runs are subsets and are **not** added into it. The old README's overlapping totals were removed.

**Install-harness path correction:** the spec's `node tests/install-e2e.mjs` does not exist at the repo root; the actual harness is `apps/desktop/tests/install-e2e.mjs` (the root path throws `MODULE_NOT_FOUND`). Run from the desktop package path.

---

## 3. Windows packaging evidence (verified from GitHub Actions artefacts)

| | |
|---|---|
| Workflow | `Package (Windows NSIS)` — `.github/workflows/package.yml`, `windows-latest`, Node 22, symlink preflight, full quality gate |
| Successful run | ID **28876079371** (2026-07-07), source commit `6b6fe0c` |
| Artefact names | `jak-shield-windows-installer`, `jak-shield-install-manifest` |
| Installer file | `JAK Shield Setup 0.5.0.exe` |
| Byte size | **158,648,649** (~158 MB) |
| SHA-256 | `40714F5718172503A9F11996451EE6F3EF5DAC594950A1AB452D01924A94FF3E` |
| Electron | ^43 |
| Bundled portable Node | v22.23.1 |
| Dashboard bundled | yes (Next.js standalone) |
| MCP stdio bundle | yes (`packaging/claude-desktop/build/server/stdio.cjs`) |
| Bundled API verification | booted esbuild bundle; gated `DROP TABLE` → `block` (`rule:dangerous-sql`); audit signatures valid |
| Code signing | **not configured** — unsigned NSIS; SmartScreen may warn |
| Artefact retention | 30 days (workflow artefact) — **not** a GitHub Release asset |
| Local build report | `apps/desktop/release/BUILD-REPORT.md` records a FAILED local installer (symlink-privilege env limit, not a code defect) |

**Clean Windows VM journey: NOT completed.** Install → first-run onboarding → restart → autostart → uninstall-and-restore has not been performed on a genuinely clean Windows VM. The 3 BLOCKED install-harness steps (tray + approval popup render, first-run onboarding window, real NSIS install/uninstall on clean VM) require a graphical desktop / clean VM this environment cannot provide. They are BLOCKED, not PASS.

---

## 4. The 19 known README problems — disposition

| # | Problem | Disposition |
|---|---|---|
| 3.1 | "13 connector families vs N operations" ambiguity | Fixed: README states **13 families / 24 operations** and explicitly distinguishes them from the 41 `shield.*` tools. |
| 3.2 | Stale MCP metadata "20 shield.* + 24 protected connectors" (code has 41) | Fixed in `packages/mcp-server/package.json`, `scripts/prepare-npm-publish.mjs`, `smithery.yaml`: **41 tools / 13 families / 24 operations**. |
| 3.3 | Quick-start ports conflated (REST 4100 vs MCP HTTP 4101) | Fixed: README states REST API starts **only** the Fastify service on 4100 and does **not** start MCP HTTP; MCP HTTP is a separate process on 4101. |
| 3.4 | Signing-secret dev vs prod behavior | Fixed: README notes the signing assertion rejects default/empty secrets **in production**; dev may use fallbacks; high-entropy secrets recommended. |
| 3.5 | "13-stage engine" claim | Fixed everywhere it appeared as a live claim: README, dashboard features page, `TWITTER_THREAD.md`, `MEDIUM_BLOG.md` → **10-stage + post-processing**. (See §6 on `fix-stale-claims.mjs`.) |
| 3.6 | Noisy-OR aggregation scope | Fixed: README states Noisy-OR is **pack-level only**; case-level is max + veto. |
| 3.7 | "any artifact/media" overbreadth | Fixed: artifact-scanner section lists honest limits — no universal audio/video deepfake, no arbitrary binary docs, "not assessed" when bytes/provider absent. |
| 3.8 | Browser-extension claims | Softened: README points to `apps/extension/` README for current scope rather than asserting capabilities. |
| 3.9 | "no mocks" absolutism | Removed from README prose. (Existing "no mocks" comments inside test files accurately describe those specific tests and were left.) |
| 3.10 | CRITICAL vs non-bypassable distinction | Fixed: README has a dedicated paragraph — non-bypassable and `CRITICAL` overlap but are not identical (e.g. `prompt-injection-input` is non-bypassable at `HIGH`). |
| 3.11 | SQL "DROP TABLE without WHERE" wording | Documented as a known bug (§5 item 14): the DROP safe-alternative says "add a WHERE clause", meaningless for `DROP TABLE`; the `UPDATE` regex false-positives WHERE'd updates. **Code not modified on this branch.** |
| 3.12 | Static badges going stale | Fixed: README keeps static badges only for rarely-changing facts (licence, Node/pnpm floor, MCP SDK major); numeric counts are in a verified-snapshot table, not badges. |
| 3.13 | "MCP 1.29" ambiguity | Fixed: README badge says "MCP SDK 1.29" (the `@modelcontextprotocol/sdk` major), not the protocol version. |
| 3.14 | "Discord" mislabel | Fixed: README points to GitHub Discussions/Issues, **not** Discord. (No public Discord server exists — `scripts/update-contact-info.mjs` notes the old `discord.gg/jakshield` link 404s. Launch templates still mention Discord as a to-do; not shipped in README.) |
| 3.15 | Installer status wording | Fixed: README release box states unsigned, SmartScreen may warn, clean-VM journey not completed, verdict "Ready for controlled early testing". |
| 3.16 | GitHub Actions "admin" overstatement | Fixed: README does not claim admin/auto-merge; describes the packaging workflow factually. |
| 3.17 | npm/Smithery availability verification | Fixed: README states npm package is **prepared, not yet published**; Smithery listing **prepared, not yet verified live**. |
| 3.18 | Client compatibility claims | Fixed: README table marks only Claude Desktop + custom MCP stdio as verified; all others "not integration-tested here". |
| 3.19 | Competitive-comparison claims | Removed: README makes no competitive comparison. |

---

## 5. Security findings (verified, file:line evidence) — recorded, not fixed on this branch

Per the constraint "Do not modify or weaken working security code merely to make the documentation claims true," these are documented in the README's Security-boundaries section and here, with a remediation plan (§7). No execution/auth/tenant-isolation code was changed on this docs branch.

### P0 — release-blocking
1. **REST execution route unauthenticated.** `apps/api/src/routes/evaluate.ts:13` — `POST /api/evaluate` has no `resolveAuth`; accepts `execute: true`; `tenantId`/`userId`/`role` from body. Mitigated by loopback bind (`apps/api/src/server.ts:40`).
2. **Approval API unsafe.** `apps/api/src/routes/approvals.ts` — `POST /` and `/expire-stale` no auth; `/:id/decide` optional auth; `decidedBy` from body.
3. **Approved request cannot complete execution safely.** `packages/mcp-server/src/evaluate.ts:80-255` (`evaluateAndMaybeExecute`) + `shield-tools.ts:128-132` (`proxy_tool_call` schema) accept no approval token/id bound to the original request.
4. **Override tokens issued but not consumed.** `packages/policy-engine/src/accept-override.ts:132,156` mints a single-use token; never verified by execution; proxy schema doesn't accept it.
5. **MCP control tools don't enforce roles.** `packages/mcp-server/src/shield-tools.ts` control handlers (`reopen_floodgate`, `set_security_level`, `pause`, `resume`, `stand_down`, `set_policy_mode`, `set_sector`, `create_watchlist`, `review_case`) don't check `ctx.role`; `evaluate.ts:39` `makeContext` defaults to `TENANT_ADMIN`. (REST floodgate routes **do** enforce RBAC — `apps/api/src/routes/floodgate.ts`.)
6. **SSRF.** `packages/connectors/{browser,http,webhook}/src/index.ts` — bare `fetch()` on arbitrary URLs; no loopback/private-network/metadata/redirect guard; `http`/`webhook` buffer full response (no size cap; `browser.fetch` caps 200 KB).
7. **Floodgate/security-level state is process-global.** `packages/risk-detectors/src/shared/security-level.ts` `getSecurityLevel()`/`getFloodgateStatus()` take no tenantId. Per-tenant durable API exists (`store.ts:453`) but the hot path ignores it.
8. **Tenant credentials via global `process.env`.** `packages/auth/src/credentials.ts:62-78` `withTenantCredentials()` mutates `process.env` — unsafe under concurrency. Local/CLI unaffected.

### P1 — important correctness/hardening
9. Scanner swallows detector-pack failures — `packages/risk-detectors/src/shared/scan.ts` empty `catch {}`.
10. Generic audit log fails open + unsigned — `packages/audit-log/src/logger.ts:21-41` (only the floodgate ring buffer is signed).
11. Filesystem sandbox lexical-only — `packages/connectors/filesystem` `safePath()` no realpath; symlink/junction escape.
12. Desktop health poll lies `running`; restart no-ops when `apiProc` null — `apps/desktop/src/service-manager.ts:170,226`.
13. Fixed desktop ports 4100/3000, no collision detection — `apps/desktop/src/service-manager.ts`.
14. Dangerous-SQL `UPDATE` regex false-positives WHERE'd updates; DROP safe-alt "add WHERE" meaningless — `packages/policy-engine/src/rules/dangerous-sql.ts`.
15. Rate limiter trusts `x-forwarded-for`; global hook runs before route auth — `apps/api/src/middleware/rate-limit.ts:16-21`.
16. API-key/invitation revocation delete by global id (no tenant scope) — `packages/auth/src/api-keys.ts:82-85`, `invitations.ts:65-68` (team-member removal in `teams.ts:50-52` is correctly scoped).
17. `TENANT_ADMIN` self-upgrade plan via `/api/billing/change-plan` (no `NODE_ENV`/admin/Stripe gate) — `apps/api/src/routes/billing.ts:84-99`.
18. Capability tokens opt-in, not a mandatory execution boundary — `packages/core` + `packages/policy-engine/src/accept-override.ts`.
19. Risk-case signatures cover verdict + projected evidence, not raw `findings[]` — `packages/core` signing.
20. MCP policy settings (watchlists, policy mode) are process-global caches — `packages/mcp-server`.
21. `http`/`webhook` buffer full responses, no size cap — `packages/connectors/{http,webhook}`.
22. Desktop: one generated secret for HMAC + JWT + cookie (no HKDF separation) — `apps/desktop/src/service-manager.ts:70,86-88`.

### P2 — lower priority
- Compliance tags are hints, not certification (documented).
- No SOC 2 certification, no completed independent pentest, no clean-VM desktop acceptance (documented).
- `scripts/fix-stale-claims.mjs` actively corrupts docs (see §6).

---

## 6. Dangerous script flag — `scripts/fix-stale-claims.mjs`

`scripts/fix-stale-claims.mjs` is a docs-mutation script that, if run, **re-introduces** stale claims:
- `10-stage decision pipeline` → `13-stage decision pipeline` (line 44) — **wrong**, inflates the pipeline count.
- `23 shield primitives` → `37 shield tools` (line 49) — **wrong**, the real count is 41.
- `28 PII types` → `26 PII types` (line 14) — **wrong**, the real floor count is 27 (+4 NER-only).

**Recommendation:** delete this script or invert its replacements. It was left unchanged on this branch (deleting scripts is out of docs-audit scope and is the user's call), but it must not be run — it would undo the corrections in this commit.

---

## 7. Remediation plan (6 phases) — for a follow-up security branch

These are high-stakes, hard-to-reverse execution/auth/tenant-isolation changes. They belong on a dedicated branch (e.g. `security/p0-enforcement-chain`), not this docs branch. Proposed order:

1. **Authenticated execution + signed approval grants.** Add `resolveAuth` to `POST /api/evaluate`; bind `approval_id`/`approval_token` to the original request; verify before `executeAndMaybeExecute` runs a connector. Add an approval-grant signature. Test suite: unauthenticated-execute-rejected, approved-only-executes, replay-rejected, cross-tenant-approval-rejected.
2. **Override-token consumption.** Accept `override_token` in `proxy_tool_call`; verify single-use + expiry in the execution path; reject reuse. Test suite: override-token-consumed-once, expired-rejected, tampered-rejected.
3. **MCP control-plane RBAC.** Enforce `ctx.role` in the 9 control handlers; stop defaulting to `TENANT_ADMIN` in `makeContext` (require explicit authenticated role). Test suite: tenant-user-cannot-reopen-floodgate, operator-can-set-level, anonymous-rejected.
4. **Tenant-keyed control state + credential runtime.** Thread `tenantId` through `getSecurityLevel`/`getFloodgateStatus`; replace `withTenantCredentials` process.env mutation with an async-scoped credential runtime. Test suite: per-tenant-floodgate-isolation, concurrent-tenant-credentials-no-leak.
5. **SSRF network policy + response limits.** Add a URL allow/deny policy (loopback/private/metadata/redirect/size) shared by `browser.fetch`/`http.*`/`webhook.send`. Test suite: loopback-blocked, metadata-host-blocked, redirect-to-private-blocked, oversize-response-truncated.
6. **Fail-closed audit + hardening tail.** Sign/hash-chain the general audit log and fail closed on sink error; filesystem realpath sandbox; desktop health state machine + port collision; SQL tokenizer to replace brittle regexes; billing plan-change gate.

**What to temporarily disable** until phase 1–3 land (if hosting before then): the `execute: true` path on `POST /api/evaluate`, and the MCP control tools' mutation surface — or keep the API loopback-only and single-tenant.

Final wording to use until the 8 P0 fixes are resolved: **"A strong open-source security-engine foundation, ready for controlled early testing — not yet a production-secure universal gateway."**

---

## 8. Claims removed or softened in the README

- Removed: "13-stage engine", "no mocks" absolutism, "any artifact/media", competitive comparisons, "production-ready"/"enterprise-ready"/"fully secure"/"plug-and-play" as status claims, npm/Smithery "installable now".
- Softened: client compatibility (only Claude Desktop + custom stdio verified), installer status (unsigned, clean-VM pending), compliance tags (hints), browser-extension scope.
- Corrected: 41 tools / 13 families / 24 ops, 27 PII floor + 4 NER + 12 secret, 19 attack-chains, 24+65+10 prompt patterns, 10-stage pipeline, Noisy-OR scope, REST 4100 ≠ MCP HTTP 4101.

## 9. Unresolved questions / follow-ups

- **Clean Windows VM test** is the single remaining gate before the desktop verdict can move past "Ready for controlled early testing." Requires a graphical clean VM (env limit here).
- **`scripts/fix-stale-claims.mjs`** should be deleted or inverted (§6) — user decision.
- **npm publish + Smithery listing** verification — packages are prepared but not published; do not claim installable until published and verified.
- **P0–P1 security remediation** (§7) — scope and branch to be confirmed with the user before implementation.
- **Code signing** for the Windows installer — not configured; needed before public distribution.
- Historical release notes (`releases/v0.1.0.md` "28 PII types", changelog "No mocks" entries) were intentionally left as period-correct per the spec.