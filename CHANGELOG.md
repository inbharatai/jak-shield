# Changelog

All notable changes to JAK Shield are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); JAK Shield adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

No changes yet.

## [0.6.0] — 2026-07-14

**Security-hardening release.** Closes the round-2 review defects (verified against `main` @ `a07f62d`). Not production-ready for hosted multi-tenant use (see README "Still open": `decide()` CAS, `consume()` expiry, risk-mutation role gate, cross-process audit chain — held / sign-off-gated). Ready for controlled local/desktop testing.

### Security
- **Hosted REST surface authenticated + tenant-scoped** — `/api/stream/approvals` (SSE) authenticated + tenant-filtered (#61); manual approval-lodging derives `argsHash` + redacted summary **server-side**, ignoring client-supplied values (#62); `/risk/scan`, `/risk/verify`, `/risk/policy-modes`, `/policies`, `/policies/:name` gated (#65); `/metrics` OPERATOR+-gated (#69); `/api/audit` switched to `resolveAuth` + cross-tenant `?tenantId=` override removed (#70); `/api/diagnostics` resolveAuth + TENANT_ADMIN-gated.
- **Floodgate / security-level fail-closed** (#67) — security-state tightening awaited + fail-closed, hydration throws on read failure, unknown persisted level → floodgate, `/floodgate` control routes return 500 on durable-flush failure.
- **Capability/override-token full 256-bit domain-separated SHA-256 + v1 reject** (#68) — replaces the 64-bit non-domain-separated args-binding hash; `v:2` claim; v1 rejected by default (`JAK_SHIELD_CAP_TOKEN_ACCEPT_V1=1` migration window). (The approval **action** argsHash was already full 256-bit via PR #50.)
- **`expireStale()` tenant-scoped** (#66) — the sweep is scoped to the caller's tenant across prisma/memory/file queues + route.
- **Durable audit-sink boot guard** (#73) — `assertDeploymentProfileReady` fails closed when a non-desktop profile has neither `DATABASE_URL` nor `JAK_SHIELD_DATA_DIR`; `SHIELD_ALLOW_CONSOLE_AUDIT=1` is a documented lower-assurance opt-in for self-hosted operators with an external log aggregator.
- **MCP HTTP gateway hardened** (#63) — per-transport session IDs are UUIDv4 from `node:crypto`; bind guard refuses IPv6 `::`/`::0` wildcards with auth off; boot-once latch set only on success.
- **Shell child-env sanitization** (#71) — `execFile` children receive a fixed allowlist of non-secret env vars so a connector child cannot read `JAK_SHIELD_*_SECRET`/`DATABASE_URL`/API keys even if an operator allowlists `env`/`python`/`node`.
- **Desktop shell-disable wired** (#72) — `SHIELD_SHELL_ENABLED=false` set in `ServiceManager.apiEnv()` so an agent on a user's machine cannot spawn processes.
- **SSRF** — HTTPS fetches pinned to validated DNS addresses (#60); IPv6 multicast SSRF targets blocked (#57).

### Supply chain
- **SLSA build-provenance release workflow** (#75, superseded by #79, then #82 + #83) — `release-mcpb.yml` builds the `.mcpb` in CI from source and publishes SLSA v1.0 Build Level 3 provenance (`https://slsa.dev/provenance/v1`) to GitHub's attestation store (first-party `actions/attest-build-provenance@v4.1.1`, sigstore-signed, Rekor-logged). #82 attaches the sigstore bundle as a `<subject>.sigstore.json` release asset and #83 attaches the DSSE provenance envelope as a `<subject>.intoto.jsonl` release asset (both via `gh release upload --clobber`, which works on GitHub's immutable releases), so OpenSSF Scorecard's Signed-Releases asset-scan detects the provenance. Measured: `Signed-Releases` rose **8 → 9** and the aggregate **7.4 → 7.5** (run on `main` @ `01e9b0d`, 2026-07-14) — *"4 out of the last 4 releases have a total of 6 signed artifacts"* (v0.4.0 + v0.6.0 carry `.sigstore.json` + `.intoto.jsonl`; v0.3.0 + v0.5.0, locally-built, carry `.sigstore.json` only). It is 9, not 10, because Scorecard awards 10 only when *every* release in the trailing window carries provenance — the two locally-built releases cannot get genuine SLSA build provenance (it is generated during the CI build and cannot be back-filled). `Signed-Releases` reaches 10 only as CI-built releases age the locally-built ones out of the trailing window. Verify with `gh attestation verify jak-shield-<version>.mcpb --repo inbharatai/jak-shield`.

## [0.5.0] — 2026-07-06

### Fixed
- **policy-engine:** risk-detector bridge now attaches compliance tags to BLOCK / REQUIRES_APPROVAL decisions. The tags were computed from `riskFindings` then dropped on the floor; they now flow through `signDecision()` and are HMAC-covered (regression-tested: flipping `compliance` invalidates the signature).
- **adapters (cross-adapter REDACT PII-leak):** `redactDecision()` set `redactedArgs` at the top level of `PolicyDecision`, but `decisionToJson()` only serializes `provenance` (not the top-level field), and the vercel-ai / gemini / langchain `gate()` wrappers read `decision.provenance?.redactedArgs` in their redact-branch — which was always `undefined`. So on a REDACT decision every adapter fell back to forwarding the RAW args (with PII) to the wrapped tool. Fixed by carrying `redactedArgs` into `DecisionProvenance` in `decide()`'s `finish()` closure + adding the field to the type. All three adapters correct with zero adapter code changes. Regression-tested in the new vercel-ai integration test (fails before the fix: raw SSN forwarded; passes after: scrubbed args forwarded).
- **deps:** closed 32 of 32 known Dependabot CVEs via `pnpm.overrides` + direct upgrades (vitest 2→3 critical, all high/moderate). The last remaining one — `@ai-sdk/provider-utils` Uncontrolled Resource Consumption (CVE-2026-8769, CVSS 4.3 LOW, Dependabot alert #7) — is now closed by migrating the vercel-ai adapter from `ai` v5 to v7, which pulls the patched `@ai-sdk/provider-utils` 5.0.5 (was 3.0.28). SheetJS `xlsx` moved to the SheetJS CDN tarball (npm caps at 0.18.5; API-compatible).
- **mcp-server (silent execution on read-only paths):** `evaluateAndMaybeExecute` always executed the registered connector on ALLOW/REDACT with no opt-out. Because connectors are registered in both runtimes (`mcp-server/server.ts` and `apps/api/server.ts` via `registerAllConnectors`), the read-only tools — `shield.evaluate_tool_call` (described as "Does NOT execute the tool"), `shield.explain_decision`, `shield.rewrite_safe_action`, and `apps/api /evaluate` with `execute:false` — silently triggered the real tool's side effects (filesystem writes, DB calls, sent emails), and the vercel-ai adapter `gate()` → `/evaluate` double-executed. Fixed by adding `enableExecution?: boolean` to `EvaluateOptions` (default `true`, preserving the proxy evaluate-then-execute path → `{ decision, result }`); the 4 decision-only callers pass `false`, the proxy callers keep the default, and `apps/api /evaluate` wires it to `execute === true`. REQUIRES_APPROVAL approval-enqueue is intentionally left as-is (part of verdict semantics, separate concern). Regression-tested below.
- **policy-engine (NEVER_OVERRIDABLE / NEVER_PAUSABLE rule-ID mismatch):** the never-override / never-pause sets listed only aspirational *sub*-IDs (`dangerous-shell-fork-bomb`, `dangerous-sql-drop-without-where`, `payment-no-idempotency`, …) — not the IDs the rules + decide() stages actually emit (`dangerous-shell`, `dangerous-sql`, `payment`, `production-deploy`, `attack-chain`, `taint-flow`, `rbac-tool-execute`, `prompt-injection-input`, `offensive-cyber`). So the "CRITICAL rules never yield" guarantee was enforced only by the separate CRITICAL-risk fallback, not by the named sets. Fixed by adding the real emitted IDs to both sets (and the new `floodgate-blocked-call` / `security-level-blocked` / `security-level-approval`). The guarantee is now true by construction at the rule-ID level.
- **auth (bcrypt test timeout under load):** the passwords suite does 6 bcrypt hashes (cost 10) and timed out at the 5 s vitest default when turbo runs all packages concurrently on a loaded host. Bcrypt is intentionally slow; per-test timeouts raised to 30 s. No assertions relaxed.

### Added
- **lint gate:** a real, enforced ESLint pass — `eslint . --ext .ts,.tsx --max-warnings=0` is the root `lint` script (was the no-op `turbo run lint`) and runs in CI between typecheck and build. All 31 prior violations fixed (2 `as never` error casts, 11 `no-console` in CLI/example entry points, 18 unused imports/vars).
- **tests:** real behavior tests for four previously-untested security-critical packages — `auth` (bcrypt + JWT session + RBAC scopes), `audit-log` (PII redaction on persistence, query filters, sink-failure swallowed), `approval-gateway` (in-memory queue lifecycle + expiry), `openai-classifier` (cache TTL/expiry, graceful degrade, cache short-circuit proven without network). +39 tests (413 → 464). No mocks of the unit under test.
- **tests (vercel-ai adapter):** the first real integration test for `@jak-shield/vercel-ai` (previously zero tests). A real Node `http.Server` backed by the real policy engine (`decide`), DLP detectors (`detectPIIv2` / `detectPIIDeep`), and injection detector; real `JakShieldClient` over TCP loopback; real ai v7 `tool()` objects. 7 tests covering tool shape, `evaluate` BLOCK, `scan` SSN, `redact` SSN, and `gate()` block / allow / redact (the redact test is a proven regression guard for the PII-leak fix above). +7 tests (464 → 471). No mocks.
- **tests (mcp-server evaluateAndMaybeExecute):** the first dedicated test for `@jak-shield/mcp-server` (previously exercised only by the integration suite). A real sentinel `ConnectorTool` records execCount + lastArgs against the real policy engine (`decide`), real connectors registry, and real audit logger (ConsoleAuditSink). 6 tests covering: `enableExecution:false` on ALLOW/REDACT → connector never runs + `result` undefined; default on ALLOW → executes with raw args; default on REDACT → executes with redacted args (SSN scrubbed before the connector — proven by asserting `lastArgs` does not contain the SSN); BLOCK never executes regardless. Audit log confirms no `TOOL_CALL_EXECUTED` for the guarded paths. +6 tests (471 → 477). No mocks.
- **floodgate + security levels (v0.5):** a new DECISION-layer hardening concept, distinct from policy *mode* (which tunes the SCAN layer). Four levels tighten in order — `normal` (byte-identical no-op, bench unchanged) → `strict` (HIGH/CRITICAL allow → requires_approval) → `paranoid` (DESTRUCTIVE hard-blocked; WRITE/EXTERNAL allow → requires_approval) → `floodgate` (every non-read-only path hard-blocked: shell destructive, DB mutation, payment, prod deploy, credential export, mass email, external/connector write, social publish, exfiltration). The gate is a pure function `applySecurityLevelGate()` applied at the top of `applyTracking` in `decide.ts`, before pause/override — floodgate blocks are in both `NEVER_PAUSABLE_RULES` and `NEVER_OVERRIDABLE_RULES` and are CRITICAL, so a lockdown cannot be paused or overridden away. State lives in `packages/risk-detectors/src/shared/security-level.ts`; the level is durable through the `SettingsStore` (InMemory / JsonFile / Prisma) so a restart does **not** lift a lockdown. New `SecurityLevelSetting` Prisma model. Signed audit events `SECURITY_LEVEL_CHANGED` / `FLOODGATE_ENTERED` / `FLOODGATE_EXITED` / `FLOODGATE_BLOCKED_CALL` via a new `signAuditEvent()` helper (`packages/core/src/sign-audit.ts`, mirrors decision signing with rotation) + four new `AuditAction` enum members. Ring buffer of last 100 blocked calls + last 200 audit events. Code: `packages/policy-engine/src/security-gate.ts`, `packages/risk-detectors/src/shared/security-level.ts`.
- **floodgate control plane:** 4 MCP tools (`shield.get_security_level` / `set_security_level` / `close_floodgate` / `reopen_floodgate` — 37 → 41 `shield.*` tools), REST routes at `/api/floodgate/{status,level,close,reopen,blocked,audit}` (close = any authed user for emergency; reopen = TENANT_ADMIN-only with mandatory reason), and a dashboard control center at `/floodgate` showing level, lock status, reason/actor, recent blocked calls, signed audit trail with live signature verification, level selector, emergency Close, and admin-only Reopen.
- **optional local-AI booster (v0.5, off by default):** a future-ready seam only — `packages/policy-engine/src/local-ai.ts`. Disabled unless `JAK_LOCAL_AI_ENABLED=true` + `SHIELD_LOCAL_AI_URL`. No model is downloaded, no runtime dependency is added (platform `fetch` only). Async, lives in the evaluate layer only (never on the sync `decide()` path). Escalate-only: can raise risk or convert ALLOW → REQUIRES_APPROVAL, never lowers risk, never un-blocks, and is never consulted on a BLOCK — so it cannot allow a blocked action by construction. Failures (network/timeout/bad JSON) are swallowed → no advice, never breaks the gateway.
- **tests (v0.5):** +74 tests (477 → 551), all real, no mocks of the unit under test — `sign-audit` (6, round-trip/deterministic/mutation/rotation/forgery), `security-level` (16, configs/transitions/reason-validation/ring-buffer/durability-across-restart/signed-audit-tamper-detection), `security-gate` (20, pure-gate transformations across all 4 levels + decide() integration for pause-immunity/override-immunity/noTracking), `local-ai` (14, env-gating/escalate-only-contract/never-un-block/HTTP-failure-swallowed), `floodgate-tools` (6, the 4 MCP tools against the real module + audit logger), `floodgate-api` (12, real Fastify `app.inject()` HTTP integration of `/api/floodgate/*` incl. 401 unauth + 403 non-admin reopen + 409 not-locked). Bench 56/56 unchanged (normal level is byte-identical).
- Vercel AI SDK adapter migrated `ai` v4 → v5 → v7 (`parameters` → `inputSchema`, `Tool<any, any>` generic; peerDep now `^6.0.0 || ^7.0.0`, devDep `^7.0.0`).

### Still honest gaps (not fixed here)
- `mcp-server` and the connectors other than `social` have no dedicated unit tests (exercised by the integration suite only).
- No SOC 2 / pentest / customer reference (pre-customer, by design).

## [0.4.0] — 2026-07-02

The release that turned JAK Shield from a tool-call firewall into a **universal risk detector** and pushed accuracy with pluggable ML — all on top of the signed, auditable, deterministic spine. Every detector is real and live, or honestly "not configured"; nothing is mocked.

### Added — Universal risk detectors (Phase 1 + 2)

A new `packages/risk-detectors/` layer with `scan()` (async, behind MCP tools) + a sync `decide()` bridge (stage 5.5) that consumes pre-computed `RiskFinding[]`. One-directional: `risk-detectors` depends only on {shared, core, dlp}; `policy-engine` imports only the `RiskFinding` type. `signRiskCase`/`verifyRiskCaseSignature` sign a structural `RiskCaseCanonical` projection. Artifacts (tenders, emails, code, URLs, media) get a signed `RiskCase` standalone **and** can gate a tool call when findings ride along.

- **Detector packs:** `tender-risk`, `scam`, `code-risk`, `url-risk`, `deepfake`. Every signal carries required `confidence` + optional `citation` (the honesty-note pattern). Noisy-OR combination; pack thresholds fixed; `scan()` re-gates against policy-mode thresholds.
- **Policy modes** (general / procurement / regulated / strict) + **sector presets** (government / healthcare / education / finance) — `shared/policy-mode.ts` + `shared/sector.ts`, mirrored in `configs/policies/default.yaml`. `shield.set_policy_mode` / `shield.set_sector` / `shield.get_sector` MCP tools; `SectorSetting` Prisma model.
- **Watchlists** (trusted vendors, blocked domains, suspicious payment accounts) + **persistence** — `SettingsStore` interface with InMemory / JsonFile (atomic) / Prisma (tenant-scoped) implementations; boot hydration + sync cached reads.
- **Signed report export** — `buildRiskReport()` (schema v1, strips artifact content, re-verifies signature); JSON / text / PDF (`pdfkit`, A4) via `POST /api/risk/report`.
- **GitHub PR risk review** — `packages/pr-review` CLI (`jak-shield-pr-review`) fetches a PR diff, runs `code-risk` over added lines, posts a verdict comment. Ready-to-enable workflow at `.github/workflows/jak-shield-pr-review.yml` (disabled by default).
- **Browser extension** — `apps/extension` (Manifest V3) scans every navigation's URL + on-demand page text via the API, badges the tab with the signed verdict. Thin client — detectors run server-side.
- **Dashboard** — `Risk scanner` page (`/risk-cases`) with action badge, per-signal evidence drill-down, "Verify signature", one-click PDF/JSON/Text download; `Risk settings` page (`/risk-settings`) for policy mode, sector, watchlists, case-review log.
- **MCP tools** — `shield.scan_risk`, `shield.scan_tender`, `shield.scan_code`, `shield.scan_url`, `shield.explain_risk`, `shield.set_policy_mode`, `shield.set_sector` / `shield.get_sector`, `shield.create_watchlist`, `shield.review_case`, `shield.export_report`.
- **REST API** — `POST /api/risk/scan` (per-request `policyMode` + `watchlists`), `GET /api/risk/policy-modes`, `POST /api/risk/verify`, `GET/POST /api/risk/policy-mode`, `GET/POST/PUT /api/risk/watchlists`, `GET /api/risk/reviews`, `POST /api/risk/report`.
- **Benchmark v2** — `bench/scenarios.json` version "2"; 56 scenarios (45 tool-call + 11 artifact). `run-bench.mjs` branches on `s.scan`.

### Added — "No mocks, everything real and live" (Phase 3)

Every detector hits a real source or says honestly "not configured / not assessed" with a weight-0 signal — never a fake clean result.

- **Real tender document extraction** — `tender-parser.ts` rewritten: real PDF via `unpdf` (pdf.js; `pdf-parse` is dead on Node ≥ 20), real Excel via `xlsx`/SheetJS, async `parseTender`, real CreationDate/ModDate metadata, `extractBidders`.
- **Real bid-pattern collusion** — per-tenant `BidHistoryStore` (InMemory + JsonFile) + `bid-patterns.ts` real engine: intra-tender shared contact, repeat-bidder-set, cross-tender shared contact; first scan emits weight-0 "bid-history-accumulating" (never false "no-collusion"). `SHIELD_BID_HISTORY_ENABLE=0` opt-out.
- **Real OSV.dev CVE feed** — `dependency-risk` calls real `https://api.osv.dev/v1/query` (free, no auth). `SHIELD_OSV_ENABLE=0` opt-out.
- **Real GSTIN validation** — offline GSTIN checksum + structure (15-digit, state-code, base36 checksum). India's GST portal has no free public JSON API; live GST lookup is the pluggable `CorporateRegistryProvider` slot, never faked.
- **Real RDAP** (RFC 7483) — `SHIELD_RDAP_ENABLE` on by default (free + unauthenticated); registration age / status / registrar signals.
- **Real Open Corporates corporate registry** — API v0.4 search then per-company officers fetch; free tier 200/mo; name-match (jaccard ≥ 0.5) so loose search never attaches the wrong company's directors.
- **Real Stripe webhook** — documented HMAC-SHA256 algorithm Stripe's SDK uses (parse `t=`/`v1=`, HMAC over `${t}.${rawBody}`, `timingSafeEqual`, 5-min replay window). No `stripe` SDK — self-contained, needs only `STRIPE_WEBHOOK_SECRET`. Honest 503 when secret absent.
- **Real social publish** — Twitter/X, LinkedIn, Facebook real API calls; Instagram honestly rejected (no text-only API). Draft consumed only on confirmed success; honest `social_not_configured` when absent.
- **Real deepfake local forensics** — EXIF/C2PA tamper hints, format/metadata inconsistency, DCT noise-residue / pHash; pluggable `DeepfakeProvider`. Image (JPEG/PNG) only — audio/video not decoded; clean scan is never an authenticity verdict.
- **Sector presets** — government / healthcare / education / finance with compliance tags via `ComplianceTag` enum.

### Added — Universal accuracy layer: pluggable ML boosters + per-jurisdiction registries (v0.4)

The deterministic core stays the source of truth on the signed, reproducible, <50ms p95 `decide()` gateway. Two new env-gated, opt-in layers RAISE accuracy on the async scan surfaces (`shield.scan_input_v2`, REST `/api/evaluate/scan`) without ever downgrading the floor — and "universal" becomes real per country instead of a label.

- **Prompt-injection ML booster (ProtectAI DeBERTa).** New pluggable `PromptInjectionBooster` interface + registry (`packages/prompt-shield/src/injection-provider.ts`); `detectInjectionV2WithBooster` async wrapper merges the booster with `Math.max` so a heuristic HIGH stays HIGH. The ProtectAI `deberta-v3-base-prompt-injection-v2` HTTP provider (`protectai-provider.ts`) is env-gated via `SHIELD_INJECTION_BOOSTER_TOKEN` (HuggingFace Inference API by default; `SHIELD_INJECTION_BOOSTER_URL` to self-host). New `ml-booster` evidence stage. Honest-null when unconfigured → byte-identical to the 6-stage heuristic floor. `decide()` never calls it.
- **PII NER booster (Microsoft Presidio).** New pluggable `PiiNerProvider` interface + registry (`packages/dlp/src/pii-ner-provider.ts`); `detectPIIv2WithNer` async wrapper merges non-overlapping NER findings (capped at 0.85) — checksum-confirmed floor findings always win their spans. Four NER-only `PIITypeV2` types added: `PERSON_NAME`, `ORG_NAME`, `STREET_ADDRESS`, `MEDICAL_CONDITION`. Presidio HTTP provider (`presidio-ner-provider.ts`) env-gated via `SHIELD_PRESIDIO_URL`. Honest-[] when unconfigured → byte-identical floor. `decide()` never calls it.
- **Universal per-jurisdiction corporate registries.** New jurisdiction-keyed registry + composite resolver (`corporate-registry-registry.ts`/`corporate-registry-active.ts`). `getActiveCorporateRegistryProvider()` composes every enabled provider into the single `ScanOptions.corporateRegistry` slot. Four real, env-gated, honest-null providers shipped: **UK Companies House** (`companies-house.ts`, free Basic-auth, directors via /officers), **US SAM.gov** (`sam-gov.ts`, free api_key, existence + registration status — directors not exposed by SAM.gov), **Brazil CNPJ via BrasilAPI** (`cnpj-brazil.ts`, free no-key, CNPJ-only with inline mod-11 checksum, directors from QSA), **India MCA** (`mca-india.ts`, configurable-endpoint pluggable slot — no official free API, honest NOT-ASSESSED by default). Open Corporates stays the universal fallback. `SHIELD_CORPORATE_REGISTRY_ENABLE=0` (bench/CI) disables the lot.
- `shield.scan_input_v2` + REST `/api/evaluate/scan` now return an `ml_boosters` field honestly surfacing which boosters were active (null when none).
- `.env.example` documents all new env vars. New tests: `injection-booster.test.ts` (floor-never-downgraded contract), `pii-ner-provider.test.ts` (overlap-drop, cap, pii-fp-luhn regression), `corporate-registry-registry.test.ts` (dispatch + composite director merge), plus per-provider tests for companies-house / sam-gov / cnpj-brazil / mca-india. Bench stays 56/56 deterministic (all live providers force-off); perf p95 unaffected (boosters are off the `decide()` hot path).

### Added — Adapters + REST endpoints

- **OpenAPI 3.1 adapter** (`packages/adapters/openapi/`) — drop-in spec for ChatGPT Custom GPTs and the OpenAI Actions ecosystem. Six operations: evaluate, scan, redact, compliance-tag, sanitize-output, list-protected.
- **LangChain adapter** in both Python (`packages/adapters/langchain/python/`) and TypeScript (`packages/adapters/langchain/js/`). Four `BaseTool` / `DynamicStructuredTool` instances plus a `gate()` wrapper that takes an existing tool and returns its gated equivalent.
- **Gemini adapter** (`packages/adapters/gemini/`) — `FunctionDeclaration[]` compatible with `@google/genai`, plus `handleFunctionCall()` dispatcher and `gate()` wrapper.
- **CrewAI adapter** (`packages/adapters/crewai/`) — native CrewAI 0.80+ `BaseTool` subclasses; synchronous `httpx.Client` to match CrewAI's execution model.
- **Vercel AI SDK adapter** (`packages/adapters/vercel-ai/`) — Vercel AI SDK v4+ `tool()` definitions with Zod schemas, Edge-runtime ready via custom `fetchImpl`.
- **Pydantic AI adapter** (`packages/adapters/pydantic-ai/`) — async-first Python adapter using `httpx.AsyncClient`. `register_jak_shield_tools(agent, shield)` registers all four tools onto a Pydantic AI Agent in one call.
- REST endpoints `POST /api/evaluate/scan`, `/redact`, `/compliance-tag`, `/sanitize-output` on `apps/api` — the adapters above depend on these.
- `MANUAL_LAUNCH.md` — copy-paste blocks for the public-facing launch steps. `scripts/fix-perf-claims.mjs` — one-shot updater for stale perf numbers.

### Changed — Honest performance numbers

`bench/perf-bench.mjs` measures end-to-end through MCP stdio (JSON serialization + transport + policy pipeline + signing). On a typical loaded Windows dev host it gives p50 ~6 ms, p95 ~10 ms, p99 ~16 ms, ~165 dec/sec (representative of 6 consecutive runs; drops further on an idle host). All stays well inside the 50 ms p95 SLO (~5× margin at typical load, more when idle). Previous README copy claimed p95 0.64 ms / 2.3 ms / 0.75 ms — those were best-case outlier runs on a momentarily-idle host and did not reproduce; corrected everywhere to the reproducible figure.

### Fixed

- `evaluate.ts` REQUIRES_APPROVAL branch: was mutating `approvalId` after HMAC signing, causing the wire payload to fail signature verification on the client side. Now re-signs the decision with the approval ID baked in. Regression test in `packages/core/src/__tests__/sign-decision.test.ts`.
- `mca-india.test.ts` stub envelope detection required only `'status' in route`, which collided with the MCA data response's legitimate `status: 'Active'` (company registration status) field — misreading data as an error envelope → `new Response(..., { status: 'Active' })` RangeError → caught → honest null. Fixed to require both `body` and `status` keys.

### Verified locally (run live 2026-07-02)

- `pnpm build` — clean, 34 / 34 build tasks (37 workspace packages).
- `pnpm typecheck` — 62 / 62, 0 TS errors.
- `pnpm -r test` — **413 tests passing** (187 risk-detectors · 73 policy-engine · 60 dlp · 31 e2e security · 27 prompt-injection · 17 core · 10 social · 8 observability).
- `pnpm bench` — 56 / 56 (100 %), 0 failures.
- `node bench/perf-bench.mjs` — p50 ~6 ms, p95 ~10 ms, p99 ~16 ms (typical dev host; under the 50 ms SLO).

## [0.3.0] — 2026-05-13

### Added — User-controlled pause + resume

The companion feature to v0.2's per-call block override: when a user knows exactly what they're doing for a bounded window (running a migration, debugging prod data, working through a known-safe ops window), per-call override is too much friction. v0.3 adds session/user/tenant-scoped pause:

- `shield.pause` — suspends NON-CRITICAL blocks for 1–60 minutes (default 15). Required: written reason ≥ 20 chars. Optional scope (session default; can also pause user-wide or tenant-wide for ops scenarios). Optional `also_enforce_rules` lets you keep specific blocks active even during pause for narrow scoping.
- **CRITICAL rules STILL fire even during pause.** Hard-coded `NEVER_PAUSABLE_RULES` set includes `rm -rf /`, `DROP TABLE` without `WHERE`, prod-deploy without ticket, payment without idempotency, capability-token replay/tamper, offensive-cyber, and prompt-injection-input. The user changes the request, not the verdict.
- **Pause is time-bounded and auto-expires.** Maximum 60 minutes per request. There is no "indefinite off." If the user forgets to resume, scrutiny opens on auto-expiry.
- **Every decision during a pause window** carries a `metadata.pausedState` field with `active`, `scope`, `pauseId`, `msRemaining`, `reason`, and `triggeredBy` so client UIs can show a prominent banner.
- **When pause ends** (auto or manual via `shield.resume`), the session enters **heightened scrutiny** for the next 10 calls — same tightened thresholds as the v0.2 override flow (anomaly z-score 3.0 → 1.5, taint Jaccard 0.30 → 0.15).
- **Audit-logged** at start (severity WARN), on every suppressed block during the window (with the original block reason + rule preserved in `metadata.originalRule` / `metadata.originalAction`), and at end.
- New MCP tools: `shield.pause`, `shield.resume`, `shield.pause_status`.
- 15 new tests in `packages/policy-engine/src/__tests__/shield-pause.test.ts`.

This is a deliberately conservative version of "stop the shield." A malicious actor with access to `shield.pause` could only: suppress non-CRITICAL blocks for up to 60 minutes, with a permanent audit trail, with heightened scrutiny kicking in immediately after, without affecting CRITICAL rules. That's the safety envelope.

## [0.2.0] — 2026-05-13

### Added — Block override + heightened scrutiny (the headline feature)

The hardest design call in any guardrail system is: what happens when the guardrail is wrong? Hard-blocking everything makes the agent unusable in edge cases. Auto-allowing everything makes the guardrail decorative. JAK Shield's answer:

- Every BLOCK decision now carries an **override offer** that says, in plain English, what's being blocked, why, and what the worst case is if the block was correct.
- The user can **accept the risk** via `shield.override_block` with a written reason (≥ 8 chars, audit-logged) and their user id.
- Acceptance mints a **single-use, HMAC-signed override token** AND opens a **heightened-scrutiny window** for the next 5–10 calls (or 15 minutes) on that session.
- Inside the window: anomaly z-score threshold drops 3.0 → 1.5, taint Jaccard threshold drops 0.30 → 0.15, and **any further block is not overridable** (one-strike rule).
- **CRITICAL-class blocks are never overridable.** This includes `rm -rf /`, `DROP TABLE` without `WHERE`, `mkfs`, prod-deploy without ticket, payment without idempotency, capability-token replay, capability-token tamper, and the offensive-cyber rule family. The user has to change the request, not the verdict.
- Override fields are included in the signed canonical form — tampering with `overridable` (e.g. trying to forge an override offer onto a CRITICAL block) invalidates the HMAC at verification.

New code: `packages/shared/src/types.ts` (`BlockOverrideOffer`, `HeightenedScrutinyState`, `ScrutinyWarning`); `packages/policy-engine/src/block-override.ts` (offer builder + never-list); `packages/policy-engine/src/heightened-scrutiny.ts` (session state, TTL, thresholds, tick/warn/end); `packages/policy-engine/src/accept-override.ts` (verifies signature, mints token, opens scrutiny, returns audit note); `packages/mcp-server/src/shield-tools.ts` (`shield.override_block`, `shield.scrutiny_status`, `shield.stand_down`). 17 new tests in `packages/policy-engine/src/__tests__/override-and-scrutiny.test.ts`.

### Fixed — Signature canonicalization bug

`canonical()` in `packages/core/src/sign-decision.ts` previously used `JSON.stringify(obj, Object.keys(obj).sort())`. That form uses the array as a **recursive selector** — at every nesting level — so when the new `override` field was added to the canonical, its nested keys (which weren't in the top-level array) got silently stripped from the signed payload.

Net effect: an attacker could mutate `decision.override.overridable` from `false` to `true` and the HMAC would still validate. Caught by the new override-tampering test. Replaced the array-selector with a manual `stableStringify()` that recurses through objects and arrays, sorting keys at every level. The original simpler tests still pass because they don't exercise nested signed fields, but every new field added to canonical from here forward is actually tamper-evident.

## [0.1.0] — 2026-05-11

Initial public release.

### Added

- **MCP server** with stdio + HTTP transports, exposing 20 `shield.*` tools and 13 protected connectors.
- **Deterministic policy engine** with 8 built-in rules (dangerous shell, dangerous SQL, external-email PII, prod-deploy, payments, social-publish, fs sandbox, browser denylist) and a multi-stage decision pipeline.
- **PII detector v2** — PII types with cryptographic checksum validators (Luhn, Verhoeff, mod-97, ABA, mod-11, CPF/CNPJ, SIN, NRIC, TFN, EIN, IMEI, Bitcoin, Ethereum, IPv6, MAC).
- **Injection detector v2** — 6 stages (standard regex, structural HTML/JSON, Unicode confusables, base64/hex/percent decode, spaced-letter de-spacing, multilingual) with 80+ patterns across 13 non-English languages plus English (EN, ES, FR, DE, IT, PT, RU, ZH, JA, KO, HI, AR, TR, VI).
- **Taint tracker** — MinHash + n-gram fingerprinting, per-session, blocks UNTRUSTED data flowing into sensitive sinks (novel for MCP).
- **Attack-chain detector** — 19 multi-step patterns with data-flow tracking and time-decay weighting.
- **Anomaly detector** — EWMA + z-score, multi-window (1m/5m/1h/24h), per-tenant + per-agent baselines.
- **Capability tokens** — short-lived (60s default), single-use, scope-bound JWTs with HMAC verification + burn-list.
- **Tamper-evident decisions** — HMAC-SHA256 signatures with key-rotation support.
- **Regulatory hints** — PCI DSS, HIPAA, GDPR, CCPA, SOX, FERPA, DPDP signal detection with CFR / GDPR article citations and explicit disclaimers.
- **Observability** — in-process Prometheus metrics (15+ counters/gauges/histograms), `/metrics` endpoint, token-bucket rate limiter, circuit breaker.
- **SaaS foundation** — Multi-tenant data model, password + JWT auth, API keys with scopes, team invitations, encrypted credential vault, billing scaffolding with usage counters.
- **Dashboard** — Next.js 15 with approvals, audit search, analytics, team, API keys, credentials, billing pages.
- **CI workflow** — GitHub Actions that build + test + bench + perf-check on every push.
- **Adversarial benchmark** — labeled scenarios across attack categories.
- **Performance** — p95 well under the 50 ms SLO end-to-end through MCP stdio; varies with host load.
- **`.mcpb` packaging** for one-click Claude Desktop install.
- **Architecture docs**, **deployment docs** (Render / Fly / Vercel / Docker / k8s), **honest self-audit**.

### Security

- Boot-time refusal in `NODE_ENV=production` if dev secrets detected.
- AES-256-GCM at-rest encryption for connector credentials.
- All audit-log writes auto-redact PII before persistence.
- Filesystem connector is sandboxed; shell connector is allowlist-gated.

### Known limitations (open-source release)

- No SOC 2, no external pen-test, no customer reference yet.
- PII detectors are regex+checksum based; an ML-trained classifier is on the Q2 2026 roadmap.
- Injection detectors are rule-based; ML augmentation is on the Q2 2026 roadmap.
- Taint tracking is in-memory single-process; multi-instance persistence is on the roadmap.

[Unreleased]: https://github.com/inbharatai/jak-shield/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/inbharatai/jak-shield/releases/tag/v0.6.0
[0.5.0]: https://github.com/inbharatai/jak-shield/releases/tag/v0.5.0
[0.4.0]: https://github.com/inbharatai/jak-shield/releases/tag/v0.4.0
[0.3.0]: https://github.com/inbharatai/jak-shield/releases/tag/v0.3.0
[0.2.0]: https://github.com/inbharatai/jak-shield/releases/tag/v0.2.0
[0.1.0]: https://github.com/inbharatai/jak-shield/releases/tag/v0.1.0