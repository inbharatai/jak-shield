# JAK Shield

<p align="center">
  <img src=".github/assets/jak-shield-banner.svg" alt="JAK Shield — security policy enforcement for AI agents" width="720" />
</p>

**JAK Shield is a deterministic execution-control and policy-enforcement gateway with an optional GPT-5.6 semantic risk analyst.**

JAK Shield evaluates tool calls before execution, redacts sensitive data, requires human approval for risky actions, blocks defined destructive behaviour, and produces signed audit records. It sits between any MCP-compatible client (or a REST caller) and the real tools you want to protect.

> [!NOTE]
> **OpenAI Build Week provenance:** JAK Shield was the existing deterministic security foundation. During OpenAI Build Week, **Codex running GPT-5.6** was used to upgrade and test the optional GPT-5.6 Responses API analyst and the native Codex MCP integration. Codex and GPT-5.6 did not create the entire pre-existing project, and the model is advisory—not the final enforcement authority. See [Build Week](docs/BUILD_WEEK.md), [Codex integration](docs/CODEX_INTEGRATION.md), and [GPT-5.6 analyst](docs/GPT56_ANALYST.md).

> [!IMPORTANT]
> **Release status: Ready for controlled early testing.**
> The Windows NSIS installer has been built and checksum-verified in GitHub Actions, but the complete install → onboarding → restart → autostart → uninstall-and-restore journey has **not** yet been completed on a clean Windows VM. The installer is currently **unsigned**, so Windows SmartScreen may warn. JAK Shield is a strong open-source security-engine foundation; it is **not** a production-secure hosted gateway. See [Security boundaries and limitations](#security-boundaries-and-limitations).

`v0.6.0` · Open source (MIT) · MCP stdio + MCP HTTP · REST API · Local-first · Windows early-tester build

---

## Badges

[![CI](https://github.com/inbharatai/jak-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/inbharatai/jak-shield/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/inbharatai/jak-shield/badge)](https://scorecard.dev/viewer/?uri=github.com/inbharatai/jak-shield)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%E2%89%A520-339933.svg)](https://nodejs.org)
[![pnpm](https://img.shields.io/badge/pnpm-%E2%89%A59-f69220.svg)](https://pnpm.io)
[![MCP SDK](https://img.shields.io/badge/MCP%20SDK-1.29-6f42c1.svg)](https://modelcontextprotocol.io)
[![Status](https://img.shields.io/badge/status-ready%20for%20early%20testing-yellow.svg)](#security-boundaries-and-limitations)

> Numeric snapshots below (test counts, benchmark, latency) are **verified snapshots**, not live badges — see [Verified engineering snapshot](#verified-engineering-snapshot). Static count badges go stale silently, so they are kept here only for things that change rarely (licence, Node/pnpm floor, MCP SDK major, release status).

---

## Navigation

[Quick start](#quick-start) · [Capabilities](#core-capabilities) · [Floodgate & security levels](#floodgate-and-security-levels) · [Artifact scanners](#artifact-scanners-and-honest-limits) · [Connectors](#connector-families-and-operations) · [Security model](#security-model) · [Test snapshot](#verified-engineering-snapshot) · [Desktop installer](#desktop-installer-status) · [Limitations](#security-boundaries-and-limitations) · [Repo structure](#repository-structure) · [Docs](#documentation) · [Contributing](#contributing) · [Roadmap](#roadmap) · [Licence](#licence-and-responsible-disclosure)

**Community:** [GitHub Discussions](https://github.com/inbharatai/jak-shield/discussions) · [Issues](https://github.com/inbharatai/jak-shield/issues) · [SECURITY.md](SECURITY.md)

---

## Why JAK Shield

- **Deterministic, not probabilistic.** A fixed policy pipeline decides `allow / redact / requires_approval / rewrite / block` *before* a tool runs — a non-bypassable hard block cannot be talked away by the model.
- **Tamper-evident by design.** Every decision is HMAC-SHA256 signed with key rotation; the floodgate trail is a hash-chained ring buffer; `findings[]` are bound into the signed canonical.
- **MCP-native, plus REST.** One engine over MCP stdio, MCP HTTP (Streamable HTTP), and a Fastify REST API — drop it in front of Claude Desktop, Cursor, or a custom agent.
- **Local-first.** Loopback by default; the desktop build runs on your machine, not a hosted gateway you have to trust.

---

## The problem

AI agents and automation tools can call real tools — shells, databases, email, payments, deploy pipelines, public social posts. A wrong, injected, or overly-broad call can delete data, leak PII, send mail to the wrong person, or push to production. The model itself cannot guarantee it will refuse a destructive instruction hidden in fetched content.

JAK Shield puts a deterministic policy gate **between the decision to act and the action itself**, so a tool call is evaluated, redacted, approved, or blocked before it reaches the real connector.

## What JAK Shield does

- Evaluates tool calls through a deterministic decision pipeline and returns one of: `allow`, `redact`, `requires_approval`, `rewrite`, or `block`.
- Blocks a defined set of destructive actions (destructive SQL DDL, dangerous shell, unauthorised production deploys, payments without an idempotency key, etc.).
- Detects prompt-injection and offensive-cyber requests in tool input, in 13 non-English languages plus English.
- Detects and redacts 26 PII types and 12 secret types.
- Tracks untrusted data across calls (taint) and recognises multi-call attack patterns.
- Requires human approval for risky calls and supports a time-bounded, audit-logged **pause** for overridable blocks.
- Provides a **Floodgate** — a one-click lockdown that closes every non-read-only execution path until an admin reopens it.
- Signs each decision (HMAC-SHA256, with key rotation) so audit records are tamper-evident.
- Exposes the same engine over MCP stdio, MCP HTTP, and a REST API, so any MCP client or custom app can use it.

---

## Architecture

```mermaid
flowchart LR
    Client["Agent or automation<br/>Codex · Claude · Cursor · custom app"]
    Entry["MCP stdio / MCP HTTP / REST"]
    Decide["Deterministic decision pipeline"]
    Human["Human approval"]
    Execute["Protected connector"]
    Audit["Signed decision + audit"]
    Scan["Async artifact scanners"]

    Client --> Entry --> Decide
    Decide -->|allow / redact| Execute
    Decide -->|requires approval| Human
    Human -->|approved| Execute
    Decide -->|block| Audit
    Execute --> Audit
    Scan --> Decide
```

`scan()` is asynchronous and runs on-demand for artifacts (tenders, code, URLs, images). `decide()` stays synchronous and fast; it only consumes **pre-computed** scan findings when a caller passes them in. A tool-call decision does not automatically run every artifact scanner.

### Decision flow

The `decide()` pipeline is a sequence of synchronous checks plus post-processing. It is **not** an arbitrary "N-stage engine" — some steps below are post-processing applied to an already-decided result.

```mermaid
flowchart TD
    A["Tool call"] --> B["1. Hard rules (CRITICAL block)"]
    B --> C["2. Injection / offensive-cyber scan"]
    C --> D["3. Taint + 4. attack-chain checks"]
    D --> E["5. Soft rules"]
    E --> F["5.5 Optional precomputed artifact findings"]
    F --> G["6. PII detection + redaction"]
    G --> H["7. Anomaly + 8. RBAC + 9. risk threshold"]
    H --> I["10. Allow"]
    I --> J["Post: security-level / Floodgate gate"]
    J --> K["Post: pause / override / scrutiny"]
    K --> L["HMAC-signed decision"]
```

Risk aggregation: within a detector pack, signals combine by **Noisy-OR** (floored by the max weight×confidence). **Across packs at the case level, aggregation is max-score plus a veto** (a high-score BLOCK finding veto-approves the case) — not Noisy-OR.

---

## 30-second example

A real payload that matches a real rule — `DROP TABLE` is a hard-blocked destructive statement:

```jsonc
// POST /api/evaluate   (decision only; no execution)
{
  "tool_name": "postgres.query",
  "args": { "query": "DROP TABLE users" },
  "context": { "tenantId": "demo", "role": "developer" }
}
```

Representative response (IDs and signatures vary by run; shortened here):

```jsonc
{
  "action": "block",
  "rule": "dangerous-sql",
  "risk": "CRITICAL",
  "reason": "SQL blocked: DROP statement",
  "safeAlternative": "Use a migration tool with admin approval, or scope the change with a WHERE clause.",
  "override": null,                       // CRITICAL blocks are never overridable
  "compliance": ["SOX", "PCI_DSS"],
  "provenance": {
    "decidedBy": "rule:dangerous-sql",
    "aggregateRiskScore": 1.0,
    "evidence": [{ "source": "rule:dangerous-sql", "weight": 1.0, "validators": ["hard-rule"] }],
    "redactedArgs": { "query": "DROP TABLE users" }
  },
  "decisionId": "req_…",
  "signature": "hmac-sha256=…",            // HMAC-SHA256 over the canonical decision
  "signatureKeyId": "current"
}
```

> `safeAlternative` text is shared across all hard-blocked SQL DDL; "add a WHERE clause" is meaningful for `DELETE`/`UPDATE` but not for `DROP TABLE`. This is a known wording bug — see [Limitations](#security-boundaries-and-limitations).

---

## Core capabilities

| Capability | Verified behaviour |
|---|---|
| Deterministic policy rules | 8 built-in rules: `dangerous-shell`, `dangerous-sql`, `external-email-pii`, `production-deploy`, `payment`, `social-publish`, `filesystem-sandbox`, `browser-scrape` |
| Prompt-injection detection | 24 standard + 65 extended heuristic patterns; 13 non-English languages (ar, de, es, fr, hi, it, ja, ko, pt, ru, tr, vi, zh) plus English; 10 offensive-cyber patterns |
| Sensitive-data detection | 27 PII floor types with checksum/format validators (SSN, Aadhaar, PAN, CPF, CNPJ, IBAN, NHS, MRN, …) + 4 NER-only types (person/org names, addresses, medical conditions) via the optional Presidio booster + 12 secret types (AWS/GitHub/Slack/Stripe/OpenAI keys, JWT, PEM, …) |
| Redaction | Redacted payload is carried into the signed decision provenance so downstream callers receive scrubbed args |
| Taint tracking | Untrusted tool output is tracked across calls in a session and flagged when reused in a sensitive sink |
| Attack-chain detection | 19 named cross-call patterns (credential-harvest, recon-then-destroy, select-then-delete, shell-fetch-eval, …) |
| Anomaly detection | Per-tenant, per-agent behaviour baselines |
| Human approvals | Durable approval queue when a backing store is configured |
| Block override | Offered only for explicitly overridable blocks; opens a heightened-scrutiny window. Override tokens are single-use, scoped to `(tenant, rule, args)`, verified + burned on the execute path (P0-4). Burn is **durable** (Prisma `BurnedCapabilityToken` ledger) when `DATABASE_URL` is set, so a restart does not un-burn a token; falls back to in-memory single-process burn in local/CLI mode |
| Pause | Time-bounded (≤60 min, default 15 min), auto-expires, audit-logged; non-bypassable rules keep firing |
| Floodgate | Closes every non-read-only path until admin reopen; signed floodgate audit events |
| Signed decisions | HMAC-SHA256 with current/previous key rotation |
| Artifact scanning | 5 detector packs (see below) |
| Audit & metrics | Audit routes + Prometheus `/metrics` |
| Desktop application | Early-tester Electron/NSIS build (unsigned) |

**Non-bypassable rules vs `RiskLevel.CRITICAL` — these overlap but are not identical.** A rule can be non-bypassable (never overridable, never pausable) while its `risk` field is `HIGH`. For example, `prompt-injection-input` blocks at `HIGH` but is in the never-overridable and never-pausable sets. `dangerous-sql` (DROP/TRUNCATE/GRANT ALL/REVOKE ALL/ALTER USER) blocks at `CRITICAL`. Both are non-bypassable. See `packages/policy-engine/src/block-override.ts` and `shield-pause.ts` for the exact sets.

---

## Floodgate and security levels

Four security levels affect **tool-call decisions** (distinct from policy mode, which affects artifact scanning):

| Level | Behaviour |
|---|---|
| `normal` | No-op; the engine runs unchanged |
| `strict` | HIGH/CRITICAL-risk `allow` decisions escalate to `requires_approval` |
| `paranoid` | Destructive calls hard-blocked; write/external-side-effect `allow`s escalate to approval |
| `floodgate` | Every non-read-only path that would allow/redact/rewrite/approve is flipped to a CRITICAL block until reopened |

Floodgate and security-level changes are **post-processing** applied after the core pipeline, before pause/override, so a lockdown block cannot be lifted by a pause or dismissed by an override.

**Who can change what (verified):**

- REST control plane **does** enforce roles: `POST /api/floodgate/close` requires authentication; `/api/floodgate/level` requires `OPERATOR`; `POST /api/floodgate/reopen` requires `TENANT_ADMIN`.
- MCP control tools **do** enforce their stated roles (P0-5, fixed). `server.ts` invokes `enforceToolRole(def, role)` on the real dispatch path (stdio + HTTP) before any `shield.*` handler runs: `set_security_level`, `override_block`, `pause`, `resume`, `stand_down`, `set_policy_mode`, `set_sector`, `create_watchlist`, `review_case`, `close_floodgate`, `audit_event` require `OPERATOR`; `issue_capability_token` and `reopen_floodgate` require `TENANT_ADMIN`. On MCP HTTP the role is derived from the authenticated API key (`roleFromScopes`); on stdio local mode it is the env-default role. A client cannot self-assert an escalating role (see [Security boundaries](#security-boundaries-and-limitations)).

---

## Artifact scanners and honest limits

Five detector packs, all asynchronous (run via `shield.scan_*` or `POST /api/risk/scan`):

| Pack | Accepted artifact kinds | What it does | When a provider is missing |
|---|---|---|---|
| `tender-risk` | tender text, tender PDF, tender spreadsheet | Heuristic tender-fraud signals | Returns findings from heuristics only |
| `scam` | text, email | Scam/advance-fee pattern detection | Heuristic-only |
| `code-risk` | source code, PR diff | Risky code patterns | Heuristic-only |
| `url-risk` | URL | Reputation/lexical checks | Live lookups return not-configured |
| `deepfake` | JPEG/PNG image bytes | Local image forensics + pluggable deepfake provider | Returns **not assessed** when bytes or a provider are absent |

**Honest limits — what is NOT claimed:**

- No universal audio or video deepfake detection. The deepfake pack analyses decodable JPEG/PNG bytes and a pluggable provider; it explicitly returns "not assessed" when bytes or a provider are unavailable.
- No decoding of arbitrary binary document formats beyond the tender parser's supported types.
- Staged `contentRefId` images are not resolved unless a decoder/provider resolves them.
- A clean media scan is **not** proof of authenticity; local forensic analysis is heuristic.
- When a detector pack throws, the scanner currently **swallows the failure** and adds no finding — a scan that silently failed everywhere can look like a clean all-clear. This is a known issue (see Limitations).

---

## Quick start

### Prerequisites

- Node.js 20 or newer
- pnpm 9 or newer

### Install and build

```bash
git clone https://github.com/inbharatai/jak-shield.git
cd jak-shield
corepack enable
corepack prepare pnpm@9.15.4 --activate
pnpm install --frozen-lockfile
pnpm --filter @jak-shield/approval-gateway prisma generate
pnpm build
```

### 1. MCP stdio (for Claude Desktop / Cursor / VS Code etc.)

```bash
pnpm mcp:stdio
```

### 2. REST API (Fastify, default port 4100, loopback by default)

```bash
# PowerShell — generate high-entropy secrets (recommended even in dev):
$env:JAK_SHIELD_DECISION_HMAC = -join ((1..64) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })
$env:JAK_SHIELD_JWT_SECRET    = -join ((1..64) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })
$env:JAK_SHIELD_COOKIE_SECRET = -join ((1..64) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })
pnpm --filter @jak-shield/api start
```

```bash
# bash equivalent
export JAK_SHIELD_DECISION_HMAC="$(openssl rand -hex 32)"
export JAK_SHIELD_JWT_SECRET="$(openssl rand -hex 32)"
export JAK_SHIELD_COOKIE_SECRET="$(openssl rand -hex 32)"
pnpm --filter @jak-shield/api start
```

> The REST API server starts **only** the Fastify REST service on port `4100`. It does **not** start an MCP HTTP server. The signing assertion rejects default/empty secrets **in production**; development may use fallbacks, but configure high-entropy secrets whenever you verify signatures.

> [!WARNING]
> **Do not set `DATABASE_URL` yet — it currently crashes the API at boot (P0).**
> The audit logger calls a CommonJS `require()` from an ESM runtime, so setting
> `DATABASE_URL` (the durable Postgres audit + auth path) throws
> `ReferenceError: require is not defined` and the process exits before
> `listen`. The commands above intentionally do **not** set `DATABASE_URL`, so
> they boot fine (console audit sink, single-tenant local mode). To use the
> durable Postgres path today, apply fix **PR #86** (or the parallel **#87**)
> locally; both are open and **not yet merged** — see
> [Pending hardening](#security-boundaries-and-limitations). Until one merges,
> JAK Shield runs as a **local, loopback, console-audit** guardrail, which is
> the only profile that is functional as shipped.

### 3. MCP HTTP (Streamable HTTP, default port 4101 — a separate process)

```bash
pnpm mcp:http          # serves /mcp and /mcp/:tenantId on port 4101
```

### 4. Dashboard (Next.js dev server, default port 3000)

```bash
pnpm --filter @jak-shield/dashboard dev
```

### 5. Full development stack

```bash
pnpm dev        # turbo runs all dev tasks in parallel
```

### 6. Docker

```bash
docker compose up --build   # API :4100, MCP HTTP :4101, dashboard :3000
```

### 7. Packaged Windows desktop application

See [Desktop installer status](#desktop-installer-status). The installer is an unsigned early-tester build from GitHub Actions; download the workflow artefact manually.

---

## Installation options

| Method | Status |
|---|---|
| Build from source (above) | Verified |
| Docker Compose | Provided (`docker-compose.yml`, `Dockerfile.api`, `Dockerfile.mcp`, `Dockerfile.dashboard`) |
| Windows NSIS installer | Built + checksum-verified in GitHub Actions (unsigned); see [Desktop installer status](#desktop-installer-status) |
| `npm install -g @jak-shield/mcp-server` | **Prepared for publishing, not yet published** — the package is configured for public npm but no version is currently on the registry |
| Smithery one-click | **Prepared, not yet listed** — `smithery.yaml` and a `.mcpb` manifest exist; the Smithery listing is not verified live |
| `.mcpb` double-click install | The `.mcpb` is built in CI from source on each release (`release-mcpb.yml`) and its **SLSA v1.0 Build Level 3 build provenance** (`https://slsa.dev/provenance/v1`) is published to **GitHub's attestation store** by the first-party `actions/attest-build-provenance` action (sigstore-signed, Rekor-logged) — download the `.mcpb` from the release page and verify provenance with `gh attestation verify jak-shield-<version>.mcpb --repo inbharatai/jak-shield`. The same provenance is **also attached as release assets** on CI-built releases (`<subject>.sigstore.json` sigstore bundle + `<subject>.intoto.jsonl` DSSE provenance envelope, via #82/#83) so OpenSSF Scorecard's Signed-Releases asset-scan detects it; a legacy in-tree `packaging/claude-desktop/jak-shield-0.5.0.mcpb` convenience copy predates CI builds |

Do not present npm/Smithery as currently installable until they are published and verified.

---

## Client integration status

JAK Shield speaks MCP (stdio + Streamable HTTP) and REST, so any MCP-compatible client can connect in principle. "Can connect" is not the same as "integration-tested here."

| Client | Status |
|---|---|
| Claude Desktop | Verified via the install harness (MCP stdio entry written/restored) |
| Custom MCP stdio client | Verified (the transport the harness exercises) |
| Cursor, VS Code, Windsurf, Zed, Goose, Continue, Cline | Configuration examples supplied; **not integration-tested in this repository** |
| Codex | Project-level required STDIO MCP profile; initialization, discovery, evaluate, and proxy hard-block paths are locally integration-tested |
| OpenAI Agents SDK / Responses API, Anthropic API | REST bridge possible; **not integration-tested here** |
| LangChain, LlamaIndex, Mastra, n8n, LibreChat, Gemini, ChatGPT Actions | Theoretically compatible through MCP or a REST/protocol adapter; **not integration-tested here** |

Adapters exist in-tree for `gemini`, `vercel-ai`, and `langchain` (`packages/adapters/`). They are reference integrations; their READMEs note that the `gate()` wrapper does not enforce capability tokens.

---

## Connector families and operations

**13 connector families** exposing **24 registered connector operations**. A registered connector is not necessarily configured — availability depends on credentials and sandbox setup.

| Family | Operations | Credential requirement |
|---|---|---|
| Filesystem | read, write, delete, list | sandbox path |
| Shell | run | local allowlist |
| Gmail | send_email, list_messages, read_email | Google OAuth credentials |
| GitHub | create_issue, create_pr_comment, list_repos | GitHub token |
| Supabase | query, select | Supabase URL + service key |
| Postgres | query | `PG_QUERY_URL` or `DATABASE_URL` |
| Browser | fetch | none |
| HTTP | fetch, post | endpoint-specific |
| Slack | send_message | bot token |
| SMS | send | Twilio credentials |
| Google Drive | list | Google OAuth credentials |
| Webhook | send | endpoint-specific |
| Social | create_draft, list_drafts, publish_with_approval | network credentials for publish |

These are **distinct from the 41 `shield.*` security/control tools** the MCP server exposes. Do not call the 13 families "13 tools" — they expose 24 callable operations.

> **SSRF coverage (post item 10):** `http.fetch`/`http.post`/`webhook.send` block loopback, private-network, cloud-metadata, reserved, and multicast IPv4 destinations; validate redirects; pin the resolved IP into the connection so a second DNS lookup cannot rebind to a private address (HTTP path); and cancel the response stream once it exceeds the body cap. IPv4-mapped IPv6 loopback forms (dotted and hex shorthand) are blocked.
> **Remaining SSRF residual (open, see second-review finding 11):** the HTTPS path cannot SNI-pin without an undici dispatcher, so an HTTPS DNS-rebinding target remains a known open gap; and IPv6 multicast (`ff00::/8`) is not yet blocked (loopback/ULA/link-local are). See [Limitations](#security-boundaries-and-limitations).

---

## Security model

- **Loopback by default.** The REST API binds to `127.0.0.1` unless `SHIELD_API_HOST=0.0.0.0` is set. Docker/cloud exposure must be explicitly secured.
- **Auth-optional local mode** exists for CLI/tests/single-user desktop use. It must **never** be exposed to an untrusted network.
- **Signed decisions.** Every decision is HMAC-SHA256 signed with current/previous key rotation. The floodgate/security-level audit ring buffer is also signed and tamper-evident.
- **Non-bypassable rules.** A defined set of rules (destructive SQL DDL, dangerous shell, prod-deploy, payment, offensive-cyber, prompt-injection, RBAC, attack-chain, taint, floodgate/security-level gates) are never overridable and never pausable.
- **Compliance tags are hints, not certification.** Tags such as `HIPAA`, `GDPR`, `DPDP`, `SOX`, `PCI_DSS` are emitted as regulatory hints. They are not a compliance attestation.
- **Least privilege.** Configured external connectors can create real side effects. Operators must use least-privilege credentials; shell execution is allowlisted but still needs careful configuration; HTTP/webhook destinations should be constrained in production.

See [SECURITY.md](SECURITY.md) for responsible disclosure.

---

## Verified engineering snapshot

Gate numbers as recorded for the **items 1-18 hardening pass** at code commit **`9180caa`** (Node v24.13.0, pnpm 9.15.4, Windows 11; CI-green run `29068460229` on 2026-07-10). The authoritative per-item record + a second-review open-defects table live in [`docs/SECURITY_ENFORCEMENT_VERIFICATION.md`](docs/SECURITY_ENFORCEMENT_VERIFICATION.md). Re-run with `pnpm typecheck && pnpm lint && pnpm build && pnpm test:unit && pnpm bench`.

| Gate | Result |
|---|---:|
| Typecheck | `63/63` tasks |
| Lint | zero warnings (`eslint . --max-warnings=0`) |
| Build | `35/35` tasks |
| Unit tests (root `vitest run`) | **874 passing**, 101 test files, 0 failing |
| Security suite (`tests/` vitest) | **308 passing**, 36 test files (a subset of the 874 above — not added) |
| Adversarial benchmark | `56/56` scenarios, 0 failures |
| Install harness (`apps/desktop/tests/install-e2e.mjs`) | `21 PASS / 3 BLOCKED / 0 FAIL` (prior run 2026-07-07, not re-run at this commit) |
| Dependency audit (`pnpm audit` + `--prod`) | `0` known advisories |
| Decision latency SLO | p95 **below 50 ms** in the repository benchmark |

**What the "874 tests" number means:** the single root `pnpm test:unit` (`vitest run`) pass across the whole repository. The `tests/` security suite (308) and the per-package workspace runs are subsets of this run and are **not** added into it. The security suite grew from 45 → 308 across the security-enforcement work (P0-1 … P1-22 hostile re-verification) + the items 1-18 hardening pass; the full finding-to-code matrix is in [`docs/SECURITY_ENFORCEMENT_VERIFICATION.md`](docs/SECURITY_ENFORCEMENT_VERIFICATION.md).

**Latency — three distinct measurements, not merged:**

- In-process `decide()` latency: p95 **1.46 ms** (1000 iterations, ~1402 rps). This is what the benchmark measures.
- HTTP loopback latency: not measured here (adds Fastify + JSON + loopback overhead).
- Full MCP round-trip latency: not measured here (adds transport + framing).

The "p95 below 50 ms" SLO refers to the in-process decision path. Do not read it as a guarantee of observed latency on every host.

---

## Desktop installer status

Compact release-status box (the full build report lives in `apps/desktop/release/BUILD-REPORT.md` and the workflow run):

| | |
|---|---|
| Workflow | `Package (Windows NSIS)` on `windows-latest` |
| Successful run | ID **28876079371** (2026-07-07), source commit `6b6fe0c` |
| Installer file | `JAK Shield Setup 0.6.0.exe` |
| Size | 158,648,649 bytes (~158 MB) |
| SHA-256 | `40714F5718172503A9F11996451EE6F3EF5DAC594950A1AB452D01924A94FF3E` |
| Electron | ^43 · Portable Node bundled: v22.23.1 |
| Dashboard bundled | yes (standalone) · MCP stdio bundle: yes |
| Bundled API verification | booted from the esbuild bundle and gated a `DROP TABLE` call → `block`; audit signatures valid |
| Code signing | **not configured** — installer is unsigned; Windows SmartScreen may warn |
| Artefact location | GitHub Actions workflow artefact (30-day retention) — **not** attached to a GitHub Release |
| Clean Windows VM install → restart → autostart → uninstall-and-restore | **not yet completed** |

```text
Windows installer: successfully built and checksum-verified in GitHub Actions.
Code signing: not configured; SmartScreen may warn.
Clean Windows VM installation, restart, autostart and uninstall restoration: not yet completed.
Current status: Ready for controlled early testing.
```

The 24-step install harness covers the engine + filesystem journey (21 PASS). The 3 BLOCKED steps — tray icon + approval popup render, first-run onboarding window, and the real NSIS install/uninstall on a clean VM — require a graphical desktop / clean VM this environment cannot provide. They are listed as BLOCKED, not passed.

---

## Security boundaries and limitations

JAK Shield has a substantial, technically interesting security engine. It is **not yet safe for public hosted deployment or unrestricted agent use.** The execution-authorization path has been substantially closed on the real code path this release (P0-1 … P1-22), but several **durability, concurrency, and hosted-only** gaps remain, plus a set of correctness/hardening items that were out of scope. The full finding-to-code matrix with real-path test evidence is in [`docs/SECURITY_ENFORCEMENT_VERIFICATION.md`](docs/SECURITY_ENFORCEMENT_VERIFICATION.md); the original audit with file:line evidence is in `docs/README_AUDIT.md`.

### Pending hardening — open, unmerged PRs (verified 2026-07-14, `main` @ `49f56c1`)

The following focused fixes are written, locally tested, and open as pull requests, but are **not merged** and are therefore **not in `main`** — do not assume they are in effect. Per the release mandate each awaits an **independent second-maintainer review + green `build-test-bench` / CodeQL / Dependency-Review** before merge; the author does not self-merge.

| PR | branch | defect it closes | status |
|---|---|---|---|
| **#86** | `fix/audit-prisma-esm-p0` | **P0 boot crash** with `DATABASE_URL` (ESM `require is not defined` in the audit logger) — blocks every Postgres-backed profile. Adds an ESM-safe static import + a real-Postgres boot test. | open, CI green, **not merged** |
| **#87** | `fix/audit-prisma-esm-boot` | the same P0, a **parallel fix by another maintainer** | open — **reconcile with #86: merge one, close the other** (two divergent P0 fixes should not both land) |
| **#88** | `fix/redact-args-secret-leak-p13-1` | **P13-1**: a secret co-occurring with PII leaked in the response-side `redactedArgs` (the `decide()` REDACT branch redacted PII only); now redacts secrets on top of v2-PII. | open, CI green, **not merged** |
| **#89** | `fix/risk-mutation-role-gates-p4-2` | **P4-2**: risk control-plane mutations (`policy-mode` set, `watchlists` add/replace) were authenticated but **not role-gated** — now require `OPERATOR+` / `TENANT_ADMIN`. | open, CI green, **not merged** |
| **#90** | `fix/audit-chain-cross-process-p4` | **cross-process audit-chain fork**: a 2nd process committing the same tenant head silently forked the durable chain. Adds `@@unique([tenantId, prevHash])` + a sink `AuditChainConflictError` + a logger retry-and-relink loop. **Stacked on #86** (the Prisma path only boots after #86), so CI is deferred until #86 merges and this rebases onto `main`. | open, local gate green, CI deferred (stacked), **not merged** |

**Already on `main` (verified this pass, no PR needed):** the floodgate / security-level state is **per-tenant on the hot path** — `applySecurityLevelGate` resolves `req.context.tenantId` → `getSecurityLevel(tenantId)` (`packages/policy-engine/src/security-gate.ts:66-67`), and the floodgate/diagnostics routes pass the caller's tenant; one tenant's lockdown no longer affects another. (This was previously listed as open item 13; it is resolved on `main`.)

**Still human-gated (not auto-built, and not faked):** a real **multi-process audit-chain soak** under load — the #90 fix is proven *deterministically in one process* against the real `@@unique` constraint (constraint rejects the fork, sink throws, logger re-links, durable chain verifies), **not** under multi-process contention; a **clean-VM Windows installer journey** (`docs/RELEASE_VM_TEST_RUNBOOK.md`); an **independent pentest** (`docs/PENTEST_SCOPE.md`); SOC 2 / CII-Best-Practices attestation. These are owner-funded human gates, not code. No SOC 2, no completed pentest, no clean-VM acceptance is claimed.


**Resolved on the real execution path this release (with real-path tests):**

1. **REST execution + approval routes are authenticated.** `POST /api/evaluate` and the approval routes carry `preHandler: resolveAuth`; `tenantId`/`userId`/`role` come from the verified session, not the body; wrong-tenant decide → 404 (no existence leak). *(P0-1, resolved.)*
2. **Approval grants are signed, short-lived, single-use, scoped.** `tryHonorApprovalGrant` consumes a grant bound to `(tenant, tool, argsHash, approvalId)` on the real execute path; modified args → BLOCK `args_mismatch`; cross-tenant grant → BLOCK. *(P0-3, partial — `decisionId` is signed but not yet verified at execute; the REST→execute chain is proven in two files, not one e2e test.)*
3. **Override tokens are consumed.** `verifyCapability` burns the single-use override token on the execute path; replay → second BLOCK. *(P0-4, partial — burn is now durable when `DATABASE_URL` is set via the `TokenConsumptionStore` from review item 8, in-memory only in local/no-DB mode; scrutiny side-effects proven at unit level, not through the real execute path.)*
4. **MCP control tools enforce their roles.** `enforceToolRole` gates every `shield.*` handler on the real dispatch path; on HTTP the role is derived from the API key (`roleFromScopes`); a client cannot self-assert an escalating role. *(P0-5, partial — no live MCP HTTP round-trip test yet; handler/gate-level proof only.)*
5. **SSRF network policy on real connectors.** `browser.fetch`, `http.fetch/post`, `webhook.send` route through `fetchWithNetworkPolicy` (scheme/host/redirect guards, private-network + metadata-host block). *(P0-6 / P1-21, resolved.)*
6. **`check_approval` + taint are tenant-isolated.** `check_approval` returns `not_found` when `rec.tenantId !== ctx.tenantId`; the taint store is keyed by `${tenantId}:${sessionId}`. *(P0-7, partial — no live HTTP A/B test; durable *settings* tenant isolation still needs `DATABASE_URL`, see item 20.)*
7. **Connector credential runtime is scoped.** `withCredentialScope` / `getConnectorCredential` prevent cross-scope credential access on the real connector path; tenant secrets are no longer blanket-written to global `process.env` for the hosted path. *(P0-8, resolved.)*
8. **Filesystem sandbox uses real `realpath`.** Path-traversal / symlink-escape / absolute-path egress is blocked on the real connector execution path. *(P1-11, resolved.)*
9. **Capability tokens are the mandatory boundary for high-risk execution.** `decideCapTokenEnforcement` is **default-ON in production** (opt-in elsewhere, `=0` opt-out, per-call override); `assertCapabilityPolicyReady` fails the boot **closed** in production when the cap-token secret is the dev default; REST `/api/evaluate` and `shield.proxy_tool_call` forward `capability_token`; a 50-simultaneous-presentation test proves exactly one execution. *(P1-18, partial — burn is now durable when `DATABASE_URL` is set via the `PrismaTokenConsumptionStore` from review item 8, in-memory only in local/no-DB mode; the live MCP HTTP round-trip is now covered by `tests/security/mcp-http-isolation.test.ts` from review items 13/14.)*
10. **Risk-case signatures cover `findings[]`.** `findingsHash` + `findingsCount` + `canonicalVersion` are bound into the signed canonical; drop-all-to-`[]` invalidates; NaN/Infinity refused at sign time; a frozen golden vector pins the canonicalization. *(P1-19, resolved.)*
11. **HKDF domain-separated signing keys.** Decision/JWT/cookie/audit/cap-token subkeys are derived via HKDF with versioned labels `jak-shield/v1/${label}`; a cross-implementation KAT pins the desktop inline copy byte-identical to the pure core derivation. *(P1-22, resolved.)*
12. **`http`/`webhook` response bodies are capped.** Both now pass `maxBytes` + `timeoutMs` to `fetchWithNetworkPolicy` (memory-exhaustion vector closed; `browser.fetch` already capped at 200 KB). *(README item 21, resolved.)*

**Still open / release-blocking (do not host multi-tenant or expose to untrusted networks yet):**

13. **Floodgate/security-level state is per-tenant on the hot path.** `getSecurityLevel(tenantId)` / `getFloodgateStatus(tenantId)` resolve per-tenant overrides, and `applySecurityLevelGate` uses `req.context.tenantId` (`packages/policy-engine/src/security-gate.ts:66-67`); the floodgate/diagnostics routes pass the caller's tenant. One tenant's lockdown no longer affects another. *(Item 13, resolved on `main` — verified 2026-07-14; previously listed as process-global, which was stale.)*
14. **Scanner silently swallows detector-pack failures** (a failed scan can look clean).
15. **Generic audit log is signed + per-tenant + durable, and high-risk execute is fail-closed.** The audit hash chain is now per-tenant (`lastHashByTenant`), persisted across restart (boot hydration via `lastEntryForTenant` + the Prisma sink now stores `prevHash`/`hash`), and a high-risk (DESTRUCTIVE / EXTERNAL_SIDE_EFFECT) connector requires a durable fail-closed audit ack BEFORE it executes — no ack, no execution (rule `audit-fail-closed`). The broad operational log stays fail-open by design (an audit-store outage must not break tool execution or block an emergency floodgate close). *(P1-10 + review item 12, resolved; operational fail-open is deliberate, not a gap.)*
16. **Desktop health poll** keeps a down service marked `running`; restart no-ops on an already-exited crashed process.
17. **Fixed desktop ports** (4100/3000) with no startup collision detection.
18. **Dangerous-SQL `UPDATE` regex** false-positives `UPDATE … WHERE …` (greedy `.+` + end-anchored lookahead); the DROP safe-alternative says "add a WHERE clause", which is meaningless for `DROP TABLE`.
19. **Rate limiter** keys off the spoofable `x-forwarded-for` header, and the global limit hook runs before route auth.
20. **API-key and invitation revocation** delete by global id without tenant scoping (team-member removal is correctly tenant-scoped).
21. **A `TENANT_ADMIN` can self-upgrade the tenant plan** via `/api/billing/change-plan` (no `NODE_ENV`/platform-admin/Stripe gate).
22. **MCP policy settings (watchlists, policy mode) are tenant-keyed for non-base tenants**, but the durable layer (InMemory/JsonFile) ignores `tenantId` — per-tenant durable isolation requires `DATABASE_URL` (Prisma partitions correctly). *(P1-20, partial.)*

**Partial / hosted-hardening gaps — closed this pass (review items 1-18):**

- **Single-use burn is durable** (review item 8) — `PrismaTokenConsumptionStore` replaces the in-memory `BURNED` Map when `DATABASE_URL` is set; a burned single-use cap token stays burned across a restart (the in-memory Map was lost on reboot → replayable). Proven in `tests/security/cap-token-durable-burn.test.ts`. The in-memory store remains the local/no-DB fallback.
- **Durable approval consume is atomic** (review item 7) — `consume(id, tenantId)` is a tenant-scoped atomic `updateMany` (Prisma) / `proper-lockfile` inter-process lock (file queue) / single-process filter (in-memory); 50-100 parallel replays of the same grant yield exactly one execution. Proven in `tests/security/approval-consume-concurrency.test.ts` against all three queue variants.
- **Live MCP HTTP A/B round-trip** (review items 13 + 14) — `tests/security/mcp-http-isolation.test.ts` boots the real `createMcpHttpServer` on an ephemeral port and drives two tenants / two roles / the 401/403/413/405/415/404 gates over real HTTP. The MCP HTTP gateway also defaults to loopback, refuses to boot unauthenticated on 0.0.0.0, caps the request body (413), restricts methods/content-types, sets slow-client timeouts, bounds + expires the per-tenant transport cache, and propagates tenant context via `withTenantContext`.
- **§11 fail-closed destructive execute path** (review item 12) — a high-risk connector requires a durable audit ack before executing; if the audit store is unavailable the call is BLOCKed (`audit-fail-closed`), not executed unaudited. See item 15 above.

**Still open — two kinds of remaining work, not one:**

- **Second-review open code defects (2026-07-10)** — a second external review of `main` @ `9180caa` (verified against the code; see `docs/SECURITY_ENFORCEMENT_VERIFICATION.md`) found release-blocking defects (most now fixed and merged at `main` @ `a07f62d` — see the 2026-07-14 update below; the few that remain are listed under **Still open**): unauthenticated hosted control/info REST routes (cross-tenant audit read via `?tenantId=`, unauth policy/watchlist mutation, `/api/local` config writes, `/api/diagnostics` secret/path leak, plus open `/api/stream/approvals` + `/api/risk/*` + `/api/policies`); approval records not cryptographically bound to the reviewer's view (caller-supplied `argsHash`/`argsRedacted`); non-atomic `decide()` + global `expireStale()`; fail-open Floodgate + audit hydration; audit chain forking under **cross-process** concurrency (same-process per-tenant serialization was fixed by PR #52) + `ConsoleAuditSink` making the item-12 fail-closed gate a no-op; 64-bit + weakly-canonicalized **token** hashing (the approval **action** argsHash is now full 256-bit domain-separated SHA-256 via PR #50; only the capability/override-token args-binding hash remains 64-bit — see the 2026-07-13 update below); MCP boot latch + narrow bind guard + per-tenant transport cache + predictable session ids; shell not actually disabled on desktop; unresolved HTTPS DNS-rebinding + IPv6 multicast gap. These were open **code** work (most now closed at `main` @ `a07f62d` — see the 2026-07-14 update below); the remaining "not production-ready" caveat is not limited to human-run gates.
- **Round-2 status update (2026-07-14, verified against `main` @ `a07f62d`):** all eight review phases were performed. As of this commit the majority of the round-2 code defects are **fixed and merged**; only the held local work + sign-off-gated items remain (listed under **Still open** below).
  - **Merged to `main`** — the SSE approval stream (`/api/stream/approvals`) is authenticated + tenant-scoped (PR #61); the manual approval-lodging route derives `argsHash` + the redacted summary **server-side**, ignoring client-supplied values (PR #62); HTTPS fetches are pinned to validated DNS addresses (PR #60); IPv6 multicast SSRF targets are blocked (PR #57); `/api/diagnostics` is `resolveAuth` + `TENANT_ADMIN`-gated. The approval **action** argsHash is full 256-bit domain-separated SHA-256 (`packages/core/src/hash.ts`, PR #50). Same-process per-tenant audit-chain write serialization is in place (`packages/audit-log`, PR #52).
  - **Merged to `main` (PR #63, commit `77f8e7b`)** — MCP HTTP gateway: per-transport session IDs are UUIDv4 from `node:crypto` (was `Date.now()`+`Math.random()`); the bind guard refuses IPv6 `::`/`::0` wildcards with auth off (not just IPv4 `0.0.0.0`); the boot-once latch is set only on success (a failed boot no longer silently skips boot forever).
  - **Merged to `main` (2026-07-13/14, PRs #65–#73 + #74 + #75)** — the remaining in-lane code defects (#65–#73) plus two supply-chain attempts (#74, #75) were drained into focused PRs and merged at `main` @ `a07f62d`. (#74 was subsequently reverted — see the OpenSSF note below.) **Honesty note on process:** the `main` ruleset (id `18870358`) originally required ≥1 approving review from a second account, which deadlocked a single-maintainer repo (the PR author cannot self-approve). The maintainer relaxed `required_approving_review_count` to `0` (keeping strict status checks, `enforce_admins`, linear history, no force-push/deletion) and designated the AI reviewer as the code reviewer in lieu of a third-party maintainer. Each PR was re-examined for correctness/security, rebased onto the latest `main`, and squash-merged only after the three required status checks (`build-test-bench`, `Analyze JavaScript and TypeScript`, `Review dependency changes`) re-ran green on the rebased head. Merge commits: #63 `77f8e7b`, #65 `873cecd`, #66 `d575667`, #67 `9517f20`, #68 `13da32f`, #69 `abe43fb`, #70 `cd49b5e`, #71 `b06af65`, #72 `191d4aa`, #73 `a07f62d`, #74 `524abe9` (reverted), #75 `5794edf`. Mapping each PR to the defect it closed:
    - **#65 — route auth** (merged `873cecd`) authenticates `POST /risk/scan`, `POST /risk/verify`, `GET /risk/policy-modes`, `GET /policies`, `GET /policies/:name` (the *Route auth* item). The red `CodeQL` results-gate on #65 was a documented false positive on `/verify` (the route is globally rate-limited at `apps/api/src/server.ts:88-98`); it is NOT a required check.
    - **#66 — `expireStale()` tenant-scoped** (merged `d575667`) scopes the sweep to the caller's tenant across the prisma/memory/file queues + route (the `expireStale()` half of the *Tenant isolation* item; cross-tenant isolation regression added).
    - **#67 — Floodgate fail-closed (D3/D5)** (merged `9517f20`) makes security-state tightening awaited + fail-closed, hydration throw on read failure, unknown persisted level → floodgate, prisma base-load validates, and the `/floodgate` control routes return 500 on durable-flush failure (closes the *fail-open Floodgate / audit hydration* item).
    - **#68 — capability/override-token full SHA-256 + v1 reject** (merged `13da32f`) replaces the 64-bit non-domain-separated args-binding hash with full 256-bit domain separated `jak-shield:capability-action:v2\0…`, adds a `v:2` claim, and rejects v1 tokens by default (`JAK_SHIELD_CAP_TOKEN_ACCEPT_V1=1` opts into a short migration window) — closes the *Token hash width* item. Removal of the v1 flag is tracked as a follow-up (default disabled, documented window, v1 keeps short TTL).
    - **#69 — `/metrics` OPERATOR+ gate** (merged `abe43fb`) authenticates the public, unrate-limited Prometheus scrape endpoint (an additional public-endpoint finding not in the original round-2 list).
    - **#70 — `/api/audit` fail-closed + cross-tenant query override removed** (merged `cd49b5e`) switches the route to `resolveAuth` and drops the `?tenantId=` query-param fallback so an authenticated caller can never read another tenant's audit log (closes the *Closed in hosted mode but fragile* item at the code level, not just via `optionalAuth`'s fail-closed delegation).
    - **#71 — shell child-env sanitization** (merged `b06af65`) passes a fixed allowlist of non-secret env vars (PATH/locale/temp/home/Windows roots) to the `execFile` child so a connector child can never read `JAK_SHIELD_*_SECRET`/`DATABASE_URL`/API keys even if an operator allowlists `env`/`python`/`node`; also reads `SHIELD_SHELL_ALLOWLIST` at execute time (was module-load).
    - **#72 — desktop shell-disable wired** (merged `191d4aa`) sets `SHIELD_SHELL_ENABLED=false` in `ServiceManager.apiEnv()` so an agent on a user's machine cannot spawn processes (closes the *desktop shell-disable wiring* item — the connector's own doc previously claimed this was set but it was not wired).
    - **#73 — durable audit-sink boot guard** (merged `a07f62d`) makes `assertDeploymentProfileReady` fail-closed when a non-desktop profile has neither `DATABASE_URL` nor `JAK_SHIELD_DATA_DIR` (no silent `ConsoleAuditSink` fallback on a self-hosted/hosted server); `SHIELD_ALLOW_CONSOLE_AUDIT=1` opts in for self-hosted operators with an external log aggregator — a deliberate **lower-assurance** exception, not high-assurance enterprise mode (high-assurance self-hosting requires a durable sink and rejects this flag; audit durability should be surfaced in readiness/health reporting).
    - **#74 — Scorecard `administration: read` (reverted)** (merged `524abe9`, then reverted in the follow-up fix PR — `administration` is not a valid GITHUB_TOKEN permission key and broke the workflow) and **#75 — SLSA build-provenance release workflow** (merged `5794edf`, forward-looking only — raises `Signed-Releases` as CI-built releases accumulate). **v0.6.0 was cut this pass and now carries SLSA provenance** — its first run (run 29306200747) failed because the legacy third-party `slsa-framework` reusable workflow's `upload-assets` step broke against GitHub's immutable releases (~March 2026); **#79 replaced it with the first-party `actions/attest-build-provenance@v4.1.1` action**, which publishes SLSA L3 provenance (`https://slsa.dev/provenance/v1`) to GitHub's attestation store (sigstore-signed, Rekor-logged). Verified: `gh attestation verify jak-shield-0.6.0.mcpb --repo inbharatai/jak-shield` succeeds. **#82** then attached the sigstore bundle as a `<subject>.sigstore.json` release asset and **#83** attached the DSSE provenance envelope as a `<subject>.intoto.jsonl` release asset (both via `gh release upload --clobber`, which works on immutable releases), so OpenSSF Scorecard's Signed-Releases asset-scan detects the provenance — this lifted `Signed-Releases` from 8 to **9** (see the OpenSSF Scorecard note below). See the OpenSSF Scorecard note below.
  - **No longer blocked — held local work, not yet PR'd** (were blocked by Rule #13 overlap with #65/#66, which are now merged): the `decide()` `status:PENDING` compare-and-set + tenantId (the other half of the *Tenant isolation* item); the risk-mutation **role** gate (authorization, not just the authentication #65 added) on `risk.ts`; the `consume()` single-use expiry clause. These are next to rebase + open as focused PRs.
  - **Sign-off-gated (not auto-built — human decision required):** the **multi-process audit-chain soak** (the `@@unique([tenantId, prevHash])` + retry-and-relink *code* is open as PR #90, but the load soak under real multi-process contention is a human gate) and the fuller DB atomic-sequence-column + transaction approach; OIDC + secrets/KMS; independent pentest. These are listed under the pre-production human-run gates below.
  - **Still open (verified against `main` @ `a07f62d`, with exact paths)** — only these remain at the code level:
    - *Tenant isolation:* `decide()` in `packages/approval-gateway/src/prisma-queue.ts:56-67` is a plain update, not a `status:PENDING` compare-and-set (concurrent decides can race) — held local work, not yet PR'd. (`expireStale()` cross-tenant sweep is now closed by #66.)
    - *Approval consume expiry:* the `consume()` single-use path does not yet enforce a per-grant expiry clause inside the transaction — held local work, not yet PR'd.
    - *Risk-mutation authorization:* `risk.ts` mutation routes are now authenticated (#65) but not yet gated to the correct role (OPERATOR+/TENANT_ADMIN) — fix is open as **PR #89** (`fix/risk-mutation-role-gates-p4-2`, CI green), **not merged**; awaits second-maintainer review.
    - *Audit chain:* same-process per-tenant write serialization is fixed (PR #52); **cross-process fork detection + recovery** is open as **PR #90** (`fix/audit-chain-cross-process-p4`, stacked on #86) — it adds `@@unique([tenantId, prevHash])` + a sink `AuditChainConflictError` + a logger retry-and-relink loop, proven deterministically in one process against real Postgres (constraint rejects the fork, sink throws, logger re-links, durable chain HMAC-valid). It is **not merged** and a real **multi-process soak under load is still a human gate** (not claimed). The fuller DB atomic-sequence-column + transaction approach remains un-built. The `ConsoleAuditSink` fallback is now fail-closed at boot for non-desktop profiles (#73); desktop-local still allows the console sink (local dev).
    - *(Closed this pass: route auth #65, token-hash width #68, fail-open Floodgate #67, desktop shell-disable #72, `/metrics` auth #69, `/api/audit` cross-tenant #70, shell child-env #71, MCP HTTP hardening #63.)*
  - **Closed at the code level by #70** — the audit `?tenantId=` query-param fallback is removed and the route uses `resolveAuth` (PR #70, merged `cd49b5e`), so an authenticated caller can no longer read another tenant's audit log. The `optionalAuth` naming remains in the code as a lower-assurance convenience wrapper (it delegates to `resolveAuth` and 401s unauthenticated callers when `SHIELD_AUTH_OPTIONAL` is unset); it is not used on the audit route after #70.
  - **OpenSSF Scorecard (honest, 2026-07-14, fresh run on `main` @ `01e9b0d`, generated 05:51 UTC)** — aggregate **7.5** (engine v5.3.0; up from 7.4 on `fb66f86`, itself up from the 7.1 baseline on `c0f3df2`). The rise this pass is real and comes from **`Signed-Releases` 8 → 9**: #82 attached the sigstore bundle as a `<subject>.sigstore.json` release asset and #83 attached the DSSE provenance envelope as a `<subject>.intoto.jsonl` release asset on the CI-built releases (v0.4.0 and v0.6.0), both via `gh release upload --clobber` (which works on GitHub's immutable releases, unlike the legacy `softprops/action-gh-release` path that broke). The fresh run reports Signed-Releases reason: *"4 out of the last 4 releases have a total of 6 signed artifacts"* — v0.4.0 and v0.6.0 each carry a `.sigstore.json` (signature) **and** a `.intoto.jsonl` (SLSA L3 provenance); v0.3.0 and v0.5.0 (locally-built, predate CI builds) carry only a `.sigstore.json`. It is **9, not 10**, because Scorecard awards 10 only when *every* release in the trailing window carries provenance (`*.intoto.jsonl`) — and the two locally-built releases cannot get genuine SLSA build provenance (provenance is generated *during* the CI build; it cannot be back-filled onto an artifact built on a developer machine). `Signed-Releases` reaches 10 only as CI-built, provenanced releases age the locally-built v0.3.0/v0.5.0 out of Scorecard's trailing window. The earlier rise from 7.1 → 7.4 came from enabling **classic branch protection** on `main` (lifted `Branch-Protection` 0 → 4). A prior change (#74) tried to add `administration: read` to the Scorecard job — that key is **invalid for the GITHUB_TOKEN**, so GitHub rejected the workflow with HTTP 422; #74 was reverted and the GITHUB_TOKEN reads classic branch protection fine without an `administration` grant. Per-check reality from the latest run: `Code-Review` **0** (0/30 approved changesets — no reviews required under solo-merge), `Maintained` **0** (repo < 90 days old — time-gated), `CII-Best-Practices` **0** (owner must register + attest at bestpractices.dev), `Contributors` **3** (single org), `Signed-Releases` **9** (above), `SAST` **9** (CodeQL runs on push/PR/schedule but not every commit), `Branch-Protection` **4** (above), `Packaging` **-1** (excluded from the aggregate — no publishing workflow). Everything else **10**: Dependency-Update-Tool, Dangerous-Workflow, Security-Policy, Binary-Artifacts, Token-Permissions, Pinned-Dependencies, Fuzzing, License, Vulnerabilities, CI-Tests. **No check was gamed or faked.** The OpenSSF badge at the top of this README is the live, auto-updating `api.scorecard.dev` badge (it renders the real current score and refreshes on each published run). **Honest ceiling this pass — why "above 9" is NOT reachable now without faking (which is forbidden):** the four checks still below 8 are all gated by time, organization, or human attestation, not by code. (1) `Maintained` 0 → 10 needs repo age > ~90 days (time-gated). (2) `Contributors` 3 → 10 needs a second *unaffiliated* contributor org (org-gated, an owner action). (3) `Code-Review` 0 → 10 needs a history of *approved* changesets, which only accumulates after a real second approver is added and reviews begin (time-gated after an owner action). (4) `CII-Best-Practices` 0 → 10 needs a human-attested "passing" badge at bestpractices.dev, which in turn needs a completed independent pentest (`docs/PENTEST_SCOPE.md` exists; the test is an owner-funded human gate). The reachable-honest moves this pass are: **re-enable required reviews with a real second approver** (reverses the solo-merge relaxation, lifts `Branch-Protection` 4 → ~8–10 and starts `Code-Review` climbing off 0 — but on a single-maintainer repo this **deadlocks all merges until a real second collaborator is added**, since GitHub cannot accept the AI reviewer as a second approver), and **submit the CII badge at "in_progress"** (owner action at bestpractices.dev, lifts `CII-Best-Practices` 0 → 5). Those two together move the aggregate to ~7.7–8.0; combined with `Maintained` aging in at 90 days the aggregate crosses 8.0 honestly. Reaching **> 9** further needs `Contributors` (second org) and `CII "passing"` (pentest) — both genuine owner-funded human actions, not code. Until those land, **~8.0 is the honest session ceiling and > 9 is not honestly reachable**, so it is not claimed. **Decision recorded 2026-07-14:** the maintainer is **holding the solo-merge relaxation in place** for now (`Branch-Protection` stays at 4, no deadlock) rather than deadlocking all merges; the reversal (required reviews + code-owner + last-push approval) is **deferred until a real second human collaborator is added** to the repo, at which point a fresh Scorecard run will measure the higher `Branch-Protection`/`Code-Review` scores honestly — not before. Submitting the CII Best Practices badge at "in_progress" likewise remains an owner action at bestpractices.dev. A CII Best Practices attestation draft (`docs/CII_BEST_PRACTICES_ATTESTATION_DRAFT.md`) is prepared but not yet submitted — submission is an owner action at bestpractices.dev.
- **Pre-production human-run gates** (in addition to the code work above):
  - **Clean-VM installer journey** (review item 17) — `docs/RELEASE_VM_TEST_RUNBOOK.md`. Env-blocked (GUI VM + Developer Mode + real reboot); a human-run gate, not a test.
  - **Independent pentest** (review item 18) — `docs/PENTEST_SCOPE.md`. Env-blocked (independent tester + provisioned hosted deployment); a human-run gate, not a test.

**Also not claimed:** no SOC 2 certification; no completed independent penetration test; no clean-VM desktop acceptance test; compliance tags are hints; deterministic rules are not a replacement for an independent security review; a clean media scan is not proof of authenticity. The round-1 code-level findings (review items 1-18) are resolved with real-path tests and merged to `main` @ `9180caa`; the round-2 defects found by the subsequent review are **mostly resolved and merged at `main` @ `a07f62d`** (PRs #57, #60, #61, #62, #63, #65–#73, #75; #74 merged-then-reverted), with only the held local work + sign-off-gated items remaining (see **Still open** above).

The original 22-item audit with file:line evidence lives in `docs/README_AUDIT.md`; the post-fix finding-to-code matrix with real-path test evidence lives in [`docs/SECURITY_ENFORCEMENT_VERIFICATION.md`](docs/SECURITY_ENFORCEMENT_VERIFICATION.md).

---

## Repository structure

```text
apps/
  api/            Fastify REST API (port 4100) — decisions, approvals, floodgate, billing, auth
  dashboard/      Next.js 15 operational dashboard (port 3000)
  desktop/        Electron + NSIS early-tester build + service manager
  extension/      Browser extension (navigation/URL scanning; see its README for current scope)
  demo-agent/     Example agent wiring
packages/
  mcp-server/     MCP stdio + HTTP server, 41 shield.* tools
  policy-engine/  decide() pipeline, 8 rules, pause/override/scrutiny, security gate
  risk-detectors/ 5 detector packs, scan()/aggregate(), security-level/floodgate state
  prompt-shield/  injection + offensive-cyber detection
  dlp/            PII (27 floor + 4 NER-only) + secret (12) detection and redaction
  core/           decision constructors, HMAC signing, capability tokens
  auth/           credentials, api-keys, invitations, passwords
  audit-log/      per-tenant signed audit hash chain (durable when DATABASE_URL set; see item 12)
  approval-gateway/  approval queue (Prisma)
  openai-classifier/  optional escalate-only classifier
  observability/  Prometheus counters
  connectors/     13 connector families (24 operations) + registry + bundle
  adapters/       gemini, vercel-ai, langchain reference adapters
  shared, pr-review
bench/            56-scenario adversarial benchmark + latency
tests/            security suite (308 tests — P0-1 … P1-22 + items 1-18 real-path enforcement)
packaging/        claude-desktop .mcpb bundles
.github/workflows/ ci.yml, package.yml, jak-shield-pr-review.yml
```

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Deployment](docs/DEPLOYMENT.md)
- [Packaging](docs/PACKAGING.md)
- [SOC 2 roadmap](docs/SOC2_ROADMAP.md)
- [Publishing to Smithery](docs/PUBLISH_TO_SMITHERY.md)
- [Copilot prompts](docs/COPILOT_PROMPTS.md)
- [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Launch status](LAUNCH_STATUS.md) · [Manual launch](MANUAL_LAUNCH.md)
- [Codex integration](docs/CODEX_INTEGRATION.md) · [GPT-5.6 analyst](docs/GPT56_ANALYST.md) · [Build Week provenance](docs/BUILD_WEEK.md)

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Run the gate before pushing:

```bash
pnpm typecheck && pnpm lint && pnpm build && pnpm test:unit && pnpm bench
```

The CI gate runs root `pnpm lint` (`eslint . --max-warnings=0`); use the same locally.

## Roadmap

- ~~Close the execution-authorization gaps~~ — signed approval/override grants, MCP control-plane RBAC, SSRF network policy, tenant-keyed `check_approval`/taint, scoped credential runtime, default-on capability tokens, `findings[]` signature coverage, versioned HKDF keys: **done on the real path this release** (P0-1 … P1-22; see [`docs/SECURITY_ENFORCEMENT_VERIFICATION.md`](docs/SECURITY_ENFORCEMENT_VERIFICATION.md)).
- ~~Durable / cross-process single-use burn~~ (override + cap tokens) + ~~live MCP HTTP round-trip~~ matrix for P0-5 / P0-7 / P1-18: **done** (review items 8 + 13/14; `cap-token-durable-burn` + `mcp-http-isolation` tests).
- ~~§11 fail-closed destructive execute path~~ + ~~signed/hash-chained general audit log~~: **done** (review item 12; per-tenant durable chain + high-risk fail-closed audit ack; operational log stays fail-open by design).
- Cross-tenant credential isolation (Gmail/Drive token cache, credential-runtime process.env fallback, social publishers) + approval SoD/scope/role + API-key scope enforcement + atomic tenant-scoped consume + per-tenant Floodgate durability + SSRF IPv6/TOCTOU + shell.run arg sandbox: **done** (review items 1-11).
- CI frozen-lockfile + `pnpm audit --prod` gate: **done** (review item 15).
- **Second-review open defects (2026-07-10)** — most are now **fixed and merged at `main` @ `a07f62d`** (PRs #57, #60, #61, #62, #63, #65–#73): hosted REST surface auth + cross-tenant audit, approval-integrity binding (server-derived), `expireStale()` tenant-scoping, fail-closed Floodgate/audit hydration, `ConsoleAuditSink` boot guard, full 256-bit token hashing + v1 reject, MCP boot latch + bind guard + session ids, desktop shell-disable, shell child-env sanitization, `/metrics` auth. **Remaining open:** non-atomic `decide()` compare-and-set, `consume()` expiry clause, risk-mutation role gate (held local work); cross-process audit-chain + OIDC/KMS + independent pentest (sign-off-gated). See `docs/SECURITY_ENFORCEMENT_VERIFICATION.md`.
- **Per-tenant floodgate/security-level hot path** + durable tenant isolation that does not require `DATABASE_URL`.
- Desktop health state machine + port-collision handling.
- SQL tokenizer (replace brittle regexes).
- **Clean-VM acceptance** (review item 17, `docs/RELEASE_VM_TEST_RUNBOOK.md`) + **independent pentest** (review item 18, `docs/PENTEST_SCOPE.md`) → move status past "Ready for controlled early testing." Both env-blocked human-run gates.

Status will move to **Plug-and-play verified** only after the full clean-Windows install → onboarding → restart → autostart → uninstall-and-restore journey passes on a clean VM (item 17). **Production-ready** requires, beyond that, closing the remaining held local work + sign-off-gated items above (`decide()` CAS, `consume()` expiry, risk-mutation role gate, cross-process audit chain, OIDC/KMS), an independent penetration test (item 18), and a formal threat-model review.

---

## Licence and responsible disclosure

MIT — see [LICENSE](LICENSE). Copyright © 2026 Uni Guru Technologies LLP.

Security disclosures: see [SECURITY.md](SECURITY.md). Do not open a public issue for a security vulnerability.
