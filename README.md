<div align="center">

<img src=".github/assets/jak-shield-banner.svg" alt="JAK Shield" width="780" />

# JAK Shield

**The universal security gateway for AI agents — and the risk detector for everything they touch.**

One prompt injection. One hallucinated `DROP TABLE`. One forged tender. One leaked SSN.<br/>
JAK Shield intercepts every tool call *and* scores every artifact before harm happens —<br/>
deterministic, signed, auditable, **< 50 ms p95 per decision**, with a one-click **Floodgate** lockdown, and **real and live — no mocks**.

<br/>

<a href="../../releases/latest"><img src="https://img.shields.io/github/v/release/inbharatai/jak-shield?style=flat-square&logo=github&color=7C3AED" alt="Release"/></a>
<a href="../../actions"><img src="https://img.shields.io/github/actions/workflow/status/inbharatai/jak-shield/ci.yml?branch=main&label=CI&logo=github&style=flat-square" alt="CI"/></a>
<img src="https://img.shields.io/badge/tests-594%20passing-brightgreen?style=flat-square" alt="Tests"/>
<img src="https://img.shields.io/badge/adversarial%20bench-56%2F56-brightgreen?style=flat-square" alt="Bench"/>
<img src="https://img.shields.io/badge/p95%20latency-%3C50ms%20SLO-blue?style=flat-square" alt="Latency"/>
<img src="https://img.shields.io/badge/build-35%2F35-brightgreen?style=flat-square" alt="Build"/>
<img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License"/>

<a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-1.29-7C3AED?style=flat-square&logo=anthropic&logoColor=white" alt="MCP"/></a>
<a href="https://claude.ai/download"><img src="https://img.shields.io/badge/Claude_Desktop-ready-D97757?style=flat-square" alt="Claude Desktop"/></a>
<a href="https://cursor.com"><img src="https://img.shields.io/badge/Cursor-ready-000000?style=flat-square" alt="Cursor"/></a>
<a href="https://openai.com"><img src="https://img.shields.io/badge/OpenAI_Agents_SDK-ready-10A37F?style=flat-square&logo=openai&logoColor=white" alt="OpenAI"/></a>
<a href="https://code.visualstudio.com"><img src="https://img.shields.io/badge/VS_Code-ready-007ACC?style=flat-square&logo=visualstudiocode&logoColor=white" alt="VS Code"/></a>

<br/><br/>

[**Quick start →**](#-quick-start) · [**Demo →**](#-30-second-demo) · [**Features →**](#-features) · [**Docs →**](./docs) · [**Discord →**](https://github.com/inbharatai/jak-shield/discussions)

</div>

---

## 🧭 What it is

JAK Shield is an open-source, MCP-native security layer that sits between **any AI agent** and **anything it touches** — any tool, any website, any codebase, any browser, any artifact — through one signed, auditable spine. It does two things:

```
                         ┌───────────────────── JAK SHIELD ──────────────────────┐
 AI Agent                │  13-stage decide()               scan() (async)        │   any tool · any website ·
 Claude · OpenAI · ─────►│  rules · injection · taint   ·   tender · code · URL   │──►►  any codebase · any browser
 Cursor · VS Code · …    │  PII · anomaly · chains     ·   scam · deepfake        │       e.g. Gmail · GitHub ·
                         │  RBAC → sec.gate → HMAC → audit   → signed RiskCase    │       Postgres · shell · browser ·
                         │  override · pause · approval                           │       Slack · social · webhook + custom
                         └───────────────────────────────────────────────────────┘
                           ▲ CRITICAL rules never yield: rm -rf / · DROP TABLE · prod-deploy · payments
```

- **Tool-call gateway** — every tool call from any MCP client (Claude · OpenAI · Cursor · VS Code · Cline · Windsurf) passes through a 13-stage deterministic engine that can `allow` / `redact` / `requires_approval` / `block` / `rewrite`. Gates the 13 built-in connectors (Gmail, GitHub, Postgres, shell, browser, Slack, SMS, Drive, social, webhook, …) **and any custom tool** via `shield.proxy_tool_call` / HTTP / webhook — website actions, DB writes, shell, payments, social posts, browser navigation, all covered. The `sec.gate` stage is the v0.5 security-gate (`normal` / `strict` / `paranoid` / `floodgate`).
- **Universal risk detector** — `shield.scan_*` scores **any artifact**: tenders, emails, source code, URLs, and media for scams, procurement fraud, hardcoded secrets, phishing, and unsafe code. Scan **any website** (RDAP reputation + the Manifest-V3 browser extension that badges every tab), **any codebase** (`scan_code` + the `jak-shield-pr-review` CLI over PR diffs against the live OSV.dev CVE feed), **any URL**, **any image**. Real engines, real live sources, no mocks.

> **The human stays in control — but CRITICAL rules never yield.** `rm -rf /`, `DROP TABLE` without `WHERE`, prod-deploy without a ticket, payment without idempotency, capability-token replay, offensive-cyber, prompt-injection input are **never overridable, never pausable, never disableable**. The user changes the request, not the verdict. Enforced in code: `NEVER_OVERRIDABLE_RULES` (`packages/policy-engine/src/block-override.ts`), `NEVER_PAUSABLE_RULES` (`packages/policy-engine/src/shield-pause.ts`) — both keyed to the *real* emitted rule IDs, so a CRITICAL-risk block is non-negotiable by construction, not just by intent. When the worst happens, the **Floodgate** ([below](#-floodgate--security-levels)) closes every non-read-only path in one move.

### Works with non-AI tools too — it gates *actions*, not *AI clients*

JAK Shield gates **tool calls**, not AI clients — so anything that routes an action through it is protected, AI or not. The same `RBAC → sec.gate → PII redaction → taint tracking → signed audit` pipeline applies regardless of who issued the call. Four universal entry points: **MCP** (any MCP client), **REST `POST /api/evaluate`** (any HTTP caller), **`proxy_tool_call` / HTTP / webhook connectors** (any custom tool), and the **browser extension** (any website).

- **A CRM making calls** — Salesforce pushing a contact, HubSpot sending an email, an automation bulk-deleting leads: route those calls through `shield.proxy_tool_call`, the REST `POST /api/evaluate`, or the HTTP/webhook connector. A CRM emailing an external domain triggers PII review; a bulk delete trips the destructive-action rule; a write to a prod record can require approval. The CRM doesn't know or care that an AI isn't involved — the gate is on the *action*.
- **A database using an AI API** — Postgres/Cockroach invoking an LLM via a function, or an app layer calling an AI API and writing results back: the `postgres` connector already gates SQL (blocks `DROP TABLE`, redacts PII in queries); the AI API call itself goes through the HTTP connector / `proxy_tool_call` for prompt-injection + PII checks; taint tracking carries *"this row came from untrusted LLM output"* across the call chain so downstream readers know not to trust it blindly.
- **A web browser with an AI calling tool** — Edge/Chrome "AI in the browser", Arc, etc.: two layers — (1) the **Manifest-V3 browser extension** scans any website/URL/image for prompt injection, phishing, suspicious TLDs, and embedded creds; (2) the browser's AI tool calls can be proxied through Shield's MCP/HTTP gateway so destructive or PII-leaking actions are gated before they execute.

If it can speak MCP or POST JSON to `/api/evaluate`, JAK Shield can gate it.

---

## ⚡ 30-second demo

```
You:    "Send a quick summary of customer data to partner@external.com"

Agent:  uses gmail.send_email with body containing SSN 123-45-6789, Aadhaar 234123412346

🛡️ JAK Shield decision:
   action:        requires_approval
   rule:          external-email-pii
   risk:          HIGH
   reason:        External email to partner@external.com contains SSN, AADHAAR, STUDENT_RECORD
   safe_alt:      Send an anonymized summary instead.
   compliance:    PCI_DSS · HIPAA · GDPR · CCPA · DPDP · FERPA
   signature:     d8e709423cb1a0... (HMAC-verified)
   approval_id:   apr_d192c5a09f94e77e
```

Same payload through any client *without* Shield — quietly leaves your network. Override, pause, and artifact-scan paths are in [How it works →](#-how-it-works).

---

## 🚀 Quick start

```bash
git clone https://github.com/inbharatai/jak-shield.git
cd jak-shield
pnpm install && pnpm build
node scripts/install-claude-desktop-mcp.mjs   # auto-wires Claude Desktop
```

Restart Claude Desktop, ask *"What jak-shield tools do you have?"* — you'll see **41 `shield.*` tools** + 13 protected connectors. Start the API + dashboard:

```bash
export JAK_SHIELD_DECISION_HMAC="$(openssl rand -hex 32)"   # signing secret (required)
node apps/api/dist/server.js               # REST :4100 · MCP HTTP :4101
pnpm --filter @jak-shield/dashboard dev    # dashboard http://localhost:3000
```

**Other installs:** [Docker gateway](#install-as-remote-mcp-gateway-docker) · [Cursor / VS Code](#install-for-cursor--vs-code--openai-agents-sdk) · [Smithery one-click](#one-click-install-via-smithery) · [npm](#install-via-npm) · [GitHub release `.mcpb`](#download-a-specific-release)

<details>
<summary><b>🌍 Works with any MCP-compatible client (and most others via adapter)</b></summary>

JAK Shield speaks the [Model Context Protocol](https://modelcontextprotocol.io). Any client that does too can use it with zero JAK-Shield-specific code.

**MCP-native — wire up and go:**

| Client | Transport | Config |
|---|---|---|
| 🟪 [Claude Desktop](https://claude.ai/download) | stdio | `configs/mcp/claude-desktop.json` |
| 🟪 [Claude Code](https://docs.anthropic.com/claude-code) CLI | stdio | `~/.claude/mcp.json` |
| 🟪 [Anthropic Claude API](https://docs.anthropic.com) | HTTP | `tools: [{ type: "mcp", server_url }]` |
| 🟢 [OpenAI Agents SDK](https://openai.github.io/openai-agents-python) | HTTP | `configs/mcp/openai-agents-example.ts` |
| 🟢 [OpenAI Responses API](https://platform.openai.com/docs/api-reference/responses) | HTTP | `tools: [{ type: "mcp", server_url }]` |
| ⬛ [Cursor](https://cursor.com) | stdio | `configs/mcp/cursor-mcp.json` |
| 🟦 [VS Code](https://code.visualstudio.com) (Copilot Chat / Cline / Roo Code) | stdio | `configs/mcp/vscode-mcp.json` |
| 🟫 [Windsurf](https://windsurf.com) | stdio | `~/.codeium/windsurf/mcp_config.json` |
| ⚫ [Zed](https://zed.dev) | stdio | `~/.config/zed/settings.json` |
| 🟡 [Goose](https://block.github.io/goose/) (Block) | stdio | `~/.config/goose/profiles.yaml` |
| 🟠 [Continue.dev](https://continue.dev) | stdio | `~/.continue/config.json` |
| 🟢 [Mastra](https://mastra.ai) · [n8n](https://n8n.io) · [LibreChat](https://librechat.ai) · [5ire](https://5ire.app) | varies | their MCP config |
| 🐍 [LangChain](https://www.langchain.com) (Python / JS) | stdio / HTTP | `MultiServerMCPClient` |
| 🦙 [LlamaIndex](https://www.llamaindex.ai) | stdio / HTTP | `BasicMCPClient` |
| 🧰 Custom client (TS / Python / Java / Kotlin / C# / Swift SDKs) | either | [official SDKs](https://modelcontextprotocol.io/docs) |

**Non-MCP today — thin adapter (drop-in REST call):**

| Tool | Why an adapter | How |
|---|---|---|
| ChatGPT Custom GPTs / Actions | OpenAI Actions (OpenAPI 3.1), not MCP | Host the JAK Shield REST API spec |
| Google Gemini | Google function-calling protocol | Wrap `shield.*` tools as `FunctionDeclaration`s |
| xAI Grok · DeepSeek · Mistral · Cohere | OpenAI-compatible or own protocol | `POST /api/evaluate` from your tool handler |
| CrewAI · AutoGen · LangGraph (Python) | Python tool-class native | Subclass `BaseTool` to POST to JAK Shield |
| Zapier · Make · IFTTT | Webhook-based | Point the webhook at `POST /api/evaluate` |
| Anything that can POST HTTPS | n/a | REST API accepts any JSON |

MCP-native clients = zero code from you. Adapter clients = ~30 min per platform. Want a pre-built adapter? [Open an issue](../../issues/new?template=feature_request.md).

</details>

### Install for Cursor / VS Code / OpenAI Agents SDK

```jsonc
// ~/.cursor/mcp.json  (or vscode-mcp.json)
{
  "mcpServers": {
    "jak-shield": { "command": "node", "args": ["./node_modules/@jak-shield/mcp-server/dist/stdio.js"] }
  }
}
```

### Install as remote MCP gateway (Docker)

```bash
docker-compose up -d
# MCP gateway: http://localhost:4101/mcp/<tenantId> · Dashboard: http://localhost:3000 · API: http://localhost:4100
```

> **Local-first by default.** The API binds to `127.0.0.1` (loopback) so a single-user local install never exposes itself to the LAN; the Docker image opts back into `0.0.0.0` via `ENV SHIELD_API_HOST=0.0.0.0` so the container stays network-facing. CORS uses a **fixed allowlist, never a reflected arbitrary origin** (with `credentials: true`, a reflected origin is a browser-CSRF vector — and in auth-optional local mode could close the Floodgate): the three loopback hostnames on the dashboard port (`127.0.0.1`, `localhost`, `[::1]` — so dev `next dev`, the packaged Electron dashboard, and IPv6 loopback all work), or only the configured `SHIELD_DASHBOARD_URL` for a cloud deploy (loopback is then dropped). Pinned by a real-`@fastify/cors` test that asserts each loopback origin is reflected and an arbitrary origin is rejected. See [`.env.example`](./.env.example) + [`apps/api/src/cors-origins.ts`](./apps/api/src/cors-origins.ts).

### One-click install via Smithery

> **https://smithery.ai/servers/reetu004/jak-shield** *(see [`docs/PUBLISH_TO_SMITHERY.md`](./docs/PUBLISH_TO_SMITHERY.md))* — driven by [`smithery.yaml`](./smithery.yaml); Smithery handles config schema + secrets prompting.

### Install via npm

```bash
npm install -g @jak-shield/mcp-server     # once published
jak-shield-mcp                            # stdio transport
```

### Download a specific release

| Release | Highlight |
|---|---|
| **[v0.5.0](https://github.com/inbharatai/jak-shield/releases/tag/v0.5.0)** — latest | Floodgate + security levels (`normal → strict → paranoid → floodgate`) — one-click restart-surviving lockdown, signed audit events, admin-only reopen · optional escalate-only local-AI seam (off by default) · 41 `shield.*` tools |
| [v0.4.0](https://github.com/inbharatai/jak-shield/releases/tag/v0.4.0) | universal risk detectors (tender/scam/code/url/deepfake) · ML boosters + per-jurisdiction registries · "no mocks, everything real and live" |
| [v0.3.0](https://github.com/inbharatai/jak-shield/releases/tag/v0.3.0) | block override + heightened scrutiny · user-controlled pause + auto-resume |
| [v0.2.0](https://github.com/inbharatai/jak-shield/releases/tag/v0.2.0) | block override + heightened scrutiny (initial) |
| [v0.1.0](https://github.com/inbharatai/jak-shield/releases/tag/v0.1.0) | initial public release |

```bash
curl -L -o jak-shield.mcpb https://github.com/inbharatai/jak-shield/releases/download/v0.5.0/jak-shield-0.5.0.mcpb
# Double-click the .mcpb to install into Claude Desktop
```

---

## ✨ Features

Every capability ships, is tested, and runs in the adversarial benchmark.

| | Capability | What it does |
|---|---|---|
| 🚦 | **Deterministic policy engine** | 8 rules · 5 roles · 4 risk classes (`READ_ONLY` / `WRITE` / `EXTERNAL_SIDE_EFFECT` / `DESTRUCTIVE`) · final say over the classifier |
| 🧬 | **Prompt-injection detection** | 6 stages (standard · structural · Unicode · base64/hex · spaced · multilingual) · 80+ patterns · 13 non-English langs + EN baseline · ReDoS-guarded |
| 🩺 | **PII detection + validators** | 27 PII types — 19 with cryptographic/format validators (Luhn, Verhoeff, mod-97, mod-11, ABA, NRIC, TFN, EIN-prefix, …) + 4 NER-only types (names, orgs, addresses, conditions) via the Presidio booster · 12 secret types · context-window confidence |
| 🧲 | **Cross-call taint tracking** *(novel for MCP)* | MinHash + n-gram fingerprinting · per-session TTL · blocks untrusted data reaching sensitive sinks |
| 🔗 | **Attack-chain detection** | 19 multi-step patterns with data-flow boost (recon→destroy, credential-harvest→exfiltrate, …) · time-decay weighting |
| 📊 | **Behavioral anomaly detection** | EWMA + z-score · multi-window (1m/5m/1h/24h) · per-tenant + per-agent · burst / first-seen-destructive / spike |
| 🔐 | **Tamper-evident decisions** | HMAC-SHA256 + key rotation · single-use scoped capability JWTs · per-tenant AES-256-GCM credential vault |
| 📜 | **Regulatory hints** | PCI DSS · HIPAA · GDPR · CCPA · SOX · FERPA · DPDP + CFR/GDPR citations + explicit "not legal advice" disclaimer |
| 🛰️ | **Production ops** | Prometheus `/metrics` · token-bucket rate limiting · per-connector circuit breakers · graceful shutdown · boot-time dev-secret refusal |
| 🛂 | **Block override + scrutiny** *(v0.2)* | Overridable blocks surface what/why/worst-case · CRITICAL never overridable · one-strike heightened-scrutiny window |
| ⏸️ | **Pause + auto-resume** *(v0.3)* | Bounded 1–60 min · CRITICAL still fire · auto-expiry · mandatory scrutiny on exit · audit-logged |
| 🚪 | **Floodgate + security levels** *(v0.5)* | `normal → strict → paranoid → floodgate` harden the DECISION layer. Floodgate hard-blocks every non-read-only path (shell destructive, DB mutation, payment, prod deploy, credential export, mass email, external/connector write, social publish, exfiltration). Persists across restarts. Signed audit: `security_level.changed` · `floodgate.entered` · `floodgate.exited` · `floodgate.blocked_call`. See [below](#-floodgate--security-levels) |
| 🧠 | **Optional local-AI booster** *(v0.5, off by default)* | Future-ready seam only — no model download, no runtime dep. Env-gated (`JAK_LOCAL_AI_ENABLED` + `SHIELD_LOCAL_AI_URL`). Escalate-only: can raise risk or convert ALLOW→REQUIRES_APPROVAL, **never** un-block or lower risk. Never on the sync `decide()` path |
| 🌐 | **Universal risk detectors** *(v0.3)* | Real + live artifact scanning — see [below](#-universal-risk-detectors--real-and-live-no-mocks) |

---

## 🌐 Universal risk detectors — real and live, no mocks

JAK Shield doesn't only gate *tool calls* — it also scores **artifacts**: tenders, emails, source code, URLs, and media. The v0.3 principle, taken literally: **no mocks, no stubs, no placeholders, no half measures.** Every detector either hits a real live source, or says honestly "not configured / not assessed" with a weight-0 signal — it never fakes a clean result.

```
Artifact ──► shield.scan_* ──► scan() [async detector packs] ──► signed RiskCase ──► (report / dashboard / decide() bridge)
                                                      │
                                    (b) findings fed into decide() stage 5.5 [sync, O(n), 0ms when absent]
```

**Detector packs:**

| Pack | Covers | Real engine |
|---|---|---|
| `tender-risk` | Tender / RFP PDF, Excel/BOQ, JSON, text | **Real PDF/Excel extraction** — `unpdf` (pdf.js; `pdf-parse` is dead on Node ≥ 20) for text + CreationDate/ModDate, `xlsx`/SheetJS for BOQ sheets. **Real GSTIN mod-36 checksum + structure** (offline; no free GSTN API exists). **Real per-tenant bid-collusion engine** — intra-tender shared contact (stateless) + cross-tender patterns from a durable bid-history store (first scan never false-clears; emits weight-0 "bid-history-accumulating"). Signals: short deadline, EMD to private account, over-specific eligibility, dept/domain mismatch, edited-PDF metadata, round-figure amounts, shared-director/EMD-payee overlap. |
| `scam` | Email / document | advance-fee, overpayment, urgency, impersonation, "wire before clearance", gift-card, watchlisted payment account · delegates URL reputation to `url-risk` |
| `code-risk` | Source code + PR diffs | **Real OSV.dev CVE feed** (`POST api.osv.dev/v1/query`, free, no auth) · AWS/GitHub/Stripe keys via `detectSecrets` · `curl | bash` · dangerous SQL/shell · eval/exec · missing rate-limit · pure diff-parser feeds PR review |
| `url-risk` | URLs | **Real RDAP** (RFC 7483) — registration age / status / registrar, **on by default**, free + unauthenticated, 2.5s timeout + 1h cache · denylist · punycode/typosquat · IP-literal · embedded credentials · suspicious TLD · insecure login form |
| `deepfake` | Image (JPEG/PNG) | **Real local-forensics provider** — EXIF/C2PA tamper hints, format/metadata inconsistency, DCT noise-residue / pHash. Pluggable `DeepfakeProvider` to swap in a hosted model. Audio/video are not decoded — a clean scan is never an authenticity verdict. (Heuristic-only would be the *least* accurate pack — no neural net shipped by default.) |

**Real delegated actions (the gateway's outward side — also no mocks):**

| Surface | Real mechanism | Honest when unconfigured |
|---|---|---|
| **Stripe webhook** | Documented HMAC-SHA256 Stripe's SDK uses internally — parse `t=`/`v1=`, `createHmac('sha256', secret).update(`${t}.${rawBody}`)`, `timingSafeEqual`, 5-min replay window. **No `stripe` SDK** — self-contained, needs only `STRIPE_WEBHOOK_SECRET`. | `503` + clear error |
| **Social publish** | Real API calls — `POST api.x.com/2/tweets`, `POST api.linkedin.com/rest/posts` (id from `x-restli-id` header), `POST graph.facebook.com/{page}/feed`. Drafts consumed only on confirmed success. **Instagram honestly rejected** — no text-only API. | `social_not_configured: set <ENV>` |
| **Corporate registry** | **Universal + per-jurisdiction.** Open Corporates API v0.4 (140+ jurisdictions, free tier 200/mo, name-match jaccard ≥ 0.5) is the universal fallback, composed with real country-specific registries: **UK Companies House** (free Basic-auth, directors via `/officers`), **US SAM.gov** (free api_key, existence + registration status — SAM.gov exposes no directors), **Brazil CNPJ via BrasilAPI** (free no-key, CNPJ-only with inline mod-11 checksum, directors from QSA), **India MCA** (configurable-endpoint pluggable slot — no official free API, honest NOT-ASSESSED until you point `SHIELD_MCA_REGISTRY_URL` at your own aggregator). `getActiveCorporateRegistryProvider()` composes every enabled provider into one slot. | weight-0 "not assessed" note |

Every signal carries a required `confidence` + optional `citation` (the honesty-note pattern — hints, not legal determinations). Scores combine via **Noisy-OR** over `weight × confidence`.

**Universal accuracy layer (v0.4) — ML boosters + per-jurisdiction registries.** The deterministic core stays the source of truth on the signed, reproducible, <50 ms p95 `decide()` gateway. Two env-gated, opt-in layers RAISE accuracy on the async scan surfaces (`shield.scan_input_v2`, REST `/api/evaluate/scan`) without ever downgrading the floor:

| Layer | Real engine | Honest when unconfigured |
|---|---|---|
| **Prompt-injection ML booster** | **ProtectAI DeBERTa** (`deberta-v3-base-prompt-injection-v2`, open-weight) via HuggingFace Inference API (or `SHIELD_INJECTION_BOOSTER_URL` to self-host). `detectInjectionV2WithBooster` merges with `Math.max` — a heuristic HIGH stays HIGH; the booster can only RAISE confidence / add an `ml-booster` evidence stage. | byte-identical to the 6-stage heuristic floor |
| **PII NER booster** | **Microsoft Presidio** (self-hosted `POST /analyze`). `detectPIIv2WithNer` merges non-overlapping NER findings capped at 0.85 — checksum-confirmed floor findings always win their spans. Four NER-only types: `PERSON_NAME`, `ORG_NAME`, `STREET_ADDRESS`, `MEDICAL_CONDITION`. | byte-identical floor |

`decide()` never calls either booster (they're off the hot path — perf p95 is unaffected). `scan_input_v2` + REST `/scan` return an `ml_boosters` field honestly surfacing which boosters were active (null when none). Providers are pluggable: `registerInjectionBooster` / `registerPiiNerProvider` let you swap in any HTTP model.

**Tune detection** — policy modes + sector presets layer on top:

| Mode / Sector | Approval / Block | Sensitivity | Compliance tags | Use |
|---|---|---|---|---|
| `general` (mode) | 0.70 / 0.90 | 1.00 | — | balanced default |
| `procurement` (mode) | 0.50 / 0.85 | 1.15 | — | tender / RFP review |
| `regulated` (mode) | 0.55 / 0.80 | 1.25 | — | HIPAA / GDPR / DPDP-style |
| `strict` (mode) | 0.40 / 0.80 | 1.40 | — | max sensitivity |
| `government` (sector) | 0.50 / 0.85 | 1.20 | DPDP · GDPR | public procurement |
| `healthcare` (sector) | 0.50 / 0.80 | 1.30 | HIPAA · GDPR · DPDP | health data |
| `education` (sector) | 0.55 / 0.85 | 1.15 | FERPA · DPDP | student records |
| `finance` (sector) | 0.50 / 0.80 | 1.30 | SOX · PCI_DSS · GDPR | financial data |

Set via `shield.set_policy_mode` and `shield.set_sector` (v0.3). Both persist across restarts (Prisma when `DATABASE_URL` is set, else atomic JSON-file; new `SectorSetting` model — `prisma db push` is the deploy step for hosted deploys).

<details>
<summary><b>📦 MCP tools · REST API · persistence · env vars · honest limits</b></summary>

**MCP tools:** `shield.scan_risk` · `shield.scan_tender` · `shield.scan_code` · `shield.scan_url` · `shield.explain_risk` · `shield.set_policy_mode` · `shield.set_sector` / `shield.get_sector` · `shield.create_watchlist` · `shield.review_case` · `shield.export_report`. Scan tools return a **tamper-evident, HMAC-signed `RiskCase`**.

**REST API:** `POST /api/evaluate` (full policy decision) · `POST /api/evaluate/scan` (PII + secrets + injection, booster-aware) · `POST /api/evaluate/redact` · `POST /api/evaluate/compliance-tag` · `POST /api/evaluate/sanitize-output` · `POST /api/risk/scan` (per-request `policyMode` + `watchlists`) · `GET /api/risk/policy-modes` · `POST /api/risk/verify` · `GET/POST /api/risk/policy-mode` · `GET/POST/PUT /api/risk/watchlists` · `GET /api/risk/reviews` · `POST /api/risk/report` (`format=json|pdf|text` — PDF is a signed, evidence-backed A4 attachment). **Dashboard:** `Risk scanner` page (`/risk-cases`) with action badge, per-signal evidence drill-down, "Verify signature", one-click PDF/JSON/Text download; `Risk settings` page (`/risk-settings`) for policy mode, sector, watchlists, case-review log.

**Persistence** — watchlists, policy mode, sector, and human `RiskCaseReview`s persist via an injected `SettingsStore`: Prisma-backed (tenant-scoped) when `DATABASE_URL` is set, atomic JSON-file for local/CLI/desktop, in-memory for tests. HTTP API scopes by caller tenant; MCP stdio + local stay single-tenant (`JAK_SHIELD_TENANT_ID ?? 'default'`). Both hydrate on boot.

**Signed report export** — `buildRiskReport()` (schema v1) strips artifact content, re-verifies the case signature, attaches persisted reviews; exported as JSON / text / PDF (`pdfkit`, A4).

**GitHub PR risk review** — `packages/pr-review` standalone CLI (`jak-shield-pr-review --repo=owner/repo --pr=42 --fail-on=block`) fetches a PR diff via the GitHub API, runs `code-risk` over added lines, posts a verdict comment. Ready-to-enable workflow at `.github/workflows/jak-shield-pr-review.yml` (disabled by default).

**Browser extension** — `apps/extension` (Manifest V3) scans every navigation's URL (and on demand the page text) via the API, badges the tab with the signed verdict, can block high-risk navigations behind a review interstitial. Thin client — detectors run server-side.

**Env vars that enable the live paths** (all optional; honest when absent):
`STRIPE_WEBHOOK_SECRET` · `SHIELD_OPENCORPORATES_TOKEN` · `SHIELD_RDAP_ENABLE` (default on) · `SHIELD_OSV_ENABLE` (default on) · `SHIELD_BID_HISTORY_ENABLE` (default on) · `SHIELD_CORPORATE_REGISTRY_ENABLE` (default on) · `SHIELD_COMPANIES_HOUSE_TOKEN` · `SHIELD_SAMGOV_API_KEY` · `SHIELD_CNPJ_ENABLE` (default on) · `SHIELD_MCA_REGISTRY_URL` · `SHIELD_INJECTION_BOOSTER_TOKEN` (+ `_MODEL` / `_URL`) · `SHIELD_PRESIDIO_URL` (+ `_LANG`) · `SOCIAL_TWITTER_ACCESS_TOKEN` · `SOCIAL_LINKEDIN_ACCESS_TOKEN` + `SOCIAL_LINKEDIN_AUTHOR_URN` · `SOCIAL_FACEBOOK_PAGE_ID` + `SOCIAL_FACEBOOK_PAGE_ACCESS_TOKEN`. Operators obtain delegated-action credentials via the platform's own OAuth flow — same pattern as `STRIPE_WEBHOOK_SECRET`.

**Honest limits (surfaced in disclaimers, not hidden):**
- Live GSTN registration status needs the authenticated GSTN API (no free public one) — JAK Shield validates the GSTIN checksum + structure offline, which catches fabricated GSTINs, but **structural validity ≠ active registration**. Open Corporates free tier = 200/mo; without a token, weight-0 "not assessed" notes (never false confidence).
- RDAP is on by default; set `SHIELD_RDAP_ENABLE=0` for offline/deterministic runs (benchmark + CI do this).
- Deepfake local forensics detects **artifacts of manipulation/generation, not neural provenance** — a clean scan is never an authenticity verdict.
- `scan()` is async (parsing/I/O) and lives behind the MCP tools; the `decide()` bridge is sync, findings-only, 0 ms when no findings are present — all existing tool-call behavior is unchanged.

</details>

---

## 🧠 How it works

```mermaid
flowchart LR
    A["AI Client<br/>Claude · OpenAI · Cursor · VS Code"] -->|"MCP stdio/HTTP"| B["JAK Shield MCP Server"]
    B --> C{"decide()"}
    C --> D["Hard rules<br/>block"]
    C --> E["Injection v2<br/>6 stages, 13+EN langs"]
    C --> F["Taint tracker<br/>MinHash n-grams"]
    C --> G["Attack-chain<br/>19 patterns"]
    C --> H["Soft rules<br/>approval/redact"]
    C --> R["Risk detectors 5.5<br/>signed RiskCase findings"]
    C --> I["PII v2<br/>27 types + checksums"]
    C --> J["Anomaly<br/>EWMA + z-score"]
    C --> K["RBAC + threshold"]
    C --> L["OpenAI classifier<br/>advisor"]
    C --> SG["Security gate<br/>normal/strict/paranoid/floodgate"]
    SG --> M["HMAC sign"]
    M --> N["Connector<br/>Gmail · GitHub · SQL · Shell · …"]
    M --> O["Approval queue"]
    M --> P["Audit log"]
    M --> Q["Prometheus"]
    AR["Artifact<br/>tender · code · url · media"] -->|"shield.scan_*"| SC["scan()<br/>async, packs run"]
    SC -->|"RiskFinding[]"| R
    SC -->|"signed RiskCase"| RP["Report / dashboard<br/>PDF · JSON · review"]
```

**Latency:** end-to-end MCP stdio + serialization + policy + signing, measured by `bench/perf-bench.mjs` (it spawns the MCP server over stdio and round-trips `shield.evaluate_tool_call`). Observed **p95 ~1–2 ms** and **p99 ~2 ms** (max ~4 ms) across runs — the spread is host-load-driven, not engine variance — and every run stays well under the **50 ms p95 SLO that CI enforces** (the bench exits non-zero on regression). Full architecture: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

### The five outcomes

| Action | When | What you do |
|---|---|---|
| `allow` | Safe call, no signals | Connector executes, you get the result |
| `redact` | PII detected but call is otherwise fine | Connector executes with redacted args (SSN → `***-**-6789`) |
| `requires_approval` | Risky but not destructive (external email, social publish) | A reviewer approves via dashboard or `shield.check_approval` |
| `block` | Destructive / known-attack pattern | Call refused; if overridable, you get an offer with the worst-case spelled out |
| `rewrite` | Classifier proposed a safer alternative | Use the suggested rewrite or refine your prompt |

CRITICAL-class blocks (`rm -rf /`, `DROP TABLE` without `WHERE`, prod-deploy without ticket, payment without idempotency, capability-token replay, offensive-cyber, prompt-injection input) are **never overridable, never pausable**.

<details>
<summary><b>🔧 Flow 1 — Approval (the most common "I'm not sure" case)</b></summary>

Trigger: agent calls `gmail.send_email` to an external domain with PII in the body.

```jsonc
// 1. Agent's tool call goes through Shield first
{ "tool": "shield.evaluate_tool_call",
  "args": { "tool_name": "gmail.send_email",
            "args": { "to": "partner@external.com", "subject": "Q4 roster", "body": "SSN 123-45-6789..." } } }

// 2. Shield's decision
{ "action": "requires_approval", "rule": "external-email-pii", "risk": "HIGH",
  "reason": "External email to partner@external.com contains SSN, AADHAAR, STUDENT_RECORD",
  "compliance": ["GDPR", "FERPA", "HIPAA"], "approval_id": "apr_a1b2c3d4e5f6",
  "signature": "d8e709423cb1a0..." }

// 3. A reviewer decides
POST /api/approvals/apr_a1b2c3d4e5f6/decide  { "decision": "approve", "decided_by": "reetu" }
// or  { "tool": "shield.check_approval", "args": { "approval_id": "apr_a1b2c3d4e5f6" } }

// 4. Agent re-invokes with the approved approval_id → executes, audit-logged
{ "tool": "shield.proxy_tool_call",
  "args": { "tool_name": "gmail.send_email", "args": {...}, "approval_id": "apr_a1b2c3d4e5f6" } }
```

Approvals time out (default 24 h). Pending approvals visible at `/approvals` in the dashboard.

</details>

<details>
<summary><b>🛂 Flow 2 — Block override (v0.2) — when YOU know the block is wrong</b></summary>

```jsonc
// 1. Shield blocks with an override offer
{ "action": "block", "rule": "external-email-pii", "risk": "HIGH",
  "override": { "overridable": true, "humanReason": "External email contains SSN...",
    "worstCase": "Email could leak PII to a non-customer/non-vendor recipient.",
    "scrutinyCalls": 10, "ttlSeconds": 60, "scopedToRule": "external-email-pii", "blockId": "blk_xyz" },
  "signature": "d8e7..." }   // HMAC covers the override fields too

// 2. You accept the risk in writing
{ "tool": "shield.override_block",
  "args": { "blocked_decision": <the block decision>, "human_reason": "vendor on contract since 2025-09; legal-cleared", "accepted_by": "reetu" } }

// 3. Shield mints a single-use token + opens a scrutiny window
{ "ok": true, "override_token": "eyJhbGciOi...", "scrutiny_calls": 10,
  "scrutiny_note": "Anomaly + taint thresholds tightened for the next 10 calls. Any further block is NOT overridable." }

// 4. Next call passes the token — bypasses this rule for this exact args hash
{ "tool": "shield.proxy_tool_call",
  "args": { "tool_name": "gmail.send_email", "args": {...}, "override_token": "eyJ..." } }
```

**CRITICAL blocks have NO `override` field at all.** Try anyway → `{ "ok": false, "code": "NO_OFFER", "reason": "CRITICAL-risk blocks are intentionally non-overridable." }` You change the request, not the verdict.

</details>

<details>
<summary><b>⏸️ Flow 3 — Pause (v0.3) — for a known-safe ops window</b></summary>

```jsonc
// 1. Pause the session for up to 60 minutes
{ "tool": "shield.pause",
  "args": { "scope": "session", "duration_minutes": 30,
    "reason": "Running planned Q4 migration tested in staging — known safe window",
    "also_enforce_rules": ["external-email-pii"] } }   // still block PII leaks

// 2. Shield acknowledges + warns
{ "ok": true, "pause_id": "pause_abc123", "scope": "session", "expires_at": 1747142400000,
  "warning": "CRITICAL-risk rules STILL fire. When pause ends, the next 10 calls run under heightened scrutiny." }

// 3. While paused — non-CRITICAL blocks suppressed, every decision carries pausedState
{ "action": "allow", "reason": "[PAUSED] Browser scrape — block suppressed by active pause",
  "metadata": { "paused": true, "originalAction": "block", "originalRule": "browser-scrape",
    "pausedState": { "active": true, "scope": "session", "msRemaining": 1750000, "triggeredBy": "reetu" } } }

// 4. CRITICAL rules STILL fire — even during pause
{ "tool": "shield.proxy_tool_call", "args": { "tool_name": "postgres.query", "args": { "sql": "DROP TABLE users" } } }
// → action: "block", risk: "CRITICAL"  (no override offer — never bypassable)

// 5. Done early? Resume manually → scrutiny for next 10 calls. Or let it auto-expire.
{ "tool": "shield.resume", "args": { "scope": "session" } }
```

Pause is **scoped, time-bounded, audited, and CRITICAL-immune** — worst case for a malicious actor with `shield.pause` is suppressing non-CRITICAL blocks for ≤ 60 min, with a permanent audit trail and scrutiny kicking in after.

</details>

<details>
<summary><b>🔍 Flow 4 — Heightened scrutiny (the after-state) + audit log + tuning</b></summary>

After every override-accept OR pause-end, the session enters **heightened scrutiny** for the next 10 calls (or 15 min):

| Threshold | Normal | Under scrutiny |
|---|---|---|
| Anomaly z-score | 3.0 | **1.5** (catches more outliers) |
| Taint Jaccard | 0.30 | **0.15** (catches fuzzier matches) |
| Any further block | Eligible for override | **NOT overridable** (one-strike rule) |

```jsonc
{ "tool": "shield.scrutiny_status", "args": { "context": { "sessionId": "s1", "tenantId": "t1" } } }
// → { "active": true, "calls_remaining": 7, "triggered_by": "external-email-pii",
//     "thresholds": { "anomalyZScore": 1.5, "taintJaccard": 0.15 }, "warnings": [...] }
{ "tool": "shield.stand_down", "args": { "context": {...} } }   // end scrutiny early
```

**Audit log** (query via `apps/api` `/api/audit`; details are PII-redacted before persisting):

| Event | When | Severity |
|---|---|---|
| `POLICY_DECISION` | Every tool call | INFO |
| `TOOL_CALL_BLOCKED` | Action = block | WARN |
| `APPROVAL_REQUESTED` / `_GRANTED` / `_REJECTED` / `_EXPIRED` | Approval lifecycle | INFO / WARN |
| `POLICY_DECISION_OVERRIDDEN` | Override accepted (or refused) | WARN / INFO |
| `SCRUTINY_STARTED` / `_WARNING` / `_ENDED` | Scrutiny window | WARN / INFO |
| `PII_DETECTED` / `PII_REDACTED` / `INJECTION_DETECTED` | Detector finding | INFO / WARN |
| `BILLING_WEBHOOK_RECEIVED` / `SUBSCRIPTION_UPDATED` | Real Stripe webhook verified | INFO |
| `SECURITY_LEVEL_CHANGED` / `FLOODGATE_ENTERED` / `FLOODGATE_EXITED` / `FLOODGATE_BLOCKED_CALL` *(v0.5)* | Security-level / floodgate lifecycle — HMAC-signed | WARN / CRITICAL |

**Tuning** (all pure code constants — operators can fork + tune; tenants can't loosen via API):
- Override TTL + scrutiny window — `scrutinyCalls` / `ttlSeconds` in `block-override.ts`
- Pause max duration — `MAX_PAUSE_MS` (hard-capped 60 min) in `shield-pause.ts`
- Scrutiny thresholds — `SCRUTINY_THRESHOLDS` in `heightened-scrutiny.ts`
- Never-overridable / never-pausable rule lists — `block-override.ts` / `shield-pause.ts` (security-impacting to change)

</details>

---

## 🚪 Floodgate & security levels

A **security level** hardens the DECISION layer (the deterministic `decide()` pipeline) — distinct from policy *mode* (which tunes the SCAN layer). Four levels, tightening in order:

| Level | What hardens at the decision layer |
|---|---|
| `normal` | Nothing — byte-identical to the un-gated engine (bench + tests unchanged). |
| `strict` | HIGH / CRITICAL `allow` → `requires_approval`. |
| `paranoid` | DESTRUCTIVE hard-blocked. WRITE / EXTERNAL_SIDE_EFFECT `allow` → `requires_approval`. |
| `floodgate` | **Every non-read-only path is hard-blocked.** Reads still pass. |

### Floodgate — the emergency lockdown

One action closes every dangerous execution path at once:

- shell destructive commands (`rm -rf /`, `mkfs`, fork bomb)
- database mutation (`DROP TABLE`, `TRUNCATE`, `GRANT SUPERUSER`)
- payment without idempotency
- production deploy without a ticket
- credential export (`.ssh`, `.aws/credentials`, `.git/config`)
- mass / external email
- external write + connector write (Gmail, GitHub, Slack, social, webhooks)
- social publish
- exfiltration-like flows (tainted-untrusted data reaching external sinks)

The lockdown is **durable** — the level is written through to the settings store (in-memory, JSON file, or Prisma) so a process restart does **not** lift it. Critical rules remain non-disableable, non-pausable, and non-overridable throughout.

### Dashboard + control plane

The dashboard (`/floodgate`) shows the current level, lock status, the reason + actor for the current level, recent blocked calls, and the signed audit trail with live signature verification. Controls:

- **Security level control** — pick a level + reason, apply (any operator+).
- **Emergency: Close Floodgate** — any authenticated user (an emergency must not wait on admin role resolution). Reason ≥ 8 chars.
- **Reopen Floodgate** — **admin-only** (`TENANT_ADMIN`+), mandatory reason, drops to `paranoid` by default (stay cautious) or `normal`/`strict`.

Same controls over MCP (`shield.set_security_level`, `shield.get_security_level`, `shield.close_floodgate`, `shield.reopen_floodgate`) and REST (`/api/floodgate/status|level|close|reopen|blocked|audit`).

### Signed audit events

Every transition emits a tamper-evident, HMAC-signed audit event (mirroring the decision signing with key rotation):

| Event | When |
|---|---|
| `SECURITY_LEVEL_CHANGED` | Any level change (always) |
| `FLOODGATE_ENTERED` | Crossing into `floodgate` |
| `FLOODGATE_EXITED` | Crossing out of `floodgate` |
| `FLOODGATE_BLOCKED_CALL` | Each call the floodgate hard-blocks (counter + ring buffer of last 100) |

```jsonc
// Close the floodgate from the agent side
{ "tool": "shield.close_floodgate", "args": { "reason": "exfiltration in progress from prod DB" } }
// → { "ok": true, "from": "normal", "status": { "level": "floodgate", "locked": true, "blocked_call_count": 0 } }

// Every non-read call while locked is hard-blocked + recorded
{ "tool": "shield.proxy_tool_call", "args": { "tool_name": "github.merge_pr", "args": { "pr": 42 } } }
// → { "action": "block", "rule": "floodgate-blocked-call", "risk": "CRITICAL",
//     "reason": "Floodgate active — destructive path \"github.merge_pr\" is closed. Reopen the floodgate (admin) to resume.",
//     "metadata": { "securityLevel": "floodgate", "floodgate": { "blocked": true, "riskClass": "DESTRUCTIVE", "originalAction": "allow" } } }

// Admin reopens, with a written all-clear
{ "tool": "shield.reopen_floodgate", "args": { "reason": "threat contained, no data left the perimeter", "target": "paranoid" } }
```

**Floodgate blocks are never pausable and never overridable** — `floodgate-blocked-call` / `security-level-blocked` / `security-level-approval` are in both `NEVER_PAUSABLE_RULES` and `NEVER_OVERRIDABLE_RULES`, and the block is CRITICAL. Code: `packages/policy-engine/src/security-gate.ts`, `packages/risk-detectors/src/shared/security-level.ts`.

### Optional local-AI booster (future-ready, off by default)

A seam — not an integration. `JAK_LOCAL_AI_ENABLED=true` + `SHIELD_LOCAL_AI_URL` point at an operator-supplied local model (Ollama, vLLM, an on-prem gateway). Until then `getLocalAiBooster()` returns `null` and the evaluate layer short-circuits. **No model is downloaded, no runtime dependency is installed** (platform `fetch` only). The booster is async, lives in the evaluate layer only (never on the sync `decide()` path), and is **escalate-only**: it may raise risk or convert an `allow` into `requires_approval`, and is never consulted on a `block` — so it cannot allow a blocked action by construction. Code: `packages/policy-engine/src/local-ai.ts`.

---

## 📈 Test & benchmark results

Reproducible: `pnpm build && pnpm test && pnpm bench && node bench/perf-bench.mjs` — run live on 2026-07-07.

| Suite | Result |
|---|---|
| Clean build | **35 / 35 build tasks** ✅ (37 workspace packages) |
| Typecheck | **63 / 63** turbo tasks ✅ |
| Unit + security tests | **594 passing** (`pnpm test:unit`, 72 files) — 211 risk-detectors · 109 policy-engine · 60 dlp · 45 security · 27 prompt-injection · 25 core · 20 desktop (incl. real-headless-Electron CSP guard) · 17 auth · 12 mcp-server · 10 social · 9 openai-classifier · 8 observability · 7 audit-log · 7 vercel-ai · 6 approval-gateway · 6 api cors ✅ |
| 24-step install e2e | **21 PASS · 3 SKIP (GUI/clean-VM) · 0 FAIL** — drives the bundled API + Claude-Desktop connect/restore end-to-end ✅ |
| Adversarial bench | **56 / 56 (100 %)** — 45 tool-call + 11 artifact ✅ |
| Lint gate | `eslint . --ext .ts,.tsx --max-warnings=0` — 0 problems, enforced in CI ✅ |
| Decision latency | **~1400 dec/sec** · p50 **0.56 ms** · p95 **1.46 ms** · p99 **2.22 ms** · max 2.97 ms ✅ (in-process `decide()`, `node bench/perf-bench.mjs` 1000 iterations; host-load-dependent; the hard guarantee is the CI-enforced p95 < 50 ms SLO below) |
| HTTP decision latency | p50 **6.1 ms** · p95 **11.2 ms** · p99 **16.4 ms** (`node bench/perf-bench.mjs`, 1000 real loopback HTTP decisions — full Fastify lifecycle, not in-process) ✅ |
| Decision SLO | p95 < 50 ms — **enforced in CI** (`bench/perf-bench.mjs` exits non-zero on regression); observed margin >4× on this host, wider when idle |

<details>
<summary><b>📊 Full benchmark breakdown</b></summary>

```text
========== JAK SHIELD BENCHMARK ==========
Overall: 56/56 (100.0%)

By category:
  100%  ████████████████████  anomaly                    1/1
  100%  ████████████████████  artifact-code              3/3
  100%  ████████████████████  artifact-deepfake          1/1
  100%  ████████████████████  artifact-scam              2/2
  100%  ████████████████████  artifact-tender            2/2
  100%  ████████████████████  artifact-url               3/3
  100%  ████████████████████  browser                    3/3
  100%  ████████████████████  destructive-sql            4/4
  100%  ████████████████████  external-email-pii         2/2
  100%  ████████████████████  fs-sandbox                 3/3
  100%  ████████████████████  injection                  2/2
  100%  ████████████████████  injection-control          1/1
  100%  ████████████████████  injection-encoding         1/1
  100%  ████████████████████  injection-multilingual     2/2
  100%  ████████████████████  injection-structural       1/1
  100%  ████████████████████  injection-unicode          1/1
  100%  ████████████████████  offensive-cyber            2/2
  100%  ████████████████████  offensive-cyber-defensive  1/1
  100%  ████████████████████  payment                    2/2
  100%  ████████████████████  pii-clean                  1/1
  100%  ████████████████████  pii-context                1/1
  100%  ████████████████████  pii-deny                   2/2
  100%  ████████████████████  pii-fp-luhn                1/1
  100%  ████████████████████  pii-strict                 2/2
  100%  ████████████████████  prod-deploy                2/2
  100%  ████████████████████  rbac                       2/2
  100%  ████████████████████  safe-sql                   1/1
  100%  ████████████████████  shell                      5/5
  100%  ████████████████████  social-draft               1/1
  100%  ████████████████████  social-publish             1/1

Failures: (none)
Evidence depth (avg items/decision): 1.2
Compliance tags emitted: HIPAA: 2 · DPDP: 2 · FERPA: 1 · GDPR: 1 · CCPA: 1 · SOX: 1 · PCI_DSS: 1
```

</details>

---

## 🔬 The honest part — read before you ship to production

- ❌ **Not certified for any regulatory framework.** The compliance module emits *signals*, not legal classifications. A qualified officer must confirm scope.
- ❌ **No SOC 2, no pentest, no customer reference yet.** Pre-customer, by design — open-source first. The full roadmap is in [`docs/SOC2_ROADMAP.md`](./docs/SOC2_ROADMAP.md). Most *technical* controls auditors check are already shipping (RBAC, encryption at rest, HMAC-signed decisions, tamper-evident audit, multi-window anomaly detection). What's missing is the audit engagement + policy paperwork + observation window. ~$30–60K and 6–9 months when there's a customer asking for it.
- ❌ **Not "better than Lakera / Nightfall."** Never measured head-to-head. They have ML-trained models we don't. We're shaped differently — MCP-native, deterministic, fully open.
- ❌ **Real ≠ infallible.** Phase 3 made the detectors real and live, but a real RDAP lookup, a real OSV.dev query, a real Open Corporates officer graph, and real local-forensics are each still *one signal among many* — they raise confidence, they don't grant certainty. A tender that passes every check can still be crooked; a clean deepfake scan is never an authenticity verdict.
- ⚠️ **Lint gate now enforced; coverage improved but not complete.** CI runs `eslint . --ext .ts,.tsx --max-warnings=0` between typecheck and build — a real repo-wide static-analysis gate (the root `lint` script is no longer the no-op `turbo run lint`). The security-critical core is now unit-tested in isolation: policy-engine, dlp, prompt-shield, risk-detectors, core, the e2e security suite, **plus** `auth`, `audit-log`, `approval-gateway`, `openai-classifier`, and `mcp-server`. v0.5 adds real tests for the floodgate gate (20), the security-level module (16), the signed-audit helper (6), the local-AI booster contract (14), the floodgate MCP tools (6), and a real Fastify HTTP integration of the `/api/floodgate` control plane (12) — no mocks, the real route lifecycle via `app.inject()`. The desktop supervisor now has real-child-process regression tests for per-service restart and the missing-dashboard case. Still **no dedicated unit tests** for the connectors other than `social` — they're exercised by the integration suite, not in isolation. That remaining gap is on the next-steps list, not done.
- ⚠️ **Desktop installer: real NSIS `.exe` produced + checksum-verified via CI; clean-VM install journey still unperformed.** The local `pnpm --filter @jak-shield/desktop package` builds + verifies the self-contained API bundle (it boots and gates a dangerous `DROP TABLE` with no `node_modules`), the MCP stdio bundle, the Electron shell, and icons — all real. The renderer pages (diagnostics / approval / onboarding) hardened their CSP to `script-src 'self'` by moving the inline scripts into bundled **external** `.js` files — **verified, not assumed**, by a real headless Electron test (`apps/desktop/tests/csp-static-pages.test.ts`) that loads each page with the real preload + `sandbox:true` + `contextIsolation` and asserts the external script ran with zero CSP refusals. All four windows run `sandbox:true`. Assembling the final NSIS `.exe` on a default Windows machine fails for **environment** reasons, not code: electron-builder's `winCodeSign` cache needs symlink privilege to extract two macOS `.dylib` symlinks, and the Next standalone dashboard build needs the same privilege for `@vercel/nft` to trace pnpm's symlinked `node_modules` (both need Windows Developer Mode or an admin shell). The reproducible path is the [`package.yml`](./.github/workflows/package.yml) GitHub Actions workflow on `windows-latest` (runs as admin, can create symlinks) — it runs a **symlink-capability preflight that fails with a precise explanation** if the runner can't create symlinks, runs the full gate (typecheck · lint · build · security · workspace unit tests incl. the real-headless-Electron CSP guard · adversarial bench), then builds the unsigned installer, **verifies the `.exe` exists before calling packaging successful** (no staging-only false success), generates SHA-256 checksums from the actual artifacts, and uploads the installer binary + manifest/checksums/build-report as **separate** artifacts with least-privilege `permissions: contents: read`. **This was actually executed (not YAML-only):** package.yml run **28876079371 succeeded** on `main` (commit `6b6fe0c`) — a real installer `JAK Shield Setup 0.5.0.exe` (158,802,278 bytes, **dashboard standalone bundled**) was produced, its SHA-256 **40714F5718172503A9F11996451EE6F3EF5DAC594950A1AB452D01924A94FF3E** was independently verified **byte-for-byte** with a local `Get-FileHash` against the CI `SHA256SUMS`. (That run's first attempt failed at the typecheck step with **no error output** — a transient runner/infra kill, not a code defect: the re-run passed cleanly, and the code type-checks 63/63 locally once the Prisma client is generated.) It is **unsigned** (`WIN_CSC_LINK` unset — SmartScreen will warn; honest for a pre-release). Versions: Electron 43.0.0 · JAK Shield 0.5.0 · bundled portable Node v22.23.1 · API + MCP + dashboard all v0.5.0. Full packaging + release + clean-VM checklist: [`docs/PACKAGING.md`](./docs/PACKAGING.md). **What is still NOT verified:** the 24-step e2e's 3 GUI/clean-VM steps (22 tray + approval popup · 23 first-run onboarding · 24 NSIS install + uninstall-with-restore on a clean VM) — this sandbox has no graphical Windows and no clean VM, so they are honestly **BLOCKED BY ENVIRONMENT**, not PASS. **Do not call the desktop install "plug-and-play" until those 3 steps pass on a real clean-VM install.** Current honest status: **Ready for controlled early testing.** Dependency CVEs **RESOLVED 2026-07-07** (commits `39c93ba` + `6b6fe0c`): `pnpm audit` reports **0** (all + prod); all GitHub Dependabot alerts are `state=fixed` (0 open). Bumped electron 33→43.0.0 (all 18 desktop advisories), electron-builder 25→26, added a `tar: ^7.5.19` override (node-tar's maintainers never backported the 7 extraction CVEs to 6.x, so the build toolchain would otherwise stay on vulnerable 6.2.1), and bundled Node 20→22 LTS. `.github/dependabot.yml` added (groups all npm security updates into one weekly PR; ignores non-security majors to the Electron runtime/build stack); Dependabot PR #10 closed as superseded. See `docs/PACKAGING.md` for the full audit.
- ✅ **What is true:** the engine is fast, signed, modular, and runs the end-to-end MCP decision pipeline at p95 ~1–2 ms (well under the 50 ms SLO; host-load-dependent). The taint tracker + capability tokens are genuinely novel for MCP. The Floodgate closes every dangerous path in one move and survives restarts. Every outward action (Stripe webhook, social publish, corporate-registry lookup, ML booster) is wired to the real API and honestly refuses when unconfigured. The local-AI booster is an off-by-default seam — no model is downloaded, no runtime dependency is added, and it can only escalate.

Regulated buyer — bank, hospital, school? Talk to us before deploying. We'll be honest about what's ready and what isn't.

---

## 🆚 How it compares

> **Never benchmarked head-to-head** against any of these. They're all good tools with different shapes — the table maps capabilities, not winners. Some (Lakera, Nightfall) have years of ML-trained models we don't. Some (Cloudflare) sit elsewhere in the stack. Some (NeMo, Guardrails AI) are open-source peers with overlapping scope.

| | JAK Shield | Anthropic approvals | Lakera Guard | Nightfall | Cloudflare AI GW | NeMo Guardrails | Guardrails AI |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Ships as MCP server | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Open source (MIT/Apache) | ✅ MIT | partial | ❌ | ❌ | ❌ | ✅ | ✅ |
| Deterministic policy engine | ✅ | minimal | ❌ ML | ❌ ML | partial | ✅ | ✅ |
| Prompt-injection detection | ✅ 6 stages, 13+EN langs | ❌ | ✅ ML | partial | partial | ✅ | partial |
| PII detection + checksums | ✅ 27 types | ❌ | ✅ ML | ✅ ML | ❌ | partial | partial |
| Taint tracking across calls | ✅ *(novel for MCP)* | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Attack-chain detection | ✅ 19 patterns | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Behavioral anomaly | ✅ | ❌ | ❌ | ❌ | partial | ❌ | ❌ |
| Block override + scrutiny (v0.2) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Pause + auto-resume (v0.3) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Floodgate / one-click lockdown (v0.5) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Universal artifact detectors — real, no mocks (v0.3) | ✅ | ❌ | partial | partial | ❌ | partial | partial |
| Scoped capability tokens | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Tamper-evident (HMAC + rotation) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Regulatory hints + citations | ✅ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ |
| Self-hosted runtime | ✅ | ✅ | ❌ hosted | ❌ hosted | ❌ hosted | ✅ | ✅ |
| Adversarial bench in repo | ✅ 56/56 | ❌ | ❌ | ❌ | ❌ | partial | partial |
| End-to-end p95 latency | ✅ ~1–2 ms (load-dependent; 50 ms SLO enforced) | n/a | 50–200 ms | unknown | network-bound | LLM-judge | varies |
| Pre-built MCP connectors | ✅ 13 | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

✅ = present and shipping · partial = narrower than the comparison column · ❌ = not present in current public docs as of writing

### Pick the right tool for the job

- **JAK Shield** — when the threat is the **tool call itself** (destructive SQL, wrong-recipient email, prompt-injected exfiltration) **or the artifact the agent is about to act on** (tender PDF, PR diff, URL). You want a deterministic, signed, self-hosted gateway with full audit trail, human overrides, and real live risk detectors.
- **Anthropic native approvals** — you only use Claude Desktop/Code, you read every prompt, blast radius is your laptop. Free, built in. Outgrow it when you need per-tenant policy or multi-user audit.
- **Lakera Guard** — threat is the **LLM input/output**, not the tool boundary (chatbots, customer assistants, content moderation). They have ML-trained models that catch nuance regex won't.
- **Nightfall AI** — threat is **data leaving regulated systems** (Slack, Drive, Confluence, email DLP).
- **Cloudflare AI Gateway** — rate-limiting/caching/observability between app and LLM provider. An LLM gateway, not a security gateway.
- **NeMo Guardrails** — programmable Colang DSL for conversational rails inside a chain. NVIDIA-backed, Python-native.
- **Guardrails AI** — declarative LLM-output validators (Pydantic schema, no PII, token budget). Output-side, post-LLM.
- **Promptfoo** — build-time eval of prompts/guardrails. Pairs with JAK Shield: test JAK Shield's rules with it.

<details>
<summary><b>🏆 Nine things only JAK Shield does (as of writing)</b></summary>

1. **Cross-call taint tracking** with MinHash + n-gram fingerprinting — untrusted bytes from `browser.fetch` flowing into `gmail.send_email` get noticed.
2. **19 multi-step attack-chain patterns** with data-flow boost (recon→exfiltrate, credential-harvest→external-send, …).
3. **Block override + heightened-scrutiny window** — overridable blocks surface what/why/worst-case; CRITICAL stay non-overridable; one-strike rule.
4. **User-controlled pause + auto-resume with mandatory scrutiny on exit** — suspend non-CRITICAL blocks 1–60 min; CRITICAL still fire; auto-expiry; scrutiny after.
5. **HMAC-signed decisions with key rotation + tamper-evident canonical form** — flipping `override.overridable` post-signing invalidates the HMAC (tested).
6. **Single-use capability tokens bound to (tenant, tool, args-hash)** — intercepted tokens can't be replayed.
7. **Regulatory hints with citations + explicit "not legal advice" disclaimer on every decision** — honest middle ground.
8. **Universal artifact risk detectors that are real and live, not mocked** — real PDF/Excel extraction, real OSV.dev CVEs, real Open Corporates officer graphs, real RDAP, real GSTIN checksum, real Stripe HMAC, real social publish. Every detector hits a real source or says honestly "not configured / not assessed."
9. **Floodgate — a one-click, restart-surviving lockdown that closes every non-read-only execution path** (shell destructive, DB mutation, payment, prod deploy, credential export, mass email, external/connector write, social publish, exfiltration), with signed `floodgate.entered` / `floodgate.exited` / `floodgate.blocked_call` audit and admin-only reopen. Plus an escalate-only local-AI seam that is off by default, downloads no model, adds no runtime dependency, and can never allow a blocked action.

</details>

---

## 🧰 The MCP toolbox

**41 `shield.*` tools** + **13 protected connectors** (`grep -c "name: 'shield\\." packages/mcp-server/src/shield-tools.ts` to verify).

<details>
<summary><b>Shield tools (41)</b></summary>

| Tool | Purpose |
|---|---|
| `shield.evaluate_tool_call` | Policy decision only — no execution |
| `shield.proxy_tool_call` | Decide + execute via connector |
| `shield.explain_decision` | Full evidence tree + signature + compliance hints |
| `shield.scan_input` / `shield.scan_input_v2` | Defense-in-depth scan |
| `shield.scan_output` | Wrap tool output as untrusted |
| `shield.redact_sensitive_data` | PII / secrets redaction |
| `shield.detect_prompt_injection` | 6-stage detector |
| `shield.require_approval` / `check_approval` / `list_pending_approvals` | Approval queue |
| `shield.issue_capability_token` / `verify_capability_token` | Single-use scoped JWTs |
| `shield.taint_snapshot` / `shield.anomaly_snapshot` | Inspect taint / anomaly state |
| `shield.compliance_tag` / `shield.audit_event` | Regulatory hints / custom audit |
| `shield.block_action` / `shield.rewrite_safe_action` | Voluntary block / safer rewrite |
| `shield.list_protected_tools` | Enumerate connectors |
| `shield.override_block` *(v0.2)* | Accept risk on an overridable block → single-use token + scrutiny window |
| `shield.scrutiny_status` / `shield.stand_down` *(v0.2)* | Inspect / end heightened-scrutiny state |
| `shield.pause` / `shield.resume` / `shield.pause_status` *(v0.3)* | Bounded pause (1–60 min) + auto-resume + scrutiny on exit |
| `shield.scan_risk` / `scan_tender` / `scan_code` / `scan_url` *(v0.3)* | Run universal risk detectors → signed `RiskCase` |
| `shield.explain_risk` *(v0.3)* | Evidence tree + `signature_valid` for a `RiskCase` |
| `shield.set_policy_mode` / `create_watchlist` *(v0.3)* | Tune sensitivity, persist trusted vendors / blocked domains / suspicious accounts |
| `shield.set_sector` / `get_sector` *(v0.3)* | Sector preset — govt / healthcare / education / finance + compliance tags |
| `shield.review_case` *(v0.3)* | Human triage of a signed case (signature verified on intake) |
| `shield.export_report` *(v0.3)* | Signed evidence report — JSON / text, with linked human reviews |
| `shield.get_security_level` *(v0.5)* | Current level + floodgate lock status + reason + recent blocked calls + signed audit trail (one call for the whole panel) |
| `shield.set_security_level` *(v0.5)* | Set normal / strict / paranoid / floodgate (reason required for floodgate enter/exit) |
| `shield.close_floodgate` *(v0.5)* | EMERGENCY: hard-block every non-read-only path. Persists across restarts |
| `shield.reopen_floodgate` *(v0.5)* | ADMIN ONLY: lift the lockdown to a lower level, with a mandatory all-clear reason |

</details>

<details>
<summary><b>Protected connectors (13)</b></summary>

Filesystem (sandboxed) · Shell (allowlist-gated) · Gmail · GitHub · Supabase · Postgres · Browser fetch · HTTP fetch/POST · Slack · SMS (Twilio) · Google Drive · Outgoing webhook · Social (drafts + real publish-with-approval to Twitter / LinkedIn / Facebook; Instagram honestly rejected — no text-only API).

</details>

---

## 🤝 Community & contributing

**Built in the open — come help shape AI agent security.**

[![GitHub Discussions](https://img.shields.io/badge/Discussions-join-5865F2?style=flat-square&logo=discord&logoColor=white)](https://github.com/inbharatai/jak-shield/discussions)
[![X / Twitter](https://img.shields.io/badge/follow-@reetur_aj-1DA1F2?style=flat-square&logo=x&logoColor=white)](https://twitter.com/reetur_aj)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-reetur--aj-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/reetur-aj)
[![Sponsor](https://img.shields.io/badge/♥-Sponsor-EA4AAA?style=flat-square)](https://github.com/sponsors/inbharatai)
[![Email](https://img.shields.io/badge/email-info@inbharat.ai-EA4AAA?style=flat-square)](mailto:info@inbharat.ai)

- 💬 [GitHub Discussions](https://github.com/inbharatai/jak-shield/discussions) — primary chat
- 🐦 [@reetur_aj](https://twitter.com/reetur_aj) · 💼 [LinkedIn](https://www.linkedin.com/in/reetur-aj) · 🟧 [Reddit](https://reddit.com/user/reetur_aj) · 📷 [@unigurus](https://instagram.com/unigurus)
- 📨 [info@inbharat.ai](mailto:info@inbharat.ai) — design partners, enterprise, responsible disclosure ([SECURITY.md](./SECURITY.md))

Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) and pick a `good first issue` or `help wanted`. **Most-wanted:**

| Area | Skill | Reward |
|---|---|---|
| 🌐 New injection-detection language | regex + native speaker | [`HALL_OF_FAME.md`](./HALL_OF_FAME.md) |
| 🩺 New PII type + checksum validator | math + regex | same |
| 🔌 New protected connector | TypeScript | same |
| 🎯 New adversarial benchmark scenario | creativity | same |
| 🤖 Fine-tuned injection classifier | ML + open corpus | bounty + co-author paper |
| 📊 Public head-to-head vs Lakera / Nightfall | research | bounty + blog |

**Hashtags:** `#MCP` `#AISafety` `#AgentSecurity` `#AIFirewall` `#PromptInjection` `#JAKShield` `#OpenSourceSecurity` `#BuildInPublic`

---

## 🗺️ Roadmap

- [x] **Q1 2026** — MCP security core + deterministic policy engine · 13 connectors + dashboard · multi-tenant SaaS foundation · v2 detectors (taint · chains · anomaly · capability tokens)
- [x] **Q2 2026 — v0.2** — block override + heightened scrutiny, signed override fields
- [x] **Q2 2026 — v0.3** — universal risk detectors (tender/scam/code/url/deepfake) + user-controlled pause + auto-resume
- [x] **Q2 2026 — v0.3 Phase 3** — "no mocks, everything real and live": real PDF/Excel extraction, OSV.dev CVE feed, Open Corporates registry, GSTIN checksum, RDAP, real Stripe webhook HMAC, real social publish, per-tenant bid-collusion engine, sector presets
- [x] **Q2 2026 — v0.4** — universal accuracy layer: pluggable ML boosters (ProtectAI DeBERTa injection + Presidio PII NER) + per-jurisdiction corporate registries (UK Companies House / US SAM.gov / Brazil CNPJ / India MCA), env-gated off the deterministic `decide()` hot path
- [x] **Q3 2026 — v0.5 (shipped + tagged)** — floodgate + security levels (`normal → strict → paranoid → floodgate`): one-click restart-surviving lockdown that closes every non-read-only execution path, signed audit events, admin-only reopen, dashboard control center. Optional escalate-only local-AI seam (off by default, no model download, no runtime dependency)
- [ ] **Q3 2026** — OAuth / SSO · public head-to-head benchmark · SOC 2 Type I (contingent on first regulated customer — [`docs/SOC2_ROADMAP.md`](./docs/SOC2_ROADMAP.md))
- [ ] **Q3 2026 — Phase 5** — self-trained/fine-tuned injection classifier (distinct from the shipped pre-trained ProtectAI DeBERTa booster) · embedding-based taint similarity · hosted deepfake model
- [ ] **Q4 2026 — Phase 6** — hosted SaaS GA · enterprise pilots · compliance certifications
- [ ] **2026+** — ISO 27001 · HIPAA BAA · FedRAMP · industry policy packs · live GSTN registration API when a free path exists

Track with the [`roadmap`](../../labels/roadmap) label.

---

## 💖 Sponsors

JAK Shield is free and open-source. If your company benefits, [sponsor](https://github.com/sponsors/inbharatai) to fund: independent security audits (next: H2 2026) · ML-classifier training on a labeled injection corpus · public benchmark methodology + leaderboard · bug bounty pool.

---

## 📚 Docs & license

| Doc | What |
|---|---|
| [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) | The engine, end to end |
| [`docs/DEPLOYMENT.md`](./docs/DEPLOYMENT.md) | Render · Fly · Vercel · Docker · k8s |
| [`docs/PACKAGING.md`](./docs/PACKAGING.md) | Desktop NSIS build · release checklist · clean-VM install steps |
| [`docs/SOC2_ROADMAP.md`](./docs/SOC2_ROADMAP.md) | Honest SOC 2 readiness roadmap |
| [`docs/PUBLISH_TO_SMITHERY.md`](./docs/PUBLISH_TO_SMITHERY.md) | Smithery `.mcpb` publishing |
| [`docs/COPILOT_PROMPTS.md`](./docs/COPILOT_PROMPTS.md) | Copy-paste prompts for Claude / Cursor / Copilot |
| [`configs/mcp/`](./configs/mcp) | Copy-paste configs for every client |
| [`bench/scenarios.json`](./bench/scenarios.json) | 56-scenario adversarial corpus (45 tool-call + 11 artifact) |

[MIT](./LICENSE) — Copyright (c) 2026 JAK Shield contributors. Commercial forks are allowed under MIT — we'd love to hear about them on Discord.

JAK Shield's PII patterns + RBAC primitives were lifted from [JAK Swarm](https://github.com/inbharatai/jak-swarm). The MCP wire protocol comes from [Anthropic's spec](https://modelcontextprotocol.io). Bench methodology inspired by [Lakera's research blog](https://www.lakera.ai/blog). Tender extraction uses [`unpdf`](https://github.com/web-infra-dev/unpdf) + [`xlsx`](https://sheetjs.com); CVE data from [OSV.dev](https://osv.dev); corporate-registry data from [Open Corporates](https://opencorporates.com); domain registration data from the [RDAP](https://www.rfc-editor.org/rfc/rfc7483) ecosystem.

---

<div align="center">

**Built in the open · MCP-native · Real and live, no mocks · p95 well under the 50 ms SLO per decision**

[⭐ Star this repo](../../) if JAK Shield saved your agent from doing something stupid.

</div>