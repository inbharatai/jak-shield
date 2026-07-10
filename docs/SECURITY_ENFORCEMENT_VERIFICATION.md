# Security Enforcement Chain — Hostile Pre-Merge Verification

**Branch:** `security/p0-enforcement-chain` (local-only by design; pushed only at §13)
**Verification date:** 2026-07-09
**Method:** Every "fixed" claim treated as unverified until a test proves it through the REAL
public execution surface (REST `/api/evaluate`, MCP stdio, MCP HTTP `/mcp`, `shield.proxy_tool_call`).
A finding is resolved only when the real public surface uses the helper — not when the helper merely exists.
**Scope:** findings P0-1 … P1-22 across the seven commits on this branch.

> **Honesty rule (governs this whole document).** A finding is marked **resolved** only when a
> real end-to-end test exercises the enforcement point through the public execution surface and
> asserts the security behavior. A helper that exists but is not wired into the real path, or a
> test that calls the helper directly while bypassing REST/MCP execution, is marked **partial** or
> **unresolved**. The final product verdict is "Ready for controlled early testing" — never
> production-ready or plug-and-play verified.

## Status legend

- ✅ **Resolved** — real-path end-to-end test proves the enforcement point on the public surface.
- 🟡 **Partial** — enforcement point exists and is wired, but a required behavior is missing or only
  proven at the helper/unit level (not through the real execution path), or a durability/concurrency
  property is unproven.
- 🔴 **Unresolved** — enforcement point missing, not wired into the real path, or defeated by a
  known evasion.

---

## 1. Finding-to-code matrix (P0-1 … P1-22)

### P0-1 — Auth enforcement on REST evaluation/approval routes
**Status:** ✅ Resolved (real path)
**Enforcement point:** `apps/api/src/routes/*.ts` — `preHandler: resolveAuth` on every protected
route; `req.auth!.tenantId`/`userId` sourced from the verified session, body identity ignored.
**Real-path evidence:** `tests/security/auth-enforcement.test.ts` drives a REAL Fastify app +
real `resolveAuth` + real `signSession`/`verifySession` HMAC. Unauthenticated → 401; wrong-tenant
decide → 404 (no existence leak); `decidedBy` taken from session not body.
**Note:** This is the REST boundary. The MCP HTTP boundary's role source is P0-5 (unresolved there).

### P0-2 — Approval requests are persisted (survive restart)
**Status:** 🟡 Partial
**Enforcement point:** `packages/approval-gateway/src/{memory,file,prisma}-queue.ts`.
**Real-path evidence:** `approval-grant.test.ts` proves enqueue + `queue.get` returns the record
with `argsHash` (InMemory backend). REST `POST /api/approvals` persistence proven in
`auth-enforcement.test.ts`.
**Gap (why partial):** Durability across restart is NOT proven end-to-end (no test writes to the
JSON-file/Prisma backend, restarts, and re-reads). AND `JsonFileApprovalQueue.consume`
(`file-queue.ts:151-167`) and `PrismaApprovalQueue.consume` (`prisma-queue.ts:75-89`) perform a
read-modify-write with **no file lock / no DB transaction / no optimistic-concurrency column** →
TOCTOU race under concurrent consume (two concurrent replays of the same approval grant can both
pass the `consumedAt` check and double-execute). Single-process InMemory is event-loop-atomic;
durable backends are not concurrency-safe.

### P0-3 — Signed, short-lived, single-use, scoped approval grants
**Status:** 🟡 Partial
**Enforcement point:** `packages/core/src/sign-approval-grant.ts` (mint+verify),
`packages/mcp-server/src/evaluate.ts:262` (`tryHonorApprovalGrant`), `apps/api/src/routes/approvals.ts`
(REST issuance).
**Real-path evidence:** `approval-grant.test.ts` proves through real `evaluateAndMaybeExecute`:
grant bound to tenant+tool+argsHash+approvalId drives `executeConnector` exactly once; modified
args → BLOCK `args_mismatch`; cross-tenant grant → BLOCK `tenant_mismatch`; REJECTED approval +
forged grant → BLOCK. `auth-enforcement.test.ts` proves REST issuance is authenticated + tenant-scoped.
**Gaps (why partial):**
- `decisionId` is SIGNED (`sign-approval-grant.ts:80`) but NOT verified (`verifyApprovalGrant`
  never compares it to the executing decision) — signed-but-not-enforced.
- No real-path test for: **modified-tool** (grant for tool A presented for tool B),
  **expired grant**, **DEFERRED status**, **floodgate-supersedes-an-approved-grant**,
  **new-non-bypassable-rule-supersedes-grant**.
- The full REST→execute chain is split across two files: no single test mints a grant via
  `POST /api/approvals/:id/decide` and then presents it to `/api/evaluate` `execute:true` to prove
  the connector runs once. (Issuance proven in one file; consumption in another.)

### P0-4 — Override tokens are single-use, scoped, re-evaluated, scrutiny-bound
**Status:** 🟡 Partial
**Enforcement point:** `packages/policy-engine/src/accept-override.ts` (mint),
`packages/mcp-server/src/evaluate.ts:209-244` (consume via `verifyCapability`),
`packages/policy-engine/src/capability-tokens.ts:109-137` (verify+burn).
**Real-path evidence:** `override-token.test.ts` proves through real `evaluateAndMaybeExecute`:
real overridable BLOCK created; token + same args → ALLOW + `execCount===1`; modified args → BLOCK;
different-rule token cannot lift a different rule's block; replay (same token twice) → second BLOCK,
`execCount===1`.
**Gaps (why partial):**
- **Single-use is IN-MEMORY ONLY** — `capability-tokens.ts:28` `BURNED = new Map()`. Not durable
  (process restart un-burns every override token), NOT shared across processes (a multi-instance
  deployment honors an already-used token on a different instance). This is a material defect for
  hosted/multi-replica deploys; acceptable as a documented limitation for single-process local.
- Scrutiny side-effects (B12: scrutiny begins; B13: one-strike "second block cannot be overridden")
  are proven only at the **unit/helper level** (`override-and-scrutiny.test.ts`), NOT through the
  real `evaluateAndMaybeExecute` execution path.
- No real-path test for: **cross-tenant override** (B9), **concurrent override replay** (B11),
  **floodgate invalidates a minted override token** (B14).
- Token issuance proven via `acceptOverride` helper, NOT via the `shield.override_block` MCP tool
  handler (`shield-tools.ts:582-647`) — that handler's input parsing / re-verification / audit is
  unexercised.

### P0-5 — RBAC role derived from the caller's identity (not hardcoded)
**Status:** 🟡 Partial (was 🔴; fixed at the real enforcement surface, live HTTP round-trip pending)
**Enforcement point (real):** `packages/mcp-server/src/server.ts:90` invokes `enforceToolRole`
on the real dispatch path (both stdio + HTTP) using the ambient role.
**Fix (this verification):**
- `packages/auth/src/api-keys.ts` — `roleFromScopes(scopes)` derives the role from the key's scopes
  (admin→TENANT_ADMIN, mcp:invoke→OPERATOR, else→END_USER); `validateApiKey` now returns `role`.
- `packages/mcp-server/src/http.ts:65-95` — the HTTP transport sets the ambient role from the
  authenticated key (`role = v.role ?? roleFromScopes(v.scopes)`), replacing the old hardcoded
  `OPERATOR`. An admin-scoped key now reaches the TENANT_ADMIN-gated tools; a non-admin invoke key
  stays OPERATOR (still barred from admin-only tools).
- `ctxFrom` (`shield-tools.ts`) no longer lets a client self-assert an *escalating* role. When an
  authenticated ambient role exists (HTTP), it wins ABSOLUTELY (no escalation, no downgrade — P0-5C).
  In stdio local mode (no ambient), a client-asserted role is honored ONLY as a DOWNGRADE relative
  to the env-default role, so a local agent may simulate an END_USER caller (the RBAC bench depends
  on this) but can never escalate above the local default.
**Real-path evidence:** `tests/security/phase7-rbac-role-source.test.ts` exercises the REAL
`roleFromScopes` (pure) over the scope→role matrix AND the REAL `enforceToolRole` gate (the exact
function `server.ts:90` invokes) with the derived roles against the real `shield.*` definitions,
including both TENANT_ADMIN-gated tools. `tests/security/mcp-rbac.test.ts` P0-5C proves ambient-wins
(escalation AND downgrade ignored when an ambient role is set); P0-5D proves the stdio local-mode
downgrade is honored (END_USER → BLOCK rbac-tool-execute) — the unit-level contract the bench relies
on. The bench (`bench/run-bench.mjs` rbac-001/002) passes 56/56 through the real stdio MCP server.
**Why partial (not resolved):** No live MCP *HTTP* server round-trip test drives an admin-scoped vs
invoke-scoped key end-to-end through the HTTP transport and asserts the RBAC outcome. The
handler-level gate proven here is the exact function the HTTP transport invokes; the transport
wiring is one line (`http.ts:95`). That live-HTTP e2e step is deferred (env-blocked in this run).

### P0-6 — Network egress policy enforced on real connectors
**Status:** ✅ Resolved (real path)
**Enforcement point:** `packages/connectors/{http,webhook,browser}/src/index.ts` — all three call
`fetchWithNetworkPolicy(...)` (the shared chokepoint) on the real connector execution path:
`http/index.ts:21,35`, `webhook/index.ts:20`, `browser/index.ts:26`.
**Real-path evidence:** `tests/security/network-policy.test.ts` uses real
`classifyHost`/`validateUrl`/`fetchWithNetworkPolicy` + real connectors, stubbing only the external
`fetch` boundary. Private-IP / loopback /link-local egress is blocked on the real connector path.

### P0-7 — Tenant isolation across the full enforcement surface
**Status:** 🟡 Partial (was 🔴; the two live cross-tenant leaks are closed on the real path, live HTTP A/B pending)
**Enforcement points (real):** per-tenant `SettingsStore` (`loadTenant*`/`saveTenant*`); AsyncLocalStorage
tenant context; `scan()` stops falling back to the global sector cache when a tenant is present
(P1-20).
**Fix (this verification):**
- `shield.check_approval` (`shield-tools.ts:397-413`) now resolves `ctx = makeContext(ctxFrom(i.context))`
  and returns `not_found` when `rec.tenantId !== ctx.tenantId` — cross-tenant read + existence-oracle
  leak closed on the real handler path.
- Taint store (`packages/policy-engine/src/taint.ts`) is now keyed by `${tenantId ?? 'default'}:${sessionId}`,
  via a backward-compatible trailing `tenantId?` arg on `recordTaint` / `checkArgsForTaint` /
  `clearSessionTaint` / `taintSessionSnapshot`. The real callers pass `tenantId`:
  `decide.ts:270` (args check), `connectors/registry/src/index.ts:55` (output recording),
  `shield-tools.ts:496` (snapshot).
**Real-path evidence:** `tests/security/phase7-tenant-isolation.test.ts` exercises the REAL
`shield.check_approval` handler + REAL `InMemoryApprovalQueue` + REAL `withTenantContext` ambient
(tenant B cannot read A's approval → `not_found`; A reads own; non-existent → `not_found` for both;
concurrent A/B cross-reads all `not_found`). It also exercises the REAL `recordTaint` /
`checkArgsForTaint` (tenant A's taint does NOT surface in B under the same sessionId; legacy
default-tenant back-compat preserved; two tenants with distinct content never cross-match).
**Why partial (not resolved):**
- No live concurrent Tenant A/B test through a real MCP *HTTP* server covering the full state surface
  (the handler-level path proven here is what the HTTP transport invokes; spinning up the HTTP server
  is deferred — env-blocked in this run).
- `InMemorySettingsStore`/`JsonFileSettingsStore` still IGNORE `tenantId` (only `PrismaSettingsStore`
  partitions). So with no `DATABASE_URL`, per-tenant *durable settings* are NOT isolated at the durable
  layer (overlaps P1-20; documented in `phase7-tenant-policy.test.ts` header, not fixed here). The
  approval-queue + taint leaks (the named P0-7 defects) ARE closed.

### P0-8 — Connector credential runtime is scoped + never leaks
**Status:** ✅ Resolved (real path)
**Enforcement point:** `packages/connectors/*/src/credential-runtime.ts` (`withCredentialScope`,
`getConnectorCredential`); real Slack connector.
**Real-path evidence:** `tests/security/credential-runtime.test.ts` uses real
`withCredentialScope`/`getConnectorCredential` + the real Slack connector, stubbing only `fetch`.
Cross-scope credential access is denied on the real connector path.

### P1-9 / P1-10 / P1-14 / P1-15 / P1-17 — Phase-6 hardening (PII floor, NER, secrets, chains, sandbox wiring)
**Status:** ✅ Resolved (real path)
**Real-path evidence:** `tests/security/phase6-hardening.test.ts` — real, no mocks of the unit under
test. PII floor (27 detectors) + 4 NER + 12 secret patterns enforced on the real scan path;
19 detection chains exercised; secret redaction proven through real `scanAndRedactObject`.

### P1-11 — Filesystem sandbox on real connectors
**Status:** ✅ Resolved (real path)
**Real-path evidence:** `tests/security/phase6-filesystem-sandbox.test.ts` uses real `fs.realpath`
+ real connectors. Path-traversal / symlink-escape / absolute-path egress blocked on the real
connector execution path.

### P1-18 — Capability tokens are the enforcement primitive for high-risk execution
**Status:** 🟡 Partial (was 🔴; default-on + boot fail-closed + REST/MCP wired + single-use burn proven; durable burn + live HTTP pending)
**Enforcement point:** `packages/mcp-server/src/evaluate.ts:461` now calls
`decideCapTokenEnforcement(options.enforceCapabilityTokens)` — **DEFAULT-ON in production**,
opt-in elsewhere, with an explicit `=0` opt-out and a per-call override.
**Fix (this verification):**
- `packages/policy-engine/src/capability-tokens.ts` — `decideCapTokenEnforcement(perCallOverride?)`
  (per-call wins; `=0`→false; `=1`→true; else `NODE_ENV === 'production'`) and
  `assertCapabilityPolicyReady()` (throws in production when enforcement is ON but the cap-token
  secret is the dev default — boot fail-closed per the spec).
- Boot wiring: `apps/api/src/server.ts` (after `assertSigningSecretReady`) AND
  `packages/mcp-server/src/stdio.ts` + `http.ts` (before `bootSettings()`) all call
  `assertCapabilityPolicyReady()` — production fails CLOSED at boot when the cap-token policy is
  invalid/missing.
- REST + MCP wiring: `apps/api/src/routes/evaluate.ts` forwards `body.capability_token` →
  `capabilityToken`; `shield.proxy_tool_call` (`shield-tools.ts:214-236`) forwards `capability_token`
  → `capabilityToken`. `evaluate.ts:461` consumes it on the real execute path.
**Real-path evidence:** `tests/security/phase7-capability-token-enforcement.test.ts` (no mocks of the
unit under test — real `evaluateAndMaybeExecute`, real sentinel EXTERNAL_SIDE_EFFECT connector that
counts its own executions, real `issueCapability`/`verifyCapability` HMAC + the real in-memory
single-use `BURNED` set):
- `decideCapTokenEnforcement` default posture: production ON; `=0` opt-out honored; non-prod opt-in;
  per-call override wins.
- `assertCapabilityPolicyReady` boot fail-closed: production + on + dev secret → throws; + real
  secret → ok; + opt-out → ok; non-production → never throws.
- Enforcement gate on the real execute path: enforcement ON + high-risk connector + NO token → BLOCK
  `capability-token` (execCount 0); valid scoped token → ALLOW (execCount 1); args-mismatch → BLOCK;
  tenant-mismatch → BLOCK.
- 50 SIMULTANEOUS presentations of the SAME token (distinct agentId per call to isolate the cap-token
  gate from the anomaly detector): exactly ONE execution, 49 denials — single-process event-loop
  atomicity.
**Why partial (not resolved):**
- **Single-use burn is IN-MEMORY only** (`capability-tokens.ts:28` `BURNED = new Map()`). A process
  restart un-burns tokens; a multi-instance deployment does not share the burned set (a replay against
  a different instance re-executes). Durable / cross-process burn is a deferred hosted-hardening item,
  not built here. Acceptable as a documented limitation for single-process local; a material defect
  for hosted/multi-replica.
- No live MCP *HTTP* round-trip test presents a cap token through the real HTTP transport. The
  handler-level execute path proven here is what `proxy_tool_call` + REST `/api/evaluate` invoke; the
  transport wiring is one line each. That live-HTTP e2e step is deferred (env-blocked in this run).
- The boot guard is proven by unit test, not by actually booting the production server with a dev
  secret and observing it refuse to start.

### P1-19 — Risk-case signature covers `findings[]` (findingsHash)
**Status:** ✅ Resolved (was 🟡; drop-all evasion fixed + version + count + NaN hardening, all proven on the real verify path)
**Enforcement point:** `packages/core/src/sign-decision.ts` — `hashFindings` +
`signRiskCase`/`verifyRiskCaseSignature`; `RISK_CASE_CANONICAL_VERSION = 1`;
`RiskCaseCanonical.canonicalVersion` + `findingsCount`; `assertFiniteFindingNumber` rejects
NaN/Infinity at sign time; `packages/risk-detectors/src/report/report.ts` `findingsTampered` now
detects drop-to-`[]`; `packages/risk-detectors/src/shared/types.ts` carries `findingsCount`.
**Fix (this verification):** the drop-all evasion (`verifyRiskCaseSignature` skipped the mismatch
check when `liveFindingsHash` was undefined) is closed: if the signed case carries a `findingsHash`,
verify now requires the live hash to be present AND equal AND (when signed) the live `findingsCount`
to match. `signRiskCase` refuses to sign a finding carrying NaN/Infinity. Canonicalization is
versioned (`canonicalVersion`) and the signed structure binds `findingsCount`.
**Real-path evidence:** `tests/security/phase7-risk-case-coverage.test.ts` (real
`signRiskCase`/`verifyRiskCaseSignature`/`hashFindings`/`buildRiskReport`, no mocks) proves on the
real verify path: tampering a finding score / signal weight / confidence invalidates; reordering
findings invalidates; dropping ONE invalidates; **dropping ALL to `[]` now INVALIDATES** (the drop-all
evasion, fixed); a replaced non-empty set invalidates; `buildRiskReport` flags drop-to-`[]` as
`findingsTampered`; `signRiskCase` refuses NaN AND Infinity; a NaN-injected post-sign case is
REJECTED (returns false, does not throw); null-swap invalidates; object-key reorder within a finding
still verifies (stable stringify); signals-array reorder invalidates; `findingsCount` is present;
a real `scan()` case verifies and rejects a tampered score; a **frozen golden vector** asserts
`hashFindings([fixed]) === 'd198814616ab6f77c570a44905fd91cbb546cb33a37bc6dc12f30ceb1c7c1eaa'` (a
canonicalization regression changes this hash and fails).
**Remaining (minor hardening, not the named finding):** the golden vector is in-process (not asserted
from a separate independent build); no undefined-vs-missing distinction, Unicode normalization, or
float-format normalization in the canonical form. The core P1-19 finding (signature covers
`findings[]`) and the hostile drop-all evasion are resolved.

### P1-20 — Tenant-keyed MCP policy settings
**Status:** 🟡 Partial
**Enforcement point:** `packages/risk-detectors/src/shared/store.ts` (`loadTenant*`/`saveTenant*`);
`shield.set_policy_mode` / `set_sector` / `get_sector` handlers use `withTenantContext`.
**Real-path evidence:** `tests/security/phase7-tenant-policy.test.ts` proves: `scan()` does NOT
leak the global sector to a tenanted call; non-base tenant `set_policy_mode`/`set_sector` write the
tenant store WITHOUT polluting the base sync cache; base tenant preserves stdio behavior;
`get_sector` reads the tenant sector not the global cache.
**Gaps (why partial):** InMemory/JsonFile sinks IGNORE `tenantId` (only Prisma partitions), so
per-tenant durable isolation requires `DATABASE_URL` — documented in the test header but not
enforced. No concurrent Tenant A/B test through REST AND MCP HTTP (overlaps P0-7).

### P1-21 — Network policy (egress) on connectors
**Status:** ✅ Resolved (real path) — same evidence as P0-6.

### P1-22 — HKDF domain-separated signing keys
**Status:** ✅ Resolved (was 🟡; versioned labels + cross-implementation KAT proven)
**Enforcement point:** `packages/core/src/local-secrets.ts` (pure, testable) +
`apps/desktop/src/secret-store.ts` (self-contained inline copy for the standalone desktop app, which
cannot import `@jak-shield/core` due to asar/packaging).
**Fix (this verification):** both copies now use versioned info labels
`jak-shield/${LOCAL_SECRET_LABEL_VERSION}/${label}` with `LOCAL_SECRET_LABEL_VERSION = 'v1'`
(`local-secrets.ts` + `secret-store.ts`), so a key rotation / canonical change can be versioned
(v1 ≠ v0 unversioned).
**Real-path evidence:** `tests/security/phase7-hkdf-secrets.test.ts` proves: a **cross-implementation
KAT** — it imports the REAL desktop inline `deriveLocalSecrets` AND the REAL core `deriveLocalSecrets`
and asserts they produce byte-identical subkeys for the same ikm (so silent drift between `core` and
`desktop` is caught); the versioned-label test asserts `v1` labels differ from the old unversioned
`jak-shield/${label}` labels (versioning is live, not a no-op).
**Note (not a defect):** the desktop inline copy is a deliberate standalone-app constraint, not a
security gap; the KAT pins it byte-identical to the pure core derivation.

---

## 2. Defaults summary (what is the system's default posture?)

| Control | Default | Verdict |
|---|---|---|
| Cap-token enforcement for DESTRUCTIVE/EXTERNAL_SIDE_EFFECT | **ON in production** (`decideCapTokenEnforcement`, `evaluate.ts:461`); opt-in elsewhere; `=0` opt-out | ✅ (was 🔴) |
| Cap-token policy boot validation | `assertCapabilityPolicyReady()` at boot (api/stdio/http) — prod fails closed on dev secret | ✅ (new) |
| Override-token / cap-token single-use burn | in-memory `Map` (`BURNED`) | 🟡 not durable / not cross-process |
| AuditLogger fail-closed | OPT-IN (`failClosed === true`; `getAuditLogger()` never sets it) | 🟡 default fail-open (§11 gap, not fixed) |
| MCP HTTP role | derived from the API key (`roleFromScopes`, `http.ts:95`); ambient wins absolutely | ✅ (was 🔴) |
| `ctxFrom` client role | ambient wins (HTTP); stdio local-mode downgrade-only vs env default | ✅ (new; bench-compatible) |
| `check_approval` tenant guard | present (`rec.tenantId !== ctx.tenantId` → `not_found`) | ✅ (was 🔴) |
| Taint store keying | `${tenantId}:${sessionId}` | ✅ (was 🔴) |
| Durable settings tenant isolation | Prisma only (InMemory/JsonFile ignore tenant) | 🟡 requires `DATABASE_URL` (P1-20, not fixed) |
| Risk-case signature coverage | covers `findings[]` + findingsCount + canonicalVersion + NaN-reject + drop-all detect | ✅ (was 🟡) |
| HKDF signing-key labels | versioned `jak-shield/v1/${label}` + cross-impl KAT | ✅ (was 🟡) |
| Decision signing secret in production | boot-asserted non-default (`assertSigningSecretReady`) | ✅ |
| Network egress policy on connectors | ON (`fetchWithNetworkPolicy` on real path) | ✅ |
| Auth on REST routes | ON (`resolveAuth` preHandler) | ✅ |
| Filesystem sandbox on connectors | ON (real `realpath`) | ✅ |

---

## 3. Remaining risks (must be stated in the final verdict)

1. **Single-use burn is in-memory only** (P0-4 override + P1-18 cap tokens) — `BURNED = new Map()`
   is single-process. Restart un-burns; multi-instance replays. Acceptable for single-process local;
   a material defect for hosted/multi-replica (deferred hosted-hardening).
2. **No live MCP HTTP round-trip** for P0-5 / P0-7 / P1-18 — the enforcement is proven at the real
   handler/gate level (the exact functions the HTTP transport invokes; transport wiring is one line
   each), but no test boots the HTTP server and drives an authenticated key / two tenants / a cap token
   end-to-end. Deferred (env-blocked in this run).
3. **P0-2 durable approval consume TOCTOU** (not in this fix scope) — no file lock / DB transaction /
   optimistic-concurrency on `JsonFileApprovalQueue.consume` / `PrismaApprovalQueue.consume`; restart
   durability unproven. Pre-existing partial.
4. **P0-3 / P0-4 pre-existing partials** (not in this fix scope) — `decisionId` signed-but-not-
   verified (P0-3); override scrutiny side-effects proven only at unit level, not through real
   `evaluateAndMaybeExecute`; missing cross-tenant / concurrent-replay / floodgate-invalidates tests
   (P0-4). The shared in-memory burn (item 1) also affects P0-4.
5. **P1-20 durable settings tenant isolation** (not in this fix scope) — InMemory/JsonFile sinks ignore
   `tenantId`; per-tenant durable isolation requires `DATABASE_URL`.
6. **§11 fail-closed destructive execute path NOT implemented** — an audit-write / approval-subsystem
   / credential / DB / connector-init / signature failure does NOT block a destructive execution by
   default. `AuditLogger` fail-closed is OPT-IN (default fail-open). Documented gap, not fixed in this
   pass.
7. **P1-19 minor hardening** — golden vector is in-process (not a separate independent build); no
   undefined-vs-missing distinction, Unicode normalization, or float-format normalization in the
   canonical form. The core finding + drop-all evasion are resolved.
8. **Bench rbac regression fixed but fragile** — the bench's stdio END_USER RBAC cases depended on
   client-asserted role being honored. P0-5's `ctxFrom` stripping broke them; the downgrade-clamp
   (ambient-wins-absolute on HTTP, downgrade-only on stdio) restores them. Locked by P0-5D unit tests
   + the bench (56/56). A future change that re-strips the stdio downgrade will silently re-break the
   bench.

---

## 4. Verdict (post-fix)

**Ready for draft PR.** Of the 22 findings, the five in this verification's fix scope are closed on
the real enforcement surface with real-path tests:

- **P1-18** — default-ON in production + boot fail-closed + REST `/api/evaluate` + `shield.proxy_tool_call`
  wired + 50-sim single-use burn proven (🟡 partial only for: in-memory burn, no live HTTP round-trip).
- **P1-19** — `findings[]` coverage + drop-all evasion fixed + version + count + NaN rejection + frozen
  golden vector (✅ resolved; minor hardening noted).
- **P0-7** — `check_approval` tenant guard + taint tenant-keying on the real handler path (🟡 partial
  only for: no live HTTP A/B; durable-settings isolation overlaps P1-20).
- **P0-5** — MCP HTTP role derived from the API key via `roleFromScopes`; `ctxFrom` ambient-wins-
  absolute (no client escalation) with stdio local-mode downgrade for the bench (🟡 partial only for:
  no live HTTP round-trip).
- **P1-22** — versioned HKDF labels + cross-implementation KAT (✅ resolved).

Tally (prior pass): **13 ✅ resolved** (P0-1, P0-6, P0-8, P1-9/10/14/15/17, P1-11, P1-19, P1-21, P1-22),
**9 🟡 partial** (P0-2, P0-3, P0-4, P0-5, P0-7, P1-18, P1-20, + §11 fail-closed, + the shared
in-memory burn), **0 🔴 unresolved**. The four pre-existing partials (P0-2, P0-3, P0-4, P1-20) were
NOT in that fix scope and remained documented.

**Security hardening follow-up (items 1-18) — this pass** closes the remaining partials that blocked
hosted production and adds the release-engineering gates. The previously-open "no live MCP HTTP
round-trip for P0-5/P0-7/P1-18", "single-use burn is in-memory", "durable consume TOCTOU",
"durable tenant isolation", and "§11 fail-closed destructive-execute not implemented" are now
resolved on the real path with tests (see the per-item evidence below). After this pass, a
**second external review (2026-07-10)** verified additional OPEN defects in hosted authorization,
approval integrity, Floodgate/audit durability, audit concurrency, and crypto binding (see
"Second external review (2026-07-10) — verified OPEN defects" below). The "not production-ready"
caveats are therefore **no longer limited** to the two human-run pre-production gates (item 17
clean-VM + item 18 pentest); those gates remain, but they are not the only remaining work.

### Gate (this branch, 2026-07-09, after items 1-18)
- `pnpm lint` — 0 problems (`eslint . --ext .ts,.tsx --max-warnings=0`)
- `pnpm typecheck` — 63/63 turbo tasks OK (25 workspace packages)
- `pnpm build` — 35/35 tasks OK
- `pnpm test:unit` — 101 files / 874 tests pass (0 fail)
- security suite (`tests/` vitest) — 36 files / 308 tests pass (0 fail)
- `pnpm bench` — 0 failures (rbac-001/002 regression fixed in the prior pass)
- `pnpm audit` / `pnpm audit --prod` — 0 known vulnerabilities

### Security hardening follow-up (items 1-18) — per-item evidence

External code review items 1-18, fixed in 14 per-item commits with tests, **pushed +
fast-forward merged to `main` single-trunk 2026-07-10 (`03a7f86..9180caa`); the feature branch
`security/hardening-review-1-18` was later deleted — `main` @ `9180caa` is the source of truth.**
CI on `9180caa` is green (run `29068460229`; frozen-lockfile + `pnpm audit --prod --audit-level=high`
held, "No known vulnerabilities found").

| Item | Fix | Test | Commit |
|------|-----|------|--------|
| 1 | Gmail & Drive OAuth token cache tenant-keyed (`(tenantId, clientId, refreshTokenHash)`) | `packages/connectors/gmail/src/token-cache.test.ts`, `packages/connectors/gdrive/src/token-cache.test.ts` | `16823ff` |
| 2 | `getConnectorCredential` no process.env fallback inside an active tenant scope | `tests/security/credential-fallback.test.ts` | `16823ff` |
| 3 | Social publishers read secrets via `getConnectorCredential`, not `process.env` | `packages/connectors/social/src/publishers.test.ts` | `93e4a6d` |
| 4 | Approval self-approval forbidden (SoD) + server-derived `argsHash`/`risk` + `requestedByApiKeyId` | `tests/security/approval-sod.test.ts` | `12ca540` |
| 5 | Approval read + expire-stale routes auth-gated + tenant-scoped; route sweep | `tests/security/approval-auth.test.ts` | `12ca540` |
| 6 | API-key scopes enforced; role from `roleFromScopes` (not hardcoded OPERATOR); `/api/evaluate` `mcp:invoke` + `tools:execute` gate | `tests/security/api-key-scopes.test.ts` | `49a1106` |
| 7 | Atomic tenant-scoped single-use consume (`consume(id, tenantId)`; atomic `updateMany` / lockfile / in-memory filter) | `tests/security/approval-consume-concurrency.test.ts` | `86d2f57` |
| 8 | Durable single-use cap-token burn ledger (`PrismaTokenConsumptionStore`, survives restart) | `packages/policy-engine/src/token-store.test.ts`, `tests/security/cap-token-durable-burn.test.ts` | `96e89d5` |
| 9 | Per-tenant Floodgate state survives restart (durable override hydration, fail-closed) | `tests/security/floodgate-durability.test.ts` | `6ed037a` |
| 10 | SSRF: IPv4-mapped IPv6 hex normalization, reserved/metadata/multicast blocked, resolve-once HTTP IP-pin, stream cancel on byte cap | `tests/security/network-policy-ssrf.test.ts` | `7aefdfd` |
| 11 | shell.run arg sandbox (no `cat`, no absolute/`..` paths, no caller cwd, metachar block, `SHIELD_SHELL_ENABLED` gate) + dangerous-shell inspects command+args joined | `tests/security/shell-abuse.test.ts` | `e17a782` |
| 12 | Per-tenant + durable + fail-closed audit hash chain (Prisma sink persists `prevHash`/`hash`; boot hydration; high-risk pre-execute audit ack) | `tests/security/audit-chain-durability.test.ts` | `3624f5f` |
| 13 | MCP HTTP: loopback default + refuse 0.0.0.0+auth-off, body cap (413), method (405)/content-type (415) gates, slow-client timeouts, bounded+TTL transport cache, `withTenantContext` | `tests/security/mcp-http-isolation.test.ts` | `e203257` |
| 14 | Live A/B tenant isolation over real HTTP (two tenants, two roles, 401/403/413/405/415/404 gates) | `tests/security/mcp-http-isolation.test.ts` | `e203257` |
| 15 | CI frozen-lockfile + `pnpm audit --prod --audit-level=high` (fail) + `pnpm audit` (warn) | `.github/workflows/ci.yml`, `.github/workflows/jak-shield-pr-review.yml` | `d06c524` |
| 16 | Windows packaging: local desktop tsc build verified (35/35); full NSIS installer env-gated (GitHub Actions `workflow_dispatch`) | `apps/desktop` builds under `pnpm build`; runbook §item 16 | `d06c524` |
| 17 | Clean-VM release journey runbook (pre-production gate, env-blocked) | `docs/RELEASE_VM_TEST_RUNBOOK.md` | `d06c524` |
| 18 | Independent pentest scope (pre-production gate, env-blocked) | `docs/PENTEST_SCOPE.md` | `d06c524` |

Schema for items 4/8/9/12 consolidated in one additive Prisma migration `4515b78`
(`ApprovalRequest.requestedByApiKeyId`, `BurnedCapabilityToken`, `SecurityLevelSetting` audit
fields, `AuditLogEntry.prevHash/hash`).

**Product verdict (updated):** Ready for controlled early testing on a single-process / local
deployment. The hosted/multi-tenant durability items that round 1 targeted — in-memory burn,
durable consume TOCTOU, durable tenant isolation, §11 fail-closed destructive-execute,
audit-chain durability, and the live MCP HTTP round-trip — are closed on the real path with tests
(items 1-14). **Not yet production-ready for hosted multi-tenant use.** A second external review
(2026-07-10, see below) verified that round-1 items 1-14 are closed, but found **additional
release-blocking defects that remain OPEN**: unauthenticated hosted control/info REST routes
(incl. cross-tenant audit read + policy/watchlist mutation + `/api/local` + `/api/diagnostics`),
approval records not cryptographically bound to the reviewer's view, non-atomic `decide()` +
global `expireStale()`, fail-open Floodgate + audit hydration, audit chain forking under
concurrency + `ConsoleAuditSink` making the item-12 fail-closed gate a no-op, 64-bit
(cap/override) + weakly-canonicalized arg hashes, MCP boot latch + narrow bind guard +
per-tenant transport cache + predictable session ids, shell not actually disabled on desktop, and
the unresolved HTTPS DNS-rebinding + IPv6 multicast gap. The clean-VM journey (item 17) and
independent pentest (item 18) remain as **additional** human-run pre-production gates. Not
plug-and-play verified.

### Second external review (2026-07-10) — verified OPEN defects

A second external review of `main` @ `9180caa` found 11 additional findings. Each was verified
against the current code (parallel audit); verdicts and `file:line` evidence below. These are
**release-blocking for hosted multi-tenant use** and are **NOT yet fixed** — this is a
docs-honesty update only; code fixes are deferred pending a scope decision.

| # | Finding | Verdict | Evidence |
|---|---------|---------|----------|
| 1 | Unauthenticated hosted REST surface | **CONFIRMED** (worse than reported) | `/api/audit` honors `?tenantId=` unauthed (`routes/audit.ts:14`); risk policy/watchlists mutate default tenant via `optionalAuth` (`routes/risk.ts:120,133,151,167,178`); `/api/local` mounted unconditionally auth-optional, writes Claude Desktop config (`server.ts:129`, `routes/local.ts:26`); `/api/diagnostics` fully open, leaks secret-config booleans + FS paths (`routes/diagnostics.ts:23`). Reviewer missed: `/api/stream/approvals` SSE (cross-tenant leak), `/api/risk/scan`, `/api/risk/verify`, `/api/risk/policy-modes`, `/api/policies`, `/api/policies/:name` also open. No `JAK_SHIELD_MODE` concept. |
| 2 | Approval not bound to reviewer's view | **CONFIRMED** | `POST /api/approvals` takes caller-supplied `argsRedacted` + `argsHash` (`routes/approvals.ts:46-65`); grant signs caller hash verbatim (`routes/approvals.ts:136-142`, `core/sign-approval-grant.ts:128`); redacted view never bound to hash. |
| 3 | `decide()` not atomic/lifecycle-safe | **CONFIRMED** | WHERE `{id}` only — no status/expiry/tenant/consumed guard (`prisma-queue.ts:58`); `DecideApprovalInput` has no `tenantId` (`queue.ts:28-33`); `expireStale()` global across tenants (`prisma-queue.ts:70-71`). file/memory queues identical. |
| 4 | Floodgate hydration fails open | **CONFIRMED** (all 3) | hydration catch returns empty map (`security-level.ts:480`); boot catches + continues (`server.ts:71-75`); tighten persistence fire-and-forget, errors swallowed (`security-level.ts:358/383`, `store.ts:550-558`). |
| 5 | Audit chain forks under concurrency; Console sink makes item-12 fail-closed a no-op | **CONFIRMED** (all 4) | no serialization in `log()` (`audit-log/logger.ts:80-119`); Prisma insert no sequence/unique/CAS (`audit-log/prisma-sink.ts:16-35`, `schema.prisma:99-121`); hydration failure → genesis (`logger.ts:54-73`); `getAuditLogger()` picks `ConsoleAuditSink` when no `DATABASE_URL`/data-dir → item-12 fail-closed gate succeeds by printing to stdout (`logger.ts:143-145`, `mcp-server/evaluate.ts:573`). |
| 6 | Arg hash 64-bit + weak canonicalization | **PARTIAL** | 64-bit for cap + override tokens (`capability-tokens.ts:104`); 128-bit for approval grants (`core/hash.ts:5`) — so "only 64 bits" overstates the grant path. Canonicalization weakness (NaN/Infinity→`"null"`, undefined→`"undefined"`, no strict reject) CONFIRMED for all 3 serializers. |
| 7 | MCP boot latch | **CONFIRMED** | `booted = true` set before checks; bare boolean, no error-resetting promise (`mcp-server/http-server.ts:200-217`). |
| 8 | Bind guard only checks `0.0.0.0` | **CONFIRMED** | exact-string `===` only (`http-server.ts:81-94`); `::`, `10.x`, `192.168.x`, public IP, hostname all pass with auth off. |
| 9 | Transport per-tenant + predictable session ids + no close | **CONFIRMED** (all 3) | cache keyed by `tenantId` (`http-server.ts:114,139`); session id = `Date.now()`+`Math.random()` (`:136`); evicted transports `delete`d without `close()` (`:122-132,103-109`). |
| 10 | Shell "disabled" not wired | **CONFIRMED** | `SHIELD_SHELL_ENABLED` only in connector comment/docs/tests; desktop `apiEnv()` does NOT set it (`service-manager.ts:121-135`) → default ENABLED; `execFile` bare-name→PATH; `SANDBOX_CWD` optional; relative paths usable (`shell/index.ts:83-87,32,38`). |
| 11 | HTTPS rebinding unresolved + IPv6 gaps | **CONFIRMED** | HTTP pins IP, HTTPS keeps hostname → second DNS lookup can rebind (`network-policy.ts:326-334`, documented in code); `classifyIPv6` blocks only loopback/ULA/link-local, not multicast `ff00::/8` (`:164-190`). |

**Reviewer error noted:** the review stated it "could not independently confirm a GitHub Actions
result for current head `9180caa`" — CI run `29068460229` on `main` @ `9180caa` is
`completed/success` (frozen-lockfile + `pnpm audit --prod --audit-level=high` held). Their CI
lookup was incomplete; their code + doc claims hold up.

**Honest positioning (revised):** Ready for controlled local / single-process testing. **Not
ready for hosted multi-tenant production**, and the remaining work is **not** "just a clean-VM
test + pentest" — the 11 defects above are open code work. Items 17 (clean-VM) + 18 (pentest)
remain as additional human-run pre-production gates.