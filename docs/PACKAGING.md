# Packaging, release & clean-VM checklist (JAK Shield desktop)

This is the **durable** guide for producing the Windows NSIS desktop installer and
cutting a release. It complements the per-run `apps/desktop/release/BUILD-REPORT.md`
that `scripts/package.mjs` writes each build (that file is git-ignored — it is a
build artefact, not a source document).

---

## 1. What the installer contains (all real, no dummies)

`apps/desktop/scripts/package.mjs` orchestrates the build and **verifies** each
piece before it ships:

| Piece | Source | Verified how |
|---|---|---|
| Electron shell (main + preload) | `apps/desktop/dist/` (`tsc`) | typecheck + 20 desktop unit tests (incl. a real-headless-Electron CSP guard that loads the static pages with the real preload + `sandbox:true`) |
| Self-contained API | `staging/api/bin/server.cjs` (esbuild CJS, **no `node_modules`**) | `scripts/verify-bundled-api.mjs` boots it and asserts it blocks a `DROP TABLE` (`rule:dangerous-sql`) — fails the package if not |
| MCP stdio server | `packaging/claude-desktop/build/server/stdio.cjs` (Smithery build) | required to exist (hard error) |
| Dashboard (Next standalone) | `apps/dashboard/.next/standalone` | **optional** — see §2 |
| Portable Node | `staging/node/node.exe` | **optional** — see §3 |
| Icons | `build/icon.ico` (`scripts/generate-icons.mjs`) | always |

`release.electron-builder.yml` is generated per run with **only the `extraResources`
whose sources actually exist** (electron-builder errors on a missing `from`), so the
installer is always internally consistent.

---

## 2. The two real failure modes (environment, not code)

On a default Windows machine **without Developer Mode or an admin shell**, two steps
fail because Windows denies symlink creation to non-admin/non-Developer-Mode processes:

1. **electron-builder's `winCodeSign` cache** — its 7z archive contains two macOS
   `.dylib` *symlinks* (`libcrypto.dylib`, `libssl.dylib`); extracting them needs
   symlink privilege. `7za -snld` exits with `EPERM`/status 2 and electron-builder
   aborts. No `.exe` is produced.
2. **The Next standalone dashboard build** — `@vercel/nft` traces pnpm's symlinked
   `node_modules` and creates symlinks in `.next/standalone`; same EPERM.

Both are **Windows-symlink prerequisites**, not JAK Shield defects. The core product
(tray, approval popups, security engine, diagnostics, MCP) does not need either.

### Legitimate ways to produce the installer

- **GitHub Actions (recommended, reproducible).** Run the
  [`package.yml`](../.github/workflows/package.yml) workflow
  (`workflow_dispatch` from the Actions tab, or push a `v*` tag). It runs on
  `windows-latest`, which executes as admin and **can** create symlinks, so both
  steps succeed. It first runs a **symlink-capability preflight** that fails with
  a precise explanation if the runner can't create symlinks (rather than a
  confusing deep electron-builder/nft failure), then the full gate (typecheck,
  lint, build, security suite, unit tests incl. desktop real-Electron
  integration, adversarial bench), then packages, **verifies the `.exe` exists
  before calling packaging successful**, generates `SHA256SUMS` from the actual
  artifacts, and uploads the **installer binary** (`if-no-files-found: error`),
  the **install manifest** (`SHA256SUMS` + `latest*.yml` + `BUILD-REPORT.md`),
  and on failure the **full release dir** — as three separate artefacts
  (30-day retention). Least-privilege `permissions: contents: read`; no secrets,
  no auto-release — the installer is unsigned (SmartScreen warns, honest for a
  pre-release).
- **Local Windows with Developer Mode.** Enable *Settings → For developers →
  Developer Mode*, then `pnpm --filter @jak-shield/desktop package`. Or run from
  an admin shell.
- **Cross-build on Linux/macOS.** `pnpm --filter @jak-shield/desktop package`
  there targets `win/x64` via electron-builder (no Windows symlink limit).

### If you want the installer without the dashboard bundle

`workflow_dispatch` input `dashboard=0` (or `JAK_SHIELD_NO_DASHBOARD_STANDALONE=1`
locally) skips the standalone build. The installer ships without the web dashboard;
the tray, popups, engine, and diagnostics still work.

---

## 3. Portable Node (optional)

`scripts/fetch-portable-node.mjs` downloads a Node runtime into `staging/node/` so
the install does not require Node on PATH. On failure the build **warns** (not errors)
and the install requires Node on PATH. This is an optional convenience, not a
correctness requirement.

---

## 4. Release checklist

Before tagging a release:

- [ ] On `feature/local-plug-and-play` (never `main`): all focused commits landed,
  history **not** rewritten, no `node_modules`/build caches/electron caches/temp
  logs/test secrets/installer binaries committed.
- [ ] `git status` clean; `git diff --check` shows no whitespace errors; no debug
  `console.log`/secrets/temp files in the diff.
- [ ] `pnpm install --frozen-lockfile` passes (lockfile current).
- [ ] `pnpm lint` → 0 problems.
- [ ] `pnpm typecheck` → 63/63.
- [ ] `pnpm build` → 35/35.
- [ ] `pnpm test:unit` → 594 passing (72 files; incl. 6 api cors + real-headless-Electron CSP guard).
- [ ] `pnpm --filter @jak-shield/tests test` → 45 passing (security suite).
- [ ] `pnpm --filter @jak-shield/desktop test` → 20 passing (incl. real-Electron + real-child-proc integration).
- [ ] `pnpm bench` → 56/56, no failures.
- [ ] `node apps/desktop/tests/install-e2e.mjs` → 21 PASS / 3 SKIP / 0 FAIL.
- [ ] `node bench/perf-bench.mjs` → p95 < 50 ms (SLO; observed ~1.46 ms in-process).
- [ ] `pnpm --filter @jak-shield/desktop prepackage` → bundled API **VERIFIED**
  (boots + gates a dangerous call).
- [ ] [`package.yml`](../.github/workflows/package.yml) run **green** on the tag;
  download the installer + `SHA256SUMS` artefact.
- [ ] README "Test & benchmark results" table reflects the current counts.
- [ ] Tag `vX.Y.Z` only after the packaging workflow is green for that tag.

---

## 5. Clean-VM install checklist (the 3 e2e steps that are SKIP here)

The 24-step e2e harness (`apps/desktop/tests/install-e2e.mjs`) drives the engine +
filesystem end-to-end and is **21 PASS / 3 SKIP / 0 FAIL**. The 3 SKIPs require a
graphical desktop / a clean VM this sandbox cannot provide. Run these manually on a
clean Windows VM (Developer Mode enabled) before declaring the install "plug-and-play":

- [ ] **Step 22 — Tray icon + approval popup render.** Launch the packaged app.
  Confirm the tray shows "Protection ON · Standard". Trigger a require-approval
  call; confirm the native popup renders tool/risk/reason and that Approve/Reject
  round-trips to the engine.
- [ ] **Step 23 — First-run onboarding window.** Delete `userData/data/onboarding.json`,
  relaunch. Confirm the 3-step onboarding (engine health → protect Claude Desktop →
  choose level) completes and the dashboard then opens.
- [ ] **Step 24 — NSIS install + uninstall on a clean VM.** On a clean Windows VM
  (Developer Mode enabled), run the NSIS installer; confirm per-user install +
  shortcuts. Then **uninstall** and confirm `claude_desktop_config.json` is restored
  from the `.pre-jak-shield` backup (the `installer.nsh` `customUnInstall` hook).

**Until steps 22–24 pass on a real clean-VM install, the desktop install is NOT
"plug-and-play" and NOT "production-ready" — it is "ready for controlled early
testing."**

---

## 6. Honest status (as of 2026-07-07)

- Engine + API + MCP + dashboard: all build, typecheck, lint, and test green
  (594 unit over 72 files + 45 security + 20 desktop + 56/56 bench + 21/24 e2e;
  in-process `decide()` p95 ~1.46 ms). The security engine is the same verified
  engine shipped in the tagged v0.5.0 npm/Smithery/.mcpb releases.
- Desktop renderer hardening (verified, not assumed): the three static pages
  (diagnostics / approval / onboarding) use CSP `script-src 'self'` with the
  inline scripts moved into bundled external `.js` files; a real headless
  Electron test loads each page with the real preload + `sandbox:true` +
  `contextIsolation` and asserts the external script ran with zero CSP refusals.
  All four windows run `sandbox:true` + `contextIsolation` + no `nodeIntegration`;
  the preload touches only `contextBridge` + `ipcRenderer`. API CORS is a fixed
  loopback allowlist (never a reflected origin) pinned by a real-`@fastify/cors`
  test.
- Desktop NSIS `.exe`: **not yet assembled on a clean VM**. The `package.yml`
  workflow is the path to produce it; run it and complete §5 before any
  "plug-and-play" claim.

### Dependency + licence audit (2026-07-07)

No release blockers. **All security advisories resolved 2026-07-07** (commits `39c93ba` + `6b6fe0c`): `pnpm audit` (all + prod) reports **0**, and GitHub Dependabot alerts for this repo are all `state=fixed` (0 open). Remaining items are non-security version bumps with no CVEs.

| Finding | Class | Action |
|---|---|---|
| `pnpm audit --prod` | **0 vulnerabilities** | none — production runtime clean (unchanged) |
| `pnpm audit` (all deps) | **0 vulnerabilities** (was 25: 18 under `electron@33.4.11` + 7 under `tar@6.2.1`) | **RESOLVED 2026-07-07** — see the Electron + node-tar rows below. |
| Electron 33.4.11 (desktop runtime + devDep): 18 advisories — use-after-free / ASAR-integrity-bypass / clipboard crash / setLoginItemSettings / USB-device selection. | **RESOLVED** | Bumped `apps/desktop` electron `^33.0.0` → `^43.0.0` (latest stable; 33 was EOL). All 18 advisories fixed; GitHub alerts now `state=fixed`. Gate green on Electron 43 (lint 0 · typecheck 63/63 · build 35/35 · test:unit 594 · desktop 20 incl. real-headless-Electron CSP guard · bench). |
| `node-tar` transitive (dev/build-only): 7 advisories (1 moderate, 6 high) — symlink/hardlink path-traversal during extraction. | **RESOLVED** | Added `pnpm.overrides` `tar: ^7.5.19`. node-tar's maintainers did NOT backport these to 6.x (6.2.1 is the terminal 6.x release), so the build-toolchain consumers (node-gyp / @electron/rebuild / cacache / app-builder-lib, all `tar: ^6.x`) would otherwise stay on vulnerable 6.2.1 forever; the override forces 7.5.19 everywhere. Build/dev-only (`pnpm audit --prod` stays 0); JAK Shield extracts no untrusted tarballs. |
| Bundled portable Node **v20.18.1** (Node 20 LTS "Iron") — was EOL April 2026. | **RESOLVED** | Bumped `fetch-portable-node.mjs` to **v22.23.1** (Node 22 LTS "Jod"); bundled-API esbuild target `node20` → `node22`. (`packaging/claude-desktop/build.js` stays at `node20` for widest host compat on the distributed `.mcpb`.) |
| electron-builder 25.1.8 → 26.15.3; next 15.5.18 → 16.2.10; esbuild 0.25.12 → 0.28.1; @vercel/nft → 1.10.2. | **MEDIUM / INFORMATIONAL** | electron-builder 25 → 26 DONE (commit `6b6fe0c`). next / esbuild / @vercel/nft have **no known CVEs** in the installed versions — remain optional non-security bumps; "no broad upgrades without need." |
| Licence compatibility: 15 external direct production deps — **none copyleft / non-permissive** (all MIT/Apache/permissive). Bundled portable Node's `LICENSE` + `third_partyLicenses.txt` ARE included in the installer (the flatten step copies them into `staging/node/`; `extraResources` bundles with `**/*`). | **none** | No licence blocker. |
| Duplicate critical packages (react/react-dom/fastify/electron/next/zod): single versions only — no fragmentation. | **none** | No dedup needed. |