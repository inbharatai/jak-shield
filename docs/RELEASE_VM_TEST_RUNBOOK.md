# JAK Shield — Clean-VM Release Test Runbook (review item 17)

**Status: PRE-PRODUCTION GATE.** This runbook is the procedure for verifying the
JAK Shield desktop installer on a **fresh Windows 11 virtual machine** before
calling any build "release-ready." It is not executable inside the dev sandbox
(no clean VM, no GUI, no Windows Developer Mode symlink privilege) — it is a
checklist a human runs on a real clean VM and records the results of.

The external security review (items 1-18) closed every code-level finding; the
remaining "not production-ready" caveats are this clean-VM journey (item 17) and
an independent pentest (item 18, see `PENTEST_SCOPE.md`). Both are pre-production
gates, not code defects.

---

## Why a clean VM

A dev machine accumulates state: Node on PATH, installed runtimes, Developer
Mode on, leftover JAK Shield installs, cached Electron binaries, port
exceptions. None of that is present on a real user's machine. The installer must
work end-to-end on a machine that has **never** seen JAK Shield and has only the
base OS. This runbook is the only way to catch:

- Missing-runtime failures (the install silently requires something the dev
  machine had and the user's machine does not).
- Port-collision / loopback-binding failures that only show on a machine with
  different listening services.
- Persistence failures (autostart, OS-restart survival) that only show across a
  real reboot.
- Uninstall-residue failures (the Stage-10 uninstall-restore hook leaving
  state behind) that only show when a prior install existed.

---

## Prerequisites

1. A fresh Windows 11 VM (Hyper-V, VirtualBox, or a cloud Windows image). "Fresh"
   = the OS has never had JAK Shield installed and has no Node.js, no
   Developer Mode, and no JAK Shield ports excepted through the firewall.
2. The NSIS installer produced by `.github/workflows/package.yml` (GitHub
   Actions `workflow_dispatch` run — see item 16). Record the **run URL** and
   the **SHA-256 of the installer** before starting.
3. A notepad for recording each step's result (pass / fail / observed behavior).
4. (Optional) A second user account on the VM, to test per-user install scope.

---

## Stage 1 — Fresh install

| Step | Action | Expected | Pass/Fail |
|------|--------|----------|-----------|
| 1.1 | Copy the installer onto the VM (do NOT run it from a network share — copy locally first). | File present. | |
| 1.2 | Verify the SHA-256 of the copied installer matches the recorded value. | Match. | |
| 1.3 | Double-click the installer. | UAC prompt, then the NSIS installer wizard. | |
| 1.4 | Walk the wizard with defaults (install path, Start Menu shortcut, desktop shortcut). | Wizard completes; no error dialog. | |
| 1.5 | Finish the wizard. | "Launch JAK Shield" option; tray icon appears. | |

Record: install duration, any non-default prompts, any error dialogs (screenshot).

## Stage 2 — First launch

| Step | Action | Expected | Pass/Fail |
|------|--------|----------|-----------|
| 2.1 | Confirm the tray icon is present. | Tray icon visible. | |
| 2.2 | Open the tray menu. | Menu items present (Dashboard, Diagnostics, Approvals, Quit). | |
| 2.3 | Launch the Dashboard from the tray. | The web dashboard loads at `http://127.0.0.1:4100` (loopback only — NOT 0.0.0.0). | |
| 2.4 | Open Diagnostics from the tray. | Diagnostics panel shows the engine running, MCP/HTTP bound to loopback, no "crashed" service. | |
| 2.5 | Check the MCP HTTP gateway is listening on loopback (`netstat -ano | findstr 4101`). | Listening on `127.0.0.1:4101`, NOT `0.0.0.0:4101`. | |

If 2.5 shows `0.0.0.0`, that is a **release blocker** — the loopback default
(item 13) regressed. Stop and file it.

## Stage 3 — Core flow smoke

| Step | Action | Expected | Pass/Fail |
|------|--------|----------|-----------|
| 3.1 | Trigger a tool call that requires approval (e.g. a destructive connector via the MCP stdio server). | An approval popup appears. | |
| 3.2 | Approve the call. | The call executes; an audit entry appears in the activity log. | |
| 3.3 | Trigger the same destructive call again WITHOUT re-approving. | Blocked (single-use approval / capability token — items 7 + 8). | |
| 3.4 | Open the Activity / audit view. | Entries are present, with hashes (item 12 chain). | |
| 3.5 | If the dashboard standalone was bundled, exercise it (navigate a few pages). | Pages render; no 500. | |

If the dashboard was NOT bundled (Windows without Developer Mode — see the
package BUILD-REPORT), record that and skip 3.5; the core product still works.

## Stage 4 — Autostart + OS restart persistence (the critical test)

| Step | Action | Expected | Pass/Fail |
|------|--------|----------|-----------|
| 4.1 | Confirm "Start with Windows" / autostart is enabled (tray menu or installer set it). | Autostart registration present (Task Scheduler / Run key). | |
| 4.2 | Quit JAK Shield from the tray. | Tray icon disappears; process exits. | |
| 4.3 | **Reboot the VM.** Do not log in for 60s after the reboot to test the delayed-autostart path. | — | |
| 4.4 | Log in. | JAK Shield starts automatically (tray icon appears within the autostart delay). | |
| 4.5 | Re-check Stage 2.5 (loopback bind) post-reboot. | Still `127.0.0.1:4101`. | |
| 4.6 | Re-check Stage 3.4 (audit chain survived the restart). | Pre-reboot audit entries are still present; new entries chain to the last pre-reboot hash (item 12 durability). | |
| 4.7 | Re-check Floodgate: if a per-tenant security-level override was set before the reboot, it is still in effect. | Override persisted (item 9). | |

4.4 / 4.6 / 4.7 are the durability regressions items 9 and 12 exist to prevent.
A failure here is a **release blocker**.

## Stage 5 — Uninstall + residue check

| Step | Action | Expected | Pass/Fail |
|------|--------|----------|-----------|
| 5.1 | Open Settings → Apps → JAK Shield → Uninstall. | NSIS uninstaller runs. | |
| 5.2 | Walk the uninstaller. | Completes; tray icon gone. | |
| 5.3 | Check `%LOCALAPPDATA%` / `%APPDATA%` / install dir for JAK Shield residue. | Only intentional data dir remains (e.g. `JAK_SHIELD_DATA_DIR` audit file, if the user opted to keep data); no orphaned binaries, services, or registry Run keys. | |
| 5.4 | Check Task Scheduler / Run keys for JAK Shield autostart. | Removed (Stage-10 uninstall-restore hook ran). | |
| 5.5 | Check `netstat` for lingering 4100/4101 listeners. | None. | |
| 5.6 | Reboot the VM once more. | No JAK Shield autostart; no error dialogs about a missing app. | |

5.4 / 5.5 / 5.6 failures are **release blockers** — the uninstall must fully
reverse the install (Stage-10 hook).

## Stage 6 — Second-user scope (if testing per-user install)

If the installer supports per-user install scope, repeat Stages 1-2 under a
**second local user account** on the same VM, and confirm the first user's
install does not leak into the second user's tray / ports.

---

## Sign-off

A build passes the clean-VM gate when **every row in Stages 1-5** (and Stage 6
if applicable) is recorded Pass, AND:

- The installer SHA-256 recorded in prerequisites matches the produced installer.
- The GitHub Actions `package.yml` run URL is recorded.
- Any "non-blocking" warning (e.g. dashboard standalone not bundled on a
  non-Developer-Mode VM) is documented as a known limitation, not silently dropped.

Record the sign-off in `docs/SECURITY_ENFORCEMENT_VERIFICATION.md` under the
"Security hardening follow-up (items 1-18)" section with the date, the VM
provider, the installer SHA, and the GitHub Actions run URL. Until this runbook
is executed and signed off on a clean VM, the build is **not** release-ready —
regardless of how green the unit / security / bench gate is.

## Env-blocked status (why this is a runbook, not a test)

This runbook cannot be executed in the dev sandbox: it requires a GUI Windows 11
VM, Windows Developer Mode (for the installer's dashboard-standalone bundle to
build without EPERM on symlinks), and a real reboot. The local-achievable check
(item 16) is that the desktop Electron main/preload still **typechecks and
builds** under `pnpm build` (35/35 packages, verified in the gate) — i.e. the
security code does not break the desktop build. The full installer generation
and this clean-VM journey are post-merge, human-run gates.