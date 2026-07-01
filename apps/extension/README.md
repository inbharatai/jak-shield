# JAK Shield — Browser Extension (Manifest V3)

A browser surface for the **Universal AI Firewall**: scans every navigation's URL
(and, on demand, the page's text) with the JAK Shield universal risk detector,
badges the tab with the verdict, and can block high-risk navigations behind a
review interstitial.

The extension is a **thin client** — detectors run server-side in the JAK Shield
API and return a **signed `RiskCase`**. The extension surfaces the server's
recommended action + signals + signature status; it never claims to detect
anything itself.

## Load it (dev)

1. Run the JAK Shield API locally: `pnpm --filter @jak-shield/api build && node apps/api/dist/server.js`
   (needs `JAK_SHIELD_DECISION_HMAC` set).
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**,
   select this `apps/extension` directory.
3. Open the extension **Options** and set the API base URL
   (default `http://localhost:4100`) + optional API key + policy mode. Toggle
   "Block navigations on a BLOCK verdict" if you want interstitial blocking.
4. Browse — the toolbar badge shows the verdict per tab (🛑 block / ⚠ review /
   ✓ allow). Click the icon for signals + "Scan page text" + "Verify signature".

## Files

| File | Role |
|------|------|
| `manifest.json` | MV3 manifest (service worker, popup, options). |
| `background.js` | Service worker — scans navigations, badges tabs, redirects BLOCKed URLs to the interstitial when enabled. |
| `api.js` | Shared API client (`/api/risk/scan`, `/api/risk/verify`) + badge/signal helpers. |
| `popup.html` / `popup.js` | Active-tab verdict + top signals + on-demand page-text scan + signature verify. |
| `options.html` / `options.js` | API base URL, API key, policy mode, block-navigations toggle (persisted to `chrome.storage.sync`). |
| `warning.html` | BLOCK interstitial — shows the URL + signals, with a user override ("Proceed anyway"). |

## Honesty

- Verdicts are **detector signals, not authoritative verdicts** — a green badge
  is not a safety guarantee; the interstitial says so explicitly.
- Page-text scan sends up to 20k chars of `document.body.innerText` to your
  configured API. Point the API base URL at a deployment you trust.
- Verdicts are cached per URL for the session (1h) to avoid re-scanning on every
  navigation. Clearing the session cache re-scans on next visit.

## Permissions

`storage`, `activeTab`, `webNavigation`, `scripting`, `tabs`, `<all_urls>`.
`<all_urls>` is needed so the badge + on-demand page-text scan work on any site;
the only network calls go to your configured API base URL. For a production
build, scope `host_permissions` to the API origin and use
`optional_host_permissions` for page scanning.