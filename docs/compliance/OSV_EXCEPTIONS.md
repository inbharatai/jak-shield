# OSV vulnerability exceptions

JAK Shield keeps vulnerability exceptions narrow, documented, and time-limited. An exception is not evidence that a vulnerability is harmless; it records why the scanner's package model does not match the dependency actually shipped.

## SheetJS CE direct distribution

The `@jak-shield/risk-detectors` package reads tender spreadsheets through SheetJS CE. It does **not** install the abandoned npm `xlsx` release line. The dependency is pinned to the official SheetJS distribution URL:

```json
"xlsx": "https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz"
```

The two OSV records currently reported by Scorecard describe the npm ecosystem package with no fixed-version event, because patched SheetJS CE builds are distributed outside npm:

| Advisory | Issue | Advisory fixed release | JAK Shield release |
|---|---|---:|---:|
| `GHSA-4r6h-8v6p-xvw6` | Prototype pollution | `0.19.3` | `0.20.3` |
| `GHSA-5pgg-2g8v-p4x9` | Regular-expression denial of service | `0.20.2` | `0.20.3` |

The root `osv-scanner.toml` therefore suppresses only these two IDs and expires the exceptions on **2027-01-12**. Before that date, maintainers must re-check the upstream advisories, confirm the direct distribution remains official and pinned, and either renew the evidence or replace SheetJS.

## Guardrails

- Do not replace the direct URL with the npm `xlsx` package.
- Do not broaden the exception to the entire package or ecosystem.
- Do not remove the expiry date.
- Re-open the advisories immediately if spreadsheet parsing changes or the source URL is modified.
