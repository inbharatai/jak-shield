# OpenSSF readiness

This document records the repository's current preparation for OpenSSF Scorecard and the OpenSSF Best Practices Passing badge. It is an internal evidence guide, not a claim that either badge has already been awarded.

## OpenSSF Scorecard

| Area | Current evidence | Remaining work |
|---|---|---|
| CI tests | `.github/workflows/ci.yml` runs frozen-lockfile install, dependency audit, Prisma generation, typecheck, lint, build, security tests, workspace tests and benchmarks | Confirm successful pull-request and default-branch runs |
| Scorecard automation | `.github/workflows/scorecard.yml` uses the official Scorecard action, publishes SARIF and requests public result publication | Merge to `main`, run once and inspect the actual score |
| Static analysis | `.github/workflows/codeql.yml` analyzes JavaScript and TypeScript with extended security queries | Triage findings and add regression tests for confirmed defects |
| Dependency review | `.github/workflows/dependency-review.yml` blocks pull requests introducing high-severity vulnerable dependencies | Confirm repository plan supports the action and the check completes successfully |
| Dependency updates | `.github/dependabot.yml` covers npm and GitHub Actions | Review Dependabot pull requests consistently |
| Security policy | `SECURITY.md` documents reporting, response targets, scope and safe harbour | Enable GitHub private vulnerability reporting; review commercial language before OWASP application |
| License | MIT license in repository | No known gap |
| Governance | `GOVERNANCE.md`, `MAINTAINERS.md`, `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md` | Add independent maintainers and actual reviewed-PR history |
| Threat model | `docs/THREAT_MODEL.md` | Review whenever architecture or deployment boundaries change |
| Branch protection | Owner action required | Create active ruleset for `main` after checks have run |
| Pinned dependencies | Scorecard, checkout and artifact upload are SHA-pinned in new workflows; some existing actions still use major-version tags | Pin remaining third-party actions to immutable SHAs, with version comments |
| Signed releases | Checksums are generated for Windows artifacts | Add signed tags, artifact attestations/provenance and code signing when operationally ready |
| Binary artifacts | Installer output is generated in Actions | Audit the repository for committed generated binaries and move them to release assets where practical |
| Fuzzing | No verified continuous fuzzing workflow documented | Add targeted fuzzing only after selecting parsers and security-critical surfaces that benefit from it |

## OpenSSF Best Practices Passing evidence areas

The application should be completed against the live criteria in the official portal. Do not copy answers from this file without checking the current criterion wording.

### Strong existing evidence

- public source repository;
- OSI-compatible MIT license;
- project purpose and installation documentation;
- contribution instructions and Code of Conduct;
- security reporting policy;
- automated CI and tests;
- dependency lockfile and vulnerability audit;
- version-control history and issue tracker;
- explicit release limitations and supported-version information;
- governance, support and threat-model documentation.

### Evidence still requiring verification or improvement

- successful clean-build reproduction on documented environments;
- measurable test coverage and coverage reporting;
- proof that security-sensitive changes receive review;
- branch protection and required checks;
- handling of compiler/linter warnings across all workspaces;
- documented secure release process and cryptographic artifact verification;
- current documentation of all external interfaces and security assumptions;
- vulnerability-fix release and advisory records;
- continuous fuzzing where practical;
- independent project participation rather than single-maintainer operation.

## Honest status rule

A criterion is `Yes` only when the practice is implemented and there is durable evidence. Creating a document that describes a future practice does not by itself satisfy the criterion. Use `Unmet` or the portal's equivalent until the workflow, setting or project behaviour can be verified.
