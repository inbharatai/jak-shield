# GitHub owner actions required

These settings and portal actions cannot be completed by repository files alone. A repository administrator must perform and verify them in GitHub.

## Verified repository baseline

The repository now has successful CI, CodeQL, Dependency Review and OpenSSF Scorecard runs. The published Scorecard API reported **6.5** on 2026-07-12 after the code-side hardening work. At that scan:

- Pinned-Dependencies: **10**
- Fuzzing: **10**
- Vulnerabilities: **10**
- Token-Permissions: **10**
- Dangerous-Workflow: **10**
- Security-Policy: **10**
- CI-Tests: **10**
- SAST: **9** and expected to reach 10 after recent commits are included
- Branch-Protection: **0**
- CII-Best-Practices: **0**
- Code-Review: **0**
- Maintained: **0** because the repository is younger than 90 days

The three existing release artifacts now also have transparent Sigstore bundles attached. A new Scorecard publication is required before the Signed-Releases check reflects them.

## Security and analysis

Open **Settings → Security and analysis** or **Settings → Advanced Security** and verify:

- Private vulnerability reporting: **Enabled**
- Dependency graph: **Enabled**
- Automatic dependency submission: **Enabled**, where supported
- Dependabot alerts: **Enabled**
- Dependabot security updates: **Enabled**
- Dependabot malware alerts: **Enabled**
- Secret scanning: **Enabled**
- Push protection: **Enabled**
- CodeQL remains on the advanced workflow in `.github/workflows/codeql.yml`; do not enable a duplicate default setup

## Trusted reviewers first

Before enforcing review requirements, add at least **two independent trusted maintainers** with repository access. The repository owner cannot approve their own pull requests, and bot or AI reviews do not count as human review in OpenSSF Scorecard.

Do not create alternate accounts or nominal reviewers solely to satisfy the score. Reviewers must be real maintainers capable of understanding and challenging security-sensitive changes.

## Full `main` ruleset

Open **Settings → Rules → Rulesets → New branch ruleset** and use:

- Name: `Protect main`
- Enforcement: **Active**
- Target: default branch `main`
- Bypass list: **none**
- Restrict deletions: **Enabled**
- Block force pushes: **Enabled**
- Require a pull request before merging: **Enabled**
- Required approvals: **2**
- Dismiss stale approvals when new commits are pushed: **Enabled**
- Require approval of the most recent reviewable push: **Enabled**
- Require review from Code Owners: **Enabled**
- Require conversation resolution: **Enabled**
- Require status checks to pass: **Enabled**
- Require branches to be up to date before merging: **Enabled**
- Require code scanning results: CodeQL findings at **High or higher** must block merging
- Apply enforcement to administrators: **Enabled**; do not add an administrator bypass

Select status checks only from completed runs shown by GitHub. The current required checks should correspond to:

- CI — `build-test-bench`
- CodeQL — `Analyze JavaScript and TypeScript`
- Dependency review — `Review dependency changes`

Do not guess check names and do not require the scheduled/push-only Scorecard job as a pull-request check.

This configuration targets the complete OpenSSF Branch-Protection score. A weaker ruleset may improve the score but is not enough for the verified target of 8.0.

## OpenSSF publication

The Scorecard workflow publishes from the default branch. After repository settings or release assets change:

1. Open **Actions → Scorecard supply-chain security**.
2. Select **Run workflow** on `main`.
3. Confirm the workflow succeeds and uploads `openssf-scorecard-sarif`.
4. Confirm updated findings under **Security → Code scanning**.
5. Verify the public API and README badge, not a local pull-request diagnostic score.

The README badge is already installed:

```markdown
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/inbharatai/jak-shield/badge)](https://scorecard.dev/viewer/?uri=github.com/inbharatai/jak-shield)
```

## OpenSSF Best Practices Passing application

This step requires interactive GitHub OAuth and project-owner declarations:

1. Sign in to the OpenSSF Best Practices portal with GitHub.
2. Create the project using the repository URL for `inbharatai/jak-shield`.
3. Complete the **Passing** questionnaire.
4. Answer `Yes` only where durable evidence exists.
5. Link each answer to repository files, successful workflow runs, issues, pull requests or release records.
6. Use `N/A` only when the criterion genuinely does not apply.
7. Submit only when the Passing percentage reaches 100%.

The application is worth 5 points in the OpenSSF Scorecard after the portal awards Passing. Creating a README badge manually does not count.

## Honest target path

The remaining practical path to a verified score of at least 8 is:

- Signed-Releases reflects the attached Sigstore bundles;
- SAST reaches full recent-commit coverage;
- full branch protection is enabled with genuine independent reviewers; and
- the OpenSSF Best Practices Passing application is awarded.

Maintained cannot score until the repository is more than 90 days old. Code-Review improves only through real reviewed changes over time; it must not be manufactured.

## OWASP recognition

Do not use OWASP branding or describe JAK Shield as an OWASP project until formal acceptance. Before applying, add independent project leadership, remove promotional or paid-tier language from community governance and security documentation, and complete the vendor-neutrality review in `docs/owasp/OWASP_READINESS.md`.
