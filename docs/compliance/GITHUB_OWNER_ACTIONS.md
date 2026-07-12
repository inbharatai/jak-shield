# GitHub owner actions required

These settings cannot be completed by repository files alone. A repository administrator must verify them in GitHub after this pull request is merged.

## GitHub Actions availability

The pull-request workflows currently create jobs but fail before any workflow step starts, and GitHub is not generating job-step logs through the connected API. This pattern normally points to a repository/account-level Actions, runner, billing or action-policy restriction rather than a test failure inside JAK Shield.

Open **Settings → Actions → General** and verify:

- Actions are enabled for this repository.
- The allowed-actions policy permits GitHub-owned actions and `ossf/scorecard-action`.
- If the policy requires immutable commit SHAs, keep that requirement enabled; the new workflows are SHA-pinned.
- Workflow permissions permit the minimum access declared by each workflow.
- GitHub-hosted runners are allowed and there is no account billing, spending-limit or suspension warning.

Then open one failed run and read the banner shown above the job. Resolve that repository/account-level message before treating the workflow YAML as defective.

## Security and analysis

Open **Settings → Security and analysis** (or **Settings → Advanced Security**) and verify:

- Private vulnerability reporting: **Enabled**
- Dependency graph: **Enabled**
- Automatic dependency submission: **Enabled**, where GitHub supports the repository ecosystem
- Dependabot alerts: **Enabled**
- Dependabot security updates: **Enabled**
- Dependabot malware alerts: **Enabled**
- Secret scanning: **Enabled**
- Push protection: **Enabled**
- CodeQL: use the workflow added in `.github/workflows/codeql.yml`; do not enable a duplicate default setup if GitHub warns that advanced setup already exists

## Ruleset for `main`

Open **Settings → Rules → Rulesets → New branch ruleset**.

Recommended initial configuration:

- Name: `Protect main`
- Enforcement: **Active**
- Target: default branch (`main`)
- Restrict deletions
- Block force pushes
- Require a pull request before merging
- Require conversation resolution before merging
- Require status checks to pass
- Require branches to be up to date before merging
- Require code scanning results from CodeQL at **High or higher**

After the new workflows have run successfully, select the exact check names shown by GitHub. Expected checks include CI, CodeQL, dependency review and OpenSSF Scorecard, but names must be selected from real completed runs rather than guessed.

## Review requirement

Do not require an external approval until a second trusted maintainer has repository access; otherwise the sole maintainer can be locked out. Once another qualified maintainer exists, require at least one approval for security-sensitive changes and stop merging meaningful changes directly to `main`.

## OpenSSF publication

The Scorecard workflow publishes only from the default branch. After merge, open **Actions → Scorecard supply-chain security**, run it manually once, and confirm that:

- the workflow succeeds;
- `results.sarif` appears as an artifact;
- findings appear under **Security → Code scanning**; and
- the public Scorecard API displays the repository result.

The README badge can then be added using:

```markdown
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/inbharatai/jak-shield/badge)](https://scorecard.dev/viewer/?uri=github.com/inbharatai/jak-shield)
```

## OpenSSF Best Practices application

After the repository settings and workflows are verified:

1. Sign in to the OpenSSF Best Practices portal with GitHub.
2. Create an entry for `inbharatai/jak-shield`.
3. Answer only criteria supported by repository evidence.
4. Link answers to files, workflow runs, issues or release records.
5. Use `N/A` only where the criterion genuinely does not apply.
6. Do not claim the Passing badge until the portal awards it.

## OWASP recognition

Do not use OWASP branding or describe JAK Shield as an OWASP project until formal acceptance. Before applying, add independent project leadership, remove promotional or paid-tier language from community governance and security documentation, and complete the vendor-neutrality review described in `docs/owasp/OWASP_READINESS.md`.
