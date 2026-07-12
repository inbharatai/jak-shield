# JAK Shield governance

JAK Shield is an open-source project licensed under the MIT License. The project is currently maintainer-led while it develops a broader contributor community.

## Decision making

Routine technical decisions are made through GitHub issues and pull requests. Material changes to the policy engine, security boundaries, authentication, authorization, cryptography, audit signing, connector execution, or release process require:

1. a written issue or pull-request description explaining the security impact;
2. automated tests for the changed behaviour;
3. successful CI and security checks; and
4. maintainer review before merge.

Where contributors disagree, maintainers document the competing options and the reason for the final decision. Security and user-safety considerations take priority over feature speed.

## Maintainers

Current maintainers and responsibilities are listed in [MAINTAINERS.md](MAINTAINERS.md). Maintainers may merge changes, prepare releases, triage issues, and coordinate vulnerability disclosure.

## Contributions

Contributions are accepted under the repository's MIT License. Contributors must follow [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Significant features should begin with an issue or design discussion before implementation.

## Security-sensitive changes

Security-sensitive changes must not bypass required review or automated checks. Vulnerabilities must be reported privately using [SECURITY.md](SECURITY.md), not through a public issue.

## Conflicts of interest

Maintainers should disclose commercial or personal conflicts that could materially affect a project decision. Decisions about the open-source security engine should be based on technical merit, safety, interoperability, and community benefit.

## Governance evolution

This governance model will be reviewed as the contributor base grows. The project intends to add independent maintainers and a documented maintainer nomination and removal process before seeking mature foundation-level recognition.
