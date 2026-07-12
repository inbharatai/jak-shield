# OWASP project-readiness assessment

JAK Shield is not currently an OWASP project. This document prepares for a possible future OWASP Incubator application and must not be used to imply endorsement, affiliation or acceptance.

## Proposed neutral positioning

**JAK Shield is an open-source runtime enforcement gateway that evaluates and controls AI-agent tool calls before execution across MCP and API-based environments.**

The project should be presented as a defensive, vendor-neutral community tool rather than as a commercial product submission.

## Distinct contribution

The proposed contribution is implementation-focused runtime enforcement rather than guidance alone:

- deterministic pre-execution policy decisions;
- interception of agent tool calls;
- human-approval boundaries;
- prompt-injection, PII and secret controls;
- role and tenant-aware enforcement;
- emergency Floodgate lockdown;
- signed audit decisions; and
- MCP plus REST interoperability.

A formal proposal must compare this scope against active OWASP AI, LLM, agent-security and MCP-related projects and explain where JAK Shield complements rather than duplicates them.

## Readiness strengths

- public MIT-licensed source;
- working implementation rather than a concept document;
- contribution and security policies;
- automated testing and security workflows;
- documented limitations and early-testing status;
- threat-model and governance documentation;
- cross-client MCP and REST design.

## Blocking issues before application

1. **Independent leadership:** the project currently documents one lead maintainer. Add credible independent co-leaders with real review and maintenance history.
2. **Vendor neutrality:** remove or rewrite community-facing language that ties open-source governance, vulnerability handling or support rewards to future paid products or commercial customers.
3. **Community evidence:** establish a visible pattern of external issues, pull requests, reviews, discussions and releases.
4. **Maturity evidence:** complete OpenSSF Scorecard remediation and obtain the OpenSSF Best Practices Passing badge before presenting the project as mature.
5. **Release integrity:** strengthen release signing, provenance, SBOM and code-signing plans.
6. **Project comparison:** document related OWASP projects and the exact non-duplicative scope.
7. **Stable project charter:** define the neutral mission, target users, decision process, roadmap and rules for branding or commercial implementations.

## Language requiring review

Before an OWASP application, review at least:

- `SECURITY.md` references to commercially supported customers;
- future SaaS or paid-account rewards;
- company-first promotional language in community documentation;
- any suggestion that key security functionality may become closed or paid-only; and
- project naming or logos that could create confusion between an OWASP community project and a commercial edition.

Company copyright and commercial services are not automatically incompatible with open source, but the community project must remain genuinely open, usable and governed on vendor-neutral terms.

## Draft application outline

A later proposal should include:

1. project name and one-sentence mission;
2. security problem and affected users;
3. project type and target audience;
4. working capabilities and architecture;
5. differences from existing OWASP projects;
6. open-source license and repository;
7. current maturity and known limitations;
8. project leaders and independent maintainers;
9. governance and contribution model;
10. release and vulnerability-handling process;
11. twelve-month roadmap;
12. community support channels; and
13. explicit vendor-neutrality commitment.

## Prohibited claims before acceptance

Do not use an OWASP project badge, OWASP logo, `OWASP JAK Shield` name, or wording such as "OWASP recognized", "OWASP approved" or "OWASP Incubator" until formal written acceptance and compliance with OWASP branding requirements.
