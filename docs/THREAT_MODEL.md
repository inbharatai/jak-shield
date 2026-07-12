# JAK Shield threat model

## Purpose

JAK Shield is a runtime policy-enforcement layer placed between an AI agent or automation client and tools that can create external side effects. Its goal is to evaluate a proposed tool call before execution and return an enforceable decision such as allow, redact, require approval, rewrite or block.

This document describes the current security model. It is not a claim of formal verification, external penetration testing or production certification.

## Protected assets

- credentials, API keys and other secrets;
- personal and regulated data present in tool arguments or outputs;
- files, databases, deployment systems, payment systems and messaging accounts reachable through connectors;
- policy definitions, approval records and capability tokens;
- tenant and role boundaries;
- signed decision and floodgate audit records; and
- integrity of the JAK Shield runtime and configuration.

## Trust boundaries

1. **Agent/client to JAK Shield:** prompts, tool names, arguments and context are untrusted.
2. **JAK Shield to connector:** only calls that pass enforcement should cross this boundary.
3. **Human approval boundary:** approvers must be authenticated and authorized for the requested action.
4. **Tenant boundary:** one tenant must not read, alter or authorize another tenant's data or actions.
5. **Local runtime boundary:** local administrators can modify the machine and therefore remain highly privileged.
6. **External services:** APIs, scanners, package registries and model providers may fail, be compromised or return adversarial data.

## Primary threat actors

- malicious or compromised end users;
- prompt-injection content retrieved by an otherwise legitimate agent;
- over-privileged or misconfigured agents;
- malicious insiders with valid credentials;
- attackers holding stolen API keys or capability tokens;
- compromised dependencies, workflows or release artifacts; and
- local administrators or malware with control of the host.

## Key threats and controls

| Threat | Current controls | Residual risk |
|---|---|---|
| Prompt injection causes a dangerous tool call | injection detectors, hard rules, taint and attack-chain checks, approval and block decisions | heuristic detection can miss novel or obfuscated attacks |
| Destructive shell or database action | deterministic hard rules and non-bypassable blocks | uncovered commands or parser ambiguities may remain |
| Secret or PII disclosure | secret/PII detection and redaction before execution | unsupported formats, encrypted content and contextual identifiers may evade detection |
| Unauthorized privileged action | role enforcement, API-key scopes and approval requirements | incorrect deployment configuration or compromised credentials can defeat authorization |
| Replay or forged approval/capability token | scoped tokens, signature verification and burn ledger where durable storage is configured | in-memory fallback is process-local and weaker across restarts or replicas |
| Audit-record tampering | HMAC-signed decisions and hash-chained floodgate records | host compromise or theft of signing keys can undermine integrity |
| Cross-tenant access | tenant-aware context and authorization controls | implementation defects or shared infrastructure misconfiguration remain possible |
| Supply-chain compromise | frozen lockfile, dependency audit, Dependabot, CI, CodeQL, dependency review and OpenSSF Scorecard | automation cannot prove a dependency or maintainer account is trustworthy |
| Malicious release artifact | checksums and CI packaging workflow | current Windows installer is unsigned; checksums alone do not establish publisher identity |
| Denial of service | input limits, timeouts and bounded caches in selected paths | full-system resource exhaustion has not been comprehensively tested |

## Explicit non-goals and limitations

- JAK Shield does not secure a host already controlled by an attacker with administrator or root access.
- It does not make every connected tool safe and cannot compensate for unrestricted credentials granted directly to the client.
- Heuristic detectors are not proofs and can produce false positives and false negatives.
- HMAC signatures are only as strong as key generation, storage, rotation and access control.
- The project has not completed an independent penetration test or formal security audit.
- The current installer is intended for controlled early testing and is not code-signed.
- Deployment operators remain responsible for network isolation, secret storage, backups, monitoring and incident response.

## Security invariants

Changes must preserve these invariants unless an explicit design review documents why the model is changing:

1. A protected connector must not execute a call before the policy decision is produced.
2. Non-bypassable rules must not be neutralized by ordinary pause, override or approval paths.
3. A caller must not be able to self-assert a more privileged role.
4. Redacted arguments, not the original sensitive arguments, must be forwarded when a redact decision is enforced.
5. Capability tokens must be scoped, verified and made single-use on the execution path.
6. Floodgate mode must close non-read-only execution paths until an authorized reopen.
7. Security-relevant decisions and control-plane changes must be auditable.

## Validation strategy

Security claims should be backed by unit tests, integration tests, adversarial benchmarks and negative tests that prove disallowed actions do not execute. A fixed vulnerability should receive a regression test whenever practical.

## Review cadence

Review this threat model whenever a new connector class, transport, authentication method, approval mechanism, token format, cryptographic primitive, hosted deployment mode or release channel is introduced.
