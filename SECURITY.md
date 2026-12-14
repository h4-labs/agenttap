# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch and active `v2.x` releases.

## Reporting a Vulnerability

Report suspected vulnerabilities privately via GitHub Security Advisories (`Security` -> `Report a vulnerability`).

Include:
- Affected version or commit SHA.
- A minimal self-contained reproduction (HTTP request, JSON-RPC frame, or CIMD URL).
- Expected security boundary versus observed behavior.

Response targets: acknowledgement within 72 hours, triage within 7 days, coordinated disclosure window of 60–90 days (7 days for active exploitation).

## Out of Scope
- Semantic prompt-injection paraphrases that do not violate a deterministic protocol, filesystem, or secret-redaction boundary documented in `README.md`.
- Local `stdio` commands explicitly configured by the host operator.
