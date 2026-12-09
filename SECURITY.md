# Security Policy

SentinelForce AI executes attack-simulation techniques, so security reports are taken seriously.

## Supported versions

Only the latest commit on `main` is supported.

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private reporting:
**Security → Report a vulnerability** on this repository
(<https://github.com/Baodeptraii/sentinalforce_ai/security/advisories/new>).

Include a description, the affected component and commit, reproduction steps, and the impact. You can expect an acknowledgement within 7 days and a status update within 30 days.

## In scope

- Scope-guard bypass (execution outside `allowed_networks`, path traversal, SSRF).
- Credential or key exposure through the console, logs or reports.
- Injection through scenario, survey or report inputs.

## Out of scope

- Findings that require running the tool against systems you do not own.
- The intentionally vulnerable DVWA target.
- Vulnerabilities in third-party components (report those upstream).

## Credentials

Never commit API keys, host credentials, `config.json` or `.env`. If you find a secret in the repository history, report it privately so it can be rotated and removed.

## Authorised use

Run this software only against systems you own or are explicitly authorised to test.
