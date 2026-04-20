# Security Policy

## Reporting a vulnerability

**Please do not open a public GitHub issue for security reports.**

Use one of the following private channels:

1. **GitHub private vulnerability report** — preferred. Go to the
   [Security tab](https://github.com/haasonsaas/oauth-sentinel/security/advisories/new)
   and file a private advisory. This creates a private fork where we can
   collaborate on a fix before disclosure.
2. **Email** — `jonathan@haas.holdings` with subject line
   `[oauth-sentinel security] <short summary>`. If you want to encrypt,
   request a PGP key in your first message.

Please include:

- The version / commit SHA you observed the issue on.
- A minimal reproducer or proof-of-concept.
- The impact you believe the issue has (read, tamper, bypass, etc.).
- Any suggested fix or mitigation you've already considered.

## What you can expect

- Acknowledgement within **3 business days**.
- A triage decision (accepted / needs-more-info / not-a-vulnerability)
  within **7 business days**.
- For accepted reports: a target fix date, coordinated disclosure window
  (default 90 days), and credit in the advisory unless you request otherwise.

## Scope

In scope:

- The `sentineld` server and `sentinelctl` CLI in this repository.
- The vendored IOC data (`internal/ioc/data/*.json`) — false negatives
  that let known-bad apps evade detection are treated as vulnerabilities.
- The Postgres schema and migrations in `db/`.

Out of scope:

- Vulnerabilities in upstream dependencies — please report those to the
  upstream project directly (we watch Dependabot advisories and ship
  patches via normal release flow).
- Social-engineering attacks against maintainers.
- Denial-of-service that requires already-authenticated access to a
  connected tenant (OAuth Sentinel scans grants that already exist; an
  attacker with tenant admin access can already do worse than slow us down).
- Issues in the vendor APIs themselves (Google Workspace, GitHub, Slack).

## Safe harbor

Good-faith security research on OAuth Sentinel itself, conducted
against your own test installations, will not result in legal action.
Do **not** scan third-party tenants you do not own or have written
authorization for — OAuth Sentinel is a defensive tool, and using it
to enumerate OAuth grants in environments you don't control is both
out of scope for this policy and likely illegal.
