# OAuth Sentinel

Multi-SaaS OAuth grant posture scanner for **Google Workspace**, **GitHub**, and **Slack**.
Finds risky third-party OAuth apps, matches them against a vendored IOC list,
scores each grant, and (where the provider API allows) lets you revoke.

- **ConnectRPC** server (`sentineld`) + thin Go CLI (`sentinelctl`)
- **Postgres**-backed store, golang-migrate schema
- **Vendored IOCs** — no phone-home, signatures ship in-binary
- **Static container images** via `ko` (linux/amd64 + linux/arm64)

## What it detects

For every user/app OAuth grant in the connected tenant, OAuth Sentinel records:

- App identity (client ID, display name, publisher, homepage, verified status)
- Scope set + weight (per-provider scope weighting)
- The grant owner (user / org / workspace member)
- Any **IOC matches** — known-bad client IDs, display names, publisher or
  homepage domains. IOC match short-circuits scoring: a hit is always `CRITICAL`.

The scorer is deliberately opinionated. From `internal/scoring/scoring.go`:

> 1. IOC match dominates — no averaging with publisher trust or scope counts.
> 2. The highest-weight single scope is the **floor** of the score, not a
>    contributor to a sum. One `administration:write` means the app can
>    compromise the org, regardless of how many benign scopes it also requests.
> 3. Breadth matters, but secondarily.
> 4. Publisher trust scales the floor — verified first-party apps get a
>    discount; unknown publishers get a bump. This is what stops Dependabot
>    from showing as HIGH.
> 5. Every contribution to the final score appears as a human-readable reason.

## Quickstart (fixtures, no credentials)

```bash
# 1. bring up Postgres, apply migrations, build binaries
make dev

# 2. point sentineld at the bundled fixtures
export FIXTURE_GOOGLE_PATH=./internal/connectors/fixture/sample_google.json
export FIXTURE_GITHUB_PATH=./internal/connectors/fixture/sample_github.json
export FIXTURE_SLACK_PATH=./internal/connectors/fixture/sample_slack.json
./bin/sentineld &

# 3. scan
./bin/sentinelctl scan
./bin/sentinelctl apps           # concentration view: installs × orgs
./bin/sentinelctl list --with-iocs
```

## Running against real tenants

`sentineld` reads credentials from the environment. Each connector has a
fixture fallback for dev; set real credentials to switch to live mode.

| Provider | Required env | Notes |
|---|---|---|
| Google Workspace | `GOOGLE_ADMIN_EMAIL`, `GOOGLE_CREDENTIALS_PATH` | Service account with domain-wide delegation; `GOOGLE_CUSTOMER_ID` defaults to `my_customer` |
| GitHub | `GITHUB_TOKEN`, `GITHUB_ORGS` | PAT or fine-grained token with `admin:org`; optional `GITHUB_ENTERPRISE` |
| Slack | `SLACK_TOKEN` | Workspace-admin user token (`xoxp-…`); optional `SLACK_TEAM_IDS` |

Other knobs: `DATABASE_URL` (default local Postgres on `:54330`),
`LISTEN_ADDR` (default `:8088`).

## CLI

```
sentinelctl [--server URL] <command>

  connectors                       list configured connectors + readiness
  iocs                             list loaded IOC entries
  scan                             trigger a scan, stream results
  list [--with-iocs] [--min-risk LEVEL]
                                   list stored grants sorted by risk
  apps [--min-risk LEVEL]          aggregate by app: installs × distinct orgs
  get <grant_id>                   full detail for one grant
  revoke <grant_id> --confirm <first8>
                                   revoke via the provider API (safety-gated)
```

`revoke` requires `--confirm <first 8 chars of the grant id>` as a deliberate
speed-bump — this is the only command that mutates the connected tenant.

## Container images

```bash
make ko-local      # loads oauth-sentinel/{sentineld,sentinelctl}:latest into Docker
KO_DOCKER_REPO=ghcr.io/you/oauth-sentinel make ko-publish
```

Images are distroless-static — no shell, no package manager, minimal CVE surface.

## Threat model

In scope:

- **Malicious OAuth apps** that phished a user into granting access — detected
  via IOC list (client IDs, display names, publisher/homepage domains).
- **Over-scoped apps** — large-blast-radius scopes (`admin`, `write:*`,
  `channels:history`, full Drive) surfaced even without an IOC hit.
- **Concentration risk** — an app installed in many orgs/workspaces is a
  single-point failure for the whole customer base (`sentinelctl apps`).

Out of scope (today):

- Session / cookie theft; first-party credential compromise.
- OAuth apps on providers other than the three supported.
- Continuous / streaming detection — scans are on-demand.

## Project layout

```
cmd/
  sentineld/       ConnectRPC server + connector registry + IOC engine
  sentinelctl/     thin Go CLI
internal/
  connectors/      google, github, slack (+ fixture for dev)
  ioc/             vendored IOC loader (data/{google,github,slack}.json)
  scoring/         risk engine — IOC-dominant, scope-floor, publisher-scaled
  server/          ConnectRPC handlers
  store/           pgx + migrations
proto/oauthsentinel/v1/
  scanner.proto, grant.proto, audit.proto, ioc.proto
db/migrations/     golang-migrate SQL
```

## Developing

```bash
make proto          # regenerate ConnectRPC / protobuf from proto/
make lint-proto     # buf lint
make db-up migrate  # fresh Postgres + schema
make build          # -> ./bin/sentineld, ./bin/sentinelctl
go test ./...       # unit tests (no DB required)
make smoke          # end-to-end against local stack
```

## License

Apache 2.0 — see [LICENSE](LICENSE).
