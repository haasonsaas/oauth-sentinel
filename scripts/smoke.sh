#!/usr/bin/env bash
# Local end-to-end smoke test.
# Brings up Postgres, applies migrations, starts sentineld with the fixture
# Google connector, runs a scan via sentinelctl, and asserts that the
# vendored Vercel-incident IOC was matched.
set -euo pipefail

cd "$(dirname "$0")/.."

ROOT=$(pwd)
DB_URL="postgres://sentinel:sentinel@localhost:54330/sentinel?sslmode=disable"

echo "==> bringing up postgres"
docker compose up -d postgres
until docker compose exec -T postgres pg_isready -U sentinel -d sentinel >/dev/null 2>&1; do sleep 1; done

echo "==> applying migrations"
migrate -path db/migrations -database "$DB_URL" up || true

echo "==> building binaries"
go build -o "$ROOT/bin/sentineld"   ./cmd/sentineld
go build -o "$ROOT/bin/sentinelctl" ./cmd/sentinelctl

echo "==> starting sentineld with fixture connectors for all three providers"
DATABASE_URL="$DB_URL" \
  FIXTURE_GOOGLE_PATH="$ROOT/internal/connectors/fixture/sample_google.json" \
  FIXTURE_GITHUB_PATH="$ROOT/internal/connectors/fixture/sample_github.json" \
  FIXTURE_SLACK_PATH="$ROOT/internal/connectors/fixture/sample_slack.json" \
  "$ROOT/bin/sentineld" >/tmp/sentineld.log 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT

# Wait for /healthz
for _ in {1..30}; do
  if curl -sf http://localhost:8088/healthz >/dev/null; then break; fi
  sleep 0.5
done

echo "==> connectors"
"$ROOT/bin/sentinelctl" connectors

echo "==> iocs"
"$ROOT/bin/sentinelctl" iocs

echo "==> scan"
"$ROOT/bin/sentinelctl" scan

echo "==> list grants with IOC matches"
OUT=$("$ROOT/bin/sentinelctl" list --with-iocs --min-risk INFO)
echo "$OUT"

missing=0
echo "$OUT" | grep -q "30f1spbu0hptbs60cb4vsmv79i7bbvqj" || { echo "MISS: Google Vercel IOC"; missing=1; }
echo "$OUT" | grep -q "evil-token-stealer"               || { echo "MISS: GitHub demo IOC";   missing=1; }
echo "$OUT" | grep -q "A0EVILSLACK"                      || { echo "MISS: Slack demo IOC";    missing=1; }
if [ $missing -ne 0 ]; then
  echo "FAIL: not all expected IOCs matched"
  echo "--- sentineld.log tail ---"
  tail -50 /tmp/sentineld.log
  exit 1
fi

echo "==> PASS (Google + GitHub + Slack IOCs all matched)"
