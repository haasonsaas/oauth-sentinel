SHELL := /bin/bash

DB_URL ?= postgres://sentinel:sentinel@localhost:54330/sentinel?sslmode=disable
KO_DOCKER_REPO ?= ko.local

.PHONY: help
help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

# --- proto / codegen ---------------------------------------------------------

.PHONY: proto
proto: ## Regenerate protobuf + ConnectRPC code
	buf generate

.PHONY: lint-proto
lint-proto: ## Lint proto files
	buf lint

# --- database ----------------------------------------------------------------

.PHONY: db-up
db-up: ## Start local Postgres
	docker compose up -d postgres
	@until docker compose exec -T postgres pg_isready -U sentinel -d sentinel >/dev/null 2>&1; do sleep 1; done
	@echo "postgres ready on :5433"

.PHONY: db-down
db-down: ## Stop local Postgres
	docker compose down

.PHONY: db-nuke
db-nuke: ## Wipe local Postgres volume (DESTRUCTIVE)
	docker compose down -v

.PHONY: migrate
migrate: ## Apply migrations to local DB
	migrate -path db/migrations -database "$(DB_URL)" up

.PHONY: migrate-down
migrate-down: ## Roll back the last migration
	migrate -path db/migrations -database "$(DB_URL)" down 1

# --- build / run -------------------------------------------------------------

.PHONY: build
build: ## Build server and CLI to ./bin
	mkdir -p bin
	go build -o bin/sentineld ./cmd/sentineld
	go build -o bin/sentinelctl ./cmd/sentinelctl

.PHONY: run
run: ## Run sentineld against local Postgres
	DATABASE_URL=$(DB_URL) go run ./cmd/sentineld

.PHONY: ctl
ctl: ## Run sentinelctl against local sentineld (use ARGS="scan")
	go run ./cmd/sentinelctl $(ARGS)

# --- ko / images -------------------------------------------------------------

KO_PLATFORM := linux/$(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')

# ko's --local mode in 0.18 has flaky image naming when colima is the
# Docker backend (loads via daemon API but image names don't surface in
# `docker images`). The tarball + `docker load` path is more reliable.
.PHONY: ko-local
ko-local: ## Build images into local Docker tagged oauth-sentinel/{sentineld,sentinelctl}:latest
	@set -e; for cmd in sentineld sentinelctl; do \
		KO_DOCKER_REPO=oauth-sentinel ko build \
			--tarball=/tmp/$$cmd.tar --push=false \
			--base-import-paths --tags=latest \
			--platform=$(KO_PLATFORM) ./cmd/$$cmd >/dev/null 2>&1; \
		docker load -i /tmp/$$cmd.tar | tail -1; \
		rm -f /tmp/$$cmd.tar; \
	done
	@docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep oauth-sentinel

.PHONY: ko-publish
ko-publish: ## Push multi-arch images to $$KO_DOCKER_REPO (set this before running)
	@if [ "$(KO_DOCKER_REPO)" = "ko.local" ]; then echo "set KO_DOCKER_REPO to a real registry first"; exit 1; fi
	ko build --bare --platform=linux/amd64,linux/arm64 ./cmd/sentineld ./cmd/sentinelctl

# --- one-shot dev loop -------------------------------------------------------

.PHONY: dev
dev: db-up migrate build ## Stand up DB, apply migrations, build binaries
	@echo "ready: ./bin/sentineld and ./bin/sentinelctl"

.PHONY: smoke
smoke: ## End-to-end smoke test against local stack
	./scripts/smoke.sh
