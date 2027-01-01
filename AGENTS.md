# AGENTS.md — Contributor & AI Agent Rules for `harness-control`

> **Start here**: Read [`WORLD.md`](../harness/WORLD.md) first for the Harness matrix vision, glossary, layer map, and cross-repo design iron laws.

## 1. Repository Scope Boundary

`harness-control` is the **Layer 1 connectivity control plane**.

- **In scope**: the 5 core tables (`users`, `nodes`, `relay_endpoints`, `connection_records`, `policy_rules`), local + external shadow auth, pairing, DeviceNet node enrollment & signaling, DERP/STUN/TURN relay management, optional `/internal/derp/verify`, domain-agnostic policy base + Ed25519 tickets, embeddable `pkg/server` library API, embedded `/console` UI (core pages + module nav extension point), Go/Node/Python SDKs, and OpenAPI 3.1.
- **Out of scope**: compute instances, supervisors, host scheduling, container isolation, remote shell/workspace business protocols, multi-tenant billing/organizations. If a feature belongs to L2 or L3, expose a clean L1 extension point in `pkg/server` rather than adding higher-layer logic here.

## 2. Hard Prohibitions

Any change violating these rules must be rejected:

1. **Zero higher-layer concepts in code**: Never introduce `instances`, `supervisor`, `ProviderRegistry`, or the tokens `sandbox` / `dsh` in Go code, SQL migrations, OpenAPI, SDKs, console UI, i18n catalogs, Dockerfile, or CI. (`TestRepositorySanitizationClean` enforces this automatically.)
2. **One-way dependency**: Never import or reference L2 (`harness-mesh`) or L3 (`harness-sandbox`) packages.
3. **Never hard-delete `nodes`**: Dead/retired nodes are only marked `status = 'archived'`.
4. **No GORM `AutoMigrate`**: Every schema change must be an explicit versioned `goose/v3` SQL migration in both `migrations/postgres/` and `migrations/sqlite/`.
5. **No hand-rolled infrastructure**: Use mature libraries only (`Gin`, `GORM`, `goose/v3`, `go-redis/v9`, `golang-jwt/v5`, `go-i18n/v2`, `React`, `Mantine v7`, `@antv/x6`, `i18next`).
6. **Fail-closed security**: Default deny on policy checks; reject unknown/archived/malformed keys on `/internal/derp/verify`; never leak plaintext `relay_endpoints.auth_config`.
7. **Keep `internal/` private**: External embedders must only import `pkg/server` and `pkg/sdk/*`.
8. **100% American English**: Zero CJK characters anywhere except official `zh-CN.json` locale catalogs and explicit i18n localization tests. Zero private/company keywords.

## 3. Build, Test, and Real-Environment Verification

Run all checks before committing:

```bash
# 1. Go formatting, vet, static build, and race tests (SQLite + Contract + OpenAPI + Embedded Example)
test -z "$(gofmt -l .)"
go vet ./...
CGO_ENABLED=0 go build ./...
go test -race -count=1 ./...

# 2. Real Docker PostgreSQL 16 + Redis 7 integration tests
docker run --rm -d --name hc-pg -e POSTGRES_DB=harness_test -e POSTGRES_USER=harness -e POSTGRES_PASSWORD=harness_test_password -p 15432:5432 postgres:16-alpine
docker run --rm -d --name hc-redis -p 16379:6379 redis:7-alpine
TEST_POSTGRES_DSN="postgres://harness:harness_test_password@127.0.0.1:15432/harness_test?sslmode=disable" \
TEST_REDIS_URL="redis://127.0.0.1:16379/0" \
  go test -v -race -count=1 ./internal/control/store/... ./internal/control/lease/... ./internal/control/api/...
docker rm -f hc-pg hc-redis

# 3. Embedded web console
(cd web/console && npm ci --no-audit --no-fund && npm run typecheck && npm run build)

# 4. SDK verification (including live E2E against compiled binary)
CGO_ENABLED=0 go build -o /tmp/harness-control ./cmd/harness-control
(cd sdks/node && npm ci --no-audit --no-fund && npm run typecheck && npm run build && HARNESS_CONTROL_BIN=/tmp/harness-control npm test)
HARNESS_CONTROL_BIN=/tmp/harness-control pytest -v sdks/python/tests
rm -f /tmp/harness-control

# 5. OpenAPI route parity + sanitization & layer-purity gate
go test -v -count=1 ./test/contract/...
```

## 4. Commit and Workflow Rules

- **Local commits only**: Never run `git push` or create remote repositories unless explicitly instructed by the repository owner.
- **Author / Committer identity**: `Ryan Carter <fusyn.top@gmail.com>`.
- **Commit messages**: Conventional commits in clear American English (e.g., `feat(derp): ...`, `fix(policy): ...`).
- **Keep OpenAPI, SDKs, console, and docs in sync**: Any API route or DTO change must update `api/openapi/control-v1.yaml`, Go/Node/Python SDKs, and `ARCHITECTURE.md` in the same change.
