# AGENTS.md — Contributor & AI Agent Rules for `fusion-control`

> **Start here**: Read [`WORLD.md`](https://github.com/FusionSync/fusion/blob/main/WORLD.md) first for the Fusion matrix vision, glossary, layer map, and cross-repo design iron laws.

## 1. Repository Scope Boundary

`fusion-control` is the **single master control program** with a pure connectivity core and a first-party optional compute module.

- **In scope**:
  - Core connectivity (always on): 11 tables (`users`, `nodes`, `relay_endpoints`, `connection_records`, `policy_rules`, `auth_refresh_tokens`, `auth_device_codes`, `auth_preauth_keys`, `webhook_subscriptions`, `webhook_deliveries`, `policy_capabilities`), local + external shadow auth, rotating refresh tokens, RFC 8628 Device Code authorization, Pre-Auth Keys, external token exchange (`jwks`/`introspect`), pairing, DeviceNet enrollment & signaling, DERP/STUN/TURN relays + active probing, optional `/internal/derp/verify`, signed async Webhooks, domain-agnostic Policy Center (built-in `mesh` + `tunnel` domains) + Ed25519 tickets, Prometheus `/metrics`, embeddable `pkg/server` library, `/console` UI, connectivity-only compose stack (`deploy/compose-connectivity/`), Go/Node/Python SDKs (`@fusionsync/control-sdk`, `fusion-control-sdk`), generic PEP library (`@fusionsync/gatekeeper`), peer-to-peer tunnel package (`@fusionsync/tunnel`), OpenAPI 3.1.
  - Optional compute module (`internal/modules/compute`, enabled by `FUSION_MODULE_COMPUTE=true`, default off): `instances` table (zero foreign keys, nullable `node_id`), `compute` policy domain, `/v1/instances` & `/v1/hosts`, Redis leases + CAS `lease_epoch`, Click-to-Wake, `ProviderRegistry` + `SupervisorSlotProvider`, conditional Instances/Hosts pages in `/console`.
  - Southbound executor contract (`pkg/southbound/v1` + `api/openapi/southbound-v1.yaml`): domain-agnostic slot lifecycle types and client carrying an opaque runtime `profile` name and generic mount kinds (`app-home`, `workspace`, `cache`, `shared`). `fusion-control` remains unaware of what any profile executes.
- **Out of scope**:
  - Executor implementations (bubblewrap, slot process spawning, cgroups, inner secret masking, slot runtime images) — owned by `fusion-supervisor`.
  - Application-specific domains or paths (e.g. `dsh`, `.dsh`, `dsh-home`) — owned by `L2 application plugins` and executor runtime profiles.
  - Multi-tenant billing or enterprise asset inventories.

## 2. Hard Prohibitions

Any change violating these rules must be rejected:

1. **Zero `dsh` or `sandbox` tokens in code**: Never introduce `dsh`, `.dsh`, `dsh-home`, or `sandbox` in Go code, SQL migrations, OpenAPI specs, SDKs, console sources, i18n catalogs, Dockerfile, or CI. (`TestRepositorySanitizationClean` enforces this automatically.)
2. **One-way dependency**: Never import or reference `L2 application plugins` or `fusion-supervisor` packages.
3. **Compute module must stay optional (default off)**: With `FUSION_MODULE_COMPUTE=false` (default), `fusion-control` must migrate exactly 11 core tables, register zero compute routes/capabilities, and hide Instances/Hosts in `/console`.
4. **Never hard-delete `nodes`**: Dead/retired nodes (and nodes linked to deleted instances) are only marked `status = 'archived'`.
5. **No GORM `AutoMigrate`**: Every schema change must be an explicit versioned `goose/v3` SQL migration in both `postgres/` and `sqlite/`.
6. **No hand-rolled infrastructure**: Use mature libraries only (`Gin`, `GORM`, `goose/v3`, `go-redis/v9`, `golang-jwt/v5`, `go-i18n/v2`, `React`, `Mantine v7`, `@antv/x6`, `i18next`).
7. **Fail-closed security**: Default deny on policy checks; reject unknown/archived/malformed keys on `/internal/derp/verify`; never leak plaintext `relay_endpoints.auth_config`.
8. **100% American English**: Zero CJK characters anywhere except official `zh-CN.json` locale catalogs and explicit i18n localization tests. Zero private/company keywords.

## 3. Build, Test, and Real-Environment Verification

Run all checks before committing:

```bash
# 1. Go formatting, vet, static build, and race tests
test -z "$(gofmt -l .)"
go vet ./...
CGO_ENABLED=0 go build ./...
go test -race -count=1 ./...

# 2. Real Docker PostgreSQL 16 + Redis 7 integration tests (BOTH compute OFF=11 tables and ON=12 tables)
docker run --rm -d --name hc-pg -e POSTGRES_DB=fusion_test -e POSTGRES_USER=fusion -e POSTGRES_PASSWORD=fusion_test_password -p 15432:5432 postgres:16-alpine
docker run --rm -d --name hc-redis -p 16379:6379 redis:7-alpine
TEST_POSTGRES_DSN="postgres://fusion:fusion_test_password@127.0.0.1:15432/fusion_test?sslmode=disable" \
TEST_REDIS_URL="redis://127.0.0.1:16379/0" \
  go test -p 1 -v -race -count=1 ./internal/control/store/... ./internal/control/lease/... ./internal/control/api/... ./internal/modules/compute/...
docker rm -f hc-pg hc-redis

# 3. Embedded web console
(cd web/console && npm ci --no-audit --no-fund && npm run typecheck && npm run build)

# 4. SDK, gatekeeper & tunnel verification (including live E2E against compiled binary)
CGO_ENABLED=0 go build -o /tmp/fusion-control ./cmd/fusion-control
(cd sdks/gatekeeper && npm ci --no-audit --no-fund && npm run typecheck && npm run build && npm test)
(cd sdks/tunnel && npm ci --no-audit --no-fund && npm run typecheck && npm run build && npm test)
(cd sdks/node && npm ci --no-audit --no-fund && npm run typecheck && npm run build && FUSION_CONTROL_BIN=/tmp/fusion-control npm test)
FUSION_CONTROL_BIN=/tmp/fusion-control pytest -v sdks/python/tests
rm -f /tmp/fusion-control

# 5. OpenAPI route parity (control-v1 + southbound-v1) & sanitization gate
go test -v -count=1 ./test/contract/...
```

## 4. Commit and Workflow Rules

- **Local commits only**: Never run `git push` or create remote repositories unless explicitly instructed by the repository owner.
- **Author / Committer identity**: `Ryan Carter <fusyn.top@gmail.com>`.
- **Commit messages**: Conventional commits in clear American English.
- **Keep OpenAPI, SDKs, console, and docs in sync**: Any API route or DTO change must update `api/openapi/control-v1.yaml` or `api/openapi/southbound-v1.yaml`, SDKs, console, and `ARCHITECTURE.md` in the same change.
