# ADR-0005: Embeddable Go Library (`pkg/server`) and Console Extension Point

- **Status**: Accepted
- **Date**: 2027-01-01

## Context

Higher-layer applications—most notably Layer 3 (`harness-sandbox`)—need to run on top of `harness-control` and add their own database tables (e.g., `instances`), in-process `DomainHandler` policy hooks, HTTP route groups, WakeHook signal interception, localized i18n messages, and console navigation pages. Forking `harness-control` or duplicating its control plane in L3 would violate the single-source-of-truth rule; importing `internal/control/*` from another repository is blocked by Go's `internal/` visibility rules.

## Decision

1. **Dual-mode packaging (`cmd/harness-control` + `pkg/server`)**:
   - `cmd/harness-control` is a thin wrapper around `pkg/server`.
   - `pkg/server` exposes a small, stable public API: `LoadConfig` / `DefaultConfig`, `New`, `RegisterModule`, `Handler`, `Engine`, `Run`, and `Close`.
   - All `internal/control/*` packages remain strictly private.
2. **Module isolation primitives**:
   - `MigrationSpec` runs module-owned goose SQL filesystems against a dedicated goose version table (`goose_db_version_<module>`) so module migration numbering never collides with core migrations.
   - `PolicyModule` bridges public `pkg/server.DomainHandler` callbacks to `internal/control/policy` without exposing internal store models.
   - `I18nCatalog` merges module `en` and `zh-CN` JSON catalogs into the request-scoped `go-i18n/v2` bundle.
   - `RouteContext` grants typed access to `/v1` router groups, `*gorm.DB`, policy evaluation, distributed leases, and mesh lifecycle hooks (`OnNodeRegister`, `OnNodeReady`, `OnNodeArchive`, `SetWakeHook`).
3. **Minimal console extension point**:
   - Embedded modules declare `ConsoleNav []ConsoleNavEntry` and an optional `ConsoleHandler` / `ConsoleFS`.
   - `GET /v1/console/modules` returns registered navigation entries filtered by the caller's role (`adminOnly`).
   - Requests to `/console/ext/<module>/*` are dispatched by `internal/control/console` directly to the module's handler without Gin wildcard route conflicts, and the React console sidebar dynamically renders module links.

## Consequences

- **Positive**: L3 (`harness-sandbox`) or any third-party Go platform can compose a single deployable binary with full L1 + L3 capabilities while keeping `harness-control` 100% free of higher-layer concepts.
- **Positive**: Standalone users running `cmd/harness-control` see a clean L1-only console and 5-table database with zero unused modules.
- **Trade-off**: `pkg/server` maintains a clean public adapter layer for policy and config types so `internal/control/*` can evolve without breaking embedders.
