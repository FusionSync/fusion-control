# ADR-0002: Five-Table Core Schema with Partitioned Audit and Goose Migrations

- **Status**: Accepted
- **Date**: 2027-01-01

## Context

Before splitting the Harness matrix into three layers, the control plane database included a sixth `instances` table for cloud-host slot scheduling. Keeping compute lifecycle tables in Layer 1 violated strict one-way layering (`L3 -> L2 -> L1`) and forced connectivity-only deployments to carry unrelated compute concepts, endpoints, and UI pages.

## Decision

`harness-control` owns exactly **five core tables**:

1. **`users`** — local and external shadow identities (`BaseModel`).
2. **`nodes`** — cryptographic DeviceNet endpoints keyed by `device_net_id = derive(public_key)` (`BaseModel`). Nodes are **never hard-deleted**; retirement sets `status = 'archived'` to preserve audit referential integrity and prevent key reuse.
3. **`relay_endpoints`** — DERP (primary), STUN, and TURN relay records with AES-256-GCM encrypted `auth_config` (`BaseModel`).
4. **`connection_records`** — append-only range-partitioned audit table (`PARTITION BY RANGE (started_at)` with `connection_records_default`), zero foreign keys, and no `BaseModel` update columns.
5. **`policy_rules`** — source-prioritized ACL rules with open `domain`, `resource_type`, and `action` columns (`BaseModel`).

All schema evolution uses embedded `goose/v3` SQL migrations (`migrations/postgres/` and `migrations/sqlite/`). GORM `AutoMigrate` is forbidden. Higher-layer embedded modules (such as L3 compute scheduling) own their own tables via `pkg/server.MigrationSpec` using an isolated goose version table.

## Consequences

- **Positive**: Layer 1 has zero knowledge of compute instances, supervisors, or containers.
- **Positive**: PostgreSQL range partitioning on `connection_records` enables constant-time retention drops without locking active traffic.
- **Positive**: Strict SQL `CHECK` constraints enforce key lengths (32-byte Ed25519 keys), password rules for external users, and valid relay/path kinds at the database boundary.
- **Trade-off**: Any higher layer needing durable tables must supply its own goose SQL migrations when embedding `pkg/server`.
