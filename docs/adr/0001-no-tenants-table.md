# ADR-0001: No `tenants` Table in the Connectivity Control Plane

- **Status**: Accepted
- **Date**: 2027-01-01

## Context

Connectivity control planes are frequently tempted to absorb enterprise multi-tenancy models: organizations, workspaces, departments, billing plans, quotas, and RBAC hierarchies. In practice, every upstream platform that embeds or integrates `harness-control` already owns its own tenant, user directory, and billing system—and no two upstream tenant models match.

## Decision

`harness-control` will **not** include a `tenants` table or multi-tenant hierarchy.

Instead:

1. Identity enters through a single flat `users` table supporting two origins:
   - `auth_provider = 'local'` for standalone self-hosted deployments (bcrypt password + JWT).
   - `auth_provider != 'local'` for shadow users synchronized idempotently by upstream platforms via `PUT /v1/users/external` on `(auth_provider, auth_subject)` with `password_hash IS NULL`.
2. Upstream platforms express cross-user or organization-level authorization boundaries through `policy_rules` using `source = 'external'` (weight `50`, overriding user-level `owner` rules while still yielding to `admin` safety overrides).
3. If an enterprise requires hard tenant data isolation, operators run separate `harness-control` deployments (or separate PostgreSQL databases) per tenant.

## Consequences

- **Positive**: Zero schema impedance mismatch with upstream business platforms; simpler queries, simpler SQL constraints, and faster onboarding for standalone users.
- **Positive**: Keeps Layer 1 focused strictly on connectivity, identity binding, and policy enforcement.
- **Trade-off**: Upstream platforms that want tenant-scoped queries must track `(tenant_id -> user_id)` mappings on their own side or tag metadata in `users.extra`.
