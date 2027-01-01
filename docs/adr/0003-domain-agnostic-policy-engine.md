# ADR-0003: Domain-Agnostic Policy Base with Module Callbacks and Ed25519 Tickets

- **Status**: Accepted
- **Date**: 2027-01-01

## Context

Connectivity peers need fine-grained authorization not only for mesh transport (`mesh:connect`), but also for higher-layer capabilities (remote files, terminals, notebooks, compute lifecycle, MCP gateways). Hardcoding application capability lists or domain rules inside `harness-control` would couple Layer 1 to every Layer 2 and Layer 3 product.

## Decision

1. **`policy.Registry` starts completely empty**: Core `internal/control/policy` has zero hardcoded business domains. In a standalone L1 binary, only `internal/control/mesh` registers the `"mesh"` domain.
2. **Two registration paths**:
   - **In-process Go modules** (`pkg/server.Module.Policy`) register both a capability dictionary and a `DomainHandler` (`ValidateRule`, `Evaluate`, `EnrichTicket`).
   - **Out-of-process modules** call `POST /v1/policy/capabilities` (idempotent, admin-only) to register capability dictionaries; `BaseDomainHandler` provides generic priority ACL evaluation and same-owner default allow.
3. **Deterministic conflict resolution**:
   - Source precedence: `admin (100) > external (50) > owner (10)`. Lower sources can never modify or delete higher-source rules.
   - **Deny-Overrides**: Any matching explicit `deny` overrides any `allow`, including implicit owner access.
   - **Strictest condition intersection**: Multiple matching `allow` rules intersect `paths` and OR `readonly=true`.
   - **Default Deny** for non-owners when no rule matches.
4. **Offline Ed25519 policy tickets**: `POST /v1/policy/ticket` requires an explicit `domain` (never defaults to an application domain), evaluates rules, calls `DomainHandler.EnrichTicket`, and signs a short-lived EdDSA JWT so remote Policy Enforcement Points (PEPs) verify authorization offline without round-tripping to the control plane on every request.

## Consequences

- **Positive**: Any L2 or L3 application can introduce custom actions, rule validation, and ticket claims without modifying `harness-control`.
- **Positive**: PEPs remain fail-closed and low-latency even during brief control-plane outages.
- **Trade-off**: Callers requesting tickets must always pass an explicit `domain` field.
