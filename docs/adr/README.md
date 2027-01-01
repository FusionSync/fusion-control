# Architecture Decision Records

Key architectural decisions for `harness-control` (master control program with a pure connectivity core):

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](0001-no-tenants-table.md) | No `tenants` Table in the Connectivity Control Plane | Accepted |
| [ADR-0002](0002-five-table-schema.md) | Five-Table Core Schema with Partitioned Audit and Goose Migrations | Accepted |
| [ADR-0003](0003-domain-agnostic-policy-engine.md) | Domain-Agnostic Policy Base with Module Callbacks and Ed25519 Tickets | Accepted |
| [ADR-0004](0004-derper-relay-and-verify.md) | Tailscale `derper` as Primary Relay and Gated `/internal/derp/verify` | Accepted |
| [ADR-0005](0005-embeddable-library-contract.md) | Embeddable Go Library (`pkg/server`) and Console Extension Point | Accepted |
| [ADR-0006](0006-single-master-control-optional-compute-and-southbound.md) | Single Master Control Program, Optional Compute Module, and Southbound Executor Contract | Accepted |
