# harness-control

**Layer 1 connectivity control plane and domain-agnostic policy base for the Harness open-source matrix.**

> For the overall vision, glossary, layer map, and design iron laws across all repositories, see [`WORLD.md`](../harness/WORLD.md).

## What This Repo Is Not (Boundaries First)

`harness-control` is strictly **Layer 1 connectivity middleware**. It deliberately does **not** contain:

- Compute instance scheduling, container supervisors, or host registries (owned by L3 `harness-sandbox`).
- Application-specific business domains or remote shell/workspace protocols (owned by L2 `harness-mesh` or third-party modules).
- Multi-tenant billing, organization trees, or enterprise asset inventories (owned by upstream business platforms integrating via SDKs).
- Bulk data-plane proxying (end-to-end encrypted data flows directly between peers via LAN, WebRTC P2P, or Tailscale `derper`).

## What This Repo Owns

- **5-table PostgreSQL 16 schema** (plus pure-Go SQLite parity for local dev/tests) managed strictly with versioned `goose/v3` SQL migrations:
  1. `users` — standalone local accounts (bcrypt + JWT) and external OIDC/JWT shadow users.
  2. `nodes` — cryptographic DeviceNet endpoints (`device_net_id = derive(ed25519_public_key)`), soft-archived only (never hard-deleted).
  3. `relay_endpoints` — Tailscale `derper` (`kind='derp'`, primary), STUN (`kind='stun'`), and TURN (`kind='turn'`) endpoints with AES-256-GCM encrypted auth credentials.
  4. `connection_records` — append-only range-partitioned audit fact table (zero foreign keys).
  5. `policy_rules` — source-prioritized (`admin=100 > external=50 > owner=10`), Deny-Overrides ACL store with open `domain`, `resource_type`, and `action` strings.
- **DeviceNet enrollment & signaling**: Ed25519 challenge/register/ready wire protocol (`/v1/mesh/devicenet/*` + `/client/devicenet/*` compat), `gorilla/websocket` signaling hub (`/v1/signal/ws`), and `go-redis/v9` distributed presence, leases, and one-time pairing codes.
- **Optional Tailscale `derper` admission callback**: `POST /internal/derp/verify` compatible with `derper --verify-client-url`, gated behind `HARNESS_CONTROL_DERP_VERIFY_ENABLED`.
- **Domain-agnostic Policy Center**: empty capability registry by default; in-process modules register `DomainHandler` callbacks via `pkg/server`, external processes register capability dictionaries via `POST /v1/policy/capabilities`, and PEPs verify short-lived Ed25519 offline tickets (`POST /v1/policy/ticket`).
- **Embeddable Go library (`pkg/server`)**: run standalone via `cmd/harness-control` or embed inside a higher-layer Go binary with extra migrations, policy handlers, Gin routes, i18n catalogs, and console navigation modules (`GET /v1/console/modules` + `/console/ext/<module>/*`).
- **Embedded Mantine v7 `/console` web UI** (English + Simplified Chinese): Nodes, Connections, Topology (`@antv/x6`), Relays, Policy Rules, Capabilities, Users, and Account.
- **Official SDKs & OpenAPI 3.1**: Go (`pkg/sdk/controlv1`, `pkg/sdk/meshv1`), Node.js/TypeScript (`@harness-control/sdk`), Python (`harness-control-sdk`), and `api/openapi/control-v1.yaml`.

## Position in the Harness Layer Map

```mermaid
flowchart TB
  BIZ["Upstream Platform<br/>(Python / Node / Go SDK)"]
  CON["/console Web UI"]
  EDGE["Endpoints / CLI / Agents"]

  subgraph L1["L1 Connectivity Base (Zero Business Semantics)"]
    DN["devicenet<br/>Endpoint Connectivity SDK"]
    HC["harness-control (this repo)<br/>Control Plane + Policy Base"]
    DERP["Tailscale derper<br/>DERP Relay + STUN"]
  end

  subgraph L2["L2 Reference Interconnect"]
    HM["harness-mesh"]
  end

  subgraph L3["L3 Elastic Cloud-Host Example"]
    HS["harness-sandbox"]
  end

  BIZ --> HC
  CON --> HC
  EDGE -.embeds.-> DN
  DN <-->|Signaling & Auth| HC
  DN <-->|E2E Encrypted Data| DERP
  DERP -.optional verify.-> HC
  HM --> HC
  HM --> DN
  HS -->|embeds pkg/server or SDK| HC
  HS --> HM
```

## Relationships

| Direction | Repository / Component | Contract |
|---|---|---|
| **Depends on** | *None in the Harness matrix* | Standalone L1 control plane (external infra only: PostgreSQL 16, optional Redis 7, optional Tailscale `derper`). |
| **L1 Peer** | [`devicenet`](../devicenet) | DeviceNet wire protocol (`/v1/mesh/devicenet/*`, `/client/devicenet/*`, `/v1/signal/ws`) and DERP/ICE config payloads (`pkg/sdk/meshv1`). |
| **Depended on by (L2)** | [`harness-mesh`](../harness-mesh) | Registers capability domains at runtime via `POST /v1/policy/capabilities`, requests Ed25519 offline tickets via `POST /v1/policy/ticket`, and manages nodes/auth via `@harness-control/sdk`. |
| **Depended on by (L3)** | [`harness-sandbox`](../harness-sandbox) | Embeds `harness-control` via `pkg/server` (registering compute migrations, policy domain, routes, and console nav) or consumes `pkg/sdk/controlv1`. |
| **Depended on by (Northbound)** | Upstream business platforms | Sync shadow users (`PUT /v1/users/external`), manage external policies (`source='external'`), query connection audits, and manage relays via Python/Node/Go SDKs. |

## 5-Minute Quick Start

### Option A: Single Binary (Zero External Dependencies, In-Memory SQLite)

```bash
CGO_ENABLED=0 go build -o bin/harness-control ./cmd/harness-control
./bin/harness-control
```

Open `http://127.0.0.1:8080/console/` to complete initial admin setup, add a DERP relay (`http://10.0.0.5/derp`), and generate a node pairing code.

### Option B: Docker Compose (PostgreSQL 16 + Redis 7 + `harness-control`)

```bash
docker compose -f deploy/docker/docker-compose.yml up --build
```

### Option C: Embed in Your Own Go Binary (`pkg/server`)

See [`examples/embedded-module/`](examples/embedded-module/main.go) for a complete, tested example that registers a custom domain (`notes`), isolated goose migrations, Gin routes, i18n catalog, and a `/console/ext/notes/` UI entry:

```go
cfg, _ := server.LoadConfig()
srv, _ := server.New(ctx, cfg)
defer srv.Close()

_ = srv.RegisterModule(ctx, myModule)
_ = srv.Run(ctx)
```

### Option D: Use the Official SDKs

- **Node.js / TypeScript**: [`sdks/node/README.md`](sdks/node/README.md) (`@harness-control/sdk`)
- **Python**: [`sdks/python/README.md`](sdks/python/README.md) (`harness-control-sdk`)
- **Go**: [`pkg/sdk/README.md`](pkg/sdk/README.md) (`pkg/sdk/controlv1`, `pkg/sdk/meshv1`)

## Documentation Map

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — internal layering, invariants, extension contracts, and Mermaid sequence diagrams.
- [`AGENTS.md`](AGENTS.md) — mandatory engineering rules, forbidden concepts, verification commands, and commit hygiene.
- [`api/openapi/control-v1.yaml`](api/openapi/control-v1.yaml) — OpenAPI 3.1.0 specification (parity-tested against live Gin routes).
- [`docs/adr/`](docs/adr/README.md) — Architecture Decision Records.
- [`docs/history/`](docs/history/README.md) — archived pre-split historical design notes.
- Sibling repositories: [`harness/WORLD.md`](../harness/WORLD.md), [`devicenet`](../devicenet), [`harness-mesh`](../harness-mesh), [`harness-sandbox`](../harness-sandbox).
