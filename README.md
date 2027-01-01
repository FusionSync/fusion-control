# fusion-control

**The single master control program for the Fusion open-source matrix, built on a pure connectivity core with an optional compute module and a versioned southbound executor contract.**

> For the overall vision, glossary, layer map, and design iron laws across all repositories, see [`WORLD.md`](https://github.com/FusionSync/fusion/blob/main/WORLD.md).

## What This Repo Is Not (Boundaries First)

`fusion-control` is the **master control program** (analogous to the Kubernetes API server). It deliberately does **not** contain:

- Executor or container runtime implementations: bubblewrap isolation, slot process management, inner secret masking, or OS-level cgroups (owned by execution-only `fusion-supervisor`).
- Application-specific business domains or DSH-specific paths such as `.dsh` / `dsh-home` (owned by `L2 application plugins` at L2 and executor runtime profiles in `fusion-supervisor`).
- Multi-tenant billing, organization trees, or enterprise asset inventories (owned by upstream business platforms integrating via SDKs).
- Bulk peer-to-peer data-plane proxying for DeviceNet mesh traffic (end-to-end encrypted peer traffic flows directly via LAN, WebRTC P2P, or Tailscale `derper`).

## What This Repo Owns

### 1. Core Connectivity Control Plane (Always On)

- **5-table PostgreSQL 16 schema** (plus pure-Go SQLite parity for local dev/tests) managed strictly with versioned `goose/v3` SQL migrations:
  1. `users` — standalone local accounts (bcrypt + JWT) and external OIDC/JWT shadow users.
  2. `nodes` — cryptographic DeviceNet endpoints (`device_net_id = derive(ed25519_public_key)`), soft-archived only (never hard-deleted).
  3. `relay_endpoints` — Tailscale `derper` (`kind='derp'`, primary), STUN (`kind='stun'`), and TURN (`kind='turn'`) endpoints with AES-256-GCM encrypted auth credentials.
  4. `connection_records` — append-only range-partitioned audit fact table (zero foreign keys).
  5. `policy_rules` — source-prioritized (`admin=100 > external=50 > owner=10`), Deny-Overrides ACL store with open `domain`, `resource_type`, and `action` strings.
- **DeviceNet enrollment & signaling**: Ed25519 challenge/register/ready wire protocol (`/v1/mesh/devicenet/*` + `/client/devicenet/*` compat), `gorilla/websocket` signaling hub (`/v1/signal/ws`), and `go-redis/v9` distributed presence, leases, and one-time pairing codes.
- **Optional Tailscale `derper` admission callback**: `POST /internal/derp/verify` compatible with `derper --verify-client-url`, gated behind `FUSION_CONTROL_DERP_VERIFY_ENABLED`.
- **Domain-agnostic Policy Center**: empty capability registry by default (core registers `"mesh"`); modules register `DomainHandler` callbacks via `pkg/server`, external processes (like `L2 application plugins`) register capability dictionaries at runtime via `POST /v1/policy/capabilities`, and PEPs verify short-lived Ed25519 offline tickets (`POST /v1/policy/ticket`).

### 2. Optional Compute Module (`FUSION_MODULE_COMPUTE=true`, Default Off)

Registered through the exact same `pkg/server` module mechanism (`internal/modules/compute`):

- **Off (default)**: zero `instances` migration (exactly 5 tables), no `compute` policy domain, no `/v1/instances` or `/v1/hosts` endpoints, and no Instances/Hosts pages in `/console`.
- **On (`FUSION_MODULE_COMPUTE=true`)**: migrates `instances` (isolated `goose_db_version_compute`, zero foreign keys, nullable `node_id`), exposes `/v1/instances` and `/v1/hosts`, registers the `compute` policy domain + `DomainHandler`, enables Redis single-writer leases + DB CAS `lease_epoch` fencing, Click-to-Wake (`SetWakeHook` + `OnNodeReady`), `ProviderRegistry` + `SupervisorSlotProvider` (forwarding each instance's opaque `spec.profile` name and domain-agnostic mount kinds `app-home`, `workspace`, `cache`, `shared` without knowing what the profile runs), and reveals Instances & Hosts pages in `/console`.

### 3. Southbound Executor Protocol (`pkg/southbound/v1`)

- Versioned Go types and HTTP client (`pkg/southbound/v1`) plus OpenAPI 3.1 contract (`api/openapi/southbound-v1.yaml`) defining `/v1/slots`, `/v1/slots/{id}`, `/v1/slots/{id}/drain`, `/v1/slots/{id}/proxy/*`, `/v1/slots/{id}/control/{action}`, `/v1/capacity`, and `/v1/metrics`.
- Implemented by out-of-process compute executors such as `fusion-supervisor` in `fusion-supervisor`.

### 4. Single `/console`, Embeddable Library (`pkg/server`), SDKs & OpenAPI 3.1

- **Embedded Mantine v7 `/console` web UI** (English + Simplified Chinese): core pages (Nodes, Connections, Topology via `@antv/x6`, Relays, Policy Rules, Capabilities, Users, Account), conditional Compute pages (Instances, Hosts) driven by `GET /v1/console/modules`, and `/console/ext/<module>/*` extension hosting.
- **Embeddable Go library (`pkg/server`)**: run standalone via `cmd/fusion-control` or embed with additional in-process modules.
- **Official SDKs, Generic PEP Library & OpenAPI 3.1**: Go (`pkg/sdk/controlv1`, `pkg/sdk/meshv1`, `pkg/southbound/v1`), Node.js/TypeScript (`@fusionsync/control-sdk`), Python (`fusion-control-sdk` / module `fusion_control`), generic Policy Enforcement Point library (`@fusionsync/gatekeeper` in `sdks/gatekeeper/`), `api/openapi/control-v1.yaml`, and `api/openapi/southbound-v1.yaml`.

## Position in the Fusion Matrix

```mermaid
flowchart TB
  BIZ["Upstream Platform<br/>(Python / Node / Go SDK)"]
  CON["/console Web UI"]
  EDGE["Endpoints / CLI / Agents"]

  subgraph Control["Master Control Program (this repo)"]
    HC["fusion-control<br/>Core Connectivity (5 tables) +<br/>Optional Compute Module +<br/>pkg/southbound/v1"]
  end

  subgraph Peer["Endpoint Connectivity"]
    DN["devicenet<br/>LAN / WebRTC / DERP + E2E"]
    DERP["Tailscale derper<br/>DERP Relay + STUN"]
  end

  subgraph Mesh["L2 Reference Interconnect"]
    HM["L2 application plugins (@fusionsync/dsh-*)<br/>Gatekeeper PEP + dsh domain"]
  end

  subgraph Exec["Generic Execution Side Only"]
    HS["fusion-supervisor<br/>generic executor (implements pkg/southbound/v1)<br/>+ profiles/v1 + Compose/Helm"]
  end

  BIZ --> HC
  CON --> HC
  EDGE -.embeds.-> DN
  DN <-->|Signaling & Auth| HC
  DN <-->|E2E Encrypted Data| DERP
  DERP -.optional verify.-> HC
  HM --> HC
  HM --> DN
  HM -.provides profile & slot image.-> HS
  HS -->|implements pkg/southbound/v1| HC
```

## Relationships

| Direction | Repository / Component | Contract |
|---|---|---|
| **Depends on** | *None in the Fusion matrix* | Standalone master control program (external infra only: PostgreSQL 16, optional Redis 7, optional Tailscale `derper`). |
| **Connectivity Peer** | [`devicenet`](https://github.com/FusionSync/devicenet) | DeviceNet wire protocol (`/v1/mesh/devicenet/*`, `/client/devicenet/*`, `/v1/signal/ws`) and DERP/ICE payloads (`pkg/sdk/meshv1`). |
| **Depended on by (L2)** | [`L2 application plugins`](https://github.com/FusionSync/fusion/blob/main/RELATIONSHIPS.md) | Registers the `dsh` capability domain at runtime via `POST /v1/policy/capabilities`, requests Ed25519 offline tickets via `POST /v1/policy/ticket`, and manages nodes/auth via `@fusionsync/control-sdk`. |
| **Depended on by (Execution)** | [`fusion-supervisor`](https://github.com/FusionSync/fusion-supervisor) | Imports `github.com/FusionSync/fusion-control/pkg/southbound/v1` so `fusion-supervisor` implements the southbound executor API driven by `fusion-control`'s optional compute module (`FUSION_MODULE_COMPUTE=true`). |
| **Depended on by (Northbound)** | Upstream business platforms | Sync shadow users (`PUT /v1/users/external`), manage external policies (`source='external'`), query connection audits, manage relays, and optionally orchestrate compute instances via Python/Node/Go SDKs. |

## 5-Minute Quick Start

### Option A: Pure Connectivity Control Plane (Default, Zero External Dependencies)

```bash
CGO_ENABLED=0 go build -o bin/fusion-control ./cmd/fusion-control
./bin/fusion-control
```

Open `http://127.0.0.1:8080/console/` to create the initial admin account, add a DERP relay (`http://10.0.0.5/derp`), and generate a node pairing code.

### Option B: Master Control with Optional Compute Module Enabled

```bash
FUSION_MODULE_COMPUTE=true \
FUSION_COMPUTE_SUPERVISOR_TOKEN="dev-supervisor-secret" \
  ./bin/fusion-control
```

With `FUSION_MODULE_COMPUTE=true`, `fusion-control` migrates the `instances` table, enables `/v1/instances` and `/v1/hosts`, registers the `compute` policy domain, and reveals the **Instances** and **Hosts** pages in `/console`.

### Option C: Docker Compose (PostgreSQL 16 + Redis 7 + `fusion-control`)

```bash
docker compose -f deploy/docker/docker-compose.yml up --build
```

### Option D: Embed Custom Modules (`pkg/server`)

See [`examples/embedded-module/`](examples/embedded-module/main.go) for a complete, tested example registering a custom module (`notes`) via `server.New` + `srv.RegisterModule`.

## Documentation Map

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — internal layering, invariants, compute & southbound flows, and Mermaid sequence diagrams.
- [`AGENTS.md`](AGENTS.md) — mandatory engineering rules, forbidden concepts, verification commands, and commit hygiene.
- [`api/openapi/control-v1.yaml`](api/openapi/control-v1.yaml) — Northbound OpenAPI 3.1.0 specification (parity-tested against live Gin routes).
- [`api/openapi/southbound-v1.yaml`](api/openapi/southbound-v1.yaml) — Southbound Executor OpenAPI 3.1.0 specification (parity-tested against `pkg/southbound/v1`).
- [`docs/adr/`](docs/adr/README.md) — Architecture Decision Records (including [ADR-0006](docs/adr/0006-single-master-control-optional-compute-and-southbound.md)).
- [`docs/history/`](docs/history/README.md) — archived pre-split historical design notes.
- Sibling repositories: [`fusion/WORLD.md`](https://github.com/FusionSync/fusion/blob/main/WORLD.md), [`devicenet`](https://github.com/FusionSync/devicenet), [`fusion-supervisor`](https://github.com/FusionSync/fusion-supervisor), and [`fusion/RELATIONSHIPS.md`](https://github.com/FusionSync/fusion/blob/main/RELATIONSHIPS.md).
