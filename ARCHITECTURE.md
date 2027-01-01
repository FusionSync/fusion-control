# harness-control Architecture

> Umbrella vision, glossary, and cross-repo iron laws: [`WORLD.md`](../harness/WORLD.md).

## 1. Internal Layering and Package Boundaries

Dependencies flow strictly downward. Lower packages never import higher packages, and `internal/control/**` is inaccessible to external Go modules.

```mermaid
flowchart TB
  CMD["cmd/harness-control<br/>Standalone CLI entrypoint"]
  PUB["pkg/server<br/>Public embeddable server & Module API"]
  EXT["External Go Binary (e.g. L3)<br/>imports pkg/server + pkg/sdk/*"]

  subgraph Internal["internal/control (strictly internal)"]
    L4["L4: api, console<br/>Gin routes, auth middleware, /console SPA + /console/ext/*"]
    L3["L3: mesh, policy, ice<br/>Node registry, signaling dispatch, Policy Engine, DERP/ICE"]
    L2["L2: auth, signal<br/>Local/External JWT + pairing, gorilla/websocket hub"]
    L1["L1: store, lease, config, i18n<br/>5-table GORM + goose/v3, Redis/Memory presence, env loader, go-i18n"]
  end

  L0["L0: internal/pkg/{clock,lifecycle} & pkg/sdk/{controlv1,meshv1}"]

  CMD --> PUB
  EXT --> PUB
  PUB --> L4
  PUB --> L3
  PUB --> L2
  PUB --> L1
  L4 --> L3
  L4 --> L2
  L4 --> L1
  L3 --> L2
  L3 --> L1
  L2 --> L1
  L1 --> L0
  L3 --> L0
  L4 --> L0
```

### Package Responsibilities

| Package | Responsibility |
|---|---|
| `cmd/harness-control` | Thin standalone binary calling `server.LoadConfig()`, `server.New()`, and `srv.Run()`. |
| `pkg/server` | Public library API for embedding `harness-control` and registering in-process `Module`s (migrations, policy handler, routes, i18n, console nav, mesh hooks, leases). |
| `pkg/sdk/controlv1` | Northbound REST DTOs, route constants, Go HTTP client, and HMAC webhook verifier. |
| `pkg/sdk/meshv1` | DeviceNet wire protocol DTOs and HTTP client (`/v1/mesh/devicenet/*` and `/client/devicenet/*`). |
| `internal/control/api` | Gin HTTP server, bearer JWT auth & admin guards, localized error mapping, `/internal/derp/verify`, `/v1/console/modules`. |
| `internal/control/console` | `go:embed` Mantine v7 `/console` SPA with `/console/ext/<module>/*` reverse dispatch. |
| `internal/control/mesh` | Ed25519 challenge/proof verification, deterministic `device_net_id` derivation, soft-archive node lifecycle, signal dispatch, `connection_records` audit, and DERP client key verification. |
| `internal/control/policy` | Pure domain-agnostic ACL engine (`admin > external > owner`, Deny-Overrides), empty capability registry, `DomainHandler` callback pipeline, and Ed25519 offline ticket signer. |
| `internal/control/ice` | `relay_endpoints` CRUD (`derp` primary, `stun`, `turn`), AES-256-GCM auth encryption, dynamic client DERP/STUN/TURN config generation, and coturn HMAC-SHA1 credential minting. |
| `internal/control/auth` | Initial admin setup lock (`409`), bcrypt local auth, HS256 JWTs, external shadow user upsert, and one-time pairing codes. |
| `internal/control/signal` | `gorilla/websocket` signaling hub keyed by `node_id` with immediate policy-violation disconnect (`1008`). |
| `internal/control/store` | PostgreSQL 16 + pure-Go SQLite GORM connector, embedded `goose/v3` core migrations, `MigrateFS` for isolated module migrations, and AES-256-GCM cipher. |
| `internal/control/lease` | `go-redis/v9` and in-memory implementations of distributed `Store` (fenced epoch leases), `PresenceStore`, and `PairingStore`. |

## 2. Core Data Model and Invariants

`harness-control` owns exactly **5 tables** (see [`migrations/postgres/00001_initial_schema.sql`](migrations/postgres/00001_initial_schema.sql)):

1. **`users`**: `auth_provider` + `auth_subject` unique pair; SQL `CHECK (auth_provider = 'local' OR password_hash IS NULL)` enforces that external shadow users never store local passwords.
2. **`nodes`**: `public_key` must be exactly 32 raw Ed25519 bytes; `device_net_id = "dn_" + hex(sha256(public_key))[:32]`. **Invariant**: dead/retired nodes are ONLY marked `status = 'archived'` and never hard-deleted.
3. **`relay_endpoints`**: `kind IN ('derp', 'stun', 'turn')`; `auth_config` is encrypted at rest with AES-256-GCM and never returned in API responses.
4. **`connection_records`**: append-only range-partitioned table (`PARTITION BY RANGE (started_at)` with `connection_records_default`), zero foreign keys, `path_kind IN ('lan', 'p2p', 'turn', 'derp', 'relay')`.
5. **`policy_rules`**: source-prioritized ACL (`admin=100`, `external=50`, `owner=10`), 7-column unique key `(source, domain, subject_type, subject_id, resource_type, resource_id, action)`, open `domain`/`resource_type`/`action` strings.

### Non-Negotiable Invariants

- **Schema changes via goose SQL only**: GORM `AutoMigrate` is never called. Embedded modules run their own goose filesystems using isolated version tables (`goose_db_version_<module>`).
- **Zero built-in business domains**: `policy.NewRegistry()` starts completely empty; only the core L1 `"mesh"` domain is registered by `mesh.Service`.
- **Fail-closed security**: unknown policy subjects/actions deny by default; explicit `deny` overrides even resource owners; `/internal/derp/verify` is disabled (`404`, `Allow: false`) unless explicitly enabled by configuration and denies unknown or archived nodes.
- **Control plane / data plane separation**: `harness-control` handles authentication, signaling, policy evaluation, and ticket issuance only—it never relays bulk peer traffic.

## 3. Extension Contracts

1. **In-process Go modules (`pkg/server`)**: Higher-layer binaries construct a `*server.Server` via `server.New(ctx, cfg)` and call `srv.RegisterModule(ctx, mod)` to install:
   - Dialect-specific goose migrations (`MigrationSpec`) with an isolated version table.
   - A policy capability catalog plus in-process `DomainHandler` (`ValidateRule`, `Evaluate`, `EnrichTicket`).
   - Localized `en` / `zh-CN` i18n message catalogs.
   - Custom policy `ResourceOwnerChecker` validators for non-admin rules targeting module resource types.
   - Console sidebar entries (`GET /v1/console/modules`) and an `http.Handler` / `fs.FS` served at `/console/ext/<module>/*`.
   - Extra Gin routes (`/v1` public, authenticated, or admin groups) plus mesh hooks (`OnNodeRegister`, `OnNodeReady`, `OnNodeArchive`, `SetWakeHook`) and distributed leases.
2. **Out-of-process modules**: External services register capability domains via `POST /v1/policy/capabilities` (idempotent, admin-only) and obtain Ed25519 offline tickets via `POST /v1/policy/ticket`. Generic `BaseDomainHandler` evaluation applies automatically.

## 4. Key Flows

### 4.1 Node Enrollment (`challenge` -> `register` -> `ready`)

```mermaid
sequenceDiagram
  autonumber
  participant Dev as DeviceNet Endpoint
  participant API as harness-control API
  participant Mesh as mesh.Service
  participant DB as PostgreSQL (nodes)
  participant Redis as Redis (presence)

  Dev->>API: POST /v1/mesh/devicenet/challenge (Bearer JWT)
  API->>Mesh: Challenge(principal)
  Mesh-->>API: 32-byte single-use nonce (2m TTL)
  API-->>Dev: 200 { nonce, expires_at }

  Note over Dev: Sign nonce with Ed25519 private key<br/>derive device_net_id = dn_sha256(pub)[:32]
  Dev->>API: POST /v1/mesh/devicenet/register { public_key, device_net_id, nonce, signature, boot_id }
  API->>Mesh: Register(principal, input)
  Mesh->>Mesh: VerifyDeviceNetID & consumeChallenge & VerifyEd25519Proof
  Mesh->>DB: Upsert active node (reject 403 if archived)
  Mesh->>Redis: SetPresence(node_id, online, boot_id, endpoints)
  Mesh->>Mesh: Notify OnRegister hooks
  API->>API: BuildClientICE (DERP + STUN/TURN) & IssueChannelToken
  API-->>Dev: 200 { node_id, control_plane, ice_servers, relay_urls, relay_services }

  Dev->>API: WS /v1/signal/ws?token=<channel_jwt>
  Dev->>API: POST /v1/mesh/devicenet/ready { terminal_id, boot_id }
  API->>Mesh: Ready(principal, terminal_id, boot_id)
  Mesh->>Redis: Verify boot_id (409 on stale) & refresh presence TTL
  Mesh->>Mesh: Notify OnReady hooks
  API-->>Dev: 200 { ok: true }
```

### 4.2 Signaling Dispatch and Optional WakeHook

```mermaid
sequenceDiagram
  autonumber
  participant Src as Initiator Node
  participant API as harness-control API
  participant Mesh as mesh.Service
  participant Pol as policy.Engine
  participant Hook as Optional Embedded WakeHook
  participant Hub as signal.Hub (WS)
  participant Dst as Target Node

  Src->>API: POST /v1/mesh/devicenet/signal { to_terminal_id, kind, payload }
  API->>Mesh: SendSignal(principal, ...)
  Mesh->>Mesh: ResolveNode(to_terminal_id) & check not archived
  Mesh->>Pol: Evaluate(subject, domain="mesh", resource=node, action="connect")
  alt Denied by policy
    Pol-->>Mesh: Allowed=false (reason)
    Mesh-->>API: ErrForbidden
    API-->>Src: 403 { code: "forbidden", message }
  else Allowed
    Pol-->>Mesh: Allowed=true
    Mesh->>Mesh: Check target live presence
    alt Target offline and WakeHook registered
      Mesh->>Hook: WakeHook(target, envelope)
      Hook-->>Mesh: WakeResult { Handled: true, Waking: true, RetryAfter }
      API-->>Src: 202 { ok: true, waking: true, retry_after_ms }
    else Target online (or no WakeHook)
      Mesh->>Hub: Publish(target.ID, envelope)
      Hub-->>Dst: WebSocket frame { from, to, kind, payload }
      API-->>Src: 200 { ok: true }
    end
  end
```

### 4.3 Policy Evaluation with Module `DomainHandler` Callbacks

```mermaid
sequenceDiagram
  autonumber
  participant Caller as Service / Module
  participant Engine as policy.Engine
  participant Handler as Registered DomainHandler
  participant DB as PostgreSQL (policy_rules)

  Caller->>Engine: Evaluate(EvalRequest{subject, domain, resource, owner, action})
  Engine->>Engine: Lookup handler in Registry (fallback: BaseDomainHandler)
  Engine->>Handler: Evaluate(ctx, req, next=coreEvaluate)
  opt Module pre-checks (e.g. mesh checks node not archived)
    Handler->>Handler: Domain-specific guard
  end
  Handler->>Engine: next(ctx, req)
  Engine->>DB: Query matching non-expired rules (domain/*, resource/*, subject/*)
  Engine->>Engine: Evaluate by source priority: admin(100) > external(50) > owner(10)
  Engine->>Engine: Apply Deny-Overrides & strictest condition intersection
  Engine-->>Handler: Base EvalDecision
  opt Module post-checks (e.g. same-owner default allow when no explicit deny)
    Handler->>Handler: Apply domain default policy
  end
  Handler-->>Caller: Final EvalDecision { Allowed, Reason, Conditions }
```

### 4.4 Offline Ed25519 Ticket Issuance

```mermaid
sequenceDiagram
  autonumber
  participant Client as Peer / SDK Caller
  participant API as harness-control API
  participant Pol as policy.Engine
  participant Handler as DomainHandler
  participant Signer as Ed25519 TicketSigner
  participant PEP as Remote Node PEP (L2+)

  Client->>API: POST /v1/policy/ticket { nodeId, domain, sessionId, ttlSeconds }
  API->>Pol: IssueTicket(subject, nodeID, ownerID, domain, sessionID, ttl)
  Pol->>Pol: Evaluate rules for domain & intersect conditions
  alt No allowed actions
    Pol-->>API: ErrTicketDenied
    API-->>Client: 403 { code: "forbidden" }
  else At least one allowed action
    Pol->>Handler: EnrichTicket(ctx, ticketReq, decision, domainClaims)
    Pol->>Signer: Sign EdDSA JWT (sub, domain, node_id, allow, deny, conditions, domain_claims, exp)
    Signer-->>Pol: Signed JWT + Ed25519 public key
    API-->>Client: 200 { ticket, publicKey, claims }
    Client->>PEP: Present signed ticket over E2E encrypted channel
    PEP->>PEP: Verify Ed25519 signature offline & enforce claims/conditions
  end
```

### 4.5 Tailscale `derper` Client Verification (`POST /internal/derp/verify`)

```mermaid
sequenceDiagram
  autonumber
  participant Peer as DeviceNet Peer
  participant Derper as Tailscale derper (--verify-client-url)
  participant API as harness-control API
  participant Mesh as mesh.Service
  participant DB as PostgreSQL (nodes)

  Peer->>Derper: Connect /derp with NodePublic key
  Derper->>API: POST /internal/derp/verify { NodePublic, Source }
  alt HARNESS_CONTROL_DERP_VERIFY_ENABLED == false
    API-->>Derper: 404 { Allow: false }
  else Enabled
    API->>API: Validate optional X-Derp-Verify-Token / Bearer token
    API->>Mesh: VerifyDERPClient(NodePublic, matchMode)
    Mesh->>Mesh: Parse & normalize nodekey:<64-hex> / base64
    Mesh->>DB: Query active nodes (status = 'active')
    Mesh->>Mesh: Match extra.derp_node_key (and optionally 32B public_key)
    alt Active node matched
      Mesh-->>API: allow = true
      API-->>Derper: 200 { Allow: true }
      Derper-->>Peer: Admit DERP connection
    else Unknown, malformed, or archived node
      Mesh-->>API: allow = false
      API-->>Derper: 200 { Allow: false }
      Derper-->>Peer: Reject DERP connection
    end
  end
```

## 5. Relationships

- **Depends on**: Nothing in the Harness repository matrix. External runtime dependencies are PostgreSQL 16 (or SQLite for local dev/tests), optional Redis 7, and optional Tailscale `derper`.
- **Depended on by**:
  - `harness-mesh` (L2): consumes REST APIs via `@harness-control/sdk`, registers capability domains dynamically via `POST /v1/policy/capabilities`, and verifies offline tickets issued by `POST /v1/policy/ticket`.
  - `harness-sandbox` (L3): embeds `harness-control` via `pkg/server` (or integrates via `pkg/sdk/controlv1`) to add compute tables, scheduling, and console extension pages without modifying L1 code.
  - Upstream platforms: consume `@harness-control/sdk`, `harness-control-sdk`, or `pkg/sdk/controlv1` for user sync, policy management, relay configuration, and audit reporting.
- **L1 Peer**: `devicenet` implements the endpoint side of the `/v1/mesh/devicenet/*` enrollment/signaling protocol and connects directly to `derper` relays listed in `relay_endpoints`.
