# fusion-control Architecture

> Umbrella vision, glossary, and cross-repo iron laws: [`WORLD.md`](https://github.com/FusionSync/fusion/blob/main/WORLD.md).

## 1. Internal Layering and Package Boundaries

`fusion-control` is the **single master control program** with a pure connectivity core and a first-party optional `compute` module wired through the public `pkg/server` extension contract. Dependencies flow strictly downward.

```mermaid
flowchart TB
  CMD["cmd/fusion-control<br/>Single master binary<br/>(wires compute when FUSION_MODULE_COMPUTE=true)"]
  MOD["internal/modules/compute<br/>Optional first-party compute module"]
  PUB["pkg/server<br/>Public embeddable server & Module API"]
  SB["pkg/southbound/v1<br/>Versioned southbound executor contract"]

  subgraph Core["internal/control (pure connectivity core)"]
    L4["L4: api, console<br/>Gin routes, auth, /console SPA + /v1/console/modules"]
    L3["L3: mesh, policy, ice<br/>Node registry, signaling, Policy Engine, DERP/ICE"]
    L2["L2: auth, signal<br/>Local/External JWT + pairing, gorilla/websocket hub"]
    L1["L1: store, lease, config, i18n<br/>11-table GORM + goose/v3, Redis/Memory, env loader, go-i18n"]
  end

  L0["L0: internal/pkg/{clock,lifecycle} & pkg/sdk/{controlv1,meshv1}"]

  CMD --> PUB
  CMD --> MOD
  MOD --> PUB
  MOD --> SB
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
| `cmd/fusion-control` | Single master binary: loads `server.LoadConfig()`, constructs `server.New()`, registers `internal/modules/compute` when `FUSION_MODULE_COMPUTE=true`, and runs `srv.Run()`. |
| `pkg/server` | Public library API for running `fusion-control` and registering in-process `Module`s (migrations, policy handler, routes, i18n, console nav, mesh hooks, signal publish, presence, node archive, distributed leases). |
| `pkg/southbound/v1` | Versioned southbound executor contract (`Ensure`, `Get`, `Drain`, `Revoke`, `Control`, `Capacity`, `ProxyBase`) carrying an opaque runtime `profile` name and domain-agnostic mount kinds (`app-home`, `workspace`, `cache`, `shared`). |
| `pkg/sdk/controlv1` | Northbound REST DTOs, route constants, Go HTTP client (core + optional compute methods), and HMAC webhook verifier. |
| `pkg/sdk/meshv1` | DeviceNet wire protocol DTOs and HTTP client (`/v1/mesh/devicenet/*` and `/client/devicenet/*`). |
| `internal/modules/compute` | Optional built-in compute module (`FUSION_MODULE_COMPUTE=true`): `instances` goose migrations, `compute` policy domain + `DomainHandler`, `HostRegistry`, `ProviderRegistry`, `SupervisorSlotProvider` (driving `pkg/southbound/v1`), Redis/memory leases + CAS `lease_epoch`, Click-to-Wake (`WakeHook` + `OnNodeReady`), and HTTP/WS data-plane proxy. |
| `internal/control/api` | Gin HTTP server, bearer JWT auth & admin guards, localized error mapping, `/internal/derp/verify`, `/v1/console/modules`. |
| `internal/control/console` | `go:embed` Mantine v7 `/console` SPA with core pages, conditional Instances/Hosts pages driven by `/v1/console/modules`, and `/console/ext/<module>/*` dispatch. |
| `internal/control/mesh` | Ed25519 challenge/proof verification, deterministic `device_net_id` derivation, soft-archive node lifecycle, signal dispatch, `connection_records` audit, and DERP client key verification. |
| `internal/control/policy` | Pure domain-agnostic ACL engine (`admin > external > owner`, Deny-Overrides), extensible `Conditions` (`paths`, `readonly`, `session_ids`, `allowed_cidrs`, `allowed_ports`, `max_connections`, plus arbitrary `Extra` keys & `ConditionIntersector` hook), empty capability registry, built-in registrable `tunnel` capability domain (`tunnel:tcp`, `tunnel:socks5`), `DomainHandler` callback pipeline, and Ed25519 offline ticket signer. |
| `sdks/gatekeeper` | Domain-agnostic PEP library (`@fusionsync/gatekeeper`): offline Ed25519 ticket verification, HTTP/WS `PepPipeline`, TOCTOU-resistant `PathJail`, plus non-HTTP `ChannelTicketGuard` (active channel registry, `max_connections`, `<1s` live revocation) and SSRF/DNS-rebinding `TargetAddressJail`. |
| `sdks/tunnel` | Standalone zero-trust peer-to-peer TCP port forwarding (`/fusion/tcp-forward/1.0.0`) and RFC 1928 SOCKS5 `CONNECT` proxy (`/fusion/socks5/1.0.0`) over `@fusionsync/devicenet` channels (`group: 'tunnel'`), governed offline by `@fusionsync/gatekeeper`. |
| `internal/control/ice` | `relay_endpoints` CRUD (`derp` primary, `stun`, `turn`), AES-256-GCM auth encryption, dynamic client DERP/STUN/TURN config generation, and coturn HMAC-SHA1 credential minting. |
| `internal/control/auth` | Initial admin setup lock (`409`), bcrypt local auth, short-lived HS256 JWTs + rotating SHA-256 refresh tokens (family replay revocation), RFC 8628 Device Authorization Grant, persistent hashed Pre-Auth Keys, third-party token exchange (`jwks` RS256/ES256/EdDSA and `introspect`), external shadow user upsert, and admin-delegated one-time pairing codes. |
| `internal/control/signal` | `gorilla/websocket` signaling hub keyed by `node_id` with optional Redis Pub/Sub cross-replica fan-out, real-time `policy.revoked` / `node.access_changed` push, and immediate policy-violation disconnect (`1008`). |
| `internal/control/webhook` | Async signed HMAC-SHA256 webhook dispatcher (`X-Fusion-Webhook-Id`, `X-Fusion-Webhook-Timestamp`, `X-Fusion-Webhook-Signature`), default-deny SSRF validator with `FUSION_WEBHOOK_ALLOW_PRIVATE_CIDRS`, static env bootstrap, exponential backoff retries, and dead-letter delivery logs. |
| `internal/control/store` | PostgreSQL 16 + pure-Go SQLite GORM connector, embedded `goose/v3` core migrations, `MigrateFS` for isolated module migrations, and AES-256-GCM cipher. |
| `internal/control/lease` | `go-redis/v9` and in-memory implementations of distributed `Store` (fenced epoch leases), `PresenceStore`, `PairingStore`, and `ChallengeStore`. |
| `deploy/compose-connectivity` | Self-contained bare-IP single-port pure-connectivity stack (`nginx` + Tailscale `derper` + `fusion-control` + PostgreSQL 16 + Redis 7). |

## 2. Data Model and Invariants

### Core Connectivity, Auth & Webhook Schema (Always Migrated — 11 Core Tables)

1. **`users`**: `auth_provider` + `auth_subject` unique pair; SQL `CHECK (auth_provider = 'local' OR password_hash IS NULL)`.
2. **`nodes`**: `public_key` must be exactly 32 raw Ed25519 bytes; `device_net_id = "dn_" + hex(sha256(public_key))[:32]`; persisted truthful `allow_remote_access`, indexed Curve25519 `derp_public_key` (ADR-0004 closure), and monotonic `revocation_epoch`. **Invariant**: retired nodes are ONLY marked `status = 'archived'` and never hard-deleted.
3. **`relay_endpoints`**: `kind IN ('derp', 'stun', 'turn')`; `auth_config` is encrypted at rest with AES-256-GCM and never returned in API responses.
4. **`connection_records`**: append-only range-partitioned table (`PARTITION BY RANGE (started_at)` with `connection_records_default`), zero foreign keys, `path_kind IN ('lan', 'p2p', 'turn', 'derp', 'relay')`.
5. **`policy_rules`**: source-prioritized ACL (`admin=100`, `external=50`, `owner=10`), 7-column unique key `(source, domain, subject_type, subject_id, resource_type, resource_id, action)`, open `domain`/`resource_type`/`action` strings.
6. **`auth_refresh_tokens`**: SHA-256 hashed rotating refresh tokens grouped by `family_id` for atomic rotation and replay-detection family revocation.
7. **`auth_device_codes`**: RFC 8628 OAuth2 Device Authorization Grant state (`device_code_hash`, `user_code`, `status`, `approved_user_id`, polling interval).
8. **`auth_preauth_keys`**: persistent SHA-256 hashed headless/self-hosted onboarding keys (`prefix`, `reusable`, `used_count`, `expires_at`, `revoked_at`).
9. **`webhook_subscriptions`**: admin-managed signed webhook targets (`url`, AES-256-GCM `secret_encrypted`, `events`, `enabled`, `description`).
10. **`webhook_deliveries`**: delivery attempt audit and dead-letter tracking (`subscription_id`, `event_id`, `event_type`, `status`, `attempt`, `http_status`, `error`, `next_retry_at`, `delivered_at`).
11. **`policy_capabilities`**: persisted dynamic capability domain catalogs registered via `POST /v1/policy/capabilities` so custom domains survive restarts and multi-replica deployments.

### Optional Compute Module Schema (`FUSION_MODULE_COMPUTE=true` — Isolated Table)

12. **`instances`** (migrated via `goose_db_version_compute` only when compute is enabled):
   - **Zero foreign keys**: `node_id` is nullable with a partial unique index (`WHERE node_id IS NOT NULL`), auto-backfilled by `OnNodeRegister` when an in-slot node enrolls.
   - `provider IN ('supervisor_slot', 'k8s_container', 'cloud_vm')`; `desired_state IN ('running', 'stopped')`; `phase IN ('pending', 'running', 'suspended', 'stopped', 'error')`.
   - `lease_epoch` is incremented atomically via DB CAS (`WHERE id = ? AND lease_epoch = ?`) and propagated to executors via `southboundv1.Lease.Epoch` for split-brain fencing.

### Non-Negotiable Invariants

- **Schema changes via goose SQL only**: GORM `AutoMigrate` is never called. Modules run isolated goose version tables (`goose_db_version_<module>`).
- **Domain-agnostic**: Zero `dsh` or `sandbox` tokens in code, SQL, OpenAPI, SDKs, or console. Mount kinds are strictly generic (`app-home`, `workspace`, `cache`, `shared`).
- **Fail-closed security**: Default deny on policy checks; explicit `deny` overrides owners; `/internal/derp/verify` is disabled unless enabled by configuration and denies unknown/archived keys.
- **Nodes are never hard-deleted**: Deleting a compute instance invokes `ArchiveNode` (marking `nodes.status = 'archived'` and severing signaling WS with code `1008`).

## 3. Key Flows

### 3.1 Node Enrollment (`challenge` -> `register` -> `ready`)

```mermaid
sequenceDiagram
  autonumber
  participant Dev as DeviceNet Endpoint
  participant API as fusion-control API
  participant Mesh as mesh.Service
  participant DB as PostgreSQL (nodes)
  participant Redis as Redis (presence)

  Dev->>API: POST /v1/mesh/devicenet/challenge (Bearer JWT)
  API->>Mesh: Challenge(principal)
  Mesh-->>API: 32-byte single-use nonce (2m TTL)
  API-->>Dev: 200 { nonce, expires_at }

  Dev->>API: POST /v1/mesh/devicenet/register { public_key, device_net_id, nonce, signature, boot_id }
  API->>Mesh: Register(principal, input)
  Mesh->>DB: Upsert active node (reject 403 if archived)
  Mesh->>Redis: SetPresence(node_id, online, boot_id, endpoints)
  Mesh->>Mesh: Notify OnNodeRegister hooks (compute backfills instances.node_id)
  API-->>Dev: 200 { node_id, control_plane, ice_servers, relay_urls, relay_services }

  Dev->>API: WS /v1/signal/ws?token=<channel_jwt>
  Dev->>API: POST /v1/mesh/devicenet/ready { terminal_id, boot_id }
  API->>Mesh: Ready(principal, terminal_id, boot_id)
  Mesh->>Mesh: Notify OnNodeReady hooks (compute flushes held Click-to-Wake signals)
  API-->>Dev: 200 { ok: true }
```

### 3.2 Compute Instance Create & Southbound Slot Start (`FUSION_MODULE_COMPUTE=true`)

```mermaid
sequenceDiagram
  autonumber
  participant User as Client / Console / SDK
  participant API as fusion-control (/v1/instances)
  participant Comp as compute.Service
  participant Redis as Redis (lease)
  participant DB as PostgreSQL (instances)
  participant Prov as SupervisorSlotProvider
  participant Exec as Executor (pkg/southbound/v1)

  User->>API: POST /v1/instances { provider: "supervisor_slot", profile: "static-web", startNow: true }
  API->>Comp: Create(principal, input)
  Comp->>DB: INSERT instances (phase='pending', lease_epoch=1)
  Comp->>Redis: AcquireLease("instance:<id>", holder, ttl)
  Comp->>DB: CAS UPDATE lease_epoch = lease_epoch + 1
  Comp->>Prov: Start(inst, spec, nextEpoch)
  Prov->>Exec: GET /v1/capacity (bin-pack fullest non-draining host)
  Prov->>Exec: POST /v1/slots { instanceId, profile: "static-web", mounts: [app-home, workspace], lease.epoch }
  Exec-->>Prov: 200 { slot, state: "Ready", proxyBase }
  Comp->>DB: UPDATE provider_ref, phase='running'
  API-->>User: 201 InstanceView { phase: "running", leaseEpoch: 2 }
```

### 3.3 Click-to-Wake on Suspended Instance (`WakeHook` -> Southbound Ensure -> Flush)

```mermaid
sequenceDiagram
  autonumber
  participant Src as Initiator Node
  participant Mesh as mesh.Service
  participant Comp as compute.Service (WakeHook)
  participant Prov as SupervisorSlotProvider
  participant Exec as Executor (pkg/southbound/v1)
  participant Slot as In-Slot App
  participant Hub as signal.Hub (WS)

  Src->>Mesh: POST /v1/mesh/devicenet/signal (to suspended instance node)
  Mesh->>Comp: HandleWakeHook(target, envelope)
  Comp->>Comp: Buffer envelope + record prevBoot; set presence="waking"
  Comp-->>Mesh: WakeResult { Handled: true, Waking: true, RetryAfter: 1500ms }
  Mesh-->>Src: 202 Accepted { ok: true, waking: true, retry_after_ms: 1500 }

  Note over Comp,Exec: Async singleflight wake
  Comp->>Prov: Start(inst, spec, nextEpoch)
  Prov->>Exec: POST /v1/slots (fenced by nextEpoch)
  Exec-->>Slot: Spawn isolated slot
  Slot->>Mesh: /devicenet/register (boot_id="boot-2") + WS /v1/signal/ws + /devicenet/ready
  Mesh->>Comp: HandleNodeReady(nodeID, bootID="boot-2")
  Comp->>Hub: PublishSignal(nodeID, envelope with targetBootId="boot-2")
  Hub-->>Slot: Deliver held offer envelope
```

### 3.4 Suspend and Delete (Drain, Proxy Sever `1008`, Archive Linked Node)

```mermaid
sequenceDiagram
  autonumber
  participant User as Client / Console
  participant Comp as compute.Service
  participant Proxy as dataPlaneProxy
  participant Exec as Executor (pkg/southbound/v1)
  participant Mesh as mesh.Service (ArchiveNode)
  participant DB as PostgreSQL

  alt Suspend (keeps desired_state='running' for Click-to-Wake)
    User->>Comp: POST /v1/instances/:id/suspend
    Comp->>Exec: POST /v1/slots/:id/drain { deadlineSeconds: 5 }
    Comp->>Proxy: CloseAll(id) (WS close 1008)
    Comp->>DB: UPDATE instances SET phase='suspended'
    Comp->>Mesh: SetNodePresence(node_id, "suspended")
  else Delete (irreversible instance teardown, archive-only node)
    User->>Comp: DELETE /v1/instances/:id
    Comp->>Proxy: CloseAll(id) (WS close 1008)
    Comp->>Exec: DELETE /v1/slots/:id?force=true
    Comp->>Mesh: ArchiveNode(node_id) (nodes.status='archived', WS 1008)
    Comp->>DB: DELETE FROM instances WHERE id=:id
  end
```

### 3.5 Policy Evaluation & Ed25519 Offline Ticket Issuance

```mermaid
sequenceDiagram
  autonumber
  participant Client as Peer / SDK Caller
  participant Pol as policy.Engine
  participant Handler as Registered DomainHandler
  participant Signer as Ed25519 TicketSigner
  participant PEP as Remote Node PEP (e.g. L2 application plugins)

  Client->>Pol: POST /v1/policy/ticket { nodeId, domain, sessionId, ttlSeconds }
  Pol->>Handler: Evaluate(ctx, req, next=coreACL)
  Pol->>Handler: EnrichTicket(ctx, ticketReq, decision, domainClaims)
  Pol->>Signer: Sign EdDSA JWT (sub, domain, node_id, allow, deny, conditions, domain_claims, exp)
  Signer-->>Client: 200 { ticket, publicKey, claims }
  Client->>PEP: Present signed ticket over E2E encrypted channel
  PEP->>PEP: Verify Ed25519 signature offline & enforce claims
```

## 4. Relationships

- **Depends on**: Nothing in the Fusion repository matrix. External runtime dependencies are PostgreSQL 16 (or SQLite for local dev/tests), optional Redis 7, and optional Tailscale `derper`.
- **Connectivity Peer**: [`devicenet`](https://github.com/FusionSync/devicenet) implements the endpoint side of `/v1/mesh/devicenet/*` and connects directly to `derper` relays listed in `relay_endpoints`.
- **Depended on by**:
  - [`L2 application plugins`](https://github.com/FusionSync/fusion/blob/main/RELATIONSHIPS.md) (L2): consume REST APIs via `@fusionsync/control-sdk`, register custom capability domains dynamically via `POST /v1/policy/capabilities`, and verify offline tickets from `POST /v1/policy/ticket`.
  - [`fusion-supervisor`](https://github.com/FusionSync/fusion-supervisor) (Execution): imports `github.com/FusionSync/fusion-control/pkg/southbound/v1` so `fusion-supervisor` implements the southbound executor API driven by `fusion-control`'s optional compute module (`FUSION_MODULE_COMPUTE=true`).
  - Upstream platforms: consume `@fusionsync/control-sdk`, `fusion-control-sdk`, or `pkg/sdk/controlv1`.
