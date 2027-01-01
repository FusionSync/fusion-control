# ADR-0006: Single Master Control Program, Optional Compute Module, and Southbound Executor Contract

- **Status**: Accepted
- **Date**: 2027-01-01

## Context

During the split of the Fusion open-source matrix, two candidate topologies were evaluated for compute instance management (`instances`, host scheduling, Redis leases, Click-to-Wake, and Instances/Hosts console views):

1. Build a second standalone control binary inside `fusion-supervisor` that embeds `fusion-control` via `pkg/server` and adds compute APIs plus a second console extension SPA.
2. Keep **`fusion-control` as the single master control program** (analogous to Kubernetes API server) with a pure connectivity core (always on) and a first-party **optional `compute` module** gated behind `FUSION_MODULE_COMPUTE=true` (default off), while owning the versioned **southbound executor protocol** (`pkg/southbound/v1` + `api/openapi/southbound-v1.yaml`) that out-of-process executors like `fusion-supervisor` (analogous to kubelet) implement.

Option 1 creates two control binaries, two console build pipelines, and operational confusion over which control server operators should run.

## Decision

1. **`fusion-control` is the single master control program** (`cmd/fusion-control`, one `/console`, one set of SDKs).
2. **Core connectivity stays pure and always on**: With `FUSION_MODULE_COMPUTE=false` (the default), `fusion-control` migrates exactly **5 tables** (`users`, `nodes`, `relay_endpoints`, `connection_records`, `policy_rules`), exposes zero compute routes, registers zero `compute` capability domain, and hides Instances/Hosts in `/console`.
3. **Optional built-in `compute` module (`internal/modules/compute`)**: Enabled via `FUSION_MODULE_COMPUTE=true` and registered through the exact same `pkg/server` `Module` extension interface (`srv.RegisterModule`). It owns:
   - The `instances` table via an isolated goose migration table (`goose_db_version_compute`), preserving zero foreign keys and nullable `node_id`.
   - The `compute` policy capability domain + `DomainHandler`.
   - `/v1/instances` and `/v1/hosts` routes, Redis/memory single-writer leases + DB CAS `lease_epoch` fencing, Click-to-Wake (`SetWakeHook` + `OnNodeReady`), and HTTP/WS data-plane proxying.
   - `ProviderRegistry` + `SupervisorSlotProvider` driving executors over `pkg/southbound/v1`.
   - Core console Instances and Hosts pages revealed dynamically via `GET /v1/console/modules`.
4. **Domain-agnostic southbound contract owned here (`pkg/southbound/v1` + `api/openapi/southbound-v1.yaml`)**:
   - Uses domain-agnostic slot terminology (`/v1/slots`, `instanceId`) and generic logical mount kinds (`app-home`, `workspace`, `cache`, `shared`).
   - Executors (such as `fusion-supervisor` in `fusion-supervisor`) import `pkg/southbound/v1` and map logical mount kinds to concrete filesystem paths using their own slot runtime profile (e.g., a DSH runtime profile maps `app-home` to `/home/sandbox/.dsh`).
   - Zero `dsh` or `sandbox` tokens appear in `fusion-control` code, SQL migrations, OpenAPI, SDKs, or console sources.

## Consequences

- **Positive**: Operators run one control binary and one `/console`, scaling from pure connectivity (`FUSION_MODULE_COMPUTE=false`) to elastic cloud-host orchestration (`FUSION_MODULE_COMPUTE=true`) with a single environment switch.
- **Positive**: `fusion-supervisor` shrinks to pure execution (`fusion-supervisor`, `fusion-inner-bwrap`, runtime images, Compose/Helm) with zero database and zero duplicate control plane.
- **Positive**: Dependency direction remains strictly one-way (`fusion-supervisor` -> `fusion-control/pkg/southbound/v1`; `fusion-control` depends on nothing in the matrix).
