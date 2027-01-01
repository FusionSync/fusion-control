# ADR-0006: Single Master Control Program, Optional Compute Module, and Southbound Executor Contract

- **Status**: Accepted
- **Date**: 2027-01-01

## Context

During the split of the Harness open-source matrix, two candidate topologies were evaluated for compute instance management (`instances`, host scheduling, Redis leases, Click-to-Wake, and Instances/Hosts console views):

1. Build a second standalone control binary inside `harness-sandbox` that embeds `harness-control` via `pkg/server` and adds compute APIs plus a second console extension SPA.
2. Keep **`harness-control` as the single master control program** (analogous to Kubernetes API server) with a pure connectivity core (always on) and a first-party **optional `compute` module** gated behind `HARNESS_MODULE_COMPUTE=true` (default off), while owning the versioned **southbound executor protocol** (`pkg/southbound/v1` + `api/openapi/southbound-v1.yaml`) that out-of-process executors like `harness-supervisor` (analogous to kubelet) implement.

Option 1 creates two control binaries, two console build pipelines, and operational confusion over which control server operators should run.

## Decision

1. **`harness-control` is the single master control program** (`cmd/harness-control`, one `/console`, one set of SDKs).
2. **Core connectivity stays pure and always on**: With `HARNESS_MODULE_COMPUTE=false` (the default), `harness-control` migrates exactly **5 tables** (`users`, `nodes`, `relay_endpoints`, `connection_records`, `policy_rules`), exposes zero compute routes, registers zero `compute` capability domain, and hides Instances/Hosts in `/console`.
3. **Optional built-in `compute` module (`internal/modules/compute`)**: Enabled via `HARNESS_MODULE_COMPUTE=true` and registered through the exact same `pkg/server` `Module` extension interface (`srv.RegisterModule`). It owns:
   - The `instances` table via an isolated goose migration table (`goose_db_version_compute`), preserving zero foreign keys and nullable `node_id`.
   - The `compute` policy capability domain + `DomainHandler`.
   - `/v1/instances` and `/v1/hosts` routes, Redis/memory single-writer leases + DB CAS `lease_epoch` fencing, Click-to-Wake (`SetWakeHook` + `OnNodeReady`), and HTTP/WS data-plane proxying.
   - `ProviderRegistry` + `SupervisorSlotProvider` driving executors over `pkg/southbound/v1`.
   - Core console Instances and Hosts pages revealed dynamically via `GET /v1/console/modules`.
4. **Domain-agnostic southbound contract owned here (`pkg/southbound/v1` + `api/openapi/southbound-v1.yaml`)**:
   - Uses domain-agnostic slot terminology (`/v1/slots`, `instanceId`) and generic logical mount kinds (`app-home`, `workspace`, `cache`, `shared`).
   - Executors (such as `harness-supervisor` in `harness-sandbox`) import `pkg/southbound/v1` and map logical mount kinds to concrete filesystem paths using their own slot runtime profile (e.g., a DSH runtime profile maps `app-home` to `/home/sandbox/.dsh`).
   - Zero `dsh` or `sandbox` tokens appear in `harness-control` code, SQL migrations, OpenAPI, SDKs, or console sources.

## Consequences

- **Positive**: Operators run one control binary and one `/console`, scaling from pure connectivity (`HARNESS_MODULE_COMPUTE=false`) to elastic cloud-host orchestration (`HARNESS_MODULE_COMPUTE=true`) with a single environment switch.
- **Positive**: `harness-sandbox` shrinks to pure execution (`harness-supervisor`, `harness-inner-bwrap`, runtime images, Compose/Helm) with zero database and zero duplicate control plane.
- **Positive**: Dependency direction remains strictly one-way (`harness-sandbox` -> `harness-control/pkg/southbound/v1`; `harness-control` depends on nothing in the matrix).
