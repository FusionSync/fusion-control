# ADR-0004: Tailscale `derper` as Primary Relay and Gated `/internal/derp/verify`

- **Status**: Accepted
- **Date**: 2027-01-01

## Context

In private and enterprise deployments, operators frequently lack public DNS domains or wildcard TLS certificates and can only expose a single IP and single HTTP/HTTPS port (`80`/`443`), with UDP sometimes blocked by corporate firewalls. Traditional TURN servers require wide UDP port ranges and complex credential plumbing, while custom relay daemons duplicate mature networking infrastructure.

Official Tailscale `derper` solves both problems: it multiplexes end-to-end encrypted relay traffic over HTTP upgrade on a single path (e.g., `http://10.0.0.5/derp` behind Nginx/Higress) and optionally serves STUN from the same lightweight container. Furthermore, `derper` supports `--verify-client-url` so an operator can prevent unauthorized third parties from abusing a public or semi-public DERP relay.

However, there is a **cryptographic key-type gap** between `derper` and `harness-control`'s current node registration wire protocol:

- `harness-control` stores each node's 32-byte **Ed25519** identity public key in `nodes.public_key` (used to verify enrollment signatures and derive `device_net_id`).
- Tailscale `derper` sends `{"NodePublic": "nodekey:<64-hex>", "Source": "<ip>"}` where `NodePublic` is a 32-byte **Curve25519 (X25519)** WireGuard/DERP key negotiated by the endpoint client (`devicenet`).
- Today, the `/v1/mesh/devicenet/register` wire contract does not yet include a dedicated, cryptographically bound Curve25519 `derp_node_key` column or possession proof.

## Decision

1. **`derp` is the primary `relay_endpoints.kind`**:
   - `relay_endpoints.kind` supports `'derp'` (Tailscale `derper` HTTP/HTTPS URL such as `http://10.0.0.5/derp`), `'stun'`, and `'turn'`.
   - `HARNESS_CONTROL_DERP_URLS` seeds `derp` endpoints on startup, and `BuildClientICE` surfaces enabled `derp` endpoints in `relay_urls` and `relay_services` (with `kind: "derp"`, `url`, and `region`).
2. **Optional, fail-closed `POST /internal/derp/verify`**:
   - Implements the exact `derper --verify-client-url` JSON contract: request `{"NodePublic", "Source"}`, response `{"Allow": true | false}`.
   - **Gated behind `HARNESS_CONTROL_DERP_VERIFY_ENABLED`** (default `false`). When disabled, the endpoint fails closed (`404`, `{"Allow": false}`).
   - Supports an optional shared secret (`HARNESS_CONTROL_DERP_VERIFY_TOKEN` / `HARNESS_CONTROL_DERP_VERIFY_TOKEN_FILE`, sent via `X-Derp-Verify-Token` or `Authorization: Bearer`).
   - Admits **only** `status = 'active'` nodes; archived, unknown, or malformed keys always receive `{"Allow": false}`.
3. **Explicit handling of the Ed25519 vs Curve25519 key gap** (`HARNESS_CONTROL_DERP_VERIFY_MODE`):
   - `extra_or_pubkey` (default when enabled): checks `nodes.extra["derp_node_key"]` (normalized `nodekey:<64-hex>` or raw 32-byte hex/base64) across active nodes first, then falls back to exact 32-byte `nodes.public_key` match for clients whose DERP key matches their registered key bytes.
   - `extra_only`: restricts matching strictly to `nodes.extra["derp_node_key"]`.

## Follow-Up Gap to Close in a Future Iteration

Before recommending `HARNESS_CONTROL_DERP_VERIFY_ENABLED=true` as the universal default:

1. Extend `devicenet` and `/v1/mesh/devicenet/register` so clients send their Curve25519 DERP public key signed by their Ed25519 identity key during enrollment (binding the DERP key cryptographically to the node identity).
2. Add an indexed `derp_node_key bytea NULL` column via a new goose migration (`00002_...`) and query it directly in `O(1)` instead of scanning `nodes.extra` JSONB.

## Consequences

- **Positive**: Operators can immediately deploy single-port `/derp` relays and opt into `derper --verify-client-url` admission control without guessing or breaking existing clients.
- **Positive**: Archived nodes are immediately cut off from DERP admission.
- **Trade-off**: Until the indexed `derp_node_key` column and Ed25519-signed binding land, `VerifyDERPClient` relies on `nodes.extra["derp_node_key"]` (or direct 32-byte key match) and stays opt-in behind `HARNESS_CONTROL_DERP_VERIFY_ENABLED`.
