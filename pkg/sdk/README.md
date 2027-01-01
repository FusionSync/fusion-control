# Go SDKs (`pkg/sdk`)

Public Go wire types and HTTP clients for `harness-control`:

- `pkg/sdk/controlv1`: Northbound REST DTOs, route constants, HTTP client, and HMAC webhook verifier.
- `pkg/sdk/meshv1`: DeviceNet wire protocol DTOs and HTTP client (`/v1/mesh/devicenet/*` and `/client/devicenet/*`).

For embedding the control plane server in-process inside another Go binary, see `pkg/server` and `examples/embedded-module`.
