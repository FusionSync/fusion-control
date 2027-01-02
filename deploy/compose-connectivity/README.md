# Connectivity-Only Single-Port Private Deployment

Deploys a self-contained **pure-connectivity** `fusion-control` stack (`FUSION_MODULE_COMPUTE=false`) behind a single HTTP port using bare IP addressing — no DNS domain or wildcard TLS certificate required.

## Components

| Service | Role | Exposed Port |
|---|---|---|
| `nginx` | Single-port reverse proxy (`/v1/*`, `/v1/signal/ws`, `/console` -> `fusion-control`; `/derp` HTTP 101 Upgrade with `proxy_buffering off` and `3600s` timeouts -> `derper`; blocks `/internal/*` and `/metrics` externally with `403`) | `${FUSION_HTTP_PORT:-8080}/tcp` |
| `derper` | Official Tailscale DERP relay (`tailscale.com/cmd/derper@v1.78.3` built via `Dockerfile.derper`) + built-in STUN server (`-a=:8081 -c=/var/lib/derper/derper.key -http-port=-1 -stun=true -stun-port=3478`), persisting its node key across restarts on a named volume, with optional `-verify-client-url` pointing to `fusion-control`'s `/internal/derp/verify` | `${FUSION_STUN_PORT:-3478}/udp` |
| `fusion-control` | Pure connectivity control plane (`FUSION_MODULE_COMPUTE=false`, non-root UID `1000:1000`, `read_only: true`, `host.docker.internal` gateway mapping, persistent Ed25519 ticket signing key via `FUSION_CONTROL_TICKET_KEY_FILE`, full `FUSION_EXTERNAL_*` pass-through) | Internal `:8080` |
| `postgres` | PostgreSQL 16 primary store (requires explicit `POSTGRES_PASSWORD` in `.env`) | Internal `:5432` |
| `redis` | Redis 7 presence, pairing codes, challenge nonces, and signaling Pub/Sub | Internal `:6379` |

## Quick Start

```bash
cp deploy/compose-connectivity/.env.example deploy/compose-connectivity/.env
# Edit .env: set a strong POSTGRES_PASSWORD and replace 127.0.0.1 with your reachable host IP
docker compose -f deploy/compose-connectivity/docker-compose.yml up -d --build
```

Open `http://<HOST_IP>:8080/console/` to create the initial administrator account.

## Container Relay Probe Note (`127.0.0.1` vs Host IP)

Because `fusion-control` runs inside its own container network namespace, `127.0.0.1` inside the container resolves to `fusion-control` itself — **not** the host machine or the `nginx`/`derper` containers. Consequently:

- If you keep the default `127.0.0.1` URLs in `.env`, external clients on the same host can connect via Nginx, **but** clicking **Probe** in `/console` (`POST /v1/relays/:id/probe`) from inside `fusion-control` will fail against `http://127.0.0.1:8080/derp` or `stun:127.0.0.1:3478`.
- For production or local testing where relay probes and remote peers must reach the stack, set `FUSION_CONTROL_PUBLIC_BASE_URL`, `FUSION_CONTROL_DERP_URLS`, and `FUSION_CONTROL_STUN_URLS` to your host's LAN/public IP (or use `host.docker.internal` for local container-to-host probing, which is pre-mapped via `extra_hosts`).

## Enabling DERP Admission Verification (Optional)

To restrict the DERP relay strictly to active, registered `fusion-control` nodes owned by active users (immediately denying unknown, archived, or disabled-user nodes), set these variables in `.env`:

```env
FUSION_CONTROL_DERP_VERIFY_ENABLED=true
FUSION_CONTROL_DERP_VERIFY_TOKEN=replace-with-strong-shared-secret
DERPER_VERIFY_CLIENT_URL=http://fusion-control:8080/internal/derp/verify
```

`nginx.conf` blocks external access to `/internal/*` and `/metrics` (`403 Forbidden`), so only internal services on the Docker network can reach `/internal/derp/verify` or scrape Prometheus metrics from `http://fusion-control:8080/metrics`.
