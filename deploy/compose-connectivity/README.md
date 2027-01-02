# Connectivity-Only Single-Port Private Deployment

Deploys a self-contained **pure-connectivity** `fusion-control` stack (`FUSION_MODULE_COMPUTE=false`) behind a single HTTP port using bare IP addressing — no DNS domain or wildcard TLS certificate required.

## Components

| Service | Role | Exposed Port |
|---|---|---|
| `nginx` | Single-port reverse proxy (`/v1/*`, `/v1/signal/ws`, `/console` -> `fusion-control`; `/derp` HTTP 101 Upgrade with `proxy_buffering off` and `3600s` timeouts -> `derper`; blocks `/internal/*` externally) | `${FUSION_HTTP_PORT:-8080}/tcp` |
| `derper` | Official Tailscale DERP relay (`tailscale.com/cmd/derper@v1.78.3` built via `Dockerfile.derper`) + built-in STUN server (`-a=:8081 -http-port=-1 -stun=true -stun-port=3478`), with optional `-verify-client-url` pointing to `fusion-control`'s `/internal/derp/verify` | `${FUSION_STUN_PORT:-3478}/udp` |
| `fusion-control` | Pure connectivity control plane (`FUSION_MODULE_COMPUTE=false`, non-root UID `1000:1000`, `read_only: true`, persistent Ed25519 ticket signing key via `FUSION_CONTROL_TICKET_KEY_FILE`) | Internal `:8080` |
| `postgres` | PostgreSQL 16 primary store | Internal `:5432` |
| `redis` | Redis 7 presence, pairing codes, and signaling Pub/Sub | Internal `:6379` |

## Quick Start

```bash
cp deploy/compose-connectivity/.env.example deploy/compose-connectivity/.env
# Edit .env and replace 127.0.0.1 with your server IP and a strong POSTGRES_PASSWORD
docker compose -f deploy/compose-connectivity/docker-compose.yml up -d --build
```

Open `http://<HOST_IP>:8080/console/` to create the initial administrator account.

## Enabling DERP Admission Verification (Optional)

To restrict the DERP relay strictly to active, registered `fusion-control` nodes (immediately denying unknown or archived nodes), set both variables in `.env`:

```env
FUSION_CONTROL_DERP_VERIFY_ENABLED=true
DERPER_VERIFY_CLIENT_URL=http://fusion-control:8080/internal/derp/verify
```

`nginx.conf` blocks external access to `/internal/*` (`403 Forbidden`), so only the internal `derper` container can call `/internal/derp/verify`.
