# Docker Compose (Local Stack)

Starts PostgreSQL 16, Redis 7, and `harness-control` on port `8080`:

```bash
docker compose -f deploy/docker/docker-compose.yml up --build
```

Optional environment variables:

- `HARNESS_CONTROL_PORT`: host port for `harness-control` (default `8080`)
- `HARNESS_CONTROL_PUBLIC_BASE_URL`: public base URL used for signaling WebSocket URLs (default `http://127.0.0.1:8080`)
- `HARNESS_CONTROL_DERP_URLS`: comma-separated Tailscale `derper` URLs seeded on startup (e.g. `http://10.0.0.5/derp`)
