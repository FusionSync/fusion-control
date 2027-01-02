# fusion-control-sdk (Python)

Strongly typed synchronous and asynchronous Python SDK for the **`fusion-control`** connectivity control plane API.

Built on [`httpx`](https://www.python-httpx.org/) and [`pydantic` v2](https://docs.pydantic.dev/), the SDK fits naturally into FastAPI, Django, CLI tools, and async background workers.

## Features

- **Sync & Async Clients**: `FusionClient` and `AsyncFusionClient` with context manager support (`with` / `async with`) and optional custom `httpx.Client` / `httpx.AsyncClient` injection.
- **Complete L1 API Parity**: 1:1 coverage with `fusion-control` Gin routes and `api/openapi/control-v1.yaml` (`auth`, `users`, `nodes`, `relays`, `connections`, `policies`, and `list_console_modules`).
- **Pydantic v2 Models**: Full type annotations (`py.typed`), camelCase wire aliases, and snake_case Python attributes.
- **Typed Error Hierarchy**: `FusionApiError` plus status-mapped subclasses (`ValidationError`, `AuthenticationError`, `PermissionDeniedError`, `NotFoundError`, `ConflictError`).
- **First-Class Localization**: Configurable default `accept_language` (`en-US` / `zh-CN`) with per-call overrides.

## Installation

```bash
pip install -e sdks/python
# With test dependencies:
pip install -e "sdks/python[dev]"
```

## Quick Start (Synchronous)

```python
from fusion_control import FusionClient, PolicyCapability

with FusionClient("http://127.0.0.1:8080", accept_language="en-US") as client:
    status = client.auth.setup_status()
    if not status.initialized:
        session = client.auth.setup("admin", "ChangeMe123!", display_name="Platform Admin")
    else:
        session = client.auth.login("admin", "ChangeMe123!")

    client.set_token(session.token)

    # Register a primary DERP relay endpoint
    relay = client.relays.create(
        "dc-1-derp",
        "derp",
        "http://10.0.0.5/derp",
        region="dc-1",
        weight=200,
    )
    print("Configured DERP relay:", relay.endpoint)

    # Register a custom capability domain and manage policy rules
    client.policies.register_capability(
        "remote_files",
        [PolicyCapability(action="files:read", label="Read Files", conditions=["paths", "readonly"])],
        description="Remote file access capabilities",
    )
    rule = client.policies.create(
        domain="remote_files",
        subject_type="user",
        subject_id=session.user.id,
        resource_type="node",
        resource_id="*",
        action="files:read",
        effect="allow",
        conditions={"readonly": True},
    )
    updated = client.policies.update(rule.id, effect="deny", conditions=None)
    print("Updated rule effect:", updated.effect)
```

## Quick Start (Asynchronous / FastAPI)

```python
import asyncio
from fusion_control import AsyncFusionClient, NotFoundError


async def main() -> None:
    async with AsyncFusionClient("http://127.0.0.1:8080") as client:
        session = await client.auth.login("admin", "ChangeMe123!")
        client.set_token(session.token)

        relays = await client.relays.list(enabled=True)
        capabilities = await client.policies.list_capabilities(accept_language="zh-CN")
        print(f"Relays: {len(relays)}, Domains: {len(capabilities)}")

        try:
            await client.nodes.get("00000000-0000-0000-0000-000000000000")
        except NotFoundError as exc:
            print(f"Expected 404 ({exc.code}): {exc.message}")


asyncio.run(main())
```

## Resource Coverage

- `client.healthz()`, `client.readyz()`, `client.list_console_modules()`
- `client.auth`: `setup_status`, `setup`, `login`, `refresh`, `logout`, `me`, `change_password`, `start_device_auth`, `poll_device_auth`, `approve_device_auth`, `create_preauth_key`, `list_preauth_keys`, `revoke_preauth_key`, `exchange_preauth_key`, `exchange_external_token`
- `client.users`: `list`, `create`, `get`, `update`, `reset_password`, `get_external`, `upsert_external`
- `client.nodes`: `list`, `get`, `update`, `set_remote_access`, `archive`, `start_pairing`, `exchange_pairing`, `mesh_challenge`, `mesh_register`, `mesh_endpoints`, `mesh_ready`, `mesh_token`, `mesh_ice_servers`, `mesh_devices`, `mesh_signal`, `mesh_close`, `mesh_audit_report`
- `client.relays`: `list`, `create`, `update`, `delete`, `probe`
- `client.connections`: `list`, `summary`, `report`
- `client.policies`: `list`, `create`, `update`, `delete`, `list_capabilities`, `register_capability`, `get_public_key`, `issue_ticket`
- `client.webhooks`: `list`, `create`, `update`, `delete`, `test`, `list_deliveries`
- `client.instances` & `client.hosts`: optional compute module APIs (when `FUSION_MODULE_COMPUTE=true`)
- `HMACWebhookVerifier`: constant-time HMAC-SHA256 webhook signature and timestamp skew verification

## Running Tests

```bash
# Unit tests (no running server required)
pytest sdks/python/tests/test_unit.py

# Full suite including live E2E against a compiled fusion-control binary
FUSION_CONTROL_BIN=/path/to/fusion-control pytest sdks/python/tests
```
