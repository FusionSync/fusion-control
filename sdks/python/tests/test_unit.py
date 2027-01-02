"""Unit tests for the fusion-control Python SDK using httpx.MockTransport."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from fusion_control import (
    HEADER_WEBHOOK_ID,
    HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP,
    WEBHOOK_EVENT_TYPES,
    AsyncFusionClient,
    AuthenticationError,
    ConflictError,
    FusionApiError,
    FusionClient,
    HMACWebhookVerifier,
    NotFoundError,
    PermissionDeniedError,
    PolicyCapability,
    RelayAuthConfig,
    ValidationError,
    WebhookTimestampSkewError,
    WebhookVerificationError,
)

NOW_ISO = "2026-01-15T12:00:00Z"
USER_ID = "01950000-0000-7000-8000-000000000001"
NODE_ID = "01950000-0000-7000-8000-000000000002"
RELAY_ID = "01950000-0000-7000-8000-000000000003"
POLICY_ID = "01950000-0000-7000-8000-000000000005"
CONN_ROW_ID = "01950000-0000-7000-8000-000000000006"


def _sample_user(username: str = "admin", role: str = "admin") -> dict[str, Any]:
    return {
        "id": USER_ID,
        "authProvider": "local",
        "authSubject": username,
        "username": username,
        "platformRole": role,
        "displayName": "Platform Admin",
        "status": "active",
        "extra": {},
        "createdAt": NOW_ISO,
        "updatedAt": NOW_ISO,
    }


def _sample_node() -> dict[str, Any]:
    return {
        "id": NODE_ID,
        "deviceNetId": "dn_0123456789abcdef0123456789abcdef",
        "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "ownerId": USER_ID,
        "displayName": "Seattle Workstation",
        "capabilities": ["mesh-v1"],
        "status": "active",
        "presence": "online",
        "bootId": "boot-1",
        "endpoints": ["/ip4/10.0.0.5/udp/4001/quic-v1"],
        "lastSeenAt": NOW_ISO,
        "extra": {"hostname": "seattle-dev"},
        "createdAt": NOW_ISO,
        "updatedAt": NOW_ISO,
    }


def _sample_relay() -> dict[str, Any]:
    return {
        "id": RELAY_ID,
        "name": "dc-1-derp",
        "kind": "derp",
        "endpoint": "http://10.0.0.5/derp",
        "region": "dc-1",
        "hasAuthConfig": False,
        "weight": 200,
        "enabled": True,
        "extra": {},
        "createdAt": NOW_ISO,
        "updatedAt": NOW_ISO,
    }


def _sample_connection() -> dict[str, Any]:
    return {
        "id": CONN_ROW_ID,
        "startedAt": NOW_ISO,
        "connectionId": "conn-abc",
        "srcNodeId": NODE_ID,
        "srcOwnerId": USER_ID,
        "dstNodeId": NODE_ID,
        "dstOwnerId": USER_ID,
        "capability": "mesh-v1",
        "pathKind": "derp",
        "relayEndpoint": "http://10.0.0.5/derp",
        "rttMs": 14,
        "status": "active",
        "closeReason": "",
    }


def _sample_policy(effect: str = "allow") -> dict[str, Any]:
    return {
        "id": POLICY_ID,
        "source": "admin",
        "domain": "remote_files",
        "subjectType": "user",
        "subjectId": USER_ID,
        "resourceType": "node",
        "resourceId": NODE_ID,
        "action": "files:read",
        "effect": effect,
        "conditions": {"readonly": True},
        "expiresAt": None,
        "extra": {"reason": "audit"},
        "createdAt": NOW_ISO,
        "updatedAt": NOW_ISO,
    }


def test_sync_all_domains_and_headers() -> None:
    captured: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        captured.append(req)
        path = req.url.path
        method = req.method

        if method == "GET" and path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if method == "GET" and path == "/readyz":
            return httpx.Response(200, json={"status": "ready"})
        if method == "GET" and path == "/v1/auth/setup-status":
            return httpx.Response(200, json={"initialized": False})
        if method == "POST" and path == "/v1/auth/setup":
            return httpx.Response(
                201, json={"token": "tok-setup", "expiresAt": NOW_ISO, "user": _sample_user()}
            )
        if method == "POST" and path == "/v1/auth/login":
            return httpx.Response(
                200, json={"token": "tok-login", "expiresAt": NOW_ISO, "user": _sample_user()}
            )
        if method == "GET" and path == "/v1/auth/me":
            return httpx.Response(200, json=_sample_user())
        if method == "PUT" and path == "/v1/auth/password":
            return httpx.Response(200, json={"ok": True})

        if method == "GET" and path == "/v1/users":
            return httpx.Response(200, json={"users": [_sample_user()]})
        if method == "POST" and path == "/v1/users":
            return httpx.Response(201, json=_sample_user("alice", "member"))
        if method == "GET" and path == f"/v1/users/{USER_ID}":
            return httpx.Response(200, json=_sample_user())
        if method == "PATCH" and path == f"/v1/users/{USER_ID}":
            return httpx.Response(200, json=_sample_user())
        if method == "POST" and path == f"/v1/users/{USER_ID}/reset-password":
            return httpx.Response(200, json={"ok": True})
        if method == "PUT" and path == "/v1/users/external":
            return httpx.Response(200, json=_sample_user("oidc-bob", "member"))

        if method == "GET" and path == "/v1/nodes":
            return httpx.Response(200, json={"nodes": [_sample_node()]})
        if method == "GET" and path == f"/v1/nodes/{NODE_ID}":
            return httpx.Response(200, json=_sample_node())
        if method == "PATCH" and path == f"/v1/nodes/{NODE_ID}":
            return httpx.Response(200, json=_sample_node())
        if method == "POST" and path == f"/v1/nodes/{NODE_ID}/archive":
            archived = _sample_node()
            archived["status"] = "archived"
            return httpx.Response(200, json=archived)
        if method == "POST" and path == "/v1/pair/start":
            return httpx.Response(200, json={"code": "ABCD-EFGH", "expiresAt": NOW_ISO})
        if method == "POST" and path == "/v1/pair/exchange":
            return httpx.Response(
                200,
                json={
                    "token": "node-jwt",
                    "tenantId": "default",
                    "userId": USER_ID,
                    "subject": "desktop-1",
                    "expiresAt": NOW_ISO,
                },
            )

        if method == "GET" and path == "/v1/relays":
            return httpx.Response(200, json={"relays": [_sample_relay()]})
        if method == "POST" and path == "/v1/relays":
            return httpx.Response(201, json=_sample_relay())
        if method == "PATCH" and path == f"/v1/relays/{RELAY_ID}":
            return httpx.Response(200, json=_sample_relay())
        if method == "DELETE" and path == f"/v1/relays/{RELAY_ID}":
            return httpx.Response(200, json={"ok": True})

        if method == "GET" and path == "/v1/connections":
            return httpx.Response(200, json={"connections": [_sample_connection()], "total": 1})
        if method == "POST" and path == "/v1/connections/report":
            return httpx.Response(201, json=_sample_connection())

        if method == "GET" and path == "/v1/policies":
            return httpx.Response(200, json={"policies": [_sample_policy()]})
        if method == "POST" and path == "/v1/policies":
            return httpx.Response(200, json=_sample_policy())
        if method == "PATCH" and path == f"/v1/policies/{POLICY_ID}":
            return httpx.Response(200, json=_sample_policy("deny"))
        if method == "DELETE" and path == f"/v1/policies/{POLICY_ID}":
            return httpx.Response(200, json={"ok": True})
        if method == "GET" and path == "/v1/policy/capabilities":
            return httpx.Response(
                200,
                json={
                    "domains": [
                        {
                            "domain": "mesh",
                            "description": "Mesh networking",
                            "capabilities": [{"action": "connect", "label": "Connect Peer"}],
                        }
                    ]
                },
            )
        if method == "POST" and path == "/v1/policy/capabilities":
            return httpx.Response(
                200,
                json={
                    "domain": "ci_runner",
                    "description": "CI Runner",
                    "capabilities": [{"action": "job:run", "label": "Run Job"}],
                },
            )
        if method == "POST" and path == "/v1/policy/ticket":
            return httpx.Response(
                200,
                json={
                    "ticket": "eyJ.ticket.sig",
                    "publicKey": "cHVia2V5",
                    "claims": {
                        "domain": "remote_files",
                        "node_id": NODE_ID,
                        "owner_id": USER_ID,
                        "is_owner": True,
                        "allow": ["files:read"],
                        "deny": [],
                    },
                },
            )
        if method == "GET" and path == "/v1/console/modules":
            return httpx.Response(
                200,
                json={
                    "modules": [
                        {
                            "id": "notes-home",
                            "module": "notes",
                            "label": "Notes",
                            "path": "/console/ext/notes/",
                        }
                    ]
                },
            )

        return httpx.Response(404, json={"code": "not_found", "message": f"unexpected {method} {path}"})

    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(transport=transport)
    with FusionClient(
        "http://control.example.com/",
        accept_language="en-US",
        http_client=http_client,
    ) as client:
        assert client.healthz().status == "ok"
        assert client.readyz().status == "ready"
        assert client.auth.setup_status().initialized is False

        setup_res = client.auth.setup("admin", "Secret123!", display_name="Platform Admin")
        assert setup_res.token == "tok-setup"

        login_res = client.auth.login("admin", "Secret123!")
        client.set_token(login_res.token)
        assert client.token == "tok-login"
        assert client.auth.me(accept_language="zh-CN").id == USER_ID
        assert client.auth.change_password("Secret123!", "NewSecret123!").ok is True

        # Verify Accept-Language per-call override & Bearer token propagation
        me_req = next(r for r in captured if r.url.path == "/v1/auth/me")
        assert me_req.headers["Accept-Language"] == "zh-CN"
        assert me_req.headers["Authorization"] == "Bearer tok-login"

        # Users
        assert len(client.users.list(status="active", auth_provider="local", q="adm")) == 1
        assert client.users.create("alice", "Secret123!", platform_role="member").username == "alice"
        assert client.users.get(USER_ID).id == USER_ID
        assert client.users.update(USER_ID, display_name="Updated Admin", status="active").id == USER_ID
        assert client.users.reset_password(USER_ID, "Reset123!").ok is True
        assert client.users.upsert_external("oidc", "sub-1", display_name="Bob").username == "oidc-bob"

        # Nodes & Pairing
        nodes = client.nodes.list(status="active", ids=[NODE_ID], owner_id=USER_ID)
        assert len(nodes) == 1 and nodes[0].id == NODE_ID
        nodes_req = next(r for r in captured if r.url.path == "/v1/nodes")
        assert nodes_req.url.params["ids"] == NODE_ID
        assert nodes_req.url.params["owner_id"] == USER_ID
        assert client.nodes.get(NODE_ID).display_name == "Seattle Workstation"
        assert client.nodes.update(NODE_ID, display_name="Renamed", capabilities=["mesh-v1"]).id == NODE_ID
        assert client.nodes.archive(NODE_ID).status == "archived"
        pair = client.nodes.start_pairing(ttl_seconds=120)
        assert pair.code == "ABCD-EFGH"
        exchanged = client.nodes.exchange_pairing(pair.code, node_id="desktop-1", ttl_seconds=3600)
        assert exchanged.token == "node-jwt"
        exchange_req = next(r for r in captured if r.url.path == "/v1/pair/exchange")
        assert "Authorization" not in exchange_req.headers

        # Relays (DERP primary + STUN/TURN)
        assert len(client.relays.list(kind="derp", region="dc-1", enabled=True)) == 1
        relay = client.relays.create(
            "dc-1-derp",
            "derp",
            "http://10.0.0.5/derp",
            region="dc-1",
            auth_config=RelayAuthConfig(shared_secret="s3cr3t"),
            weight=200,
            enabled=True,
        )
        assert relay.kind == "derp"
        assert client.relays.update(RELAY_ID, enabled=False).id == RELAY_ID
        assert client.relays.delete(RELAY_ID).ok is True

        # Connections
        conn_list = client.connections.list(
            status="active",
            path_kind="derp",
            node_id=NODE_ID,
            from_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            limit=20,
            offset=0,
        )
        assert conn_list.total == 1 and len(conn_list.connections) == 1
        reported = client.connections.report(
            src_node_id=NODE_ID,
            dst_node_id=NODE_ID,
            path_kind="derp",
            relay_endpoint="http://10.0.0.5/derp",
            status="active",
            rtt_ms=14,
            capability="mesh-v1",
        )
        assert reported.rtt_ms == 14

        # Policies (including PATCH explicit null clearing vs omitted)
        assert len(client.policies.list(domain="remote_files", source="admin")) == 1
        created_pol = client.policies.create(
            domain="remote_files",
            subject_type="user",
            subject_id=USER_ID,
            resource_type="node",
            resource_id=NODE_ID,
            action="files:read",
            effect="allow",
            conditions={"readonly": True},
        )
        assert created_pol.id == POLICY_ID

        patched = client.policies.update(
            POLICY_ID,
            effect="deny",
            expires_at=None,
            conditions=None,
        )
        assert patched.effect == "deny"
        patch_req = next(r for r in captured if r.method == "PATCH" and r.url.path == f"/v1/policies/{POLICY_ID}")
        patch_body = json.loads(patch_req.content.decode())
        assert patch_body == {"effect": "deny", "conditions": None, "expiresAt": None}
        assert "extra" not in patch_body

        assert client.policies.delete(POLICY_ID).ok is True
        caps = client.policies.list_capabilities()
        assert caps[0].domain == "mesh"
        reg_cap = client.policies.register_capability(
            "ci_runner",
            [PolicyCapability(action="job:run", label="Run Job")],
            description="CI Runner",
        )
        assert reg_cap.domain == "ci_runner"
        ticket = client.policies.issue_ticket(NODE_ID, domain="remote_files", ttl_seconds=300)
        assert ticket.ticket == "eyJ.ticket.sig"
        assert ticket.claims.is_owner is True

        # Console extension modules
        mods = client.list_console_modules()
        assert len(mods) == 1 and mods[0].module == "notes"

    # Injected client should NOT be closed by FusionClient.__exit__
    assert not http_client.is_closed
    http_client.close()


@pytest.mark.parametrize(
    ("status_code", "expected_cls"),
    [
        (400, ValidationError),
        (401, AuthenticationError),
        (403, PermissionDeniedError),
        (404, NotFoundError),
        (409, ConflictError),
        (422, ValidationError),
        (500, FusionApiError),
    ],
)
def test_error_hierarchy_mapping(status_code: int, expected_cls: type[FusionApiError]) -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code,
            json={"code": f"err_{status_code}", "message": f"failed with {status_code}"},
        )

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = FusionClient("http://control.example.com", http_client=http_client)
    try:
        with pytest.raises(expected_cls) as exc_info:
            client.auth.me()
        err = exc_info.value
        assert err.status_code == status_code
        assert err.code == f"err_{status_code}"
        assert err.message == f"failed with {status_code}"
        assert isinstance(err.body, dict)
    finally:
        http_client.close()


async def test_async_client_context_and_overrides() -> None:
    seen_headers: list[tuple[str, str | None]] = []

    async def handler(req: httpx.Request) -> httpx.Response:
        seen_headers.append((req.url.path, req.headers.get("Accept-Language")))
        if req.url.path == "/v1/policy/capabilities":
            return httpx.Response(200, json={"domains": []})
        if req.url.path == "/v1/console/modules":
            return httpx.Response(200, json={"modules": []})
        if req.url.path == "/v1/auth/me":
            return httpx.Response(
                401,
                json={"code": "unauthenticated", "message": "missing bearer token"},
            )
        return httpx.Response(200, json={"status": "ok"})

    async_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    async with AsyncFusionClient(
        "http://control.example.com",
        accept_language="en-US",
        http_client=async_http,
    ) as client:
        assert (await client.healthz()).status == "ok"
        assert await client.policies.list_capabilities(accept_language="zh-CN") == []
        assert await client.list_console_modules() == []
        with pytest.raises(AuthenticationError) as exc_info:
            await client.auth.me()
        assert exc_info.value.code == "unauthenticated"

    assert ("/v1/policy/capabilities", "zh-CN") in seen_headers
    assert ("/v1/auth/me", "en-US") in seen_headers
    assert not async_http.is_closed
    await async_http.aclose()


def test_optional_compute_module_instances_and_hosts() -> None:
    inst_id = "01950000-0000-7000-8000-000000000099"

    def _inst(phase: str = "suspended") -> dict:
        return {
            "id": inst_id,
            "ownerId": USER_ID,
            "provider": "supervisor_slot",
            "providerRef": "host-1/slot_0",
            "desiredState": "running",
            "phase": phase,
            "leaseEpoch": 2,
            "spec": {"profile": "static-web", "limits": {"cpu_milli": 1000, "memory_mib": 1024, "pids": 256}, "mounts": [], "idle_suspend_seconds": 1800},
            "tunnelBase": f"http://control.example.com/v1/instances/{inst_id}/proxy",
            "createdAt": NOW_ISO,
            "updatedAt": NOW_ISO,
        }

    def _host() -> dict:
        return {
            "hostId": "host-1",
            "baseUrl": "http://10.0.0.9:8443",
            "provider": "supervisor_slot",
            "draining": False,
            "capacity": {"slotsTotal": 8, "slotsUsed": 1, "slotsWarm": 7, "activeTurns": 0, "draining": False, "isolationLevel": "L1", "memoryAvailableBytes": 1024},
            "lastHeartbeat": NOW_ISO,
        }

    def handler(req: httpx.Request) -> httpx.Response:
        m, p = req.method, req.url.path
        if m == "GET" and p == "/v1/instances":
            return httpx.Response(200, json={"instances": [_inst()]})
        if m == "POST" and p == "/v1/instances":
            return httpx.Response(201, json=_inst())
        if m == "GET" and p == f"/v1/instances/{inst_id}":
            return httpx.Response(200, json=_inst())
        if m == "POST" and p == f"/v1/instances/{inst_id}/start":
            return httpx.Response(200, json=_inst("running"))
        if m == "POST" and p == f"/v1/instances/{inst_id}/suspend":
            return httpx.Response(200, json=_inst("suspended"))
        if m == "POST" and p == f"/v1/instances/{inst_id}/stop":
            return httpx.Response(200, json=_inst("stopped"))
        if m == "DELETE" and p == f"/v1/instances/{inst_id}":
            return httpx.Response(200, json={"ok": True})
        if m == "GET" and p == "/v1/hosts":
            return httpx.Response(200, json={"hosts": [_host()]})
        if m == "POST" and p == "/v1/hosts/register":
            return httpx.Response(200, json=_host())
        return httpx.Response(404, json={"code": "not_found", "message": f"{m} {p}"})

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    with FusionClient("http://control.example.com", token="tok", http_client=http_client) as client:
        assert len(client.instances.list()) == 1
        created = client.instances.create(provider="supervisor_slot", profile="static-web")
        assert created.id == inst_id
        assert created.spec.profile == "static-web"
        assert client.instances.get(inst_id).id == inst_id
        assert client.instances.start(inst_id).phase == "running"
        assert client.instances.suspend(inst_id).phase == "suspended"
        assert client.instances.stop(inst_id).phase == "stopped"
        assert client.instances.delete(inst_id).ok is True
        assert len(client.instances.list_hosts()) == 1
        assert client.instances.register_host("host-1", "http://10.0.0.9:8443").host_id == "host-1"
    http_client.close()


def test_webhooks_crud_and_hmac_verifier() -> None:
    wh_id = "01950000-0000-7000-8000-000000000077"

    def _sub(enabled: bool = True) -> dict[str, Any]:
        return {
            "id": wh_id,
            "url": "https://hooks.example.com/fusion",
            "events": ["node.registered", "policy.changed"],
            "enabled": enabled,
            "description": "audit hook",
            "hasSecret": True,
            "createdAt": NOW_ISO,
            "updatedAt": NOW_ISO,
        }

    def _delivery() -> dict[str, Any]:
        return {
            "id": "01950000-0000-7000-8000-000000000078",
            "subscriptionId": wh_id,
            "eventId": "evt_01",
            "eventType": "webhook.test",
            "status": "delivered",
            "attempt": 1,
            "httpStatus": 200,
            "deliveredAt": NOW_ISO,
            "createdAt": NOW_ISO,
        }

    def handler(req: httpx.Request) -> httpx.Response:
        m, p = req.method, req.url.path
        if m == "GET" and p == "/v1/webhooks":
            return httpx.Response(200, json={"webhooks": [_sub()]})
        if m == "POST" and p == "/v1/webhooks":
            return httpx.Response(201, json=_sub())
        if m == "PATCH" and p == f"/v1/webhooks/{wh_id}":
            return httpx.Response(200, json=_sub(False))
        if m == "POST" and p == f"/v1/webhooks/{wh_id}/test":
            return httpx.Response(200, json=_delivery())
        if m == "GET" and p == f"/v1/webhooks/{wh_id}/deliveries":
            return httpx.Response(200, json={"deliveries": [_delivery()]})
        if m == "DELETE" and p == f"/v1/webhooks/{wh_id}":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404, json={"code": "not_found", "message": f"{m} {p}"})

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    with FusionClient("http://control.example.com", token="tok", http_client=http_client) as client:
        assert len(client.webhooks.list()) == 1
        created = client.webhooks.create("https://hooks.example.com/fusion", events=["node.registered"])
        assert created.id == wh_id
        assert client.webhooks.update(wh_id, enabled=False).enabled is False
        assert client.webhooks.test(wh_id).status == "delivered"
        assert len(client.webhooks.list_deliveries(wh_id, limit=10)) == 1
        assert client.webhooks.delete(wh_id).ok is True
    http_client.close()

    # Verify HMACWebhookVerifier across all 7 core event types + webhook.test
    fixed_now = 1770000000.0
    verifier = HMACWebhookVerifier("py-unit-secret", max_skew_seconds=300.0, now_fn=lambda: fixed_now)
    for ev_type in WEBHOOK_EVENT_TYPES:
        raw = json.dumps(
            {
                "id": f"evt_{ev_type}",
                "type": ev_type,
                "occurredAt": NOW_ISO,
                "subject": "subj-1",
                "data": {"ok": True},
            }
        ).encode("utf-8")
        ts = str(int(fixed_now))
        sig = verifier.sign(ts, raw)
        ev = verifier.verify_headers(
            {
                HEADER_WEBHOOK_ID: f"evt_{ev_type}",
                HEADER_WEBHOOK_TIMESTAMP: ts,
                HEADER_WEBHOOK_SIGNATURE: sig,
            },
            raw,
        )
        assert ev.type == ev_type
        assert ev.subject == "subj-1"

    with pytest.raises(WebhookVerificationError):
        verifier.verify("evt_1", str(int(fixed_now)), "deadbeef", b"{}")
    with pytest.raises(WebhookTimestampSkewError):
        verifier.verify("evt_1", str(int(fixed_now) - 600), "deadbeef", b"{}")
