"""Live E2E integration tests against a real running fusion-control binary.

Set FUSION_CONTROL_BIN=/path/to/fusion-control (or FUSION_CONTROL_URL=http://127.0.0.1:PORT)
to execute the live suite. When neither environment variable is configured, tests skip cleanly.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import socket
import subprocess
import threading
import time
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from fusion_control import (
    AsyncFusionClient,
    AuthenticationError,
    ConflictError,
    FusionClient,
    HMACWebhookVerifier,
    NotFoundError,
    PermissionDeniedError,
    PolicyCapability,
)

# ---------------------------------------------------------------------------
# Minimal pure-Python RFC 8032 Ed25519 keygen + sign (zero crypto deps)
# Used only to register a live DeviceNet node in E2E tests.
# ---------------------------------------------------------------------------

_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_GY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * pow(2, (_ED_P - 1) // 4, _ED_P)) % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_G = (_ed_xrecover(_ED_GY), _ED_GY, 1, (_ed_xrecover(_ED_GY) * _ED_GY) % _ED_P)


def _ed_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    cur = pt
    while s > 0:
        if s & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        s >>= 1
    return res


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    xn, yn = (x * zi) % _ED_P, (y * zi) % _ED_P
    return (yn | ((xn & 1) << 255)).to_bytes(32, "little")


def _ed25519_keygen() -> tuple[bytes, bytes]:
    seed = secrets.token_bytes(32)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ed_encode(_ed_mul(a, _ED_G))
    return seed, pub


def _ed25519_sign(seed: bytes, pub: bytes, message: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(r, _ED_G))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def _register_live_node(base_url: str, token: str, display_name: str) -> str:
    seed, pub = _ed25519_keygen()
    device_net_id = "dn_" + hashlib.sha256(pub).hexdigest()[:32]
    pub_b64 = base64.b64encode(pub).decode("ascii")
    headers = {"Authorization": f"Bearer {token}"}

    ch = httpx.post(
        f"{base_url}/v1/mesh/devicenet/challenge",
        json={"device_net_id": device_net_id, "public_key": pub_b64},
        headers=headers,
        timeout=10.0,
    )
    ch.raise_for_status()
    nonce_b64 = ch.json()["nonce"]
    nonce_raw = base64.b64decode(nonce_b64)
    sig_b64 = base64.b64encode(_ed25519_sign(seed, pub, nonce_raw)).decode("ascii")

    reg = httpx.post(
        f"{base_url}/v1/mesh/devicenet/register",
        json={
            "terminal_id": f"term-{secrets.token_hex(4)}",
            "device_net_id": device_net_id,
            "public_key": pub_b64,
            "nonce": nonce_b64,
            "signature": sig_b64,
            "boot_id": f"boot-{secrets.token_hex(4)}",
            "display_name": display_name,
            "capabilities": ["mesh-v1"],
            "endpoints": ["/ip4/127.0.0.1/udp/4001/quic-v1"],
        },
        headers=headers,
        timeout=10.0,
    )
    reg.raise_for_status()
    return reg.json()["node_id"]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _spawn_control_server(binary_path: str) -> tuple[subprocess.Popen[bytes], str]:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(
        {
            "FUSION_CONTROL_LISTEN_ADDR": f"127.0.0.1:{port}",
            "FUSION_CONTROL_PUBLIC_BASE_URL": base_url,
            "FUSION_CONTROL_DB_DRIVER": "sqlite",
            "FUSION_CONTROL_DB_DSN": ":memory:",
            "FUSION_CONTROL_JWT_SECRET": "sdk-e2e-test-jwt-secret-32-bytes!!",
            "FUSION_WEBHOOK_ALLOW_PRIVATE_CIDRS": "127.0.0.0/8,::1/128",
            "FUSION_WEBHOOK_BASE_BACKOFF": "20ms",
        }
    )
    proc = subprocess.Popen(
        [binary_path],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"fusion-control exited prematurely: {stderr}")
        try:
            resp = httpx.get(f"{base_url}/healthz", timeout=1.0)
            if resp.status_code == 200:
                return proc, base_url
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    proc.terminate()
    raise TimeoutError("Timed out waiting for fusion-control /healthz")


@pytest.fixture(scope="module")
def live_control_url() -> Generator[str, None, None]:
    external_url = os.environ.get("FUSION_CONTROL_URL", "").strip()
    if external_url:
        yield external_url.rstrip("/")
        return

    binary_path = os.environ.get("FUSION_CONTROL_BIN", "").strip()
    if not binary_path or not os.path.isfile(binary_path):
        pytest.skip("FUSION_CONTROL_BIN or FUSION_CONTROL_URL not configured")

    proc, url = _spawn_control_server(binary_path)
    try:
        yield url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_live_sync_full_lifecycle_and_i18n(live_control_url: str) -> None:
    with FusionClient(live_control_url, accept_language="en-US") as client:
        assert client.healthz().status == "ok"
        assert client.readyz().status == "ready"

        # 1. Auth setup + duplicate setup localization (en-US vs zh-CN)
        assert client.auth.setup_status().initialized is False
        setup = client.auth.setup("admin", "AdminPass123!", display_name="Seattle Admin")
        assert setup.user.platform_role == "admin"
        assert client.auth.setup_status().initialized is True

        with pytest.raises(ConflictError) as en_conflict:
            client.auth.setup("admin2", "AdminPass123!", accept_language="en-US")
        with pytest.raises(ConflictError) as zh_conflict:
            client.auth.setup("admin2", "AdminPass123!", accept_language="zh-CN")

        assert en_conflict.value.code == "already_initialized"
        assert zh_conflict.value.code == "already_initialized"
        assert en_conflict.value.message.isascii()
        assert zh_conflict.value.message != en_conflict.value.message
        assert any(ord(ch) > 127 for ch in zh_conflict.value.message)

        # Unauthenticated error mapping
        with pytest.raises(AuthenticationError) as unauth_err:
            client.auth.me()
        assert unauth_err.value.status_code == 401

        # Login + me + change_password
        login = client.auth.login("admin", "AdminPass123!")
        client.set_token(login.token)
        me = client.auth.me()
        assert me.id == setup.user.id
        assert client.auth.change_password("AdminPass123!", "AdminPass456!").ok is True
        relogin = client.auth.login("admin", "AdminPass456!")
        client.set_token(relogin.token)

        # 2. Users CRUD + external shadow sync
        member = client.users.create(
            "alice",
            "MemberPass123!",
            display_name="Alice Dev",
            platform_role="member",
        )
        assert member.platform_role == "member"
        users = client.users.list(auth_provider="local", q="alice")
        assert any(u.id == member.id for u in users)
        fetched = client.users.get(member.id)
        assert fetched.username == "alice"
        updated_member = client.users.update(member.id, display_name="Alice Updated")
        assert updated_member.display_name == "Alice Updated"
        assert client.users.reset_password(member.id, "MemberPass456!").ok is True
        ext_user = client.users.upsert_external(
            "oidc",
            "oidc-subject-42",
            username="bob",
            display_name="Bob Shadow",
            platform_role="member",
        )
        assert ext_user.auth_provider == "oidc"

        # Non-admin permission denied (403)
        with FusionClient(live_control_url) as member_client:
            m_login = member_client.auth.login("alice", "MemberPass456!")
            member_client.set_token(m_login.token)
            with pytest.raises(PermissionDeniedError) as perm_err:
                member_client.users.list()
            assert perm_err.value.status_code == 403

        # 3. Nodes & Pairing + real Ed25519 node registration
        pair_code = client.nodes.start_pairing(ttl_seconds=120)
        assert "-" in pair_code.code
        exchanged = client.nodes.exchange_pairing(pair_code.code, node_id="workstation-1")
        assert exchanged.token and exchanged.user_id == me.id

        node_id = _register_live_node(live_control_url, exchanged.token, "Primary Dev Node")
        listed_nodes = client.nodes.list(status="active", ids=[node_id], owner_id=me.id)
        assert len(listed_nodes) == 1 and listed_nodes[0].id == node_id
        node_detail = client.nodes.get(node_id)
        assert node_detail.display_name == "Primary Dev Node"
        node_updated = client.nodes.update(
            node_id,
            display_name="Primary Dev Node v2",
            capabilities=["mesh-v1", "files"],
        )
        assert node_updated.display_name == "Primary Dev Node v2"
        assert "files" in node_updated.capabilities

        # 404 mapping
        with pytest.raises(NotFoundError):
            client.nodes.get("01950000-0000-7000-8000-000000000099")

        # 4. Relays CRUD (DERP primary)
        relay = client.relays.create(
            "dc-1-derp",
            "derp",
            "http://10.0.0.5/derp",
            region="dc-1",
            weight=200,
            enabled=True,
        )
        assert relay.kind == "derp"
        assert any(r.id == relay.id for r in client.relays.list(kind="derp", enabled=True))
        relay_patched = client.relays.update(relay.id, weight=80, enabled=False)
        assert relay_patched.weight == 80 and relay_patched.enabled is False
        assert client.relays.delete(relay.id).ok is True

        # 5. Connections audit report & query
        conn = client.connections.report(
            src_node_id=node_id,
            dst_node_id=node_id,
            path_kind="derp",
            relay_endpoint="http://10.0.0.5/derp",
            status="active",
            capability="mesh-v1",
            rtt_ms=11,
        )
        assert conn.rtt_ms == 11
        conn_page = client.connections.list(node_id=node_id, path_kind="derp", limit=10)
        assert conn_page.total >= 1
        assert any(c.id == conn.id for c in conn_page.connections)

        # 6. Policies (create, list, PATCH update, capabilities en-US vs zh-CN, register, ticket, delete)
        en_caps = client.policies.list_capabilities(accept_language="en-US")
        zh_caps = client.policies.list_capabilities(accept_language="zh-CN")
        en_mesh = next(d for d in en_caps if d.domain == "mesh")
        zh_mesh = next(d for d in zh_caps if d.domain == "mesh")
        en_connect = next(c for c in en_mesh.capabilities if c.action == "connect")
        zh_connect = next(c for c in zh_mesh.capabilities if c.action == "connect")
        assert en_connect.label == "Connect Peer"
        assert zh_connect.label != en_connect.label
        assert any(ord(ch) > 127 for ch in zh_connect.label)

        custom_dom = client.policies.register_capability(
            "ci_pipeline",
            [PolicyCapability(action="build:trigger", label="Trigger Build", description="Trigger CI")],
            description="CI automation domain",
        )
        assert custom_dom.domain == "ci_pipeline"

        rule = client.policies.create(
            domain="ci_pipeline",
            subject_type="user",
            subject_id=member.id,
            resource_type="node",
            resource_id=node_id,
            action="build:trigger",
            effect="allow",
            conditions={"readonly": True, "paths": ["/workspace"]},
        )
        assert rule.effect == "allow"
        assert any(r.id == rule.id for r in client.policies.list(domain="ci_pipeline", resource_id=node_id))

        patched_rule = client.policies.update(
            rule.id,
            effect="deny",
            conditions=None,
            extra={"reason": "maintenance window"},
        )
        assert patched_rule.effect == "deny"
        assert patched_rule.conditions == {}
        assert patched_rule.extra.get("reason") == "maintenance window"

        ticket = client.policies.issue_ticket(node_id, domain="ci_pipeline", ttl_seconds=180)
        assert ticket.ticket.count(".") == 2
        assert ticket.public_key
        assert ticket.claims.node_id == node_id
        assert ticket.claims.is_owner is True

        # P0-2 / P0-6 / P1 endpoints
        pub_key = client.policies.get_public_key()
        assert pub_key.algorithm == "Ed25519"
        assert pub_key.public_key == ticket.public_key

        mesh_tok = client.nodes.mesh_token(node_id)
        assert mesh_tok.control_plane.token
        assert mesh_tok.control_plane.websocket_url

        found_ext = client.users.get_external("oidc", "oidc-subject-42")
        assert found_ext.id == ext_user.id

        conn_sum = client.connections.summary()
        assert conn_sum.total_count >= 1
        assert conn_sum.relay_count >= 1

        assert client.policies.delete(rule.id).ok is True

        # 7. Console modules endpoint
        assert client.list_console_modules() == []

        # 8. Auth suite: refresh rotation, device grant, pre-auth keys, delegated pairing, remote access
        assert relogin.refresh_token
        rotated = client.auth.refresh(relogin.refresh_token)
        assert rotated.access_token and rotated.refresh_token
        assert rotated.refresh_token != relogin.refresh_token
        assert client.auth.logout(refresh_token=rotated.refresh_token).ok is True

        dev_start = client.auth.start_device_auth(client_name="python-sdk-e2e")
        assert "-" in dev_start.user_code
        approved = client.auth.approve_device_auth(dev_start.user_code, approve=True)
        assert approved.status == "approved"
        dev_tokens = client.auth.poll_device_auth(dev_start.device_code)
        assert dev_tokens.access_token and dev_tokens.refresh_token

        pre_key = client.auth.create_preauth_key(label="py-e2e", reusable=False)
        assert pre_key.key
        assert any(k.id == pre_key.id for k in client.auth.list_preauth_keys())
        pre_session = client.auth.exchange_preauth_key(pre_key.key, device_name="py-runner")
        assert pre_session.access_token
        assert client.auth.revoke_preauth_key(pre_key.id).ok is True

        delegated_pair = client.nodes.start_pairing(external_id=ext_user.auth_subject)
        delegated_done = client.nodes.complete_pairing(delegated_pair.code)
        assert delegated_done.user_id == ext_user.id

        disabled_node = client.nodes.set_remote_access(node_id, False)
        assert disabled_node.allow_remote_access is False
        mesh_devs = client.nodes.list_mesh_devices()
        matched_dev = next(d for d in mesh_devs if d.node_id == node_id)
        assert matched_dev.allow_remote_access is False
        with pytest.raises(PermissionDeniedError) as disabled_err:
            client.policies.issue_ticket(node_id, domain="ci_pipeline")
        assert disabled_err.value.code == "remote_access_disabled"
        assert client.nodes.set_remote_access(node_id, True).allow_remote_access is True

        # Signed Webhooks live delivery + Python HMACWebhookVerifier parity
        hook_secret = "python-e2e-webhook-secret-999"
        verifier = HMACWebhookVerifier(hook_secret)
        received_events = []

        class _HookHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                ev = verifier.verify_headers(dict(self.headers.items()), body)
                received_events.append(ev)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        hook_srv = ThreadingHTTPServer(("127.0.0.1", 0), _HookHandler)
        hook_port = hook_srv.server_address[1]
        hook_thread = threading.Thread(target=hook_srv.serve_forever, daemon=True)
        hook_thread.start()
        try:
            sub = client.webhooks.create(
                f"http://127.0.0.1:{hook_port}/events",
                secret=hook_secret,
                events=["*"],
                description="python live e2e receiver",
            )
            assert sub.has_secret is True
            assert sub.secret is None

            test_res = client.webhooks.test(sub.id)
            assert test_res.status == "delivered"
            assert test_res.event_type == "webhook.test"

            # Archive node at the end -> triggers real async node.archived signed delivery
            archived = client.nodes.archive(node_id)
            assert archived.status == "archived"

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not any(
                e.type == "node.archived" for e in received_events
            ):
                time.sleep(0.03)
            assert any(e.type == "webhook.test" for e in received_events)
            assert any(e.type == "node.archived" and e.subject == node_id for e in received_events)

            deliveries = client.webhooks.list_deliveries(sub.id, limit=20)
            assert len(deliveries) >= 2
            assert client.webhooks.delete(sub.id).ok is True
        finally:
            hook_srv.shutdown()
            hook_srv.server_close()


async def test_live_async_client_e2e(live_control_url: str) -> None:
    async with AsyncFusionClient(live_control_url, accept_language="en-US") as client:
        assert (await client.healthz()).status == "ok"
        login = await client.auth.login("admin", "AdminPass456!")
        client.set_token(login.token)

        me = await client.auth.me()
        assert me.platform_role == "admin"

        users = await client.users.list()
        assert len(users) >= 2

        assert await client.list_console_modules() == []

        en_caps = await client.policies.list_capabilities(accept_language="en-US")
        zh_caps = await client.policies.list_capabilities(accept_language="zh-CN")
        en_mesh = next(d for d in en_caps if d.domain == "mesh")
        zh_mesh = next(d for d in zh_caps if d.domain == "mesh")
        assert en_mesh.description.isascii()
        assert zh_mesh.description != en_mesh.description
        assert any(ord(ch) > 127 for ch in zh_mesh.description)

        # Create, patch, and delete a policy asynchronously
        pol = await client.policies.create(
            domain="mesh",
            subject_type="any",
            subject_id="*",
            resource_type="node",
            resource_id="*",
            action="signal",
            effect="allow",
        )
        updated = await client.policies.update(pol.id, effect="deny")
        assert updated.effect == "deny"
        assert (await client.policies.delete(pol.id)).ok is True
