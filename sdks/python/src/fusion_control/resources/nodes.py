"""Nodes, pairing & mesh wire resource sub-client (/v1/nodes/*, /v1/pair/*, /v1/mesh/*)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from fusion_control.models import (
    MeshDevice,
    MeshTokenResponse,
    Node,
    NodeStatus,
    OkResponse,
    PairExchangeResponse,
    PairingCode,
)
from fusion_control.resources._base import (
    AsyncResource,
    SyncResource,
    clean_params,
    quote_segment,
)


def _list_nodes_params(
    status: NodeStatus | None,
    ids: Iterable[str] | str | None,
    owner_id: str | None,
    device_net_id: str | None = None,
    terminal_id: str | None = None,
) -> dict[str, str]:
    ids_param: str | None
    if ids is None:
        ids_param = None
    elif isinstance(ids, str):
        ids_param = ids
    else:
        ids_param = ",".join(str(item).strip() for item in ids if str(item).strip())
    return clean_params(
        {
            "status": status,
            "ids": ids_param,
            "owner_id": owner_id,
            "device_net_id": device_net_id,
            "terminal_id": terminal_id,
        }
    )


def _update_node_payload(
    display_name: str | None,
    capabilities: list[str] | None,
    allow_remote_access: bool | None,
    derp_public_key: str | None,
    extra: dict[str, Any] | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if display_name is not None:
        payload["displayName"] = display_name
    if capabilities is not None:
        payload["capabilities"] = capabilities
    if allow_remote_access is not None:
        payload["allowRemoteAccess"] = allow_remote_access
    if derp_public_key is not None:
        payload["derpPublicKey"] = derp_public_key
    if extra is not None:
        payload["extra"] = extra
    return payload


def _start_pairing_payload(
    ttl_seconds: int | None,
    user_id: str | None,
    external_id: str | None,
    auth_provider: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if ttl_seconds is not None:
        payload["ttlSeconds"] = ttl_seconds
    if user_id is not None:
        payload["user_id"] = user_id
    if external_id is not None:
        payload["external_id"] = external_id
    if auth_provider is not None:
        payload["auth_provider"] = auth_provider
    return payload


def _exchange_pairing_payload(
    code: str,
    node_id: str | None,
    ttl_seconds: int | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"code": code}
    if node_id is not None:
        payload["nodeId"] = node_id
    if ttl_seconds is not None:
        payload["ttlSeconds"] = ttl_seconds
    return payload


class NodesResource(SyncResource):
    """Synchronous client for DeviceNet nodes, one-time pairing, and mesh wire endpoints."""

    def list(
        self,
        *,
        status: NodeStatus | None = None,
        ids: Iterable[str] | str | None = None,
        owner_id: str | None = None,
        device_net_id: str | None = None,
        terminal_id: str | None = None,
        accept_language: str | None = None,
    ) -> list[Node]:
        """GET /v1/nodes — list visible nodes filtered by status, IDs, owner, device_net_id, or terminal_id."""
        data = self._client._request(
            "GET",
            "/v1/nodes",
            params=_list_nodes_params(status, ids, owner_id, device_net_id, terminal_id),
            accept_language=accept_language,
        )
        return [Node.model_validate(item) for item in (data.get("nodes") or [])]

    def get(self, node_id: str, *, accept_language: str | None = None) -> Node:
        """GET /v1/nodes/{id} — fetch node detail by UUID."""
        data = self._client._request(
            "GET",
            f"/v1/nodes/{quote_segment(node_id)}",
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    def update(
        self,
        node_id: str,
        *,
        display_name: str | None = None,
        capabilities: list[str] | None = None,
        allow_remote_access: bool | None = None,
        derp_public_key: str | None = None,
        extra: dict[str, Any] | None = None,
        accept_language: str | None = None,
    ) -> Node:
        """PATCH /v1/nodes/{id} — update node display name, capabilities, access, DERP key, or metadata."""
        data = self._client._request(
            "PATCH",
            f"/v1/nodes/{quote_segment(node_id)}",
            json=_update_node_payload(
                display_name, capabilities, allow_remote_access, derp_public_key, extra
            ),
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    def set_remote_access(
        self,
        node_id: str,
        allow_remote_access: bool,
        *,
        accept_language: str | None = None,
    ) -> Node:
        """PUT /v1/nodes/{id}/access — toggle persisted allow_remote_access flag."""
        data = self._client._request(
            "PUT",
            f"/v1/nodes/{quote_segment(node_id)}/access",
            json={"allow_remote_access": allow_remote_access},
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    def archive(self, node_id: str, *, accept_language: str | None = None) -> Node:
        """POST /v1/nodes/{id}/archive — archive a node (soft-retire; never hard-deleted)."""
        data = self._client._request(
            "POST",
            f"/v1/nodes/{quote_segment(node_id)}/archive",
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    def start_pairing(
        self,
        *,
        ttl_seconds: int | None = None,
        user_id: str | None = None,
        external_id: str | None = None,
        auth_provider: str | None = None,
        accept_language: str | None = None,
    ) -> PairingCode:
        """POST /v1/pair/start — generate a short-lived one-time pairing code (supports admin delegation)."""
        data = self._client._request(
            "POST",
            "/v1/pair/start",
            json=_start_pairing_payload(ttl_seconds, user_id, external_id, auth_provider),
            accept_language=accept_language,
        )
        return PairingCode.model_validate(data)

    def exchange_pairing(
        self,
        code: str,
        *,
        node_id: str | None = None,
        ttl_seconds: int | None = None,
        accept_language: str | None = None,
    ) -> PairExchangeResponse:
        """POST /v1/pair/exchange — redeem a one-time pairing code for a signed node JWT."""
        data = self._client._request(
            "POST",
            "/v1/pair/exchange",
            json=_exchange_pairing_payload(code, node_id, ttl_seconds),
            auth=False,
            accept_language=accept_language,
        )
        return PairExchangeResponse.model_validate(data)

    def complete_pairing(
        self,
        code: str,
        *,
        node_id: str | None = None,
        ttl_seconds: int | None = None,
        accept_language: str | None = None,
    ) -> PairExchangeResponse:
        """POST /v1/pair/complete — redeem a one-time pairing code for a signed node JWT."""
        data = self._client._request(
            "POST",
            "/v1/pair/complete",
            json=_exchange_pairing_payload(code, node_id, ttl_seconds),
            auth=False,
            accept_language=accept_language,
        )
        return PairExchangeResponse.model_validate(data)

    def mesh_challenge(self, *, accept_language: str | None = None) -> dict[str, Any]:
        """POST /v1/mesh/devicenet/challenge — request a single-use Ed25519 challenge nonce."""
        return self._client._request(
            "POST",
            "/v1/mesh/devicenet/challenge",
            json={},
            accept_language=accept_language,
        )

    def mesh_register(
        self,
        payload: dict[str, Any],
        *,
        accept_language: str | None = None,
    ) -> dict[str, Any]:
        """POST /v1/mesh/devicenet/register — register a node (supports derp_public_key and allow_remote_access)."""
        return self._client._request(
            "POST",
            "/v1/mesh/devicenet/register",
            json=payload,
            accept_language=accept_language,
        )

    def mesh_ready(
        self,
        terminal_id: str,
        boot_id: str,
        *,
        derp_public_key: str | None = None,
        accept_language: str | None = None,
    ) -> OkResponse:
        """POST /v1/mesh/devicenet/ready — heartbeat ready and optionally update derp_public_key."""
        payload: dict[str, Any] = {"terminal_id": terminal_id, "boot_id": boot_id}
        if derp_public_key is not None:
            payload["derp_public_key"] = derp_public_key
        data = self._client._request(
            "POST",
            "/v1/mesh/devicenet/ready",
            json=payload,
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    def mesh_update_endpoints(
        self,
        terminal_id: str,
        boot_id: str,
        endpoints: list[str],
        *,
        derp_public_key: str | None = None,
        accept_language: str | None = None,
    ) -> OkResponse:
        """POST /v1/mesh/devicenet/endpoints — update endpoints and optionally update derp_public_key."""
        payload: dict[str, Any] = {
            "terminal_id": terminal_id,
            "boot_id": boot_id,
            "endpoints": endpoints,
        }
        if derp_public_key is not None:
            payload["derp_public_key"] = derp_public_key
        data = self._client._request(
            "POST",
            "/v1/mesh/devicenet/endpoints",
            json=payload,
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    def mesh_token(
        self,
        terminal_id: str | None = None,
        *,
        accept_language: str | None = None,
    ) -> MeshTokenResponse:
        """POST /v1/mesh/devicenet/token — mint or refresh a signaling channel WebSocket token."""
        payload: dict[str, Any] = {}
        if terminal_id is not None:
            payload["terminal_id"] = terminal_id
        data = self._client._request(
            "POST",
            "/v1/mesh/devicenet/token",
            json=payload,
            accept_language=accept_language,
        )
        return MeshTokenResponse.model_validate(data)

    def list_mesh_devices(self, *, accept_language: str | None = None) -> list[MeshDevice]:
        """GET /v1/mesh/devicenet/devices — list own and policy-granted trusted peer devices."""
        data = self._client._request(
            "GET",
            "/v1/mesh/devicenet/devices",
            accept_language=accept_language,
        )
        return [MeshDevice.model_validate(item) for item in (data.get("devices") or [])]


class AsyncNodesResource(AsyncResource):
    """Asynchronous client for DeviceNet nodes, one-time pairing, and mesh wire endpoints."""

    async def list(
        self,
        *,
        status: NodeStatus | None = None,
        ids: Iterable[str] | str | None = None,
        owner_id: str | None = None,
        device_net_id: str | None = None,
        terminal_id: str | None = None,
        accept_language: str | None = None,
    ) -> list[Node]:
        """GET /v1/nodes — list visible nodes filtered by status, IDs, owner, device_net_id, or terminal_id."""
        data = await self._client._request(
            "GET",
            "/v1/nodes",
            params=_list_nodes_params(status, ids, owner_id, device_net_id, terminal_id),
            accept_language=accept_language,
        )
        return [Node.model_validate(item) for item in (data.get("nodes") or [])]

    async def get(self, node_id: str, *, accept_language: str | None = None) -> Node:
        """GET /v1/nodes/{id} — fetch node detail by UUID."""
        data = await self._client._request(
            "GET",
            f"/v1/nodes/{quote_segment(node_id)}",
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    async def update(
        self,
        node_id: str,
        *,
        display_name: str | None = None,
        capabilities: list[str] | None = None,
        allow_remote_access: bool | None = None,
        derp_public_key: str | None = None,
        extra: dict[str, Any] | None = None,
        accept_language: str | None = None,
    ) -> Node:
        """PATCH /v1/nodes/{id} — update node display name, capabilities, access, DERP key, or metadata."""
        data = await self._client._request(
            "PATCH",
            f"/v1/nodes/{quote_segment(node_id)}",
            json=_update_node_payload(
                display_name, capabilities, allow_remote_access, derp_public_key, extra
            ),
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    async def set_remote_access(
        self,
        node_id: str,
        allow_remote_access: bool,
        *,
        accept_language: str | None = None,
    ) -> Node:
        """PUT /v1/nodes/{id}/access — toggle persisted allow_remote_access flag."""
        data = await self._client._request(
            "PUT",
            f"/v1/nodes/{quote_segment(node_id)}/access",
            json={"allow_remote_access": allow_remote_access},
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    async def archive(self, node_id: str, *, accept_language: str | None = None) -> Node:
        """POST /v1/nodes/{id}/archive — archive a node (soft-retire; never hard-deleted)."""
        data = await self._client._request(
            "POST",
            f"/v1/nodes/{quote_segment(node_id)}/archive",
            accept_language=accept_language,
        )
        return Node.model_validate(data)

    async def start_pairing(
        self,
        *,
        ttl_seconds: int | None = None,
        user_id: str | None = None,
        external_id: str | None = None,
        auth_provider: str | None = None,
        accept_language: str | None = None,
    ) -> PairingCode:
        """POST /v1/pair/start — generate a short-lived one-time pairing code (supports admin delegation)."""
        data = await self._client._request(
            "POST",
            "/v1/pair/start",
            json=_start_pairing_payload(ttl_seconds, user_id, external_id, auth_provider),
            accept_language=accept_language,
        )
        return PairingCode.model_validate(data)

    async def exchange_pairing(
        self,
        code: str,
        *,
        node_id: str | None = None,
        ttl_seconds: int | None = None,
        accept_language: str | None = None,
    ) -> PairExchangeResponse:
        """POST /v1/pair/exchange — redeem a one-time pairing code for a signed node JWT."""
        data = await self._client._request(
            "POST",
            "/v1/pair/exchange",
            json=_exchange_pairing_payload(code, node_id, ttl_seconds),
            auth=False,
            accept_language=accept_language,
        )
        return PairExchangeResponse.model_validate(data)

    async def complete_pairing(
        self,
        code: str,
        *,
        node_id: str | None = None,
        ttl_seconds: int | None = None,
        accept_language: str | None = None,
    ) -> PairExchangeResponse:
        """POST /v1/pair/complete — redeem a one-time pairing code for a signed node JWT."""
        data = await self._client._request(
            "POST",
            "/v1/pair/complete",
            json=_exchange_pairing_payload(code, node_id, ttl_seconds),
            auth=False,
            accept_language=accept_language,
        )
        return PairExchangeResponse.model_validate(data)

    async def mesh_challenge(self, *, accept_language: str | None = None) -> dict[str, Any]:
        """POST /v1/mesh/devicenet/challenge — request a single-use Ed25519 challenge nonce."""
        return await self._client._request(
            "POST",
            "/v1/mesh/devicenet/challenge",
            json={},
            accept_language=accept_language,
        )

    async def mesh_register(
        self,
        payload: dict[str, Any],
        *,
        accept_language: str | None = None,
    ) -> dict[str, Any]:
        """POST /v1/mesh/devicenet/register — register a node (supports derp_public_key and allow_remote_access)."""
        return await self._client._request(
            "POST",
            "/v1/mesh/devicenet/register",
            json=payload,
            accept_language=accept_language,
        )

    async def mesh_ready(
        self,
        terminal_id: str,
        boot_id: str,
        *,
        derp_public_key: str | None = None,
        accept_language: str | None = None,
    ) -> OkResponse:
        """POST /v1/mesh/devicenet/ready — heartbeat ready and optionally update derp_public_key."""
        payload: dict[str, Any] = {"terminal_id": terminal_id, "boot_id": boot_id}
        if derp_public_key is not None:
            payload["derp_public_key"] = derp_public_key
        data = await self._client._request(
            "POST",
            "/v1/mesh/devicenet/ready",
            json=payload,
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    async def mesh_update_endpoints(
        self,
        terminal_id: str,
        boot_id: str,
        endpoints: list[str],
        *,
        derp_public_key: str | None = None,
        accept_language: str | None = None,
    ) -> OkResponse:
        """POST /v1/mesh/devicenet/endpoints — update endpoints and optionally update derp_public_key."""
        payload: dict[str, Any] = {
            "terminal_id": terminal_id,
            "boot_id": boot_id,
            "endpoints": endpoints,
        }
        if derp_public_key is not None:
            payload["derp_public_key"] = derp_public_key
        data = await self._client._request(
            "POST",
            "/v1/mesh/devicenet/endpoints",
            json=payload,
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    async def mesh_token(
        self,
        terminal_id: str | None = None,
        *,
        accept_language: str | None = None,
    ) -> MeshTokenResponse:
        """POST /v1/mesh/devicenet/token — mint or refresh a signaling channel WebSocket token."""
        payload: dict[str, Any] = {}
        if terminal_id is not None:
            payload["terminal_id"] = terminal_id
        data = await self._client._request(
            "POST",
            "/v1/mesh/devicenet/token",
            json=payload,
            accept_language=accept_language,
        )
        return MeshTokenResponse.model_validate(data)

    async def list_mesh_devices(self, *, accept_language: str | None = None) -> list[MeshDevice]:
        """GET /v1/mesh/devicenet/devices — list own and policy-granted trusted peer devices."""
        data = await self._client._request(
            "GET",
            "/v1/mesh/devicenet/devices",
            accept_language=accept_language,
        )
        return [MeshDevice.model_validate(item) for item in (data.get("devices") or [])]
