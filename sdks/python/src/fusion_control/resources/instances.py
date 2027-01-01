"""Optional compute module resource sub-client (/v1/instances/* and /v1/hosts/*).

Available when fusion-control runs with FUSION_MODULE_COMPUTE=true.
"""

from __future__ import annotations

from typing import Any

from fusion_control.models import (
    HostNode,
    Instance,
    InstanceDesiredState,
    InstancePhase,
    InstanceSpec,
    OkResponse,
)
from fusion_control.resources._base import (
    AsyncResource,
    SyncResource,
    clean_params,
    quote_segment,
)


def _create_instance_payload(
    *,
    owner_id: str | None,
    node_id: str | None,
    provider: str | None,
    profile: str | None,
    desired_state: InstanceDesiredState | None,
    spec: InstanceSpec | dict[str, Any] | None,
    extra: dict[str, Any] | None,
    start_now: bool | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if owner_id is not None:
        payload["ownerId"] = owner_id
    if node_id is not None:
        payload["nodeId"] = node_id
    if provider is not None:
        payload["provider"] = provider
    if profile is not None:
        payload["profile"] = profile
    if desired_state is not None:
        payload["desiredState"] = desired_state
    if spec is not None:
        payload["spec"] = (
            spec.model_dump(by_alias=True, exclude_none=True)
            if isinstance(spec, InstanceSpec)
            else dict(spec)
        )
    if extra is not None:
        payload["extra"] = extra
    if start_now is not None:
        payload["startNow"] = start_now
    return payload


class InstancesResource(SyncResource):
    """Synchronous client for optional compute-module /v1/instances and /v1/hosts APIs."""

    def list(
        self,
        *,
        owner_id: str | None = None,
        phase: InstancePhase | None = None,
        provider: str | None = None,
        accept_language: str | None = None,
    ) -> list[Instance]:
        """GET /v1/instances — list compute instances (requires FUSION_MODULE_COMPUTE=true)."""
        data = self._client._request(
            "GET",
            "/v1/instances",
            params=clean_params({"owner_id": owner_id, "phase": phase, "provider": provider}),
            accept_language=accept_language,
        )
        return [Instance.model_validate(item) for item in (data.get("instances") or [])]

    def create(
        self,
        *,
        owner_id: str | None = None,
        node_id: str | None = None,
        provider: str | None = None,
        profile: str | None = None,
        desired_state: InstanceDesiredState | None = None,
        spec: InstanceSpec | dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        start_now: bool | None = None,
        accept_language: str | None = None,
    ) -> Instance:
        """POST /v1/instances — create a compute instance (compute module)."""
        data = self._client._request(
            "POST",
            "/v1/instances",
            json=_create_instance_payload(
                owner_id=owner_id,
                node_id=node_id,
                provider=provider,
                profile=profile,
                desired_state=desired_state,
                spec=spec,
                extra=extra,
                start_now=start_now,
            ),
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    def get(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """GET /v1/instances/{id} — fetch one compute instance (compute module)."""
        data = self._client._request(
            "GET",
            f"/v1/instances/{quote_segment(instance_id)}",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    def start(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """POST /v1/instances/{id}/start — start or wake an instance (compute module)."""
        data = self._client._request(
            "POST",
            f"/v1/instances/{quote_segment(instance_id)}/start",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    def suspend(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """POST /v1/instances/{id}/suspend — suspend an instance (compute module)."""
        data = self._client._request(
            "POST",
            f"/v1/instances/{quote_segment(instance_id)}/suspend",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    def stop(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """POST /v1/instances/{id}/stop — stop an instance (compute module)."""
        data = self._client._request(
            "POST",
            f"/v1/instances/{quote_segment(instance_id)}/stop",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    def delete(self, instance_id: str, *, accept_language: str | None = None) -> OkResponse:
        """DELETE /v1/instances/{id} — delete an instance and archive its linked node."""
        data = self._client._request(
            "DELETE",
            f"/v1/instances/{quote_segment(instance_id)}",
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    def list_hosts(self, *, accept_language: str | None = None) -> list[HostNode]:
        """GET /v1/hosts — list registered executor hosts (admin, compute module)."""
        data = self._client._request("GET", "/v1/hosts", accept_language=accept_language)
        return [HostNode.model_validate(item) for item in (data.get("hosts") or [])]

    def register_host(
        self,
        host_id: str,
        base_url: str,
        *,
        provider: str | None = None,
        accept_language: str | None = None,
    ) -> HostNode:
        """POST /v1/hosts/register — register an executor host (admin, compute module)."""
        payload: dict[str, Any] = {"hostId": host_id, "baseUrl": base_url}
        if provider is not None:
            payload["provider"] = provider
        data = self._client._request(
            "POST",
            "/v1/hosts/register",
            json=payload,
            accept_language=accept_language,
        )
        return HostNode.model_validate(data)


class AsyncInstancesResource(AsyncResource):
    """Asynchronous client for optional compute-module /v1/instances and /v1/hosts APIs."""

    async def list(
        self,
        *,
        owner_id: str | None = None,
        phase: InstancePhase | None = None,
        provider: str | None = None,
        accept_language: str | None = None,
    ) -> list[Instance]:
        """GET /v1/instances — list compute instances (requires FUSION_MODULE_COMPUTE=true)."""
        data = await self._client._request(
            "GET",
            "/v1/instances",
            params=clean_params({"owner_id": owner_id, "phase": phase, "provider": provider}),
            accept_language=accept_language,
        )
        return [Instance.model_validate(item) for item in (data.get("instances") or [])]

    async def create(
        self,
        *,
        owner_id: str | None = None,
        node_id: str | None = None,
        provider: str | None = None,
        profile: str | None = None,
        desired_state: InstanceDesiredState | None = None,
        spec: InstanceSpec | dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        start_now: bool | None = None,
        accept_language: str | None = None,
    ) -> Instance:
        """POST /v1/instances — create a compute instance (compute module)."""
        data = await self._client._request(
            "POST",
            "/v1/instances",
            json=_create_instance_payload(
                owner_id=owner_id,
                node_id=node_id,
                provider=provider,
                profile=profile,
                desired_state=desired_state,
                spec=spec,
                extra=extra,
                start_now=start_now,
            ),
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    async def get(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """GET /v1/instances/{id} — fetch one compute instance (compute module)."""
        data = await self._client._request(
            "GET",
            f"/v1/instances/{quote_segment(instance_id)}",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    async def start(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """POST /v1/instances/{id}/start — start or wake an instance (compute module)."""
        data = await self._client._request(
            "POST",
            f"/v1/instances/{quote_segment(instance_id)}/start",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    async def suspend(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """POST /v1/instances/{id}/suspend — suspend an instance (compute module)."""
        data = await self._client._request(
            "POST",
            f"/v1/instances/{quote_segment(instance_id)}/suspend",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    async def stop(self, instance_id: str, *, accept_language: str | None = None) -> Instance:
        """POST /v1/instances/{id}/stop — stop an instance (compute module)."""
        data = await self._client._request(
            "POST",
            f"/v1/instances/{quote_segment(instance_id)}/stop",
            accept_language=accept_language,
        )
        return Instance.model_validate(data)

    async def delete(self, instance_id: str, *, accept_language: str | None = None) -> OkResponse:
        """DELETE /v1/instances/{id} — delete an instance and archive its linked node."""
        data = await self._client._request(
            "DELETE",
            f"/v1/instances/{quote_segment(instance_id)}",
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    async def list_hosts(self, *, accept_language: str | None = None) -> list[HostNode]:
        """GET /v1/hosts — list registered executor hosts (admin, compute module)."""
        data = await self._client._request("GET", "/v1/hosts", accept_language=accept_language)
        return [HostNode.model_validate(item) for item in (data.get("hosts") or [])]

    async def register_host(
        self,
        host_id: str,
        base_url: str,
        *,
        provider: str | None = None,
        accept_language: str | None = None,
    ) -> HostNode:
        """POST /v1/hosts/register — register an executor host (admin, compute module)."""
        payload: dict[str, Any] = {"hostId": host_id, "baseUrl": base_url}
        if provider is not None:
            payload["provider"] = provider
        data = await self._client._request(
            "POST",
            "/v1/hosts/register",
            json=payload,
            accept_language=accept_language,
        )
        return HostNode.model_validate(data)
