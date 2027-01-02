"""Webhooks resource sub-client (/v1/webhooks/*)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from fusion_control.models import (
    OkResponse,
    WebhookDelivery,
    WebhookSubscription,
)
from fusion_control.resources._base import (
    AsyncResource,
    SyncResource,
    clean_params,
    quote_segment,
)


def _create_webhook_payload(
    url: str,
    secret: str | None,
    events: Sequence[str] | None,
    enabled: bool | None,
    description: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"url": url}
    if secret is not None:
        payload["secret"] = secret
    if events is not None:
        payload["events"] = list(events)
    if enabled is not None:
        payload["enabled"] = enabled
    if description is not None:
        payload["description"] = description
    return payload


def _update_webhook_payload(
    url: str | None,
    secret: str | None,
    events: Sequence[str] | None,
    enabled: bool | None,
    description: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if url is not None:
        payload["url"] = url
    if secret is not None:
        payload["secret"] = secret
    if events is not None:
        payload["events"] = list(events)
    if enabled is not None:
        payload["enabled"] = enabled
    if description is not None:
        payload["description"] = description
    return payload


class WebhooksResource(SyncResource):
    """Synchronous client for admin-only signed webhook subscriptions."""

    def list(self, *, accept_language: str | None = None) -> list[WebhookSubscription]:
        """GET /v1/webhooks — list all webhook subscriptions."""
        data = self._client._request("GET", "/v1/webhooks", accept_language=accept_language)
        return [
            WebhookSubscription.model_validate(item) for item in (data.get("webhooks") or [])
        ]

    def create(
        self,
        url: str,
        *,
        secret: str | None = None,
        events: Sequence[str] | None = None,
        enabled: bool | None = None,
        description: str | None = None,
        accept_language: str | None = None,
    ) -> WebhookSubscription:
        """POST /v1/webhooks — create a signed webhook subscription."""
        data = self._client._request(
            "POST",
            "/v1/webhooks",
            json=_create_webhook_payload(url, secret, events, enabled, description),
            accept_language=accept_language,
        )
        return WebhookSubscription.model_validate(data)

    def update(
        self,
        webhook_id: str,
        *,
        url: str | None = None,
        secret: str | None = None,
        events: Sequence[str] | None = None,
        enabled: bool | None = None,
        description: str | None = None,
        accept_language: str | None = None,
    ) -> WebhookSubscription:
        """PATCH /v1/webhooks/{id} — update a webhook subscription."""
        data = self._client._request(
            "PATCH",
            f"/v1/webhooks/{quote_segment(webhook_id)}",
            json=_update_webhook_payload(url, secret, events, enabled, description),
            accept_language=accept_language,
        )
        return WebhookSubscription.model_validate(data)

    def delete(self, webhook_id: str, *, accept_language: str | None = None) -> OkResponse:
        """DELETE /v1/webhooks/{id} — delete a webhook subscription and its delivery logs."""
        data = self._client._request(
            "DELETE",
            f"/v1/webhooks/{quote_segment(webhook_id)}",
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    def test(self, webhook_id: str, *, accept_language: str | None = None) -> WebhookDelivery:
        """POST /v1/webhooks/{id}/test — send a signed webhook.test delivery synchronously."""
        data = self._client._request(
            "POST",
            f"/v1/webhooks/{quote_segment(webhook_id)}/test",
            accept_language=accept_language,
        )
        return WebhookDelivery.model_validate(data)

    def list_deliveries(
        self,
        webhook_id: str,
        *,
        limit: int | None = None,
        accept_language: str | None = None,
    ) -> list[WebhookDelivery]:
        """GET /v1/webhooks/{id}/deliveries — list recent delivery attempts."""
        data = self._client._request(
            "GET",
            f"/v1/webhooks/{quote_segment(webhook_id)}/deliveries",
            params=clean_params({"limit": limit}),
            accept_language=accept_language,
        )
        return [
            WebhookDelivery.model_validate(item) for item in (data.get("deliveries") or [])
        ]


class AsyncWebhooksResource(AsyncResource):
    """Asynchronous client for admin-only signed webhook subscriptions."""

    async def list(self, *, accept_language: str | None = None) -> list[WebhookSubscription]:
        """GET /v1/webhooks — list all webhook subscriptions."""
        data = await self._client._request("GET", "/v1/webhooks", accept_language=accept_language)
        return [
            WebhookSubscription.model_validate(item) for item in (data.get("webhooks") or [])
        ]

    async def create(
        self,
        url: str,
        *,
        secret: str | None = None,
        events: Sequence[str] | None = None,
        enabled: bool | None = None,
        description: str | None = None,
        accept_language: str | None = None,
    ) -> WebhookSubscription:
        """POST /v1/webhooks — create a signed webhook subscription."""
        data = await self._client._request(
            "POST",
            "/v1/webhooks",
            json=_create_webhook_payload(url, secret, events, enabled, description),
            accept_language=accept_language,
        )
        return WebhookSubscription.model_validate(data)

    async def update(
        self,
        webhook_id: str,
        *,
        url: str | None = None,
        secret: str | None = None,
        events: Sequence[str] | None = None,
        enabled: bool | None = None,
        description: str | None = None,
        accept_language: str | None = None,
    ) -> WebhookSubscription:
        """PATCH /v1/webhooks/{id} — update a webhook subscription."""
        data = await self._client._request(
            "PATCH",
            f"/v1/webhooks/{quote_segment(webhook_id)}",
            json=_update_webhook_payload(url, secret, events, enabled, description),
            accept_language=accept_language,
        )
        return WebhookSubscription.model_validate(data)

    async def delete(
        self, webhook_id: str, *, accept_language: str | None = None
    ) -> OkResponse:
        """DELETE /v1/webhooks/{id} — delete a webhook subscription and its delivery logs."""
        data = await self._client._request(
            "DELETE",
            f"/v1/webhooks/{quote_segment(webhook_id)}",
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    async def test(
        self, webhook_id: str, *, accept_language: str | None = None
    ) -> WebhookDelivery:
        """POST /v1/webhooks/{id}/test — send a signed webhook.test delivery synchronously."""
        data = await self._client._request(
            "POST",
            f"/v1/webhooks/{quote_segment(webhook_id)}/test",
            accept_language=accept_language,
        )
        return WebhookDelivery.model_validate(data)

    async def list_deliveries(
        self,
        webhook_id: str,
        *,
        limit: int | None = None,
        accept_language: str | None = None,
    ) -> list[WebhookDelivery]:
        """GET /v1/webhooks/{id}/deliveries — list recent delivery attempts."""
        data = await self._client._request(
            "GET",
            f"/v1/webhooks/{quote_segment(webhook_id)}/deliveries",
            params=clean_params({"limit": limit}),
            accept_language=accept_language,
        )
        return [
            WebhookDelivery.model_validate(item) for item in (data.get("deliveries") or [])
        ]
