"""HMAC-SHA256 webhook signature verifier matching fusion-control's Go verifier."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Callable, Mapping
from typing import Any

from fusion_control.models import WebhookEvent, WebhookEventType

HEADER_WEBHOOK_ID = "X-Fusion-Webhook-Id"
HEADER_WEBHOOK_TIMESTAMP = "X-Fusion-Webhook-Timestamp"
HEADER_WEBHOOK_SIGNATURE = "X-Fusion-Webhook-Signature"

WEBHOOK_EVENT_TYPES: tuple[WebhookEventType, ...] = (
    "node.registered",
    "node.online",
    "node.offline",
    "node.archived",
    "policy.changed",
    "connection.opened",
    "connection.closed",
    "webhook.test",
)


class WebhookVerificationError(ValueError):
    """Raised when webhook signature verification or payload decoding fails."""


class WebhookTimestampSkewError(WebhookVerificationError):
    """Raised when webhook timestamp exceeds the allowed clock skew window."""


class HMACWebhookVerifier:
    """Verifies inbound signed fusion-control webhooks using HMAC-SHA256.

    Signature algorithm matches Go ``controlv1.HMACWebhookVerifier`` byte-for-byte:
    ``hex(HMAC-SHA256(secret, "<timestamp>.<body>"))``.
    """

    def __init__(
        self,
        secret: str | bytes,
        *,
        max_skew_seconds: float = 300.0,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._secret = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        self._max_skew_seconds = max_skew_seconds
        self._now_fn = now_fn or time.time

    def sign(self, timestamp: str, body: str | bytes) -> str:
        """Compute lowercase hex HMAC-SHA256 signature for ``<timestamp>.<body>``."""
        raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        mac = hmac.new(self._secret, digestmod=hashlib.sha256)
        mac.update(timestamp.encode("utf-8"))
        mac.update(b".")
        mac.update(raw)
        return mac.hexdigest()

    def verify(
        self,
        event_id: str | None,
        timestamp: str | None,
        signature: str | None,
        body: str | bytes,
    ) -> WebhookEvent:
        """Verify timestamp freshness and HMAC-SHA256 signature and decode WebhookEvent."""
        ts = (timestamp or "").strip()
        sig = (signature or "").strip()
        if not ts or not sig:
            raise WebhookVerificationError("missing webhook timestamp or signature")
        try:
            ts_unix = int(ts)
        except ValueError as exc:
            raise WebhookVerificationError("invalid webhook timestamp") from exc

        if self._max_skew_seconds > 0:
            skew = abs(self._now_fn() - float(ts_unix))
            if skew > self._max_skew_seconds:
                raise WebhookTimestampSkewError("webhook timestamp outside allowed window")

        expected = self.sign(ts, body)
        if not hmac.compare_digest(expected, sig):
            raise WebhookVerificationError("invalid webhook signature")

        raw_text = body.decode("utf-8") if isinstance(body, bytes) else body
        try:
            payload: dict[str, Any] = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise WebhookVerificationError(f"failed to decode webhook event: {exc}") from exc

        if not payload.get("id") and event_id:
            payload["id"] = event_id
        return WebhookEvent.model_validate(payload)

    def verify_headers(
        self,
        headers: Mapping[str, str],
        body: str | bytes,
    ) -> WebhookEvent:
        """Verify a webhook request by extracting ``X-Fusion-Webhook-*`` headers."""
        lower = {k.lower(): v for k, v in headers.items()}
        return self.verify(
            lower.get(HEADER_WEBHOOK_ID.lower()),
            lower.get(HEADER_WEBHOOK_TIMESTAMP.lower()),
            lower.get(HEADER_WEBHOOK_SIGNATURE.lower()),
            body,
        )
