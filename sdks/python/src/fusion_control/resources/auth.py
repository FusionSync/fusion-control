"""Auth resource sub-client (/v1/auth/*)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fusion_control.models import (
    AuthTokenResponse,
    DeviceAuthApproveResponse,
    DeviceAuthStartResponse,
    OkResponse,
    PreAuthKey,
    SetupStatus,
    User,
)
from fusion_control.resources._base import (
    AsyncResource,
    SyncResource,
    clean_params,
    quote_segment,
)


def _setup_payload(username: str, password: str, display_name: str | None) -> dict[str, Any]:
    payload: dict[str, Any] = {"username": username, "password": password}
    if display_name is not None:
        payload["displayName"] = display_name
    return payload


def _create_key_payload(
    label: str | None,
    reusable: bool,
    expires_in_seconds: int | None,
    expires_at: datetime | str | None,
    user_id: str | None,
    external_id: str | None = None,
    auth_provider: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"reusable": reusable}
    if label is not None:
        payload["label"] = label
    if expires_in_seconds is not None:
        payload["expires_in_seconds"] = expires_in_seconds
    if expires_at is not None:
        payload["expires_at"] = (
            expires_at.isoformat() if isinstance(expires_at, datetime) else expires_at
        )
    if user_id is not None:
        payload["user_id"] = user_id
    if external_id is not None:
        payload["external_id"] = external_id
    if auth_provider is not None:
        payload["auth_provider"] = auth_provider
    return payload


class AuthResource(SyncResource):
    """Synchronous client for standalone and third-party authentication endpoints."""

    def setup_status(self, *, accept_language: str | None = None) -> SetupStatus:
        """GET /v1/auth/setup-status — check whether initial admin has been created."""
        data = self._client._request(
            "GET",
            "/v1/auth/setup-status",
            auth=False,
            accept_language=accept_language,
        )
        return SetupStatus.model_validate(data)

    def setup(
        self,
        username: str,
        password: str,
        *,
        display_name: str | None = None,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/setup — initialize the first local admin user."""
        data = self._client._request(
            "POST",
            "/v1/auth/setup",
            json=_setup_payload(username, password, display_name),
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    def login(
        self,
        username: str,
        password: str,
        *,
        device_name: str | None = None,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/login — authenticate a local user with username and password."""
        payload: dict[str, Any] = {"username": username, "password": password}
        if device_name is not None:
            payload["device_name"] = device_name
        data = self._client._request(
            "POST",
            "/v1/auth/login",
            json=payload,
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    def refresh(
        self,
        refresh_token: str,
        *,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/refresh — rotate refresh token and issue fresh session tokens."""
        data = self._client._request(
            "POST",
            "/v1/auth/refresh",
            json={"refresh_token": refresh_token},
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    def logout(
        self,
        *,
        refresh_token: str | None = None,
        all_sessions: bool = False,
        accept_language: str | None = None,
    ) -> OkResponse:
        """POST /v1/auth/logout — revoke refresh token family or all caller sessions."""
        payload: dict[str, Any] = {}
        if refresh_token is not None:
            payload["refresh_token"] = refresh_token
        if all_sessions:
            payload["all"] = True
        data = self._client._request(
            "POST",
            "/v1/auth/logout",
            json=payload,
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    def start_device_auth(
        self,
        *,
        client_name: str | None = None,
        scope: str | None = None,
        accept_language: str | None = None,
    ) -> DeviceAuthStartResponse:
        """POST /v1/auth/device/start — start RFC 8628 browser one-click authorization."""
        payload: dict[str, Any] = {}
        if client_name is not None:
            payload["client_name"] = client_name
        if scope is not None:
            payload["scope"] = scope
        data = self._client._request(
            "POST",
            "/v1/auth/device/start",
            json=payload,
            auth=False,
            accept_language=accept_language,
        )
        return DeviceAuthStartResponse.model_validate(data)

    def poll_device_auth(
        self,
        device_code: str,
        *,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/device/poll — poll RFC 8628 device authorization status."""
        data = self._client._request(
            "POST",
            "/v1/auth/device/poll",
            json={"device_code": device_code},
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    def approve_device_auth(
        self,
        user_code: str,
        *,
        approve: bool = True,
        accept_language: str | None = None,
    ) -> DeviceAuthApproveResponse:
        """POST /v1/auth/device/approve — approve or deny a pending user_code."""
        data = self._client._request(
            "POST",
            "/v1/auth/device/approve",
            json={"user_code": user_code, "approve": approve},
            accept_language=accept_language,
        )
        return DeviceAuthApproveResponse.model_validate(data)

    def create_preauth_key(
        self,
        *,
        label: str | None = None,
        reusable: bool = False,
        expires_in_seconds: int | None = None,
        expires_at: datetime | str | None = None,
        user_id: str | None = None,
        external_id: str | None = None,
        auth_provider: str | None = None,
        accept_language: str | None = None,
    ) -> PreAuthKey:
        """POST /v1/auth/keys — create a persistent hashed device pre-auth key."""
        data = self._client._request(
            "POST",
            "/v1/auth/keys",
            json=_create_key_payload(
                label,
                reusable,
                expires_in_seconds,
                expires_at,
                user_id,
                external_id=external_id,
                auth_provider=auth_provider,
            ),
            accept_language=accept_language,
        )
        return PreAuthKey.model_validate(data)

    def list_preauth_keys(
        self,
        *,
        user_id: str | None = None,
        accept_language: str | None = None,
    ) -> list[PreAuthKey]:
        """GET /v1/auth/keys — list device pre-auth keys."""
        data = self._client._request(
            "GET",
            "/v1/auth/keys",
            params=clean_params({"user_id": user_id}),
            accept_language=accept_language,
        )
        return [PreAuthKey.model_validate(item) for item in (data.get("keys") or [])]

    def revoke_preauth_key(
        self,
        key_id: str,
        *,
        accept_language: str | None = None,
    ) -> OkResponse:
        """DELETE /v1/auth/keys/{id} — revoke a device pre-auth key."""
        data = self._client._request(
            "DELETE",
            f"/v1/auth/keys/{quote_segment(key_id)}",
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    def exchange_preauth_key(
        self,
        preauth_key: str,
        *,
        device_name: str | None = None,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/preauth — exchange a pre-auth key for an access/refresh token pair."""
        payload: dict[str, Any] = {"preauth_key": preauth_key}
        if device_name is not None:
            payload["device_name"] = device_name
        data = self._client._request(
            "POST",
            "/v1/auth/preauth",
            json=payload,
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    def exchange_external_token(
        self,
        external_token: str,
        *,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/exchange — exchange a third-party token for a fusion-control session."""
        data = self._client._request(
            "POST",
            "/v1/auth/exchange",
            json={"external_token": external_token},
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    def me(self, *, accept_language: str | None = None) -> User:
        """GET /v1/auth/me — retrieve the authenticated user profile."""
        data = self._client._request(
            "GET",
            "/v1/auth/me",
            accept_language=accept_language,
        )
        return User.model_validate(data)

    def change_password(
        self,
        old_password: str,
        new_password: str,
        *,
        accept_language: str | None = None,
    ) -> OkResponse:
        """PUT /v1/auth/password — change the current local user's password."""
        data = self._client._request(
            "PUT",
            "/v1/auth/password",
            json={"oldPassword": old_password, "newPassword": new_password},
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)


class AsyncAuthResource(AsyncResource):
    """Asynchronous client for standalone and third-party authentication endpoints."""

    async def setup_status(self, *, accept_language: str | None = None) -> SetupStatus:
        """GET /v1/auth/setup-status — check whether initial admin has been created."""
        data = await self._client._request(
            "GET",
            "/v1/auth/setup-status",
            auth=False,
            accept_language=accept_language,
        )
        return SetupStatus.model_validate(data)

    async def setup(
        self,
        username: str,
        password: str,
        *,
        display_name: str | None = None,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/setup — initialize the first local admin user."""
        data = await self._client._request(
            "POST",
            "/v1/auth/setup",
            json=_setup_payload(username, password, display_name),
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    async def login(
        self,
        username: str,
        password: str,
        *,
        device_name: str | None = None,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/login — authenticate a local user with username and password."""
        payload: dict[str, Any] = {"username": username, "password": password}
        if device_name is not None:
            payload["device_name"] = device_name
        data = await self._client._request(
            "POST",
            "/v1/auth/login",
            json=payload,
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    async def refresh(
        self,
        refresh_token: str,
        *,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/refresh — rotate refresh token and issue fresh session tokens."""
        data = await self._client._request(
            "POST",
            "/v1/auth/refresh",
            json={"refresh_token": refresh_token},
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    async def logout(
        self,
        *,
        refresh_token: str | None = None,
        all_sessions: bool = False,
        accept_language: str | None = None,
    ) -> OkResponse:
        """POST /v1/auth/logout — revoke refresh token family or all caller sessions."""
        payload: dict[str, Any] = {}
        if refresh_token is not None:
            payload["refresh_token"] = refresh_token
        if all_sessions:
            payload["all"] = True
        data = await self._client._request(
            "POST",
            "/v1/auth/logout",
            json=payload,
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    async def start_device_auth(
        self,
        *,
        client_name: str | None = None,
        scope: str | None = None,
        accept_language: str | None = None,
    ) -> DeviceAuthStartResponse:
        """POST /v1/auth/device/start — start RFC 8628 browser one-click authorization."""
        payload: dict[str, Any] = {}
        if client_name is not None:
            payload["client_name"] = client_name
        if scope is not None:
            payload["scope"] = scope
        data = await self._client._request(
            "POST",
            "/v1/auth/device/start",
            json=payload,
            auth=False,
            accept_language=accept_language,
        )
        return DeviceAuthStartResponse.model_validate(data)

    async def poll_device_auth(
        self,
        device_code: str,
        *,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/device/poll — poll RFC 8628 device authorization status."""
        data = await self._client._request(
            "POST",
            "/v1/auth/device/poll",
            json={"device_code": device_code},
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    async def approve_device_auth(
        self,
        user_code: str,
        *,
        approve: bool = True,
        accept_language: str | None = None,
    ) -> DeviceAuthApproveResponse:
        """POST /v1/auth/device/approve — approve or deny a pending user_code."""
        data = await self._client._request(
            "POST",
            "/v1/auth/device/approve",
            json={"user_code": user_code, "approve": approve},
            accept_language=accept_language,
        )
        return DeviceAuthApproveResponse.model_validate(data)

    async def create_preauth_key(
        self,
        *,
        label: str | None = None,
        reusable: bool = False,
        expires_in_seconds: int | None = None,
        expires_at: datetime | str | None = None,
        user_id: str | None = None,
        external_id: str | None = None,
        auth_provider: str | None = None,
        accept_language: str | None = None,
    ) -> PreAuthKey:
        """POST /v1/auth/keys — create a persistent hashed device pre-auth key."""
        data = await self._client._request(
            "POST",
            "/v1/auth/keys",
            json=_create_key_payload(
                label,
                reusable,
                expires_in_seconds,
                expires_at,
                user_id,
                external_id=external_id,
                auth_provider=auth_provider,
            ),
            accept_language=accept_language,
        )
        return PreAuthKey.model_validate(data)

    async def list_preauth_keys(
        self,
        *,
        user_id: str | None = None,
        accept_language: str | None = None,
    ) -> list[PreAuthKey]:
        """GET /v1/auth/keys — list device pre-auth keys."""
        data = await self._client._request(
            "GET",
            "/v1/auth/keys",
            params=clean_params({"user_id": user_id}),
            accept_language=accept_language,
        )
        return [PreAuthKey.model_validate(item) for item in (data.get("keys") or [])]

    async def revoke_preauth_key(
        self,
        key_id: str,
        *,
        accept_language: str | None = None,
    ) -> OkResponse:
        """DELETE /v1/auth/keys/{id} — revoke a device pre-auth key."""
        data = await self._client._request(
            "DELETE",
            f"/v1/auth/keys/{quote_segment(key_id)}",
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)

    async def exchange_preauth_key(
        self,
        preauth_key: str,
        *,
        device_name: str | None = None,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/preauth — exchange a pre-auth key for an access/refresh token pair."""
        payload: dict[str, Any] = {"preauth_key": preauth_key}
        if device_name is not None:
            payload["device_name"] = device_name
        data = await self._client._request(
            "POST",
            "/v1/auth/preauth",
            json=payload,
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    async def exchange_external_token(
        self,
        external_token: str,
        *,
        accept_language: str | None = None,
    ) -> AuthTokenResponse:
        """POST /v1/auth/exchange — exchange a third-party token for a fusion-control session."""
        data = await self._client._request(
            "POST",
            "/v1/auth/exchange",
            json={"external_token": external_token},
            auth=False,
            accept_language=accept_language,
        )
        return AuthTokenResponse.model_validate(data)

    async def me(self, *, accept_language: str | None = None) -> User:
        """GET /v1/auth/me — retrieve the authenticated user profile."""
        data = await self._client._request(
            "GET",
            "/v1/auth/me",
            accept_language=accept_language,
        )
        return User.model_validate(data)

    async def change_password(
        self,
        old_password: str,
        new_password: str,
        *,
        accept_language: str | None = None,
    ) -> OkResponse:
        """PUT /v1/auth/password — change the current local user's password."""
        data = await self._client._request(
            "PUT",
            "/v1/auth/password",
            json={"oldPassword": old_password, "newPassword": new_password},
            accept_language=accept_language,
        )
        return OkResponse.model_validate(data)
