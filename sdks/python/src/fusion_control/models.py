"""Strongly typed Pydantic v2 models matching the fusion-control v2 API contract."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

PlatformRole = Literal["admin", "member"]
UserStatus = Literal["active", "disabled"]
NodeStatus = Literal["active", "archived"]
RelayKind = Literal["derp", "stun", "turn"]
PathKind = Literal["lan", "p2p", "turn", "derp", "relay"]
ConnectionStatus = Literal["active", "closed", "rejected"]
PolicySource = Literal["admin", "external", "owner"]
PolicySubjectType = Literal["user", "any"]
PolicyResourceType = str
PolicyEffect = Literal["allow", "deny"]
WebhookEventType = Literal[
    "node.registered",
    "node.online",
    "node.offline",
    "node.archived",
    "policy.changed",
    "connection.opened",
    "connection.closed",
    "webhook.test",
]
WebhookDeliveryStatus = Literal["pending", "retrying", "delivered", "dead_letter"]


class FusionModel(BaseModel):
    """Base Pydantic model with camelCase alias support and forward-compatible extra fields."""

    model_config = ConfigDict(
        populate_by_name=True,
        extra="allow",
    )


class HealthStatus(FusionModel):
    """Response from GET /healthz or GET /readyz."""

    status: str


class OkResponse(FusionModel):
    """Generic acknowledgement response returned by mutating endpoints."""

    ok: bool


# ---------------------------------------------------------------------------
# 1. Auth & 2. Users
# ---------------------------------------------------------------------------


class SetupStatus(FusionModel):
    """Response from GET /v1/auth/setup-status."""

    initialized: bool


class User(FusionModel):
    """Platform identity returned by /v1/auth/* and /v1/users/*."""

    id: str
    auth_provider: str = Field(alias="authProvider")
    auth_subject: str = Field(alias="authSubject")
    username: str | None = None
    platform_role: PlatformRole = Field(alias="platformRole")
    display_name: str = Field(default="", alias="displayName")
    status: UserStatus
    extra: dict[str, Any] = Field(default_factory=dict)
    created_by: str | None = Field(default=None, alias="createdBy")
    updated_by: str | None = Field(default=None, alias="updatedBy")
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")

    @field_validator("extra", mode="before")
    @classmethod
    def _coerce_extra(cls, value: Any) -> dict[str, Any]:
        return {} if value is None else value


class AuthTokenResponse(FusionModel):
    """Response from /v1/auth/setup, /v1/auth/login, /v1/auth/refresh, /v1/auth/device/poll, /v1/auth/preauth, /v1/auth/exchange."""

    access_token: str | None = None
    token: str
    refresh_token: str | None = None
    expires_in: int | None = None
    token_type: str | None = None
    expires_at: datetime = Field(alias="expiresAt")
    user: User


class DeviceAuthStartResponse(FusionModel):
    """Response from POST /v1/auth/device/start (RFC 8628)."""

    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    expires_in: int
    interval: int


class DeviceAuthApproveResponse(FusionModel):
    """Response from POST /v1/auth/device/approve."""

    ok: bool
    status: str
    user_code: str


class PreAuthKey(FusionModel):
    """Persistent device pre-auth key returned by /v1/auth/keys."""

    id: str
    user_id: str
    label: str = ""
    prefix: str
    reusable: bool = False
    expires_at: datetime | None = None
    used_count: int = 0
    revoked_at: datetime | None = None
    created_at: datetime
    key: str | None = None


# ---------------------------------------------------------------------------
# 3. Nodes & Pairing
# ---------------------------------------------------------------------------


class PairingCode(FusionModel):
    """One-time pairing code returned by POST /v1/pair/start."""

    code: str
    expires_at: datetime = Field(alias="expiresAt")


class PairExchangeResponse(FusionModel):
    """Signed node JWT bundle returned by POST /v1/pair/exchange or /v1/pair/complete."""

    access_token: str | None = None
    token: str
    refresh_token: str | None = None
    expires_in: int | None = None
    token_type: str | None = None
    tenant_id: str = Field(alias="tenantId")
    user_id: str = Field(alias="userId")
    subject: str = ""
    expires_at: datetime = Field(alias="expiresAt")
    user: User | None = None


class Node(FusionModel):
    """Cryptographic DeviceNet node combined with live presence metadata."""

    id: str
    device_net_id: str = Field(alias="deviceNetId")
    public_key: str = Field(alias="publicKey")
    derp_public_key: str | None = Field(default=None, alias="derpPublicKey")
    owner_id: str = Field(alias="ownerId")
    display_name: str = Field(default="", alias="displayName")
    capabilities: list[str] = Field(default_factory=list)
    status: NodeStatus
    allow_remote_access: bool = Field(default=True, alias="allowRemoteAccess")
    revocation_epoch: int = Field(default=1, alias="revocationEpoch")
    presence: str = ""
    boot_id: str | None = Field(default=None, alias="bootId")
    endpoints: list[str] = Field(default_factory=list)
    last_seen_at: datetime | None = Field(default=None, alias="lastSeenAt")
    extra: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")

    @field_validator("capabilities", "endpoints", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return [] if value is None else value

    @field_validator("extra", mode="before")
    @classmethod
    def _coerce_extra(cls, value: Any) -> dict[str, Any]:
        return {} if value is None else value


class MeshControlPlane(FusionModel):
    """WebSocket signaling channel credentials returned by /v1/mesh/devicenet/token or /register."""

    websocket_url: str
    token: str
    expires_at: datetime


class MeshTokenResponse(FusionModel):
    """Response from POST /v1/mesh/devicenet/token."""

    control_plane: MeshControlPlane


class MeshGrantedPolicySummary(FusionModel):
    """Active policy grant summary attached to a peer device listing."""

    domain: str
    action: str
    effect: PolicyEffect
    source: PolicySource
    conditions: dict[str, Any] = Field(default_factory=dict)
    expires_at: datetime | None = None


class MeshDevice(FusionModel):
    """Visible peer device returned by GET /v1/mesh/devicenet/devices."""

    node_id: str | None = None
    terminal_id: str
    device_net_id: str
    public_key: str | None = None
    derp_public_key: str | None = None
    owner_user_id: str | None = None
    is_owned: bool = False
    kind: str = ""
    display_name: str = ""
    hostname: str = ""
    capabilities: list[str] = Field(default_factory=list)
    online: bool = False
    presence: str = ""
    allow_remote_access: bool = True
    revocation_epoch: int = 1
    granted_policies: list[MeshGrantedPolicySummary] = Field(default_factory=list)
    endpoints: list[str] = Field(default_factory=list)

    @field_validator("capabilities", "endpoints", "granted_policies", mode="before")
    @classmethod
    def _coerce_mesh_lists(cls, value: Any) -> list[Any]:
        return [] if value is None else value


# ---------------------------------------------------------------------------
# 4. Relays
# ---------------------------------------------------------------------------


class RelayAuthConfig(FusionModel):
    """Secret credentials encrypted at rest into relay_endpoints.auth_config."""

    shared_secret: str | None = Field(default=None, alias="sharedSecret")
    username: str | None = None
    credential: str | None = None


class RelayEndpoint(FusionModel):
    """DERP, STUN, or TURN relay endpoint returned by /v1/relays."""

    id: str
    name: str
    kind: RelayKind
    endpoint: str
    region: str
    has_auth_config: bool = Field(alias="hasAuthConfig")
    weight: int
    enabled: bool
    extra: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")

    @field_validator("extra", mode="before")
    @classmethod
    def _coerce_extra(cls, value: Any) -> dict[str, Any]:
        return {} if value is None else value


class RelayProbeResult(FusionModel):
    """Result from POST /v1/relays/{id}/probe."""

    healthy: bool
    latency_ms: int = Field(alias="latencyMs")
    checked_at: datetime = Field(alias="checkedAt")
    error: str = ""


# ---------------------------------------------------------------------------
# 5. Connections
# ---------------------------------------------------------------------------


class ConnectionRecord(FusionModel):
    """Append-only connection audit fact row returned by /v1/connections."""

    id: str
    started_at: datetime = Field(alias="startedAt")
    connection_id: str = Field(alias="connectionId")
    src_node_id: str = Field(alias="srcNodeId")
    src_owner_id: str = Field(alias="srcOwnerId")
    dst_node_id: str = Field(alias="dstNodeId")
    dst_owner_id: str = Field(alias="dstOwnerId")
    capability: str = ""
    path_kind: PathKind = Field(alias="pathKind")
    relay_endpoint: str = Field(default="", alias="relayEndpoint")
    rtt_ms: int | None = Field(default=None, alias="rttMs")
    status: ConnectionStatus
    close_reason: str = Field(default="", alias="closeReason")
    ended_at: datetime | None = Field(default=None, alias="endedAt")


class ConnectionList(FusionModel):
    """Paginated response from GET /v1/connections."""

    connections: list[ConnectionRecord] = Field(default_factory=list)
    total: int = 0

    @field_validator("connections", mode="before")
    @classmethod
    def _coerce_connections(cls, value: Any) -> list[Any]:
        return [] if value is None else value


class ConnectionSummary(FusionModel):
    """Aggregated connection metrics returned by GET /v1/connections/summary."""

    total_count: int = Field(alias="totalCount")
    active_count: int = Field(alias="activeCount")
    closed_count: int = Field(alias="closedCount")
    rejected_count: int = Field(alias="rejectedCount")
    direct_count: int = Field(alias="directCount")
    relay_count: int = Field(alias="relayCount")
    direct_rate: float = Field(alias="directRate")
    relay_rate: float = Field(alias="relayRate")
    avg_rtt_ms: float = Field(alias="avgRttMs")


# ---------------------------------------------------------------------------
# 6. Policies, Capabilities & Tickets
# ---------------------------------------------------------------------------


class PolicyRule(FusionModel):
    """Source-prioritized ACL rule returned by /v1/policies."""

    id: str
    source: PolicySource
    domain: str
    subject_type: PolicySubjectType = Field(alias="subjectType")
    subject_id: str = Field(alias="subjectId")
    resource_type: PolicyResourceType = Field(alias="resourceType")
    resource_id: str = Field(alias="resourceId")
    action: str
    effect: PolicyEffect
    conditions: dict[str, Any] = Field(default_factory=dict)
    expires_at: datetime | None = Field(default=None, alias="expiresAt")
    extra: dict[str, Any] = Field(default_factory=dict)
    created_by: str | None = Field(default=None, alias="createdBy")
    updated_by: str | None = Field(default=None, alias="updatedBy")
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")

    @field_validator("conditions", "extra", mode="before")
    @classmethod
    def _coerce_dict(cls, value: Any) -> dict[str, Any]:
        return {} if value is None else value


class PolicyCapability(FusionModel):
    """Single action definition registered under a policy domain."""

    action: str
    label: str = ""
    description: str = ""
    conditions: list[str] = Field(default_factory=list)

    @field_validator("conditions", mode="before")
    @classmethod
    def _coerce_conditions(cls, value: Any) -> list[str]:
        return [] if value is None else value


class DomainCapabilities(FusionModel):
    """Registered permission domain and its capability dictionary."""

    domain: str
    description: str = ""
    capabilities: list[PolicyCapability] = Field(default_factory=list)

    @field_validator("capabilities", mode="before")
    @classmethod
    def _coerce_capabilities(cls, value: Any) -> list[Any]:
        return [] if value is None else value


class PolicyConditions(FusionModel):
    """Structured constraints resolved inside a signed policy ticket."""

    paths: list[str] = Field(default_factory=list)
    readonly: bool | None = None
    session_id: str | None = None
    session_ids: list[str] = Field(default_factory=list)
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_ports: list[str] = Field(default_factory=list)
    max_connections: int | None = None

    @field_validator("paths", "session_ids", "allowed_cidrs", "allowed_ports", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return [] if value is None else value


class PolicyTicketActionRule(FusionModel):
    """Resolved per-action authorization entry inside a signed policy ticket."""

    action: str
    effect: PolicyEffect
    reason: str = ""
    conditions: PolicyConditions = Field(default_factory=PolicyConditions)


class PolicyTicketClaims(FusionModel):
    """Ed25519 JWT payload returned alongside a signed policy ticket."""

    domain: str
    node_id: str
    owner_id: str
    is_owner: bool
    revocation_epoch: int | None = None
    subject_device_net_ids: list[str] = Field(default_factory=list)
    session_id: str | None = None
    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)
    conditions: PolicyConditions = Field(default_factory=PolicyConditions)
    rules: list[PolicyTicketActionRule] = Field(default_factory=list)
    domain_claims: dict[str, Any] = Field(default_factory=dict)
    sub: str | None = None
    jti: str | None = None
    iat: int | None = None
    exp: int | None = None

    @field_validator("allow", "deny", "rules", "subject_device_net_ids", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[Any]:
        return [] if value is None else value


class PolicyTicket(FusionModel):
    """Response from POST /v1/policy/ticket."""

    ticket: str
    public_key: str = Field(alias="publicKey")
    claims: PolicyTicketClaims


class PolicyPublicKey(FusionModel):
    """Response from GET /v1/policy/public-key."""

    public_key: str = Field(alias="publicKey")
    key_id: str | None = Field(default=None, alias="keyId")
    algorithm: str = "Ed25519"


# ---------------------------------------------------------------------------
# 7. Console Extension Navigation
# ---------------------------------------------------------------------------


class ConsoleModuleNav(FusionModel):
    """Console navigation entry registered by an embedded module."""

    id: str
    module: str
    group: str = ""
    label: str
    path: str
    icon: str = ""
    admin_only: bool = Field(default=False, alias="adminOnly")
    order: int = 0


# ---------------------------------------------------------------------------
# 8. Optional Compute Module APIs (requires FUSION_MODULE_COMPUTE=true)
# ---------------------------------------------------------------------------

InstanceProvider = Literal["supervisor_slot", "k8s_container", "cloud_vm"]
InstanceDesiredState = Literal["running", "stopped"]
InstancePhase = Literal["pending", "running", "suspended", "stopped", "error"]


class InstanceLimits(FusionModel):
    """Technical resource limits for a compute instance."""

    cpu_milli: int = 1000
    memory_mib: int = 1024
    pids: int = 256


class InstanceMount(FusionModel):
    """Domain-agnostic storage mount binding for a compute instance."""

    name: str
    source: str
    target: str = ""
    read_only: bool = False


class InstanceSpec(FusionModel):
    """Specification stored in instances.spec (compute module)."""

    profile: str | None = None
    limits: InstanceLimits = Field(default_factory=InstanceLimits)
    mounts: list[InstanceMount] = Field(default_factory=list)
    idle_suspend_seconds: int = 1800

    @field_validator("mounts", mode="before")
    @classmethod
    def _coerce_mounts(cls, value: Any) -> list[Any]:
        return [] if value is None else value


class Instance(FusionModel):
    """Compute instance returned by /v1/instances (optional compute module)."""

    id: str
    owner_id: str = Field(alias="ownerId")
    node_id: str | None = Field(default=None, alias="nodeId")
    provider: str
    provider_ref: str = Field(default="", alias="providerRef")
    desired_state: InstanceDesiredState = Field(alias="desiredState")
    phase: InstancePhase
    lease_epoch: int = Field(alias="leaseEpoch")
    spec: InstanceSpec = Field(default_factory=InstanceSpec)
    tunnel_base: str = Field(default="", alias="tunnelBase")
    extra: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")

    @field_validator("extra", mode="before")
    @classmethod
    def _coerce_extra(cls, value: Any) -> dict[str, Any]:
        return {} if value is None else value


class HostCapacity(FusionModel):
    """Southbound executor slot capacity reported on /v1/hosts (compute module)."""

    slots_total: int = Field(default=0, alias="slotsTotal")
    slots_used: int = Field(default=0, alias="slotsUsed")
    slots_warm: int = Field(default=0, alias="slotsWarm")
    active_turns: int = Field(default=0, alias="activeTurns")
    draining: bool = False
    isolation_level: str = Field(default="", alias="isolationLevel")
    memory_available_bytes: int = Field(default=0, alias="memoryAvailableBytes")


class HostNode(FusionModel):
    """Connected compute executor host returned by /v1/hosts (compute module)."""

    host_id: str = Field(alias="hostId")
    base_url: str = Field(alias="baseUrl")
    provider: str
    draining: bool = False
    capacity: HostCapacity = Field(default_factory=HostCapacity)
    memory_used_mib: int | None = Field(default=None, alias="memoryUsedMib")
    memory_cap_mib: int | None = Field(default=None, alias="memoryCapMib")
    last_heartbeat: datetime = Field(alias="lastHeartbeat")


# ---------------------------------------------------------------------------
# 9. Signed Async Webhooks (Admin-only)
# ---------------------------------------------------------------------------


class WebhookEvent(FusionModel):
    """Canonical signed webhook JSON envelope delivered by fusion-control."""

    id: str
    type: str
    occurred_at: datetime = Field(alias="occurredAt")
    subject: str
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("data", mode="before")
    @classmethod
    def _coerce_data(cls, value: Any) -> dict[str, Any]:
        return {} if value is None else value


class WebhookSubscription(FusionModel):
    """Persisted webhook subscription returned by /v1/webhooks."""

    id: str
    url: str
    events: list[str] = Field(default_factory=list)
    enabled: bool = True
    description: str = ""
    has_secret: bool = Field(default=True, alias="hasSecret")
    secret: str | None = None
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")

    @field_validator("events", mode="before")
    @classmethod
    def _coerce_events(cls, value: Any) -> list[str]:
        return [] if value is None else value


class WebhookDelivery(FusionModel):
    """Delivery attempt audit entry returned by /v1/webhooks/{id}/deliveries and /test."""

    id: str
    subscription_id: str = Field(alias="subscriptionId")
    event_id: str = Field(alias="eventId")
    event_type: str = Field(alias="eventType")
    status: WebhookDeliveryStatus
    attempt: int = 0
    http_status: int | None = Field(default=None, alias="httpStatus")
    error: str = ""
    next_retry_at: datetime | None = Field(default=None, alias="nextRetryAt")
    delivered_at: datetime | None = Field(default=None, alias="deliveredAt")
    created_at: datetime = Field(alias="createdAt")
