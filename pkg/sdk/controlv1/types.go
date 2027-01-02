package controlv1

import (
	"encoding/json"
	"time"
)

// Canonical v1 clean connectivity REST routes served by fusion-control.
const (
	RouteHealthz = "/healthz"
	RouteReadyz  = "/readyz"
	RouteMetrics = "/metrics"

	// 1. Auth
	RouteAuthSetupStatus   = "/v1/auth/setup-status"
	RouteAuthSetup         = "/v1/auth/setup"
	RouteAuthLogin         = "/v1/auth/login"
	RouteAuthRefresh       = "/v1/auth/refresh"
	RouteAuthLogout        = "/v1/auth/logout"
	RouteAuthDeviceStart   = "/v1/auth/device/start"
	RouteAuthDevicePoll    = "/v1/auth/device/poll"
	RouteAuthDeviceApprove = "/v1/auth/device/approve"
	RouteAuthKeys          = "/v1/auth/keys"
	RouteAuthKey           = "/v1/auth/keys/{id}"
	RouteAuthPreAuth       = "/v1/auth/preauth"
	RouteAuthExchange      = "/v1/auth/exchange"
	RouteAuthMe            = "/v1/auth/me"
	RouteAuthPassword      = "/v1/auth/password"

	// 2. Users
	RouteUsers             = "/v1/users"
	RouteUser              = "/v1/users/{id}"
	RouteUserResetPassword = "/v1/users/{id}/reset-password"
	RouteUsersExternal     = "/v1/users/external"

	// 3. Nodes, Pairing & Signaling
	RouteNodes        = "/v1/nodes"
	RouteNode         = "/v1/nodes/{id}"
	RouteNodeAccess   = "/v1/nodes/{id}/access"
	RouteNodeArchive  = "/v1/nodes/{id}/archive"
	RoutePairStart    = "/v1/pair/start"
	RoutePairExchange = "/v1/pair/exchange"
	RoutePairComplete = "/v1/pair/complete"
	RouteSignalWS     = "/v1/signal/ws"

	// 4. Relays (DERP primary + STUN/TURN)
	RouteRelays     = "/v1/relays"
	RouteRelay      = "/v1/relays/{id}"
	RouteRelayProbe = "/v1/relays/{id}/probe"
	RouteDERPVerify = "/internal/derp/verify"

	// 5. Connections
	RouteConnections        = "/v1/connections"
	RouteConnectionsSummary = "/v1/connections/summary"
	RouteConnectionsReport  = "/v1/connections/report"

	// 6. Policies & Capabilities
	RoutePolicies           = "/v1/policies"
	RoutePolicy             = "/v1/policies/{id}"
	RoutePolicyCapabilities = "/v1/policy/capabilities"
	RoutePolicyPublicKey    = "/v1/policy/public-key"
	RoutePolicyTicket       = "/v1/policy/ticket"
	RoutePolicyTickets      = "/v1/policy/tickets"

	// 7. Console Extension Navigation
	RouteConsoleModules = "/v1/console/modules"

	// 8. Webhooks (Admin-only signed async event subscriptions)
	RouteWebhooks          = "/v1/webhooks"
	RouteWebhook           = "/v1/webhooks/{id}"
	RouteWebhookTest       = "/v1/webhooks/{id}/test"
	RouteWebhookDeliveries = "/v1/webhooks/{id}/deliveries"

	// 9. Optional Compute Module (enabled via FUSION_MODULE_COMPUTE=true)
	RouteInstances       = "/v1/instances"
	RouteInstance        = "/v1/instances/{id}"
	RouteInstanceStart   = "/v1/instances/{id}/start"
	RouteInstanceSuspend = "/v1/instances/{id}/suspend"
	RouteInstanceStop    = "/v1/instances/{id}/stop"
	RouteInstanceProxy   = "/v1/instances/{id}/proxy/{path}"
	RouteHosts           = "/v1/hosts"
	RouteHostsRegister   = "/v1/hosts/register"
	RouteHostsHeartbeat  = "/v1/hosts/heartbeat"
)

// Error is the JSON error body of every non-2xx response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// UserView represents a user record returned by /v1/auth/* and /v1/users/*.
type UserView struct {
	ID           string          `json:"id"`
	AuthProvider string          `json:"authProvider"`
	AuthSubject  string          `json:"authSubject"`
	Username     *string         `json:"username,omitempty"`
	PlatformRole string          `json:"platformRole"`
	DisplayName  string          `json:"displayName"`
	Status       string          `json:"status"`
	Extra        json.RawMessage `json:"extra,omitempty"`
	CreatedAt    time.Time       `json:"createdAt"`
	UpdatedAt    time.Time       `json:"updatedAt"`
}

// AuthTokenResponse is returned by /v1/auth/setup, /v1/auth/login, /v1/auth/refresh,
// /v1/auth/device/poll (approved), /v1/auth/preauth, and /v1/auth/exchange.
type AuthTokenResponse struct {
	AccessToken  string    `json:"access_token"`
	Token        string    `json:"token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresIn    int64     `json:"expires_in,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	ExpiresAt    time.Time `json:"expiresAt"`
	User         UserView  `json:"user"`
}

// DeviceAuthStartResponse is returned by POST /v1/auth/device/start (RFC 8628).
type DeviceAuthStartResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// PreAuthKeyView represents a persistent device pre-auth key (secret omitted after creation).
type PreAuthKeyView struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	Label     string     `json:"label"`
	Prefix    string     `json:"prefix"`
	Reusable  bool       `json:"reusable"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	UsedCount int        `json:"used_count"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	Key       string     `json:"key,omitempty"`
}

// NodeView is the northbound view of a DeviceNet node.
type NodeView struct {
	ID                string         `json:"id"`
	DeviceNetID       string         `json:"deviceNetId"`
	PublicKey         string         `json:"publicKey"`
	DERPPublicKey     string         `json:"derpPublicKey,omitempty"`
	OwnerID           string         `json:"ownerId"`
	DisplayName       string         `json:"displayName"`
	Capabilities      []string       `json:"capabilities"`
	Status            string         `json:"status"`
	AllowRemoteAccess bool           `json:"allowRemoteAccess"`
	RevocationEpoch   int64          `json:"revocationEpoch"`
	Presence          string         `json:"presence"`
	BootID            string         `json:"bootId,omitempty"`
	Endpoints         []string       `json:"endpoints,omitempty"`
	LastSeenAt        *time.Time     `json:"lastSeenAt,omitempty"`
	Extra             map[string]any `json:"extra,omitempty"`
	CreatedAt         time.Time      `json:"createdAt"`
	UpdatedAt         time.Time      `json:"updatedAt"`
}

// RelayView represents a relay_endpoints entry (derp, stun, or turn).
type RelayView struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Kind          string         `json:"kind"`
	Endpoint      string         `json:"endpoint"`
	Region        string         `json:"region"`
	HasAuthConfig bool           `json:"hasAuthConfig"`
	Weight        int            `json:"weight"`
	Enabled       bool           `json:"enabled"`
	Extra         map[string]any `json:"extra,omitempty"`
	CreatedAt     time.Time      `json:"createdAt"`
	UpdatedAt     time.Time      `json:"updatedAt"`
}

// RelayProbeResponse reports a live health probe against a DERP, STUN, or TURN relay.
type RelayProbeResponse struct {
	Healthy   bool      `json:"healthy"`
	LatencyMs int64     `json:"latencyMs"`
	CheckedAt time.Time `json:"checkedAt"`
	Error     string    `json:"error,omitempty"`
}

// ConnectionSummaryView summarizes connection_records metrics over an optional time range.
type ConnectionSummaryView struct {
	TotalCount    int64   `json:"totalCount"`
	ActiveCount   int64   `json:"activeCount"`
	ClosedCount   int64   `json:"closedCount"`
	RejectedCount int64   `json:"rejectedCount"`
	DirectCount   int64   `json:"directCount"`
	RelayCount    int64   `json:"relayCount"`
	DirectRate    float64 `json:"directRate"`
	RelayRate     float64 `json:"relayRate"`
	AvgRTTMs      float64 `json:"avgRttMs"`
}

// PolicyPublicKeyResponse returns the Ed25519 ticket verification public key for offline PEPs.
type PolicyPublicKeyResponse struct {
	PublicKey string `json:"publicKey"`
	KeyID     string `json:"keyId,omitempty"`
	Algorithm string `json:"algorithm"`
}

// DERPVerifyRequest matches Tailscale derper --verify-client-url POST payload.
type DERPVerifyRequest struct {
	NodePublic string `json:"NodePublic"`
	Source     string `json:"Source,omitempty"`
}

// DERPVerifyResponse matches Tailscale derper --verify-client-url JSON response.
type DERPVerifyResponse struct {
	Allow bool `json:"Allow"`
}

// ConnectionRecordView represents a real connection_records audit row.
type ConnectionRecordView struct {
	ID            string     `json:"id"`
	StartedAt     time.Time  `json:"startedAt"`
	ConnectionID  string     `json:"connectionId"`
	SrcNodeID     string     `json:"srcNodeId"`
	SrcOwnerID    string     `json:"srcOwnerId"`
	DstNodeID     string     `json:"dstNodeId"`
	DstOwnerID    string     `json:"dstOwnerId"`
	Capability    string     `json:"capability"`
	PathKind      string     `json:"pathKind"`
	RelayEndpoint string     `json:"relayEndpoint"`
	RTTMs         *int       `json:"rttMs,omitempty"`
	Status        string     `json:"status"`
	CloseReason   string     `json:"closeReason"`
	EndedAt       *time.Time `json:"endedAt,omitempty"`
}

// PolicyRuleView represents a policy_rules record.
type PolicyRuleView struct {
	ID           string          `json:"id"`
	Source       string          `json:"source"`
	Domain       string          `json:"domain"`
	SubjectType  string          `json:"subjectType"`
	SubjectID    string          `json:"subjectId"`
	ResourceType string          `json:"resourceType"`
	ResourceID   string          `json:"resourceId"`
	Action       string          `json:"action"`
	Effect       string          `json:"effect"`
	Conditions   json.RawMessage `json:"conditions"`
	ExpiresAt    *time.Time      `json:"expiresAt,omitempty"`
	Extra        json.RawMessage `json:"extra,omitempty"`
	CreatedAt    time.Time       `json:"createdAt"`
	UpdatedAt    time.Time       `json:"updatedAt"`
}

// PolicyConditions represents structured fine-grained policy constraints emitted in signed tickets.
type PolicyConditions struct {
	Paths          []string       `json:"paths,omitempty"`
	ReadOnly       *bool          `json:"readonly,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	SessionIDs     []string       `json:"session_ids,omitempty"`
	AllowedCIDRs   []string       `json:"allowed_cidrs,omitempty"`
	AllowedPorts   []string       `json:"allowed_ports,omitempty"`
	MaxConnections *int           `json:"max_connections,omitempty"`
	Extra          map[string]any `json:"-"`
}

// PolicyTicketActionRule summarizes one resolved action decision inside a signed policy ticket.
type PolicyTicketActionRule struct {
	Action     string           `json:"action"`
	Effect     string           `json:"effect"`
	Reason     string           `json:"reason,omitempty"`
	Conditions PolicyConditions `json:"conditions,omitempty"`
}

// PolicyTicketClaims is the Ed25519 JWT payload returned alongside a signed policy ticket.
type PolicyTicketClaims struct {
	Domain              string                   `json:"domain"`
	NodeID              string                   `json:"node_id"`
	OwnerID             string                   `json:"owner_id"`
	IsOwner             bool                     `json:"is_owner"`
	RevocationEpoch     int64                    `json:"revocation_epoch"`
	SubjectDeviceNetIDs []string                 `json:"subject_device_net_ids,omitempty"`
	SessionID           string                   `json:"session_id,omitempty"`
	Allow               []string                 `json:"allow,omitempty"`
	Deny                []string                 `json:"deny,omitempty"`
	Conditions          PolicyConditions         `json:"conditions,omitempty"`
	Rules               []PolicyTicketActionRule `json:"rules,omitempty"`
	DomainClaims        map[string]any           `json:"domain_claims,omitempty"`
	Sub                 string                   `json:"sub,omitempty"`
	JTI                 string                   `json:"jti,omitempty"`
	IAT                 int64                    `json:"iat,omitempty"`
	EXP                 int64                    `json:"exp,omitempty"`
}

// ConsoleModuleNav describes a console navigation entry registered by an embedded module.
type ConsoleModuleNav struct {
	ID        string `json:"id"`
	Module    string `json:"module"`
	Group     string `json:"group,omitempty"`
	Label     string `json:"label"`
	Path      string `json:"path"`
	Icon      string `json:"icon,omitempty"`
	AdminOnly bool   `json:"adminOnly,omitempty"`
	Order     int    `json:"order,omitempty"`
}

// -----------------------------------------------------------------------------
// Optional Compute Module DTOs (requires FUSION_MODULE_COMPUTE=true)
// -----------------------------------------------------------------------------

// InstanceLimits holds pure technical resource limits for a compute instance.
type InstanceLimits struct {
	CPUMilli  int `json:"cpu_milli"`
	MemoryMiB int `json:"memory_mib"`
	PIDs      int `json:"pids"`
}

// InstanceMount declares one domain-agnostic mount binding for a compute instance.
type InstanceMount struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// InstanceSpec is the strongly-typed specification of a compute instance.
type InstanceSpec struct {
	Profile            string          `json:"profile,omitempty"`
	Limits             InstanceLimits  `json:"limits"`
	Mounts             []InstanceMount `json:"mounts"`
	IdleSuspendSeconds int             `json:"idle_suspend_seconds"`
}

// CreateInstanceRequest creates a compute instance (optional compute module).
type CreateInstanceRequest struct {
	OwnerID      string         `json:"ownerId,omitempty"`
	NodeID       string         `json:"nodeId,omitempty"`
	Provider     string         `json:"provider,omitempty"`
	Profile      string         `json:"profile,omitempty"`
	DesiredState string         `json:"desiredState,omitempty"`
	Spec         InstanceSpec   `json:"spec,omitempty"`
	Extra        map[string]any `json:"extra,omitempty"`
	StartNow     bool           `json:"startNow,omitempty"`
}

// InstanceView represents a compute instance returned by /v1/instances (optional compute module).
type InstanceView struct {
	ID           string         `json:"id"`
	OwnerID      string         `json:"ownerId"`
	NodeID       *string        `json:"nodeId,omitempty"`
	Provider     string         `json:"provider"`
	ProviderRef  string         `json:"providerRef"`
	DesiredState string         `json:"desiredState"`
	Phase        string         `json:"phase"`
	LeaseEpoch   int64          `json:"leaseEpoch"`
	Spec         InstanceSpec   `json:"spec"`
	TunnelBase   string         `json:"tunnelBase"`
	Extra        map[string]any `json:"extra,omitempty"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
}

// HostCapacity mirrors southbound executor slot capacity reported on /v1/hosts.
type HostCapacity struct {
	SlotsTotal           int    `json:"slotsTotal"`
	SlotsUsed            int    `json:"slotsUsed"`
	SlotsWarm            int    `json:"slotsWarm"`
	ActiveTurns          int    `json:"activeTurns"`
	Draining             bool   `json:"draining"`
	IsolationLevel       string `json:"isolationLevel"`
	MemoryAvailableBytes int64  `json:"memoryAvailableBytes"`
}

// HostView represents a connected executor host returned by /v1/hosts (optional compute module).
type HostView struct {
	HostID        string       `json:"hostId"`
	BaseURL       string       `json:"baseUrl"`
	Provider      string       `json:"provider"`
	Draining      bool         `json:"draining"`
	Capacity      HostCapacity `json:"capacity"`
	MemoryUsedMiB int64        `json:"memoryUsedMib,omitempty"`
	MemoryCapMiB  int64        `json:"memoryCapMib,omitempty"`
	LastHeartbeat time.Time    `json:"lastHeartbeat"`
}

// WebhookEventType identifies a signed control-plane webhook event.
type WebhookEventType string

const (
	EventNodeRegistered   WebhookEventType = "node.registered"
	EventNodeOnline       WebhookEventType = "node.online"
	EventNodeOffline      WebhookEventType = "node.offline"
	EventNodeArchived     WebhookEventType = "node.archived"
	EventPolicyChanged    WebhookEventType = "policy.changed"
	EventConnectionOpened WebhookEventType = "connection.opened"
	EventConnectionClosed WebhookEventType = "connection.closed"
	EventWebhookTest      WebhookEventType = "webhook.test"
)

const (
	HeaderWebhookID        = "X-Fusion-Webhook-Id"
	HeaderWebhookTimestamp = "X-Fusion-Webhook-Timestamp"
	HeaderWebhookSignature = "X-Fusion-Webhook-Signature"
)

// WebhookEvent is the canonical JSON envelope delivered to webhook subscribers.
type WebhookEvent struct {
	ID         string           `json:"id"`
	Type       WebhookEventType `json:"type"`
	OccurredAt time.Time        `json:"occurredAt"`
	Subject    string           `json:"subject"`
	Data       json.RawMessage  `json:"data,omitempty"`
}

// WebhookSubscriptionView represents a persisted webhook subscription returned by /v1/webhooks.
// Secret is never returned in GET/LIST/PATCH responses; it is returned once on POST only when auto-generated.
type WebhookSubscriptionView struct {
	ID          string    `json:"id"`
	URL         string    `json:"url"`
	Events      []string  `json:"events"`
	Enabled     bool      `json:"enabled"`
	Description string    `json:"description"`
	HasSecret   bool      `json:"hasSecret"`
	Secret      string    `json:"secret,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// CreateWebhookRequest creates a webhook subscription via POST /v1/webhooks.
type CreateWebhookRequest struct {
	URL         string   `json:"url"`
	Secret      string   `json:"secret,omitempty"`
	Events      []string `json:"events,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
	Description string   `json:"description,omitempty"`
}

// UpdateWebhookRequest modifies a webhook subscription via PATCH /v1/webhooks/{id}.
type UpdateWebhookRequest struct {
	URL         *string  `json:"url,omitempty"`
	Secret      *string  `json:"secret,omitempty"`
	Events      []string `json:"events,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
	Description *string  `json:"description,omitempty"`
}

// WebhookDeliveryView represents one delivery log entry returned by /v1/webhooks/{id}/deliveries and /test.
type WebhookDeliveryView struct {
	ID             string     `json:"id"`
	SubscriptionID string     `json:"subscriptionId"`
	EventID        string     `json:"eventId"`
	EventType      string     `json:"eventType"`
	Status         string     `json:"status"`
	Attempt        int        `json:"attempt"`
	HTTPStatus     *int       `json:"httpStatus,omitempty"`
	Error          string     `json:"error,omitempty"`
	NextRetryAt    *time.Time `json:"nextRetryAt,omitempty"`
	DeliveredAt    *time.Time `json:"deliveredAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
}
