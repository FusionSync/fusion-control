package controlv1

import (
	"encoding/json"
	"time"
)

// Canonical v1 clean connectivity REST routes served by harness-control.
const (
	RouteHealthz = "/healthz"
	RouteReadyz  = "/readyz"

	// 1. Auth
	RouteAuthSetupStatus = "/v1/auth/setup-status"
	RouteAuthSetup       = "/v1/auth/setup"
	RouteAuthLogin       = "/v1/auth/login"
	RouteAuthMe          = "/v1/auth/me"
	RouteAuthPassword    = "/v1/auth/password"

	// 2. Users
	RouteUsers             = "/v1/users"
	RouteUser              = "/v1/users/{id}"
	RouteUserResetPassword = "/v1/users/{id}/reset-password"
	RouteUsersExternal     = "/v1/users/external"

	// 3. Nodes, Pairing & Signaling
	RouteNodes        = "/v1/nodes"
	RouteNode         = "/v1/nodes/{id}"
	RouteNodeArchive  = "/v1/nodes/{id}/archive"
	RoutePairStart    = "/v1/pair/start"
	RoutePairExchange = "/v1/pair/exchange"
	RouteSignalWS     = "/v1/signal/ws"

	// 4. Relays (DERP primary + STUN/TURN)
	RouteRelays     = "/v1/relays"
	RouteRelay      = "/v1/relays/{id}"
	RouteDERPVerify = "/internal/derp/verify"

	// 5. Connections
	RouteConnections       = "/v1/connections"
	RouteConnectionsReport = "/v1/connections/report"

	// 6. Policies & Capabilities
	RoutePolicies           = "/v1/policies"
	RoutePolicy             = "/v1/policies/{id}"
	RoutePolicyCapabilities = "/v1/policy/capabilities"
	RoutePolicyTicket       = "/v1/policy/ticket"

	// 7. Console Extension Navigation
	RouteConsoleModules = "/v1/console/modules"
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

// AuthTokenResponse is returned by /v1/auth/setup and /v1/auth/login.
type AuthTokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
	User      UserView  `json:"user"`
}

// NodeView is the northbound view of a DeviceNet node.
type NodeView struct {
	ID           string         `json:"id"`
	DeviceNetID  string         `json:"deviceNetId"`
	PublicKey    string         `json:"publicKey"`
	OwnerID      string         `json:"ownerId"`
	DisplayName  string         `json:"displayName"`
	Capabilities []string       `json:"capabilities"`
	Status       string         `json:"status"`
	Presence     string         `json:"presence"`
	BootID       string         `json:"bootId,omitempty"`
	Endpoints    []string       `json:"endpoints,omitempty"`
	LastSeenAt   *time.Time     `json:"lastSeenAt,omitempty"`
	Extra        map[string]any `json:"extra,omitempty"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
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

// WebhookEventType / headers kept as neutral SDK constants for optional receivers.
type WebhookEventType string

const (
	EventNodeOnline   WebhookEventType = "node.online"
	EventNodeOffline  WebhookEventType = "node.offline"
	EventNodeArchived WebhookEventType = "node.archived"
)

const (
	HeaderWebhookID        = "X-Harness-Webhook-Id"
	HeaderWebhookTimestamp = "X-Harness-Webhook-Timestamp"
	HeaderWebhookSignature = "X-Harness-Webhook-Signature"
)

type WebhookEvent struct {
	ID         string           `json:"id"`
	Type       WebhookEventType `json:"type"`
	OccurredAt time.Time        `json:"occurredAt"`
	Subject    string           `json:"subject"`
	Data       json.RawMessage  `json:"data,omitempty"`
}
