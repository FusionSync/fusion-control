package store

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// NewUUIDv7 generates a time-ordered UUIDv7 (falling back to v4 only on entropy error).
func NewUUIDv7() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.New()
	}
	return id
}

// BaseModel is the common ORM base inherited by the 4 mutable tables
// (users, nodes, relay_endpoints, policy_rules).
// Append-only audit table connection_records deliberately does NOT inherit it.
type BaseModel struct {
	ID        uuid.UUID      `gorm:"type:uuid;primaryKey" json:"id"`
	CreatedAt time.Time      `gorm:"not null" json:"createdAt"`
	UpdatedAt time.Time      `gorm:"not null" json:"updatedAt"`
	CreatedBy *uuid.UUID     `gorm:"type:uuid" json:"createdBy,omitempty"`
	UpdatedBy *uuid.UUID     `gorm:"type:uuid" json:"updatedBy,omitempty"`
	Extra     datatypes.JSON `gorm:"type:jsonb;not null;default:'{}'" json:"extra"`
}

// BeforeCreate ensures UUIDv7 primary key and valid JSON defaults.
func (b *BaseModel) BeforeCreate(_ *gorm.DB) error {
	if b.ID == uuid.Nil {
		b.ID = NewUUIDv7()
	}
	if len(b.Extra) == 0 {
		b.Extra = datatypes.JSON([]byte("{}"))
	}
	now := time.Now().UTC()
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	}
	if b.UpdatedAt.IsZero() {
		b.UpdatedAt = now
	}
	return nil
}

// BeforeUpdate refreshes UpdatedAt and ensures Extra is valid JSON.
func (b *BaseModel) BeforeUpdate(_ *gorm.DB) error {
	b.UpdatedAt = time.Now().UTC()
	if len(b.Extra) == 0 {
		b.Extra = datatypes.JSON([]byte("{}"))
	}
	return nil
}

// ExtraMap decodes Extra JSON into a map.
func (b *BaseModel) ExtraMap() map[string]any {
	out := map[string]any{}
	if len(b.Extra) > 0 {
		_ = json.Unmarshal(b.Extra, &out)
	}
	return out
}

// -----------------------------------------------------------------------------
// 1. users
// -----------------------------------------------------------------------------

const (
	AuthProviderLocal = "local"

	PlatformRoleAdmin  = "admin"
	PlatformRoleMember = "member"

	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"
)

// User represents a platform identity (standalone local or external OIDC/JWT shadow).
type User struct {
	BaseModel
	AuthProvider string  `gorm:"column:auth_provider;type:varchar(32);not null;default:'local'" json:"authProvider"`
	AuthSubject  string  `gorm:"column:auth_subject;type:varchar(128);not null" json:"authSubject"`
	Username     *string `gorm:"column:username;type:varchar(64)" json:"username,omitempty"`
	PasswordHash *string `gorm:"column:password_hash;type:text" json:"-"`
	PlatformRole string  `gorm:"column:platform_role;type:varchar(16);not null;default:'member'" json:"platformRole"`
	DisplayName  string  `gorm:"column:display_name;type:varchar(128);not null;default:''" json:"displayName"`
	Status       string  `gorm:"column:status;type:varchar(16);not null;default:'active'" json:"status"`
}

func (User) TableName() string { return "users" }

// -----------------------------------------------------------------------------
// 2. nodes
// -----------------------------------------------------------------------------

const (
	NodeStatusActive   = "active"
	NodeStatusArchived = "archived"
)

// Node represents a cryptographic DeviceNet node. Retired/dead nodes are ONLY
// marked status='archived' and NEVER hard-deleted.
type Node struct {
	BaseModel
	DeviceNetID  string         `gorm:"column:device_net_id;type:varchar(96);not null;uniqueIndex" json:"deviceNetId"`
	PublicKey    []byte         `gorm:"column:public_key;type:bytea;not null" json:"-"`
	OwnerID      uuid.UUID      `gorm:"column:owner_id;type:uuid;not null" json:"ownerId"`
	DisplayName  string         `gorm:"column:display_name;type:varchar(128);not null;default:''" json:"displayName"`
	Capabilities datatypes.JSON `gorm:"column:capabilities;type:jsonb;not null;default:'[]'" json:"capabilities"`
	Status       string         `gorm:"column:status;type:varchar(16);not null;default:'active'" json:"status"`
}

func (Node) TableName() string { return "nodes" }

func (n *Node) BeforeCreate(tx *gorm.DB) error {
	if err := n.BaseModel.BeforeCreate(tx); err != nil {
		return err
	}
	if len(n.Capabilities) == 0 {
		n.Capabilities = datatypes.JSON([]byte("[]"))
	}
	if n.Status == "" {
		n.Status = NodeStatusActive
	}
	return nil
}

// CapabilityList decodes the JSON array of capabilities.
func (n *Node) CapabilityList() []string {
	if len(n.Capabilities) == 0 {
		return nil
	}
	var out []string
	_ = json.Unmarshal(n.Capabilities, &out)
	return out
}

// -----------------------------------------------------------------------------
// 3. relay_endpoints
// -----------------------------------------------------------------------------

const (
	RelayKindDERP = "derp"
	RelayKindSTUN = "stun"
	RelayKindTURN = "turn"
)

// RelayEndpoint stores DERP (primary Tailscale derper relay), STUN, or TURN endpoints.
type RelayEndpoint struct {
	BaseModel
	Name       string `gorm:"column:name;type:varchar(128);not null" json:"name"`
	Kind       string `gorm:"column:kind;type:varchar(16);not null" json:"kind"`
	Endpoint   string `gorm:"column:endpoint;type:varchar(255);not null;uniqueIndex" json:"endpoint"`
	Region     string `gorm:"column:region;type:varchar(64);not null;default:'default'" json:"region"`
	AuthConfig []byte `gorm:"column:auth_config;type:bytea" json:"-"`
	Weight     int    `gorm:"column:weight;not null;default:100" json:"weight"`
	Enabled    bool   `gorm:"column:enabled;not null;default:true" json:"enabled"`
}

func (RelayEndpoint) TableName() string { return "relay_endpoints" }

// -----------------------------------------------------------------------------
// 4. connection_records (append-only partitioned fact table; NO BaseModel)
// -----------------------------------------------------------------------------

const (
	PathKindLAN   = "lan"
	PathKindP2P   = "p2p"
	PathKindTURN  = "turn"
	PathKindDERP  = "derp"
	PathKindRelay = "relay"

	ConnStatusActive   = "active"
	ConnStatusClosed   = "closed"
	ConnStatusRejected = "rejected"
)

// ConnectionRecord is an append-only partitioned audit fact record with zero foreign keys.
type ConnectionRecord struct {
	ID            uuid.UUID  `gorm:"column:id;type:uuid;primaryKey" json:"id"`
	StartedAt     time.Time  `gorm:"column:started_at;primaryKey;not null" json:"startedAt"`
	ConnectionID  string     `gorm:"column:connection_id;type:varchar(128);not null" json:"connectionId"`
	SrcNodeID     uuid.UUID  `gorm:"column:src_node_id;type:uuid;not null" json:"srcNodeId"`
	SrcOwnerID    uuid.UUID  `gorm:"column:src_owner_id;type:uuid;not null" json:"srcOwnerId"`
	DstNodeID     uuid.UUID  `gorm:"column:dst_node_id;type:uuid;not null" json:"dstNodeId"`
	DstOwnerID    uuid.UUID  `gorm:"column:dst_owner_id;type:uuid;not null" json:"dstOwnerId"`
	Capability    string     `gorm:"column:capability;type:varchar(64);not null;default:''" json:"capability"`
	PathKind      string     `gorm:"column:path_kind;type:varchar(16);not null" json:"pathKind"`
	RelayEndpoint string     `gorm:"column:relay_endpoint;type:varchar(255);not null;default:''" json:"relayEndpoint"`
	RTTMs         *int       `gorm:"column:rtt_ms" json:"rttMs,omitempty"`
	Status        string     `gorm:"column:status;type:varchar(16);not null" json:"status"`
	CloseReason   string     `gorm:"column:close_reason;type:varchar(128);not null;default:''" json:"closeReason"`
	EndedAt       *time.Time `gorm:"column:ended_at" json:"endedAt,omitempty"`
}

func (ConnectionRecord) TableName() string { return "connection_records" }

func (c *ConnectionRecord) BeforeCreate(_ *gorm.DB) error {
	if c.ID == uuid.Nil {
		c.ID = NewUUIDv7()
	}
	if c.StartedAt.IsZero() {
		c.StartedAt = time.Now().UTC()
	}
	return nil
}

// -----------------------------------------------------------------------------
// 5. policy_rules
// -----------------------------------------------------------------------------

const (
	PolicySourceAdmin    = "admin"
	PolicySourceExternal = "external"
	PolicySourceOwner    = "owner"

	PolicySubjectUser = "user"
	PolicySubjectAny  = "any"

	PolicyResourceNode = "node"
	PolicyResourceAny  = "*"

	PolicyEffectAllow = "allow"
	PolicyEffectDeny  = "deny"
)

// PolicySourceWeight returns the precedence weight of a policy source:
// admin=100 > external=50 > owner=10.
func PolicySourceWeight(source string) int {
	switch source {
	case PolicySourceAdmin:
		return 100
	case PolicySourceExternal:
		return 50
	case PolicySourceOwner:
		return 10
	default:
		return 0
	}
}

// PolicyRule is one source-prioritized ACL rule. Domain, ResourceType, and Action are
// open strings (no hardcoded SQL enum) to support embedded and external capability modules.
type PolicyRule struct {
	BaseModel
	Source       string         `gorm:"column:source;type:varchar(16);not null" json:"source"`
	Domain       string         `gorm:"column:domain;type:varchar(64);not null" json:"domain"`
	SubjectType  string         `gorm:"column:subject_type;type:varchar(16);not null" json:"subjectType"`
	SubjectID    string         `gorm:"column:subject_id;type:varchar(128);not null" json:"subjectId"`
	ResourceType string         `gorm:"column:resource_type;type:varchar(32);not null" json:"resourceType"`
	ResourceID   string         `gorm:"column:resource_id;type:varchar(128);not null" json:"resourceId"`
	Action       string         `gorm:"column:action;type:varchar(128);not null" json:"action"`
	Effect       string         `gorm:"column:effect;type:varchar(8);not null" json:"effect"`
	Conditions   datatypes.JSON `gorm:"column:conditions;type:jsonb;not null;default:'{}'" json:"conditions"`
	ExpiresAt    *time.Time     `gorm:"column:expires_at" json:"expiresAt,omitempty"`
}

func (PolicyRule) TableName() string { return "policy_rules" }

func (r *PolicyRule) BeforeCreate(tx *gorm.DB) error {
	if err := r.BaseModel.BeforeCreate(tx); err != nil {
		return err
	}
	if len(r.Conditions) == 0 {
		r.Conditions = datatypes.JSON([]byte("{}"))
	}
	return nil
}
