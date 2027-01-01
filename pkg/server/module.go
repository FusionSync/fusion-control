package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/fs"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/FusionSync/harness-control/internal/control/auth"
	"github.com/FusionSync/harness-control/pkg/sdk/controlv1"
)

// ConsoleNavEntry is a sidebar navigation entry surfaced by GET /v1/console/modules.
type ConsoleNavEntry = controlv1.ConsoleModuleNav

// MigrationSpec supplies dialect-specific goose SQL migration filesystems for an embedded module.
// Each module gets an isolated goose version table (defaulting to "goose_db_version_<module>")
// so migration numbers never collide with harness-control's core migrations.
type MigrationSpec struct {
	Postgres  fs.FS
	SQLite    fs.FS
	TableName string
}

// I18nCatalog supplies localized message bundles merged into the server's go-i18n catalog.
type I18nCatalog struct {
	FS       fs.FS
	Files    map[string]string            // locale -> path in FS (e.g. "en": "locales/en.json")
	Messages map[string]map[string]string // locale -> messageID -> template
}

// Principal describes the authenticated caller on an HTTP request.
type Principal struct {
	UserID       uuid.UUID
	Subject      string
	PlatformRole string
	ExpiresAt    time.Time
}

// IsAdmin reports whether the principal has the platform admin role.
func (p Principal) IsAdmin() bool {
	return p.PlatformRole == "admin"
}

func fromInternalPrincipal(p auth.Principal) Principal {
	return Principal{
		UserID:       p.UserID,
		Subject:      p.Subject,
		PlatformRole: p.PlatformRole,
		ExpiresAt:    p.ExpiresAt,
	}
}

// NodeSummary is a read-only summary of a DeviceNet node exposed to embedded modules.
type NodeSummary struct {
	ID          uuid.UUID
	DeviceNetID string
	OwnerID     uuid.UUID
	DisplayName string
	Status      string
	Extra       map[string]any
}

// NodePresence describes the live presence state of a node in Redis or memory.
type NodePresence struct {
	Presence   string
	BootID     string
	Endpoints  []string
	LastSeenAt time.Time
}

// SignalEnvelope represents an inbound signaling message delivered to a WakeHook.
type SignalEnvelope struct {
	From         string
	To           string
	TargetBootID string
	Kind         string
	Payload      json.RawMessage
	CreatedAt    time.Time
}

// WakeResult is returned by a WakeHook when intercepting a signal to an offline node.
type WakeResult struct {
	Handled    bool
	Waking     bool
	RetryAfter time.Duration
	Rejected   bool
	Reason     string
}

// WakeHook lets an embedded module intercept signals directed at offline nodes
// (for example, to trigger asynchronous activation before retrying delivery).
type WakeHook func(ctx context.Context, target NodeSummary, env SignalEnvelope) (WakeResult, error)

// ResourceOwnerChecker checks whether principal p owns a custom resource ID for a module-defined
// policy resource_type.
type ResourceOwnerChecker func(ctx context.Context, p Principal, resourceID string) (bool, error)

// RouteContext provides safe, public extension handles to a Module's MountRoutes callback.
type RouteContext struct {
	Public *gin.RouterGroup // /v1 (unauthenticated)
	Authed *gin.RouterGroup // /v1 (authenticated)
	Admin  *gin.RouterGroup // /v1 (admin only)
	Engine *gin.Engine

	DB     *gorm.DB
	SQLDB  *sql.DB
	Driver string

	// Request helpers
	Principal           func(c *gin.Context) (Principal, bool)
	WriteError          func(c *gin.Context, status int, code, msg string)
	WriteLocalizedError func(c *gin.Context, status int, code, msgID string, data map[string]any, fallback string)

	// Policy evaluation
	EvaluatePolicy func(ctx context.Context, req EvalRequest) (EvalDecision, error)

	// Mesh lifecycle hooks, presence & signaling
	ResolveNode     func(ctx context.Context, identifier string) (NodeSummary, error)
	GetNodePresence func(ctx context.Context, nodeID uuid.UUID) NodePresence
	SetNodePresence func(ctx context.Context, nodeID uuid.UUID, presence, bootID string) error
	ArchiveNode     func(ctx context.Context, actorID uuid.UUID, isAdmin bool, nodeID uuid.UUID) error
	PublishSignal   func(ctx context.Context, nodeID uuid.UUID, env SignalEnvelope) error
	OnNodeRegister  func(fn func(ctx context.Context, node NodeSummary, extra map[string]any))
	OnNodeReady     func(fn func(ctx context.Context, nodeID, ownerID uuid.UUID, bootID string))
	OnNodeArchive   func(fn func(ctx context.Context, node NodeSummary))
	SetWakeHook     func(fn WakeHook)

	// Distributed lease helpers (backed by Redis when configured, else in-memory)
	AcquireLease func(ctx context.Context, key, owner string, ttl time.Duration) (int64, bool, error)
	RenewLease   func(ctx context.Context, key, owner string, epoch int64, ttl time.Duration) (bool, error)
	ReleaseLease func(ctx context.Context, key, owner string, epoch int64) error
}

// Module declares an in-process extension registered into an embedded harness-control Server.
type Module struct {
	// Name uniquely identifies the module (used for /console/ext/<Name>/* and default migration table).
	Name string

	// Migrations optionally runs dialect-specific goose migrations for module-owned tables.
	Migrations *MigrationSpec

	// Policy optionally registers a capability domain and in-process DomainHandler callbacks.
	Policy *PolicyModule

	// I18n optionally registers additional localized message catalogs.
	I18n *I18nCatalog

	// ConsoleNav optionally adds sidebar navigation entries served via GET /v1/console/modules.
	ConsoleNav []ConsoleNavEntry

	// ConsoleHandler optionally serves HTTP/UI assets mounted at /console/ext/<Name>/*.
	ConsoleHandler http.Handler

	// ConsoleFS is a convenience alternative to ConsoleHandler that serves static files from an fs.FS
	// under /console/ext/<Name>/* when ConsoleHandler is nil.
	ConsoleFS fs.FS

	// ResourceOwnerCheckers optionally registers ownership validators for custom policy resource_types.
	ResourceOwnerCheckers map[string]ResourceOwnerChecker

	// MountRoutes optionally mounts extra HTTP endpoints and attaches mesh lifecycle hooks.
	MountRoutes func(r RouteContext) error
}
