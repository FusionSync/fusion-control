package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/auth"
	"github.com/FusionSync/fusion-control/internal/control/console"
	ctli18n "github.com/FusionSync/fusion-control/internal/control/i18n"
	"github.com/FusionSync/fusion-control/internal/control/ice"
	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/internal/control/policy"
	"github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/control/webhook"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
)

const ctxPrincipalKey = "fusion.principal"

// ReadinessChecker verifies backing infrastructure (DB + optional Redis).
type ReadinessChecker func(ctx context.Context) error

// ResourceOwnerChecker verifies whether principal p owns a custom module resource.
type ResourceOwnerChecker func(ctx context.Context, p auth.Principal, resourceID string) (bool, error)

// Deps bundles all L1 connectivity domain services required by the Gin HTTP server.
type Deps struct {
	Auth              *auth.Service
	Mesh              *mesh.Service
	ICE               *ice.Service
	Policy            *policy.Engine
	Signal            *signal.Hub
	Webhooks          *webhook.Service
	I18n              *ctli18n.Catalog
	CompatPrefixes    []string
	Readiness         ReadinessChecker
	DERPVerifyEnabled bool
	DERPVerifyToken   string
	DERPVerifyMode    string
}

// Server is the Gin-powered fusion-control HTTP API server.
type Server struct {
	deps     Deps
	engine   *gin.Engine
	validate *validator.Validate
	metrics  *apiMetrics

	v1Group     *gin.RouterGroup
	authedGroup *gin.RouterGroup
	adminGroup  *gin.RouterGroup

	extMu          sync.RWMutex
	consoleModules []controlv1.ConsoleModuleNav
	extHandlers    map[string]http.Handler
	ownerCheckers  map[string]ResourceOwnerChecker
}

// NewServer builds the Gin engine and mounts all L1 connectivity control-plane routes.
func NewServer(deps Deps) *Server {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	if deps.I18n != nil {
		r.Use(deps.I18n.Middleware())
	} else {
		r.Use(ctli18n.Middleware())
	}

	s := &Server{
		deps:          deps,
		engine:        r,
		validate:      validator.New(),
		metrics:       newAPIMetrics(),
		extHandlers:   make(map[string]http.Handler),
		ownerCheckers: make(map[string]ResourceOwnerChecker),
	}
	r.Use(s.metricsMiddleware())

	s.registerRoutes()
	return s
}

// Handler returns the http.Handler interface of the Gin engine.
func (s *Server) Handler() http.Handler { return s.engine }

// Engine returns the underlying *gin.Engine (used for route introspection / embedding).
func (s *Server) Engine() *gin.Engine { return s.engine }

// PublicV1Group returns the unauthenticated /v1 router group for embedded modules.
func (s *Server) PublicV1Group() *gin.RouterGroup { return s.v1Group }

// AuthedV1Group returns the authenticated /v1 router group for embedded modules.
func (s *Server) AuthedV1Group() *gin.RouterGroup { return s.authedGroup }

// AdminV1Group returns the admin-only /v1 router group for embedded modules.
func (s *Server) AdminV1Group() *gin.RouterGroup { return s.adminGroup }

// PrincipalFromContext extracts the authenticated Principal from a Gin context.
func PrincipalFromContext(c *gin.Context) (auth.Principal, bool) {
	if c == nil {
		return auth.Principal{}, false
	}
	v, ok := c.Get(ctxPrincipalKey)
	if !ok {
		return auth.Principal{}, false
	}
	p, ok := v.(auth.Principal)
	return p, ok
}

// WriteError writes a localized JSON error response using the standard controlv1.Error envelope.
func WriteError(c *gin.Context, status int, code, msg string) {
	writeErr(c, status, code, msg)
}

// WriteLocalizedError writes a localized JSON error response by resolving msgID
// against the request's active i18n catalog (falling back to fallback when absent).
func WriteLocalizedError(c *gin.Context, status int, code, msgID string, data map[string]any, fallback string) {
	writeLocalizedErr(c, status, code, msgID, data, fallback)
}

// RegisterConsoleNav appends console navigation entries exposed via GET /v1/console/modules.
func (s *Server) RegisterConsoleNav(entries ...controlv1.ConsoleModuleNav) {
	s.extMu.Lock()
	defer s.extMu.Unlock()
	for _, e := range entries {
		e.Module = strings.TrimSpace(e.Module)
		e.Path = strings.TrimSpace(e.Path)
		e.Label = strings.TrimSpace(e.Label)
		if e.Module == "" || e.Label == "" {
			continue
		}
		if e.Path == "" {
			e.Path = "/console/ext/" + e.Module + "/"
		}
		if e.ID == "" {
			e.ID = e.Module + ":" + e.Path
		}
		// Replace existing entry with same ID idempotently.
		replaced := false
		for i := range s.consoleModules {
			if s.consoleModules[i].ID == e.ID {
				s.consoleModules[i] = e
				replaced = true
				break
			}
		}
		if !replaced {
			s.consoleModules = append(s.consoleModules, e)
		}
	}
	sort.SliceStable(s.consoleModules, func(i, j int) bool {
		if s.consoleModules[i].Order != s.consoleModules[j].Order {
			return s.consoleModules[i].Order < s.consoleModules[j].Order
		}
		return s.consoleModules[i].ID < s.consoleModules[j].ID
	})
}

// RegisterConsoleExtensionHandler mounts an http.Handler under /console/ext/<module>/*.
func (s *Server) RegisterConsoleExtensionHandler(module string, h http.Handler) {
	mod := strings.TrimSpace(module)
	if mod == "" || h == nil {
		return
	}
	s.extMu.Lock()
	s.extHandlers[mod] = h
	s.extMu.Unlock()
}

// RegisterResourceOwnerChecker registers a custom resource ownership validator for non-admin
// policy rule management targeting a module-defined resource_type.
func (s *Server) RegisterResourceOwnerChecker(resourceType string, fn ResourceOwnerChecker) {
	rt := strings.TrimSpace(resourceType)
	if rt == "" || fn == nil {
		return
	}
	s.extMu.Lock()
	s.ownerCheckers[rt] = fn
	s.extMu.Unlock()
}

func (s *Server) lookupExtHandler(module string) (http.Handler, bool) {
	s.extMu.RLock()
	defer s.extMu.RUnlock()
	h, ok := s.extHandlers[module]
	return h, ok
}

func (s *Server) registerRoutes() {
	// Health endpoints (unauthenticated).
	s.engine.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})
	s.engine.GET("/readyz", func(c *gin.Context) {
		if s.deps.Readiness != nil {
			if err := s.deps.Readiness(c.Request.Context()); err != nil {
				writeErr(c, http.StatusServiceUnavailable, "not_ready", err.Error())
				return
			}
		}
		c.JSON(http.StatusOK, gin.H{"status": "ready"})
	})
	s.engine.GET(controlv1.RouteMetrics, s.handleMetrics)

	// Optional Tailscale derper --verify-client-url endpoint (gated by config flag).
	s.engine.POST(controlv1.RouteDERPVerify, s.handleDERPVerify)

	// Embedded web console (/ -> /console/, /console, /console/*filepath SPA + /console/ext/<mod>/*).
	console.MountWithExtensions(s.engine, s.lookupExtHandler)

	// Signaling WebSocket (authenticates via channel JWT).
	if s.deps.Signal != nil {
		s.engine.GET("/v1/signal/ws", func(c *gin.Context) {
			s.deps.Signal.ServeHTTP(c.Writer, c.Request)
		})
	}

	v1 := s.engine.Group("/v1")
	s.v1Group = v1

	// 1. Auth (public setup/login/refresh/logout/device/preauth/exchange + authenticated me/password/device-approve/keys)
	v1.GET("/auth/setup-status", s.handleSetupStatus)
	v1.POST("/auth/setup", s.handleSetup)
	v1.POST("/auth/login", s.handleLogin)
	v1.POST("/auth/refresh", s.handleRefresh)
	v1.POST("/auth/logout", s.handleLogout)
	v1.POST("/auth/device/start", s.handleDeviceAuthStart)
	v1.POST("/auth/device/poll", s.handleDeviceAuthPoll)
	v1.POST("/auth/preauth", s.handlePreAuthExchange)
	v1.POST("/auth/exchange", s.handleExternalExchange)

	// Pairing exchange/complete is unauthenticated (redeems one-time code).
	v1.POST("/pair/exchange", s.handlePairExchange)
	v1.POST("/pair/complete", s.handlePairExchange)

	// Authenticated /v1 group
	authed := v1.Group("", s.authMiddleware())
	s.authedGroup = authed
	admin := authed.Group("", s.requireAdmin())
	s.adminGroup = admin
	{
		// 1. Auth (authenticated)
		authed.GET("/auth/me", s.handleAuthMe)
		authed.PUT("/auth/password", s.handleChangePassword)
		authed.POST("/auth/device/approve", s.handleDeviceAuthApprove)
		authed.POST("/auth/keys", s.handleCreatePreAuthKey)
		authed.GET("/auth/keys", s.handleListPreAuthKeys)
		authed.DELETE("/auth/keys/:id", s.handleRevokePreAuthKey)

		// 2. Users
		authed.GET("/users", s.requireAdmin(), s.handleListUsers)
		authed.POST("/users", s.requireAdmin(), s.handleCreateUser)
		authed.GET("/users/external", s.requireAdmin(), s.handleGetExternalUser)
		authed.PUT("/users/external", s.requireAdmin(), s.handleUpsertExternalUser)
		authed.GET("/users/:id", s.handleGetUser)
		authed.PATCH("/users/:id", s.handleUpdateUser)
		authed.POST("/users/:id/reset-password", s.requireAdmin(), s.handleResetPassword)

		// 3. Nodes & Pairing
		authed.POST("/pair/start", s.handlePairStart)
		authed.GET("/nodes", s.handleListNodes)
		authed.GET("/nodes/:id", s.handleGetNode)
		authed.PATCH("/nodes/:id", s.handleUpdateNode)
		authed.PUT("/nodes/:id/access", s.handleUpdateNodeAccess)
		authed.POST("/nodes/:id/archive", s.handleArchiveNode)

		// 4. Relays (DERP primary + STUN/TURN)
		authed.GET("/relays", s.handleListRelays)
		authed.POST("/relays", s.requireAdmin(), s.handleCreateRelay)
		authed.PATCH("/relays/:id", s.requireAdmin(), s.handleUpdateRelay)
		authed.DELETE("/relays/:id", s.requireAdmin(), s.handleDeleteRelay)
		authed.POST("/relays/:id/probe", s.requireAdmin(), s.handleProbeRelay)

		// 5. Connections (real partitioned audit)
		authed.GET("/connections", s.handleListConnections)
		authed.GET("/connections/summary", s.handleConnectionsSummary)
		authed.POST("/connections/report", s.handleReportConnection)

		// 6. Extensible Policy Center
		authed.GET("/policies", s.handleListPolicies)
		authed.POST("/policies", s.handleUpsertPolicy)
		authed.PATCH("/policies/:id", s.handleUpdatePolicy)
		authed.DELETE("/policies/:id", s.handleDeletePolicy)
		authed.GET("/policy/capabilities", s.handleListCapabilities)
		authed.POST("/policy/capabilities", s.requireAdmin(), s.handleRegisterCapabilities)
		authed.GET("/policy/public-key", s.handleGetPolicyPublicKey)
		authed.POST("/policy/ticket", s.handleIssuePolicyTicket)
		authed.POST("/policy/tickets", s.handleIssuePolicyTicket)

		// 7. Console Extension Navigation
		authed.GET("/console/modules", s.handleListConsoleModules)

		// 8. Admin-Only Signed Webhooks
		admin.GET("/webhooks", s.handleListWebhooks)
		admin.POST("/webhooks", s.handleCreateWebhook)
		admin.PATCH("/webhooks/:id", s.handleUpdateWebhook)
		admin.DELETE("/webhooks/:id", s.handleDeleteWebhook)
		admin.POST("/webhooks/:id/test", s.handleTestWebhook)
		admin.GET("/webhooks/:id/deliveries", s.handleListWebhookDeliveries)
	}

	// DeviceNet client wire protocol mounted at /v1/mesh + optional compat prefixes (e.g. /client).
	s.mountMeshRoutes(s.engine.Group(meshv1.PrefixV1, s.authMiddleware()))
	seen := map[string]bool{meshv1.PrefixV1: true}
	for _, prefix := range s.deps.CompatPrefixes {
		p := "/" + strings.Trim(strings.TrimSpace(prefix), "/")
		if p == "/" || seen[p] {
			continue
		}
		seen[p] = true
		s.mountMeshRoutes(s.engine.Group(p, s.authMiddleware()))
	}
}

func (s *Server) mountMeshRoutes(g *gin.RouterGroup) {
	g.POST(meshv1.PathChallenge, s.handleMeshChallenge)
	g.POST(meshv1.PathRegister, s.handleMeshRegister)
	g.POST(meshv1.PathEndpoints, s.handleMeshEndpoints)
	g.POST(meshv1.PathReady, s.handleMeshReady)
	g.POST(meshv1.PathToken, s.handleMeshToken)
	g.POST(meshv1.PathICEServers, s.handleMeshICEServers)
	g.POST(meshv1.PathSignal, s.handleMeshSignal)
	g.POST(meshv1.PathClose, s.handleMeshClose)
	g.POST(meshv1.PathDevices, s.handleMeshDevices)
	g.GET(meshv1.PathDevices, s.handleMeshDevices)
	g.POST(meshv1.PathAuditReport, s.handleMeshAuditReport)
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := extractBearerToken(c.Request)
		if tok == "" {
			writeLocalizedErr(c, http.StatusUnauthorized, "unauthenticated", "err.missing_bearer_token", nil, "missing bearer token")
			c.Abort()
			return
		}
		p, err := s.deps.Auth.Authenticate(c.Request.Context(), tok)
		if err != nil {
			if errors.Is(err, auth.ErrUserDisabled) {
				writeLocalizedErr(c, http.StatusForbidden, "user_disabled", "err.user_disabled", nil, err.Error())
			} else {
				writeLocalizedErr(c, http.StatusUnauthorized, "unauthenticated", "err.invalid_token", nil, "invalid or expired token")
			}
			c.Abort()
			return
		}
		c.Set(ctxPrincipalKey, p)
		c.Next()
	}
}

func (s *Server) requireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		p := mustPrincipal(c)
		if !p.IsAdmin() {
			writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.admin_required", nil, "admin role required")
			c.Abort()
			return
		}
		c.Next()
	}
}

func mustPrincipal(c *gin.Context) auth.Principal {
	v, ok := c.Get(ctxPrincipalKey)
	if !ok {
		return auth.Principal{}
	}
	p, _ := v.(auth.Principal)
	return p
}

func extractBearerToken(r *http.Request) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	if alt := strings.TrimSpace(r.Header.Get("access-token")); alt != "" {
		return alt
	}
	return ""
}

func writeLocalizedErr(c *gin.Context, status int, code, msgID string, data map[string]any, fallback string) {
	loc := ctli18n.FromContext(c)
	c.JSON(status, controlv1.Error{
		Code:    code,
		Message: loc.T(msgID, data, fallback),
	})
}

func writeErr(c *gin.Context, status int, code, msg string) {
	loc := ctli18n.FromContext(c)
	switch {
	case msg == "invalid json":
		msg = loc.T("err.invalid_json", nil, msg)
	case code == "validation_error":
		msg = loc.T("err.validation_error", map[string]any{"Detail": msg}, msg)
	case code == "signal_rejected":
		msg = loc.T("err.signal_rejected", map[string]any{"Reason": msg}, msg)
	case code == "not_ready":
		msg = loc.T("err.not_ready", nil, msg)
	case code == "bad_request" && loc.HasMessage("err.bad_request") && msg == "":
		msg = loc.T("err.bad_request", nil, msg)
	}
	c.JSON(status, controlv1.Error{Code: code, Message: msg})
}

func parseUUIDParam(c *gin.Context, name string) (uuid.UUID, bool) {
	raw := strings.TrimSpace(c.Param(name))
	id, err := uuid.Parse(raw)
	if err != nil {
		writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.invalid_uuid", map[string]any{"Param": name}, "invalid UUID parameter: "+name)
		return uuid.Nil, false
	}
	return id, true
}

func mapDomainErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, auth.ErrInvalidCredential):
		writeLocalizedErr(c, http.StatusUnauthorized, "unauthenticated", "err.invalid_credential", nil, err.Error())
	case errors.Is(err, auth.ErrInvalidPairing):
		writeLocalizedErr(c, http.StatusUnauthorized, "unauthenticated", "err.invalid_pairing", nil, err.Error())
	case errors.Is(err, auth.ErrInvalidRefreshToken):
		writeLocalizedErr(c, http.StatusUnauthorized, "invalid_refresh_token", "err.invalid_refresh_token", nil, err.Error())
	case errors.Is(err, auth.ErrRefreshTokenReused):
		writeLocalizedErr(c, http.StatusUnauthorized, "refresh_token_reused", "err.refresh_token_reused", nil, err.Error())
	case errors.Is(err, auth.ErrInvalidPreAuthKey):
		writeLocalizedErr(c, http.StatusUnauthorized, "invalid_preauth_key", "err.invalid_preauth_key", nil, err.Error())
	case errors.Is(err, auth.ErrPreAuthKeyNotFound):
		writeLocalizedErr(c, http.StatusNotFound, "not_found", "err.preauth_key_not_found", nil, err.Error())
	case errors.Is(err, auth.ErrDeviceAuthNotFound):
		writeLocalizedErr(c, http.StatusNotFound, "invalid_user_code", "err.invalid_user_code", nil, err.Error())
	case errors.Is(err, auth.ErrDeviceAuthExpired):
		writeLocalizedErr(c, http.StatusBadRequest, "expired_token", "err.device_auth_expired", nil, err.Error())
	case errors.Is(err, auth.ErrExternalAuthDisabled):
		writeLocalizedErr(c, http.StatusForbidden, "external_auth_disabled", "err.external_auth_disabled", nil, err.Error())
	case errors.Is(err, auth.ErrExternalAuthFailed):
		writeLocalizedErr(c, http.StatusUnauthorized, "external_auth_failed", "err.external_auth_failed", nil, err.Error())
	case errors.Is(err, auth.ErrUnauthenticated):
		writeLocalizedErr(c, http.StatusUnauthorized, "unauthenticated", "err.unauthenticated", nil, err.Error())
	case errors.Is(err, auth.ErrUserDisabled):
		writeLocalizedErr(c, http.StatusForbidden, "user_disabled", "err.user_disabled", nil, err.Error())
	case errors.Is(err, auth.ErrAlreadySetup):
		writeLocalizedErr(c, http.StatusConflict, "already_initialized", "err.already_initialized", nil, err.Error())
	case errors.Is(err, auth.ErrExternalPassword):
		writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.external_password", nil, err.Error())
	case errors.Is(err, mesh.ErrDeviceNetIDMismatch):
		writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.device_net_id_mismatch", nil, err.Error())
	case errors.Is(err, mesh.ErrInvalidDERPKey):
		writeLocalizedErr(c, http.StatusBadRequest, "invalid_derp_key", "err.invalid_derp_key", nil, err.Error())
	case errors.Is(err, mesh.ErrRemoteAccessDisabled):
		writeLocalizedErr(c, http.StatusForbidden, "remote_access_disabled", "err.remote_access_disabled", nil, err.Error())
	case errors.Is(err, policy.ErrDomainRequired):
		writeLocalizedErr(c, http.StatusBadRequest, "validation_error", "err.policy_domain_required", nil, err.Error())
	case errors.Is(err, policy.ErrInvalidRule):
		if detail := strings.TrimSpace(strings.TrimPrefix(err.Error(), policy.ErrInvalidRule.Error()+":")); detail != "" && detail != err.Error() {
			writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.policy_invalid_rule_detail", map[string]any{"Detail": detail}, err.Error())
		} else {
			writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.policy_invalid_rule", nil, err.Error())
		}
	case errors.Is(err, mesh.ErrInvalidInput):
		writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.bad_request", nil, err.Error())
	case errors.Is(err, mesh.ErrBadProof):
		writeLocalizedErr(c, http.StatusUnauthorized, "bad_proof", "err.bad_proof", nil, err.Error())
	case errors.Is(err, mesh.ErrNodeArchived):
		writeLocalizedErr(c, http.StatusForbidden, "node_archived", "err.node_archived", nil, err.Error())
	case errors.Is(err, policy.ErrSourcePriorityError):
		writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.policy_source_priority", nil, err.Error())
	case errors.Is(err, mesh.ErrForbidden):
		// Preserve dynamic policy deny reason (e.g. extra.reason) in localized message.
		if reason := strings.TrimSpace(strings.TrimPrefix(err.Error(), mesh.ErrForbidden.Error()+":")); reason != "" && reason != err.Error() {
			writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.forbidden_reason", map[string]any{"Reason": reason}, err.Error())
		} else {
			writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.forbidden", nil, err.Error())
		}
	case errors.Is(err, auth.ErrForbidden):
		writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.forbidden", nil, err.Error())
	case errors.Is(err, auth.ErrUserNotFound):
		writeLocalizedErr(c, http.StatusNotFound, "not_found", "err.user_not_found", nil, err.Error())
	case errors.Is(err, mesh.ErrNodeNotFound):
		writeLocalizedErr(c, http.StatusNotFound, "not_found", "err.node_not_found", nil, err.Error())
	case errors.Is(err, ice.ErrRelayNotFound):
		writeLocalizedErr(c, http.StatusNotFound, "not_found", "err.relay_not_found", nil, err.Error())
	case errors.Is(err, policy.ErrRuleNotFound):
		writeLocalizedErr(c, http.StatusNotFound, "not_found", "err.policy_not_found", nil, err.Error())
	case errors.Is(err, webhook.ErrSubscriptionNotFound):
		writeLocalizedErr(c, http.StatusNotFound, "not_found", "err.webhook_not_found", nil, err.Error())
	case errors.Is(err, webhook.ErrURLBlocked):
		writeLocalizedErr(c, http.StatusBadRequest, "webhook_url_blocked", "err.webhook_url_blocked", map[string]any{"Detail": err.Error()}, err.Error())
	case errors.Is(err, webhook.ErrInvalidInput):
		writeLocalizedErr(c, http.StatusBadRequest, "validation_error", "err.validation_error", map[string]any{"Detail": err.Error()}, err.Error())
	case errors.Is(err, policy.ErrRuleConflict):
		writeLocalizedErr(c, http.StatusConflict, "conflict", "err.policy_conflict", nil, err.Error())
	case errors.Is(err, mesh.ErrStaleBoot):
		writeLocalizedErr(c, http.StatusConflict, "conflict", "err.stale_boot", nil, err.Error())
	case errors.Is(err, auth.ErrConflict):
		writeLocalizedErr(c, http.StatusConflict, "conflict", "err.conflict", nil, err.Error())
	default:
		// Detect unique / check constraint errors cleanly as 409/400.
		msg := err.Error()
		if strings.Contains(strings.ToLower(msg), "unique") || strings.Contains(strings.ToLower(msg), "duplicate key") {
			writeLocalizedErr(c, http.StatusConflict, "conflict", "err.conflict", nil, msg)
			return
		}
		if strings.Contains(strings.ToLower(msg), "check constraint") {
			writeLocalizedErr(c, http.StatusBadRequest, "constraint_violation", "err.constraint_violation", nil, msg)
			return
		}
		writeLocalizedErr(c, http.StatusInternalServerError, "internal", "err.internal", nil, msg)
	}
}

func callerMaxPolicySource(p auth.Principal) string {
	if p.IsAdmin() {
		return store.PolicySourceAdmin
	}
	return store.PolicySourceOwner
}
