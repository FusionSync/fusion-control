package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/auth"
)

// -----------------------------------------------------------------------------
// 1. Auth (Standalone Setup + Login + Refresh/Logout + Device Auth + Pre-Auth + External Exchange)
// -----------------------------------------------------------------------------

func (s *Server) handleSetupStatus(c *gin.Context) {
	init, err := s.deps.Auth.IsInitialized(c.Request.Context())
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"initialized": init})
}

type setupRequest struct {
	Username    string `json:"username" validate:"required,min=2,max=64"`
	Password    string `json:"password" validate:"required,min=6,max=128"`
	DisplayName string `json:"displayName" validate:"max=128"`
}

func (s *Server) handleSetup(c *gin.Context) {
	var req setupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	user, _, _, err := s.deps.Auth.Setup(c.Request.Context(), req.Username, req.Password, req.DisplayName)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	bundle, err := s.deps.Auth.IssueSession(c.Request.Context(), user, "", "console-setup", 0)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusCreated, bundle)
}

type loginRequest struct {
	Username   string `json:"username" validate:"required"`
	Password   string `json:"password" validate:"required"`
	DeviceName string `json:"device_name" validate:"max=128"`
}

func (s *Server) handleLogin(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	user, _, _, err := s.deps.Auth.Login(c.Request.Context(), req.Username, req.Password)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	bundle, err := s.deps.Auth.IssueSession(c.Request.Context(), user, "", req.DeviceName, 0)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, bundle)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

func (s *Server) handleRefresh(c *gin.Context) {
	var req refreshRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	bundle, err := s.deps.Auth.RefreshSession(c.Request.Context(), req.RefreshToken)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, bundle)
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
	All          bool   `json:"all"`
}

func (s *Server) handleLogout(c *gin.Context) {
	var req logoutRequest
	_ = c.ShouldBindJSON(&req)

	var (
		hasPrincipal bool
		princ        auth.Principal
	)
	if tok := extractBearerToken(c.Request); tok != "" {
		if p, err := s.deps.Auth.Authenticate(c.Request.Context(), tok); err == nil {
			hasPrincipal = true
			princ = p
		}
	}

	if strings.TrimSpace(req.RefreshToken) == "" && !hasPrincipal {
		writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.logout_token_required", nil, "refresh_token or bearer token is required")
		return
	}
	if strings.TrimSpace(req.RefreshToken) != "" {
		if err := s.deps.Auth.RevokeRefreshToken(c.Request.Context(), req.RefreshToken); err != nil {
			mapDomainErr(c, err)
			return
		}
	}
	if req.All && hasPrincipal {
		if err := s.deps.Auth.RevokeAllUserSessions(c.Request.Context(), princ.UserID); err != nil {
			mapDomainErr(c, err)
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type deviceAuthStartRequest struct {
	ClientName string `json:"client_name" validate:"max=128"`
	Scope      string `json:"scope" validate:"max=255"`
}

func (s *Server) handleDeviceAuthStart(c *gin.Context) {
	var req deviceAuthStartRequest
	_ = c.ShouldBindJSON(&req)
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	baseURL := deriveRequestBaseURL(c.Request)
	res, err := s.deps.Auth.StartDeviceAuth(c.Request.Context(), req.ClientName, req.Scope, baseURL, 10*time.Minute, 5)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

type deviceAuthPollRequest struct {
	DeviceCode string `json:"device_code" validate:"required"`
}

func (s *Server) handleDeviceAuthPoll(c *gin.Context) {
	var req deviceAuthPollRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	bundle, interval, err := s.deps.Auth.PollDeviceAuth(c.Request.Context(), req.DeviceCode)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrDeviceAuthPending):
			c.JSON(http.StatusBadRequest, gin.H{
				"error":    "authorization_pending",
				"code":     "authorization_pending",
				"message":  "Authorization request is still pending user approval.",
				"interval": interval,
			})
			return
		case errors.Is(err, auth.ErrDeviceAuthSlowDown):
			c.JSON(http.StatusBadRequest, gin.H{
				"error":    "slow_down",
				"code":     "slow_down",
				"message":  "Polling too frequently; slow down.",
				"interval": interval,
			})
			return
		case errors.Is(err, auth.ErrDeviceAuthExpired):
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "expired_token",
				"code":    "expired_token",
				"message": "Device authorization code has expired or was already consumed.",
			})
			return
		case errors.Is(err, auth.ErrDeviceAuthDenied):
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "access_denied",
				"code":    "access_denied",
				"message": "Device authorization request was denied by the user.",
			})
			return
		default:
			mapDomainErr(c, err)
			return
		}
	}
	c.JSON(http.StatusOK, bundle)
}

type deviceAuthApproveRequest struct {
	UserCode string `json:"user_code" validate:"required,min=4,max=32"`
	Approve  *bool  `json:"approve"`
}

func (s *Server) handleDeviceAuthApprove(c *gin.Context) {
	p := mustPrincipal(c)
	var req deviceAuthApproveRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	approve := true
	if req.Approve != nil {
		approve = *req.Approve
	}
	status, normCode, err := s.deps.Auth.ApproveDeviceAuth(c.Request.Context(), p.UserID, req.UserCode, approve)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":        true,
		"status":    status,
		"user_code": normCode,
	})
}

type createPreAuthKeyRequest struct {
	Label                  string     `json:"label" validate:"max=128"`
	Reusable               bool       `json:"reusable"`
	ExpiresAt              *time.Time `json:"expires_at"`
	ExpiresInSeconds       int        `json:"expires_in_seconds"`
	UserID                 string     `json:"user_id"`
	UserIDCamel            string     `json:"userId"`
	ExternalID             string     `json:"external_id"`
	ExternalIDCamel        string     `json:"externalId"`
	SubjectExternalID      string     `json:"subjectExternalId"`
	SubjectExternalIDSnake string     `json:"subject_external_id"`
	AuthProvider           string     `json:"auth_provider"`
	AuthProviderCamel      string     `json:"authProvider"`
}

func (s *Server) handleCreatePreAuthKey(c *gin.Context) {
	p := mustPrincipal(c)
	var req createPreAuthKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}

	userIDStr := firstNonEmpty(req.UserID, req.UserIDCamel)
	extID := firstNonEmpty(req.SubjectExternalID, req.SubjectExternalIDSnake, req.ExternalID, req.ExternalIDCamel)
	authProv := firstNonEmpty(req.AuthProvider, req.AuthProviderCamel)

	targetUserID := p.UserID
	if userIDStr != "" || extID != "" {
		if extID != "" {
			if !p.IsAdmin() {
				writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.admin_required", nil, "admin role required to create keys for another user")
				return
			}
			u, err := s.deps.Auth.ResolveDelegatedUser(c.Request.Context(), "", extID, authProv)
			if err != nil {
				mapDomainErr(c, err)
				return
			}
			targetUserID = u.ID
		} else {
			uid, err := uuid.Parse(userIDStr)
			if err != nil {
				writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.invalid_uuid", map[string]any{"Param": "user_id"}, "invalid user_id")
				return
			}
			if uid != p.UserID && !p.IsAdmin() {
				writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.admin_required", nil, "admin role required to create keys for another user")
				return
			}
			targetUserID = uid
		}
	}

	exp := req.ExpiresAt
	if exp == nil && req.ExpiresInSeconds > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInSeconds) * time.Second)
		exp = &t
	}

	created, err := s.deps.Auth.CreatePreAuthKey(c.Request.Context(), targetUserID, req.Label, req.Reusable, exp)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusCreated, created)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func (s *Server) handleListPreAuthKeys(c *gin.Context) {
	p := mustPrincipal(c)
	var filterUserID *uuid.UUID
	if p.IsAdmin() {
		if rawUID := strings.TrimSpace(c.Query("user_id")); rawUID != "" {
			uid, err := uuid.Parse(rawUID)
			if err != nil {
				writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.invalid_uuid", map[string]any{"Param": "user_id"}, "invalid user_id")
				return
			}
			filterUserID = &uid
		}
	} else {
		uid := p.UserID
		filterUserID = &uid
	}

	keys, err := s.deps.Auth.ListPreAuthKeys(c.Request.Context(), filterUserID)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"keys": keys})
}

func (s *Server) handleRevokePreAuthKey(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	if err := s.deps.Auth.RevokePreAuthKey(c.Request.Context(), p.UserID, p.IsAdmin(), id); err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type preAuthExchangeRequest struct {
	PreAuthKey string `json:"preauth_key" validate:"required"`
	DeviceName string `json:"device_name" validate:"max=128"`
}

func (s *Server) handlePreAuthExchange(c *gin.Context) {
	var req preAuthExchangeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	bundle, err := s.deps.Auth.ExchangePreAuthKey(c.Request.Context(), req.PreAuthKey, req.DeviceName)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, bundle)
}

type externalExchangeRequest struct {
	ExternalToken string `json:"external_token" validate:"required"`
}

func (s *Server) handleExternalExchange(c *gin.Context) {
	var req externalExchangeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	bundle, err := s.deps.Auth.ExchangeExternalToken(c.Request.Context(), req.ExternalToken)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, bundle)
}

func (s *Server) handleAuthMe(c *gin.Context) {
	p := mustPrincipal(c)
	u, err := s.deps.Auth.GetUser(c.Request.Context(), p.UserID)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

type changePasswordRequest struct {
	OldPassword string `json:"oldPassword" validate:"required"`
	NewPassword string `json:"newPassword" validate:"required,min=6,max=128"`
}

func (s *Server) handleChangePassword(c *gin.Context) {
	p := mustPrincipal(c)
	var req changePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	if err := s.deps.Auth.ChangePassword(c.Request.Context(), p.UserID, req.OldPassword, req.NewPassword); err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// -----------------------------------------------------------------------------
// 2. Users (Management & External Shadow Sync)
// -----------------------------------------------------------------------------

func (s *Server) handleListUsers(c *gin.Context) {
	users, err := s.deps.Auth.ListUsers(
		c.Request.Context(),
		c.Query("status"),
		c.Query("auth_provider"),
		c.Query("q"),
	)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

type createUserRequest struct {
	Username     string         `json:"username" validate:"required,min=2,max=64"`
	Password     string         `json:"password" validate:"required,min=6,max=128"`
	DisplayName  string         `json:"displayName" validate:"max=128"`
	PlatformRole string         `json:"platformRole" validate:"omitempty,oneof=admin member"`
	Extra        map[string]any `json:"extra"`
}

func (s *Server) handleCreateUser(c *gin.Context) {
	p := mustPrincipal(c)
	var req createUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	u, err := s.deps.Auth.CreateLocalUser(c.Request.Context(), &p.UserID, req.Username, req.Password, req.DisplayName, req.PlatformRole, req.Extra)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusCreated, u)
}

func (s *Server) handleGetUser(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	if !p.IsAdmin() && p.UserID != id {
		writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.user_cannot_view_other", nil, "cannot view another user")
		return
	}
	u, err := s.deps.Auth.GetUser(c.Request.Context(), id)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

type updateUserRequest struct {
	DisplayName  *string        `json:"displayName"`
	PlatformRole *string        `json:"platformRole"`
	Status       *string        `json:"status"`
	Extra        map[string]any `json:"extra"`
}

func (s *Server) handleUpdateUser(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	if !p.IsAdmin() && p.UserID != id {
		writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.user_cannot_update_other", nil, "cannot update another user")
		return
	}
	var req updateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if !p.IsAdmin() && (req.PlatformRole != nil || req.Status != nil || req.Extra != nil) {
		writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.user_role_status_admin_only", nil, "only admin can modify platformRole, status, or extra")
		return
	}
	u, err := s.deps.Auth.UpdateUser(c.Request.Context(), p.UserID, id, req.DisplayName, req.PlatformRole, req.Status, req.Extra)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

type resetPasswordRequest struct {
	NewPassword string `json:"newPassword" validate:"required,min=6,max=128"`
}

func (s *Server) handleResetPassword(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	var req resetPasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	if err := s.deps.Auth.ResetPassword(c.Request.Context(), p.UserID, id, req.NewPassword); err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type upsertExternalUserRequest struct {
	AuthProvider string         `json:"authProvider" validate:"required,min=1,max=32"`
	AuthSubject  string         `json:"authSubject" validate:"required,min=1,max=128"`
	Username     string         `json:"username" validate:"max=64"`
	DisplayName  string         `json:"displayName" validate:"max=128"`
	PlatformRole string         `json:"platformRole" validate:"omitempty,oneof=admin member"`
	Status       string         `json:"status" validate:"omitempty,oneof=active disabled"`
	Extra        map[string]any `json:"extra"`
}

func (s *Server) handleGetExternalUser(c *gin.Context) {
	provider := firstNonEmpty(c.Query("auth_provider"), c.Query("authProvider"))
	subject := firstNonEmpty(c.Query("auth_subject"), c.Query("authSubject"))
	if provider == "" || subject == "" {
		writeErr(c, http.StatusBadRequest, "validation_error", "auth_provider and auth_subject query parameters are required")
		return
	}
	u, err := s.deps.Auth.GetExternalUser(c.Request.Context(), provider, subject)
	if err != nil {
		if errors.Is(err, auth.ErrUserNotFound) {
			mapDomainErr(c, err)
			return
		}
		writeErr(c, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	c.JSON(http.StatusOK, u)
}

func (s *Server) handleUpsertExternalUser(c *gin.Context) {
	p := mustPrincipal(c)
	var req upsertExternalUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	u, err := s.deps.Auth.UpsertExternalUser(
		c.Request.Context(),
		&p.UserID,
		req.AuthProvider,
		req.AuthSubject,
		req.Username,
		req.DisplayName,
		req.PlatformRole,
		req.Status,
		req.Extra,
	)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

// -----------------------------------------------------------------------------
// Pairing (/v1/pair/start, /v1/pair/exchange & /v1/pair/complete)
// -----------------------------------------------------------------------------

func (s *Server) handlePairStart(c *gin.Context) {
	p := mustPrincipal(c)
	var req struct {
		TTLSeconds      int    `json:"ttlSeconds"`
		TTLSecondsSnake int    `json:"ttl_seconds"`
		UserID          string `json:"userId"`
		UserIDSnake     string `json:"user_id"`
		ExternalID      string `json:"externalId"`
		ExternalIDSnake string `json:"external_id"`
		AuthProvider    string `json:"authProvider"`
		AuthProvSnake   string `json:"auth_provider"`
	}
	_ = c.ShouldBindJSON(&req)

	ttlSec := req.TTLSeconds
	if ttlSec <= 0 {
		ttlSec = req.TTLSecondsSnake
	}
	targetUserIDStr := strings.TrimSpace(req.UserID)
	if targetUserIDStr == "" {
		targetUserIDStr = strings.TrimSpace(req.UserIDSnake)
	}
	externalID := strings.TrimSpace(req.ExternalID)
	if externalID == "" {
		externalID = strings.TrimSpace(req.ExternalIDSnake)
	}
	authProvider := strings.TrimSpace(req.AuthProvider)
	if authProvider == "" {
		authProvider = strings.TrimSpace(req.AuthProvSnake)
	}

	targetUID := p.UserID
	if targetUserIDStr != "" || externalID != "" {
		// Non-admin callers MUST NOT mint pairing codes for another user (or via external_id).
		if !p.IsAdmin() {
			if externalID != "" {
				writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.admin_required", nil, "admin role required for delegated pairing")
				return
			}
			parsed, err := uuid.Parse(targetUserIDStr)
			if err != nil || parsed != p.UserID {
				writeLocalizedErr(c, http.StatusForbidden, "forbidden", "err.admin_required", nil, "admin role required for delegated pairing")
				return
			}
		} else {
			u, err := s.deps.Auth.ResolveDelegatedUser(c.Request.Context(), targetUserIDStr, externalID, authProvider)
			if err != nil {
				mapDomainErr(c, err)
				return
			}
			targetUID = u.ID
		}
	}

	if ttlSec > 0 {
		if ttlSec < 30 {
			ttlSec = 30
		} else if ttlSec > 1800 {
			ttlSec = 1800
		}
	}
	ttl := time.Duration(ttlSec) * time.Second
	pc, err := s.deps.Auth.StartPairing(c.Request.Context(), targetUID, ttl)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, pc)
}

func (s *Server) handlePairExchange(c *gin.Context) {
	var req struct {
		Code       string `json:"code" validate:"required"`
		NodeID     string `json:"nodeId"`
		TTLSeconds int    `json:"ttlSeconds"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	maxTTL := s.deps.Auth.TokenTTL()
	if maxTTL <= 0 || maxTTL > 24*time.Hour {
		maxTTL = 24 * time.Hour
	}
	if ttl <= 0 || ttl > maxTTL {
		ttl = maxTTL
	}
	tok, princ, err := s.deps.Auth.ExchangePairingCode(c.Request.Context(), req.Code, req.NodeID, ttl)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	u, err := s.deps.Auth.GetUser(c.Request.Context(), princ.UserID)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	bundle, err := s.deps.Auth.IssueSession(c.Request.Context(), u, req.NodeID, req.NodeID, ttl)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	// Preserve the original pairing token if TTL differed; otherwise use bundle's token.
	accessTok := tok
	exp := princ.ExpiresAt
	if accessTok == "" {
		accessTok = bundle.AccessToken
		exp = bundle.ExpiresAt
	}
	expiresIn := int64(time.Until(exp).Seconds())
	if expiresIn < 1 {
		expiresIn = bundle.ExpiresIn
	}
	c.JSON(http.StatusOK, gin.H{
		"access_token":  accessTok,
		"token":         accessTok,
		"refresh_token": bundle.RefreshToken,
		"expires_in":    expiresIn,
		"token_type":    "Bearer",
		"tenantId":      "default",
		"userId":        princ.UserID.String(),
		"subject":       princ.Subject,
		"expiresAt":     exp,
		"user":          u,
	})
}

func deriveRequestBaseURL(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.Host)
	if host == "" || strings.ContainsAny(host, " \t\r\n/@\\") {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xfProto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xfProto != "" {
		if first, _, _ := strings.Cut(xfProto, ","); first != "" {
			cand := strings.ToLower(strings.TrimSpace(first))
			if cand == "http" || cand == "https" {
				scheme = cand
			}
		}
	}
	return scheme + "://" + host
}
