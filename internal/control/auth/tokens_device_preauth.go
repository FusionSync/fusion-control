package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/FusionSync/fusion-control/internal/control/store"
)

// SessionBundle is the unified OAuth2-compatible token response carrying both
// `access_token` and the legacy `token` alias, plus a rotating `refresh_token`.
type SessionBundle struct {
	AccessToken  string     `json:"access_token"`
	Token        string     `json:"token"`
	RefreshToken string     `json:"refresh_token"`
	ExpiresIn    int64      `json:"expires_in"`
	TokenType    string     `json:"token_type"`
	ExpiresAt    time.Time  `json:"expiresAt"`
	User         store.User `json:"user"`
}

// DeviceAuthStartResult is returned by POST /v1/auth/device/start (RFC 8628).
type DeviceAuthStartResult struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// PreAuthKeyCreated is returned once on POST /v1/auth/keys with the raw secret key.
type PreAuthKeyCreated struct {
	store.AuthPreAuthKey
	Key string `json:"key"`
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randomOpaqueToken(prefix string, numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// IssueSession mints a short-lived access JWT plus a persistent hashed refresh token.
func (s *Service) IssueSession(ctx context.Context, u store.User, nodeSubject, deviceName string, accessTTL time.Duration) (SessionBundle, error) {
	if u.Status != store.UserStatusActive {
		return SessionBundle{}, ErrUserDisabled
	}
	if accessTTL <= 0 {
		accessTTL = s.tokenTTL
	}
	tok, exp, err := s.IssueToken(u, nodeSubject, accessTTL)
	if err != nil {
		return SessionBundle{}, err
	}
	rawRefresh, err := randomOpaqueToken("frt_", 32)
	if err != nil {
		return SessionBundle{}, fmt.Errorf("auth: generate refresh token: %w", err)
	}
	now := s.clk.Now().UTC()
	rt := store.AuthRefreshToken{
		ID:         store.NewUUIDv7(),
		UserID:     u.ID,
		TokenHash:  sha256Hex(rawRefresh),
		FamilyID:   store.NewUUIDv7(),
		DeviceName: strings.TrimSpace(deviceName),
		ExpiresAt:  now.Add(s.refreshTokenTTL),
		CreatedAt:  now,
	}
	if err := s.db.WithContext(ctx).Create(&rt).Error; err != nil {
		return SessionBundle{}, err
	}
	expiresIn := int64(exp.Sub(now).Seconds())
	if expiresIn < 1 {
		expiresIn = 1
	}
	return SessionBundle{
		AccessToken:  tok,
		Token:        tok,
		RefreshToken: rawRefresh,
		ExpiresIn:    expiresIn,
		TokenType:    "Bearer",
		ExpiresAt:    exp,
		User:         u,
	}, nil
}

// RefreshSession validates a refresh token, rotates it atomically, invalidates the
// previous refresh token, and revokes the entire token family if replay is detected.
func (s *Service) RefreshSession(ctx context.Context, rawRefreshToken string) (SessionBundle, error) {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken == "" {
		return SessionBundle{}, ErrInvalidRefreshToken
	}
	hash := sha256Hex(rawRefreshToken)
	now := s.clk.Now().UTC()

	var existing store.AuthRefreshToken
	if err := s.db.WithContext(ctx).Where("token_hash = ?", hash).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return SessionBundle{}, ErrInvalidRefreshToken
		}
		return SessionBundle{}, err
	}

	// Replay detection: if token was already revoked or rotated, revoke the entire family!
	if existing.RevokedAt != nil {
		_ = s.db.WithContext(ctx).Model(&store.AuthRefreshToken{}).
			Where("family_id = ? AND revoked_at IS NULL", existing.FamilyID).
			Update("revoked_at", now).Error
		return SessionBundle{}, ErrRefreshTokenReused
	}

	if !now.Before(existing.ExpiresAt) {
		_ = s.db.WithContext(ctx).Model(&existing).
			Where("id = ? AND revoked_at IS NULL", existing.ID).
			Update("revoked_at", now).Error
		return SessionBundle{}, ErrInvalidRefreshToken
	}

	u, err := s.GetUser(ctx, existing.UserID)
	if err != nil {
		return SessionBundle{}, ErrInvalidRefreshToken
	}
	if u.Status != store.UserStatusActive {
		return SessionBundle{}, ErrUserDisabled
	}

	nextRaw, err := randomOpaqueToken("frt_", 32)
	if err != nil {
		return SessionBundle{}, fmt.Errorf("auth: generate rotated refresh token: %w", err)
	}
	nextID := store.NewUUIDv7()
	nextRT := store.AuthRefreshToken{
		ID:         nextID,
		UserID:     u.ID,
		TokenHash:  sha256Hex(nextRaw),
		FamilyID:   existing.FamilyID,
		DeviceName: existing.DeviceName,
		ExpiresAt:  now.Add(s.refreshTokenTTL),
		CreatedAt:  now,
	}

	// Atomic rotation inside a transaction with guarded CAS update on revoked_at IS NULL.
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&store.AuthRefreshToken{}).
			Where("id = ? AND revoked_at IS NULL", existing.ID).
			Updates(map[string]any{
				"revoked_at":  now,
				"replaced_by": nextID,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			// Concurrent replay raced with us; abort transaction and revoke family outside TX
			// so rollback never undoes family-wide revocation.
			return ErrRefreshTokenReused
		}
		return tx.Create(&nextRT).Error
	})
	if err != nil {
		if errors.Is(err, ErrRefreshTokenReused) {
			_ = s.db.WithContext(ctx).Model(&store.AuthRefreshToken{}).
				Where("family_id = ? AND revoked_at IS NULL", existing.FamilyID).
				Update("revoked_at", now).Error
		}
		return SessionBundle{}, err
	}

	tok, exp, err := s.IssueToken(u, "", s.tokenTTL)
	if err != nil {
		return SessionBundle{}, err
	}
	expiresIn := int64(exp.Sub(now).Seconds())
	if expiresIn < 1 {
		expiresIn = 1
	}
	return SessionBundle{
		AccessToken:  tok,
		Token:        tok,
		RefreshToken: nextRaw,
		ExpiresIn:    expiresIn,
		TokenType:    "Bearer",
		ExpiresAt:    exp,
		User:         u,
	}, nil
}

// RevokeRefreshToken revokes the specified refresh token (and its rotation family).
func (s *Service) RevokeRefreshToken(ctx context.Context, rawRefreshToken string) error {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken == "" {
		return nil
	}
	hash := sha256Hex(rawRefreshToken)
	now := s.clk.Now().UTC()

	var rec store.AuthRefreshToken
	if err := s.db.WithContext(ctx).Where("token_hash = ?", hash).First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	return s.db.WithContext(ctx).Model(&store.AuthRefreshToken{}).
		Where("family_id = ? AND revoked_at IS NULL", rec.FamilyID).
		Update("revoked_at", now).Error
}

// RevokeAllUserSessions revokes all active refresh tokens belonging to userID.
func (s *Service) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID) error {
	now := s.clk.Now().UTC()
	return s.db.WithContext(ctx).Model(&store.AuthRefreshToken{}).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Update("revoked_at", now).Error
}

// -----------------------------------------------------------------------------
// RFC 8628 OAuth2 Device Authorization Grant
// -----------------------------------------------------------------------------

// StartDeviceAuth creates a short-lived device authorization request.
func (s *Service) StartDeviceAuth(ctx context.Context, clientName, scope, requestBaseURL string, ttl time.Duration, intervalSeconds int) (DeviceAuthStartResult, error) {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if intervalSeconds <= 0 {
		intervalSeconds = 5
	}
	deviceCode, err := randomOpaqueToken("fdc_", 32)
	if err != nil {
		return DeviceAuthStartResult{}, fmt.Errorf("auth: generate device code: %w", err)
	}
	userCode, err := generatePairingCode()
	if err != nil {
		return DeviceAuthStartResult{}, fmt.Errorf("auth: generate user code: %w", err)
	}

	now := s.clk.Now().UTC()
	rec := store.AuthDeviceCode{
		ID:              store.NewUUIDv7(),
		DeviceCodeHash:  sha256Hex(deviceCode),
		UserCode:        userCode,
		ClientName:      strings.TrimSpace(clientName),
		Scope:           strings.TrimSpace(scope),
		Status:          store.DeviceCodeStatusPending,
		IntervalSeconds: intervalSeconds,
		ExpiresAt:       now.Add(ttl),
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.db.WithContext(ctx).Create(&rec).Error; err != nil {
		return DeviceAuthStartResult{}, err
	}

	baseURL := strings.TrimRight(strings.TrimSpace(s.publicBaseURL), "/")
	if baseURL == "" {
		baseURL = strings.TrimRight(strings.TrimSpace(requestBaseURL), "/")
	}
	verifyURI := baseURL + "/console/authorize"
	q := url.Values{}
	q.Set("user_code", userCode)
	if rec.ClientName != "" {
		q.Set("client_name", rec.ClientName)
	}
	if rec.Scope != "" {
		q.Set("scope", rec.Scope)
	}
	verifyComplete := verifyURI + "?" + q.Encode()

	return DeviceAuthStartResult{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         verifyURI,
		VerificationURIComplete: verifyComplete,
		ExpiresIn:               int64(ttl.Seconds()),
		Interval:                intervalSeconds,
	}, nil
}

// PollDeviceAuth checks the state of a device authorization request (RFC 8628).
// Returns SessionBundle once approved and atomically marks the request consumed.
func (s *Service) PollDeviceAuth(ctx context.Context, deviceCode string) (SessionBundle, int, error) {
	deviceCode = strings.TrimSpace(deviceCode)
	if deviceCode == "" {
		return SessionBundle{}, 0, ErrDeviceAuthExpired
	}
	now := s.clk.Now().UTC()
	var rec store.AuthDeviceCode
	if err := s.db.WithContext(ctx).Where("device_code_hash = ?", sha256Hex(deviceCode)).First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return SessionBundle{}, 0, ErrDeviceAuthExpired
		}
		return SessionBundle{}, 0, err
	}

	if rec.Status == store.DeviceCodeStatusConsumed || !now.Before(rec.ExpiresAt) {
		return SessionBundle{}, rec.IntervalSeconds, ErrDeviceAuthExpired
	}
	if rec.Status == store.DeviceCodeStatusDenied {
		return SessionBundle{}, rec.IntervalSeconds, ErrDeviceAuthDenied
	}
	if rec.Status == store.DeviceCodeStatusPending {
		if rec.LastPolledAt != nil && now.Sub(*rec.LastPolledAt) < time.Duration(rec.IntervalSeconds)*time.Second {
			nextInterval := rec.IntervalSeconds + 5
			if nextInterval > 60 {
				nextInterval = 60
			}
			_ = s.db.WithContext(ctx).Model(&rec).Updates(map[string]any{
				"last_polled_at":   now,
				"interval_seconds": nextInterval,
				"updated_at":       now,
			}).Error
			return SessionBundle{}, nextInterval, ErrDeviceAuthSlowDown
		}
		_ = s.db.WithContext(ctx).Model(&rec).Updates(map[string]any{
			"last_polled_at": now,
			"updated_at":     now,
		}).Error
		return SessionBundle{}, rec.IntervalSeconds, ErrDeviceAuthPending
	}

	// Approved: atomically consume so a device_code can only be redeemed once.
	res := s.db.WithContext(ctx).Model(&store.AuthDeviceCode{}).
		Where("id = ? AND status = ?", rec.ID, store.DeviceCodeStatusApproved).
		Updates(map[string]any{
			"status":     store.DeviceCodeStatusConsumed,
			"updated_at": now,
		})
	if res.Error != nil {
		return SessionBundle{}, rec.IntervalSeconds, res.Error
	}
	if res.RowsAffected != 1 || rec.ApprovedUserID == nil {
		return SessionBundle{}, rec.IntervalSeconds, ErrDeviceAuthExpired
	}

	u, err := s.GetUser(ctx, *rec.ApprovedUserID)
	if err != nil {
		return SessionBundle{}, rec.IntervalSeconds, ErrDeviceAuthExpired
	}
	bundle, err := s.IssueSession(ctx, u, "", rec.ClientName, s.tokenTTL)
	if err != nil {
		return SessionBundle{}, rec.IntervalSeconds, err
	}
	return bundle, rec.IntervalSeconds, nil
}

// ApproveDeviceAuth approves or denies a pending user_code as the authenticated user.
func (s *Service) ApproveDeviceAuth(ctx context.Context, userID uuid.UUID, userCode string, approve bool) (string, string, error) {
	norm := normalizeUserCode(userCode)
	if norm == "" {
		return "", "", ErrDeviceAuthNotFound
	}
	now := s.clk.Now().UTC()
	var rec store.AuthDeviceCode
	if err := s.db.WithContext(ctx).Where("user_code = ?", norm).First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", ErrDeviceAuthNotFound
		}
		return "", "", err
	}
	if !now.Before(rec.ExpiresAt) || rec.Status != store.DeviceCodeStatusPending {
		return "", "", ErrDeviceAuthExpired
	}

	nextStatus := store.DeviceCodeStatusDenied
	updates := map[string]any{
		"status":     nextStatus,
		"updated_at": now,
	}
	if approve {
		nextStatus = store.DeviceCodeStatusApproved
		updates["status"] = nextStatus
		updates["approved_user_id"] = userID
	}

	res := s.db.WithContext(ctx).Model(&store.AuthDeviceCode{}).
		Where("id = ? AND status = ?", rec.ID, store.DeviceCodeStatusPending).
		Updates(updates)
	if res.Error != nil {
		return "", "", res.Error
	}
	if res.RowsAffected != 1 {
		return "", "", ErrDeviceAuthExpired
	}
	return nextStatus, norm, nil
}

func normalizeUserCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "")
	if len(s) == 8 && !strings.Contains(s, "-") {
		return s[:4] + "-" + s[4:]
	}
	return s
}

// -----------------------------------------------------------------------------
// Device Pre-Auth Keys (Headless / Self-Hosted Onboarding)
// -----------------------------------------------------------------------------

// CreatePreAuthKey creates a persistent SHA-256 hashed pre-auth key and returns
// the raw secret key exactly once.
func (s *Service) CreatePreAuthKey(ctx context.Context, userID uuid.UUID, label string, reusable bool, expiresAt *time.Time) (PreAuthKeyCreated, error) {
	if userID == uuid.Nil {
		return PreAuthKeyCreated{}, ErrUnauthenticated
	}
	if _, err := s.GetUser(ctx, userID); err != nil {
		return PreAuthKeyCreated{}, err
	}
	rawKey, err := randomOpaqueToken("fpak_", 32)
	if err != nil {
		return PreAuthKeyCreated{}, fmt.Errorf("auth: generate preauth key: %w", err)
	}
	prefix := rawKey
	if len(prefix) > 13 {
		prefix = prefix[:13] // "fpak_" + 8 chars
	}
	now := s.clk.Now().UTC()
	rec := store.AuthPreAuthKey{
		ID:        store.NewUUIDv7(),
		UserID:    userID,
		Label:     strings.TrimSpace(label),
		Prefix:    prefix,
		KeyHash:   sha256Hex(rawKey),
		Reusable:  reusable,
		ExpiresAt: expiresAt,
		UsedCount: 0,
		CreatedAt: now,
	}
	if err := s.db.WithContext(ctx).Create(&rec).Error; err != nil {
		return PreAuthKeyCreated{}, err
	}
	return PreAuthKeyCreated{
		AuthPreAuthKey: rec,
		Key:            rawKey,
	}, nil
}

// ListPreAuthKeys lists pre-auth keys (scoped to userID unless filterUserID is nil for admin).
func (s *Service) ListPreAuthKeys(ctx context.Context, filterUserID *uuid.UUID) ([]store.AuthPreAuthKey, error) {
	tx := s.db.WithContext(ctx).Model(&store.AuthPreAuthKey{})
	if filterUserID != nil {
		tx = tx.Where("user_id = ?", *filterUserID)
	}
	var keys []store.AuthPreAuthKey
	if err := tx.Order("created_at DESC").Find(&keys).Error; err != nil {
		return nil, err
	}
	if keys == nil {
		keys = []store.AuthPreAuthKey{}
	}
	return keys, nil
}

// RevokePreAuthKey revokes a pre-auth key (owner or admin only).
func (s *Service) RevokePreAuthKey(ctx context.Context, actorID uuid.UUID, isAdmin bool, keyID uuid.UUID) error {
	var rec store.AuthPreAuthKey
	if err := s.db.WithContext(ctx).First(&rec, "id = ?", keyID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrPreAuthKeyNotFound
		}
		return err
	}
	if rec.UserID != actorID && !isAdmin {
		return ErrForbidden
	}
	if rec.RevokedAt != nil {
		return nil
	}
	now := s.clk.Now().UTC()
	return s.db.WithContext(ctx).Model(&rec).Update("revoked_at", now).Error
}

// ExchangePreAuthKey validates and atomically consumes (one-shot) or increments (reusable)
// a pre-auth key, issuing an access + refresh session bundle bound to the key owner.
func (s *Service) ExchangePreAuthKey(ctx context.Context, rawKey, deviceName string) (SessionBundle, error) {
	rawKey = strings.TrimSpace(rawKey)
	if rawKey == "" {
		return SessionBundle{}, ErrInvalidPreAuthKey
	}
	now := s.clk.Now().UTC()
	var rec store.AuthPreAuthKey
	if err := s.db.WithContext(ctx).Where("key_hash = ?", sha256Hex(rawKey)).First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return SessionBundle{}, ErrInvalidPreAuthKey
		}
		return SessionBundle{}, err
	}
	if rec.RevokedAt != nil {
		return SessionBundle{}, ErrInvalidPreAuthKey
	}
	if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
		return SessionBundle{}, ErrInvalidPreAuthKey
	}

	var res *gorm.DB
	if rec.Reusable {
		res = s.db.WithContext(ctx).Model(&store.AuthPreAuthKey{}).
			Where("id = ? AND revoked_at IS NULL", rec.ID).
			Update("used_count", gorm.Expr("used_count + 1"))
	} else {
		// One-shot atomic consumption: succeeds for exactly one caller even under race.
		res = s.db.WithContext(ctx).Model(&store.AuthPreAuthKey{}).
			Where("id = ? AND revoked_at IS NULL AND used_count = 0", rec.ID).
			Updates(map[string]any{
				"used_count": gorm.Expr("used_count + 1"),
				"revoked_at": now,
			})
	}
	if res.Error != nil {
		return SessionBundle{}, res.Error
	}
	if res.RowsAffected != 1 {
		return SessionBundle{}, ErrInvalidPreAuthKey
	}

	u, err := s.GetUser(ctx, rec.UserID)
	if err != nil {
		return SessionBundle{}, ErrInvalidPreAuthKey
	}
	if u.Status != store.UserStatusActive {
		return SessionBundle{}, ErrUserDisabled
	}
	return s.IssueSession(ctx, u, "", deviceName, s.tokenTTL)
}

// ResolveDelegatedUser resolves a target user by user_id or external_id (+ optional auth_provider)
// for admin-delegated pairing.
func (s *Service) ResolveDelegatedUser(ctx context.Context, userIDStr, externalID, authProvider string) (store.User, error) {
	userIDStr = strings.TrimSpace(userIDStr)
	externalID = strings.TrimSpace(externalID)
	authProvider = strings.TrimSpace(authProvider)

	if userIDStr != "" {
		uid, err := uuid.Parse(userIDStr)
		if err != nil {
			return store.User{}, ErrUserNotFound
		}
		u, err := s.GetUser(ctx, uid)
		if err != nil {
			return store.User{}, err
		}
		if u.Status != store.UserStatusActive {
			return store.User{}, ErrUserDisabled
		}
		return u, nil
	}

	if externalID == "" {
		return store.User{}, ErrUserNotFound
	}

	var u store.User
	if authProvider != "" {
		if err := s.db.WithContext(ctx).
			Where("auth_provider = ? AND auth_subject = ?", authProvider, externalID).
			First(&u).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return store.User{}, ErrUserNotFound
			}
			return store.User{}, err
		}
	} else {
		// First try the configured external provider, then fall back to any non-local shadow user.
		defaultProv := "external"
		if s.external != nil && s.external.cfg.Provider != "" {
			defaultProv = s.external.cfg.Provider
		}
		err := s.db.WithContext(ctx).
			Where("auth_provider = ? AND auth_subject = ?", defaultProv, externalID).
			First(&u).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			err = s.db.WithContext(ctx).
				Where("auth_provider <> ? AND auth_subject = ?", store.AuthProviderLocal, externalID).
				Order("created_at ASC").
				First(&u).Error
		}
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return store.User{}, ErrUserNotFound
			}
			return store.User{}, err
		}
	}

	if u.Status != store.UserStatusActive {
		return store.User{}, ErrUserDisabled
	}
	return u, nil
}
