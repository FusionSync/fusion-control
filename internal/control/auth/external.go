package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
)

const (
	ExternalModeDisabled   = "disabled"
	ExternalModeJWKS       = "jwks"
	ExternalModeIntrospect = "introspect"
)

// ExternalConfig configures third-party authentication exchange (POST /v1/auth/exchange).
type ExternalConfig struct {
	Mode           string // "disabled" | "jwks" | "introspect"
	Provider       string // default "external"
	JWKSURL        string
	JWKSCacheTTL   time.Duration
	Issuer         string
	Audience       string
	ClaimSub       string
	ClaimUsername  string
	ClaimName      string
	ClaimEmail     string
	ClaimRole      string
	IntrospectURL  string
	IntrospectAuth string
	HTTPTimeout    time.Duration
}

type externalIdentity struct {
	Provider    string
	ExternalID  string
	Username    string
	DisplayName string
	Email       string
	Role        string
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC (ES256)
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type externalVerifier struct {
	cfg    ExternalConfig
	client *http.Client
	clk    clock.Clock

	mu          sync.RWMutex
	keys        map[string]any // kid -> public key (*rsa.PublicKey | *ecdsa.PublicKey | ed25519.PublicKey)
	defaultKey  any
	fetchedAt   time.Time
	lastMissRef time.Time
}

func newExternalVerifier(cfg ExternalConfig, clk clock.Clock) *externalVerifier {
	if clk == nil {
		clk = clock.Real()
	}
	if cfg.Mode == "" {
		cfg.Mode = ExternalModeDisabled
	}
	if cfg.Provider == "" {
		cfg.Provider = "external"
	}
	if cfg.JWKSCacheTTL <= 0 {
		cfg.JWKSCacheTTL = 5 * time.Minute
	}
	if cfg.ClaimSub == "" {
		cfg.ClaimSub = "sub"
	}
	if cfg.ClaimUsername == "" {
		cfg.ClaimUsername = "preferred_username"
	}
	if cfg.ClaimName == "" {
		cfg.ClaimName = "name"
	}
	if cfg.ClaimEmail == "" {
		cfg.ClaimEmail = "email"
	}
	cfg.ClaimRole = strings.TrimSpace(cfg.ClaimRole)
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &externalVerifier{
		cfg:    cfg,
		client: &http.Client{Timeout: timeout},
		clk:    clk,
		keys:   make(map[string]any),
	}
}

// ExchangeExternalToken verifies an external JWT (jwks mode) or opaque token (introspect mode),
// idempotently upserts the shadow user using (provider, external_id), and issues a SessionBundle.
func (s *Service) ExchangeExternalToken(ctx context.Context, externalToken string) (SessionBundle, error) {
	if s.external == nil || s.external.cfg.Mode == "" || s.external.cfg.Mode == ExternalModeDisabled {
		return SessionBundle{}, ErrExternalAuthDisabled
	}
	externalToken = strings.TrimSpace(externalToken)
	if externalToken == "" {
		return SessionBundle{}, ErrExternalAuthFailed
	}

	var (
		ident externalIdentity
		err   error
	)
	switch s.external.cfg.Mode {
	case ExternalModeJWKS:
		ident, err = s.external.verifyJWKS(ctx, externalToken)
	case ExternalModeIntrospect:
		ident, err = s.external.verifyIntrospect(ctx, externalToken)
	default:
		return SessionBundle{}, ErrExternalAuthDisabled
	}
	if err != nil {
		return SessionBundle{}, err
	}

	// Pass empty role when the external token provides none so an existing user's
	// platform_role is preserved (new users default to member inside UpsertExternalUser).
	role := ""
	switch strings.ToLower(strings.TrimSpace(ident.Role)) {
	case store.PlatformRoleAdmin:
		role = store.PlatformRoleAdmin
	case store.PlatformRoleMember:
		role = store.PlatformRoleMember
	}
	display := strings.TrimSpace(ident.DisplayName)
	if display == "" {
		display = strings.TrimSpace(ident.Username)
	}
	if display == "" {
		display = ident.ExternalID
	}

	extra := map[string]any{}
	if ident.Email != "" {
		extra["email"] = ident.Email
	}
	if s.external.cfg.Issuer != "" {
		extra["issuer"] = s.external.cfg.Issuer
	}

	provider := strings.TrimSpace(ident.Provider)
	if provider == "" || provider == store.AuthProviderLocal || len(provider) > 32 {
		provider = s.external.cfg.Provider
	}
	if provider == "" || provider == store.AuthProviderLocal {
		provider = "external"
	}

	// Reject disabled external users BEFORE upserting so a disabled account cannot
	// mutate display_name, username, or extra metadata in the database.
	if existing, gerr := s.GetExternalUser(ctx, provider, ident.ExternalID); gerr == nil {
		if existing.Status != store.UserStatusActive {
			return SessionBundle{}, ErrUserDisabled
		}
	} else if !errors.Is(gerr, ErrUserNotFound) {
		return SessionBundle{}, gerr
	}

	// Pass empty status so a disabled external user NEVER self-reactivates on token exchange.
	u, err := s.UpsertExternalUser(
		ctx,
		nil,
		provider,
		ident.ExternalID,
		ident.Username,
		display,
		role,
		"",
		extra,
	)
	if err != nil {
		return SessionBundle{}, err
	}
	if u.Status != store.UserStatusActive {
		return SessionBundle{}, ErrUserDisabled
	}
	return s.IssueSession(ctx, u, "", "external-exchange", s.tokenTTL)
}

func (v *externalVerifier) verifyJWKS(ctx context.Context, tokenStr string) (externalIdentity, error) {
	issuer := strings.TrimSpace(v.cfg.Issuer)
	if issuer == "" {
		return externalIdentity{}, fmt.Errorf("%w: issuer is required in jwks mode", ErrExternalAuthFailed)
	}
	claims := jwt.MapClaims{}
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(issuer),
		jwt.WithTimeFunc(func() time.Time { return v.clk.Now().UTC() }),
	}
	if v.cfg.Audience != "" {
		opts = append(opts, jwt.WithAudience(v.cfg.Audience))
	}

	parsed, err := jwt.ParseWithClaims(tokenStr, claims, func(tok *jwt.Token) (any, error) {
		kid, _ := tok.Header["kid"].(string)
		key, kerr := v.resolveKey(ctx, strings.TrimSpace(kid))
		if kerr != nil {
			return nil, kerr
		}
		switch tok.Method.Alg() {
		case "RS256":
			if _, ok := key.(*rsa.PublicKey); !ok {
				return nil, fmt.Errorf("jwks key type mismatch for RS256")
			}
		case "ES256":
			if _, ok := key.(*ecdsa.PublicKey); !ok {
				return nil, fmt.Errorf("jwks key type mismatch for ES256")
			}
		case "EdDSA":
			if _, ok := key.(ed25519.PublicKey); !ok {
				return nil, fmt.Errorf("jwks key type mismatch for EdDSA")
			}
		default:
			return nil, fmt.Errorf("unsupported alg %s", tok.Method.Alg())
		}
		return key, nil
	}, opts...)
	if err != nil || !parsed.Valid {
		return externalIdentity{}, fmt.Errorf("%w: %v", ErrExternalAuthFailed, err)
	}

	subKey := strings.TrimSpace(v.cfg.ClaimSub)
	if subKey == "" {
		subKey = "sub"
	}
	sub := claimString(claims, subKey)
	if sub == "" {
		return externalIdentity{}, fmt.Errorf("%w: missing subject claim", ErrExternalAuthFailed)
	}
	username := claimString(claims, v.cfg.ClaimUsername, "preferred_username", "username")
	name := claimString(claims, v.cfg.ClaimName, "name")
	email := claimString(claims, v.cfg.ClaimEmail, "email")
	var role string
	if roleKey := strings.TrimSpace(v.cfg.ClaimRole); roleKey != "" {
		role = claimString(claims, roleKey)
	}

	return externalIdentity{
		Provider:    v.cfg.Provider,
		ExternalID:  sub,
		Username:    username,
		DisplayName: name,
		Email:       email,
		Role:        role,
	}, nil
}

func (v *externalVerifier) resolveKey(ctx context.Context, kid string) (any, error) {
	now := v.clk.Now().UTC()

	v.mu.RLock()
	fresh := !v.fetchedAt.IsZero() && now.Sub(v.fetchedAt) < v.cfg.JWKSCacheTTL
	if fresh {
		if kid != "" {
			if k, ok := v.keys[kid]; ok {
				v.mu.RUnlock()
				return k, nil
			}
		} else if v.defaultKey != nil {
			k := v.defaultKey
			v.mu.RUnlock()
			return k, nil
		}
	}
	canMissRefresh := v.fetchedAt.IsZero() || !fresh || now.Sub(v.lastMissRef) >= 5*time.Second
	v.mu.RUnlock()

	if !canMissRefresh {
		return nil, errors.New("jwks key not found")
	}

	if err := v.refreshJWKS(ctx, fresh); err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if kid != "" {
		if k, ok := v.keys[kid]; ok {
			return k, nil
		}
		return nil, fmt.Errorf("jwks kid %q not found", kid)
	}
	if v.defaultKey != nil {
		return v.defaultKey, nil
	}
	return nil, errors.New("jwks contains no usable signing keys")
}

func (v *externalVerifier) refreshJWKS(ctx context.Context, isMissRefresh bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks endpoint returned status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return err
	}
	var doc jwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	parsedKeys := make(map[string]any, len(doc.Keys))
	var firstKey any
	for _, entry := range doc.Keys {
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		pub, perr := parseJWKPublicKey(entry)
		if perr != nil {
			continue
		}
		if firstKey == nil {
			firstKey = pub
		}
		if entry.Kid != "" {
			parsedKeys[entry.Kid] = pub
		}
	}

	now := v.clk.Now().UTC()
	v.mu.Lock()
	v.keys = parsedKeys
	v.defaultKey = firstKey
	v.fetchedAt = now
	if isMissRefresh {
		v.lastMissRef = now
	}
	v.mu.Unlock()
	return nil
}

func parseJWKPublicKey(entry jwkEntry) (any, error) {
	switch entry.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(entry.N)
		if err != nil || len(nBytes) == 0 {
			return nil, errors.New("invalid RSA modulus")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(entry.E)
		if err != nil || len(eBytes) == 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() || eBig.Int64() < 3 {
			return nil, errors.New("invalid RSA exponent range")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(eBig.Int64()),
		}, nil

	case "EC":
		if entry.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", entry.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(entry.X)
		if err != nil || len(xBytes) == 0 {
			return nil, errors.New("invalid EC x coordinate")
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(entry.Y)
		if err != nil || len(yBytes) == 0 {
			return nil, errors.New("invalid EC y coordinate")
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, errors.New("EC point not on P-256 curve")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil

	case "OKP":
		if entry.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", entry.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(entry.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key")
		}
		return ed25519.PublicKey(xBytes), nil

	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", entry.Kty)
	}
}

type introspectResponse struct {
	Active      bool   `json:"active"`
	ExternalID  string `json:"external_id"`
	Sub         string `json:"sub"`
	Provider    string `json:"provider"`
	Source      string `json:"source"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	Role        string `json:"role"`
}

func (v *externalVerifier) verifyIntrospect(ctx context.Context, tokenStr string) (externalIdentity, error) {
	body, _ := json.Marshal(map[string]string{"token": tokenStr})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.IntrospectURL, bytes.NewReader(body))
	if err != nil {
		return externalIdentity{}, fmt.Errorf("%w: %v", ErrExternalAuthFailed, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if authHdr := strings.TrimSpace(v.cfg.IntrospectAuth); authHdr != "" {
		if k, val, ok := strings.Cut(authHdr, ":"); ok && !strings.HasPrefix(strings.ToLower(authHdr), "bearer ") && !strings.HasPrefix(strings.ToLower(authHdr), "basic ") {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(val))
		} else {
			req.Header.Set("Authorization", authHdr)
		}
	}

	resp, err := v.client.Do(req)
	if err != nil {
		return externalIdentity{}, fmt.Errorf("%w: %v", ErrExternalAuthFailed, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return externalIdentity{}, fmt.Errorf("%w: introspect status %d", ErrExternalAuthFailed, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return externalIdentity{}, fmt.Errorf("%w: %v", ErrExternalAuthFailed, err)
	}
	var out introspectResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return externalIdentity{}, fmt.Errorf("%w: invalid introspect json", ErrExternalAuthFailed)
	}
	if !out.Active {
		return externalIdentity{}, fmt.Errorf("%w: token inactive", ErrExternalAuthFailed)
	}
	extID := strings.TrimSpace(out.ExternalID)
	if extID == "" {
		extID = strings.TrimSpace(out.Sub)
	}
	if extID == "" {
		return externalIdentity{}, fmt.Errorf("%w: missing external_id", ErrExternalAuthFailed)
	}
	display := strings.TrimSpace(out.DisplayName)
	if display == "" {
		display = strings.TrimSpace(out.Name)
	}
	prov := strings.TrimSpace(out.Provider)
	if prov == "" {
		prov = strings.TrimSpace(out.Source)
	}
	if prov == "" {
		prov = v.cfg.Provider
	}
	var rawFields map[string]any
	_ = json.Unmarshal(raw, &rawFields)
	var role string
	if roleKey := strings.TrimSpace(v.cfg.ClaimRole); roleKey != "" {
		if rv, ok := rawFields[roleKey].(string); ok {
			role = strings.TrimSpace(rv)
		}
	}
	return externalIdentity{
		Provider:    prov,
		ExternalID:  extID,
		Username:    strings.TrimSpace(out.Username),
		DisplayName: display,
		Email:       strings.TrimSpace(out.Email),
		Role:        role,
	}, nil
}

func claimString(claims jwt.MapClaims, keys ...string) string {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if raw, ok := claims[k]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
