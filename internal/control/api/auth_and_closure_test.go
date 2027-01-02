package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/FusionSync/fusion-control/internal/control/config"
	"github.com/FusionSync/fusion-control/pkg/server"
)

func reqJSON(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func newFullServerForTest(t *testing.T, customize func(*server.Config)) (*server.Server, *httptest.Server) {
	t.Helper()
	ctx := context.Background()
	cfg := server.DefaultConfig()
	if pgDSN := strings.TrimSpace(os.Getenv("TEST_POSTGRES_DSN")); pgDSN != "" {
		db, err := sql.Open("pgx", pgDSN)
		if err != nil {
			t.Fatalf("open pgx: %v", err)
		}
		if _, err := db.ExecContext(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
			_ = db.Close()
			t.Fatalf("reset public schema: %v", err)
		}
		_ = db.Close()
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = pgDSN
	} else {
		cfg.DB.Driver = "sqlite"
		cfg.DB.DSN = ":memory:"
	}
	if redisURL := strings.TrimSpace(os.Getenv("TEST_REDIS_URL")); redisURL != "" {
		cfg.Redis.URL = redisURL
		cfg.Redis.KeyPrefix = "fusion_test_" + uuid.NewString()[:8]
	}
	cfg.DERP.VerifyEnabled = true
	cfg.DERP.VerifyToken = "derp-test-secret"
	cfg.DERP.VerifyMatchMode = config.DERPVerifyModeExtraOnly
	if customize != nil {
		customize(&cfg)
	}

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws"
	srv.SetPublicWSURL(wsURL)
	return srv, ts
}

func registerClosureTestNode(t *testing.T, baseURL, token, terminalID, bootID, derpKey string, allowRemote *bool) (string, string, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	dnID := "dn_" + hex.EncodeToString(sum[:])[:32]

	st, ch := reqJSON(t, http.MethodPost, baseURL+"/v1/mesh/devicenet/challenge", token, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("challenge failed: %d %v", st, ch)
	}
	nonce, _ := base64.StdEncoding.DecodeString(ch["nonce"].(string))
	sig := ed25519.Sign(priv, nonce)

	body := map[string]any{
		"terminal_id":   terminalID,
		"device_net_id": dnID,
		"public_key":    base64.StdEncoding.EncodeToString(pub),
		"nonce":         ch["nonce"].(string),
		"signature":     base64.StdEncoding.EncodeToString(sig),
		"boot_id":       bootID,
		"display_name":  terminalID,
		"capabilities":  []string{"mesh-v1"},
	}
	if derpKey != "" {
		body["derp_public_key"] = derpKey
	}
	if allowRemote != nil {
		body["allow_remote_access"] = *allowRemote
	}

	st, reg := reqJSON(t, http.MethodPost, baseURL+"/v1/mesh/devicenet/register", token, body)
	if st != http.StatusOK {
		t.Fatalf("register failed: %d %v", st, reg)
	}
	cp := reg["control_plane"].(map[string]any)
	return reg["node_id"].(string), dnID, cp["websocket_url"].(string), cp["token"].(string)
}

func TestAuthSuiteRefreshLogoutDeviceGrantAndPreAuthKeys(t *testing.T) {
	_, ts := newFullServerForTest(t, nil)

	// 1. Setup + Login return access_token, token alias, refresh_token, expires_in, token_type, user
	st, setupResp := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	if setupResp["access_token"] != setupResp["token"] || setupResp["refresh_token"] == "" || setupResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected setup session bundle: %v", setupResp)
	}
	adminTok := setupResp["access_token"].(string)
	refresh1 := setupResp["refresh_token"].(string)

	// 2. Refresh token rotation & replay detection
	st, refResp := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": refresh1,
	})
	if st != http.StatusOK {
		t.Fatalf("refresh failed: %d %v", st, refResp)
	}
	refresh2 := refResp["refresh_token"].(string)
	if refresh2 == "" || refresh2 == refresh1 {
		t.Fatalf("expected rotated refresh token, got %q", refresh2)
	}

	// Replaying refresh1 MUST fail AND revoke the entire family (including refresh2)!
	st, replayResp := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": refresh1,
	})
	if st != http.StatusUnauthorized || replayResp["code"] != "refresh_token_reused" {
		t.Fatalf("expected 401 refresh_token_reused on replay, got %d %v", st, replayResp)
	}
	st, familyRevoked := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": refresh2,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected family token refresh2 to be revoked after replay, got %d %v", st, familyRevoked)
	}

	// 3. Login + Logout revokes refresh token
	st, loginResp := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusOK {
		t.Fatalf("login failed: %d %v", st, loginResp)
	}
	loginRefresh := loginResp["refresh_token"].(string)
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/logout", "", map[string]any{
		"refresh_token": loginRefresh,
	})
	if st != http.StatusOK {
		t.Fatalf("logout failed: %d", st)
	}
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": loginRefresh,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected logged-out refresh token to be rejected, got %d", st)
	}

	// 4. Browser One-Click Device Authorization (RFC 8628): pending -> slow_down -> approve -> redeem -> replay expired
	st, devStart := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/start", "", map[string]any{
		"client_name": "fusion-cli",
	})
	if st != http.StatusOK {
		t.Fatalf("device/start failed: %d %v", st, devStart)
	}
	deviceCode := devStart["device_code"].(string)
	userCode := devStart["user_code"].(string)
	if !strings.Contains(devStart["verification_uri_complete"].(string), userCode) {
		t.Fatalf("verification_uri_complete missing user_code: %v", devStart)
	}

	st, poll1 := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/poll", "", map[string]any{"device_code": deviceCode})
	if st != http.StatusBadRequest || poll1["error"] != "authorization_pending" {
		t.Fatalf("expected authorization_pending, got %d %v", st, poll1)
	}
	st, poll2 := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/poll", "", map[string]any{"device_code": deviceCode})
	if st != http.StatusBadRequest || poll2["error"] != "slow_down" {
		t.Fatalf("expected slow_down on immediate second poll, got %d %v", st, poll2)
	}

	st, approveResp := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/approve", adminTok, map[string]any{
		"user_code": userCode,
		"approve":   true,
	})
	if st != http.StatusOK || approveResp["status"] != "approved" {
		t.Fatalf("device/approve failed: %d %v", st, approveResp)
	}

	st, poll3 := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/poll", "", map[string]any{"device_code": deviceCode})
	if st != http.StatusOK || poll3["access_token"] == "" || poll3["refresh_token"] == "" {
		t.Fatalf("expected approved device token bundle, got %d %v", st, poll3)
	}
	// Replay poll must fail with expired_token
	st, pollReplay := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/poll", "", map[string]any{"device_code": deviceCode})
	if st != http.StatusBadRequest || pollReplay["error"] != "expired_token" {
		t.Fatalf("expected expired_token on replay poll, got %d %v", st, pollReplay)
	}

	// Deny flow -> access_denied
	st, denyStart := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/start", "", map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("device/start (deny flow) failed: %d", st)
	}
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/approve", adminTok, map[string]any{
		"user_code": denyStart["user_code"].(string),
		"approve":   false,
	})
	if st != http.StatusOK {
		t.Fatalf("device/approve deny failed: %d", st)
	}
	st, pollDeny := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/device/poll", "", map[string]any{"device_code": denyStart["device_code"].(string)})
	if st != http.StatusBadRequest || pollDeny["error"] != "access_denied" {
		t.Fatalf("expected access_denied, got %d %v", st, pollDeny)
	}

	// 5. Device Pre-Auth Keys (one-shot atomic consumption + reusable + revoke)
	st, oneShotKey := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/keys", adminTok, map[string]any{
		"label":    "ci-oneshot",
		"reusable": false,
	})
	if st != http.StatusCreated || oneShotKey["key"] == "" {
		t.Fatalf("create one-shot preauth key failed: %d %v", st, oneShotKey)
	}
	rawOneShot := oneShotKey["key"].(string)

	st, preResp1 := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/preauth", "", map[string]any{
		"preauth_key": rawOneShot,
		"device_name": "runner-1",
	})
	if st != http.StatusOK || preResp1["access_token"] == "" || preResp1["refresh_token"] == "" {
		t.Fatalf("one-shot preauth exchange failed: %d %v", st, preResp1)
	}
	// Second use of one-shot key MUST fail!
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/preauth", "", map[string]any{
		"preauth_key": rawOneShot,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected second use of one-shot key to fail 401, got %d", st)
	}

	// Reusable key works multiple times until revoked
	st, reuseKey := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/keys", adminTok, map[string]any{
		"label":              "fleet-reusable",
		"reusable":           true,
		"expires_in_seconds": 3600,
	})
	if st != http.StatusCreated {
		t.Fatalf("create reusable preauth key failed: %d %v", st, reuseKey)
	}
	rawReuse := reuseKey["key"].(string)
	reuseID := reuseKey["id"].(string)

	for i := 0; i < 2; i++ {
		st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/preauth", "", map[string]any{
			"preauth_key": rawReuse,
		})
		if st != http.StatusOK {
			t.Fatalf("reusable preauth exchange #%d failed: %d", i+1, st)
		}
	}

	st, listKeys := reqJSON(t, http.MethodGet, ts.URL+"/v1/auth/keys", adminTok, nil)
	if st != http.StatusOK || len(listKeys["keys"].([]any)) != 2 {
		t.Fatalf("list preauth keys failed: %d %v", st, listKeys)
	}
	for _, raw := range listKeys["keys"].([]any) {
		m := raw.(map[string]any)
		if _, leaked := m["key"]; leaked {
			t.Fatalf("list preauth keys must never leak raw secret key: %v", m)
		}
		if m["id"] == reuseID && int(m["used_count"].(float64)) != 2 {
			t.Fatalf("expected used_count=2 on reusable key, got %v", m["used_count"])
		}
	}

	st, _ = reqJSON(t, http.MethodDelete, ts.URL+"/v1/auth/keys/"+reuseID, adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("revoke preauth key failed: %d", st)
	}
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/preauth", "", map[string]any{
		"preauth_key": rawReuse,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected revoked preauth key to fail 401, got %d", st)
	}
}

func TestExternalAuthJWKSIntrospectAndDelegatedPairing(t *testing.T) {
	// Part 1: JWKS mode (RS256 + ES256 + EdDSA + key-miss rotation + shadow user upsert parity)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var (
		jwksMu      sync.RWMutex
		includeEd25 = false
	)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jwksMu.RLock()
		withEd := includeEd25
		jwksMu.RUnlock()

		keys := []map[string]any{
			{
				"kty": "RSA",
				"kid": "rsa-1",
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
			},
			{
				"kty": "EC",
				"kid": "ec-1",
				"use": "sig",
				"alg": "ES256",
				"crv": "P-256",
				"x":   base64.RawURLEncoding.EncodeToString(ecPriv.X.Bytes()),
				"y":   base64.RawURLEncoding.EncodeToString(ecPriv.Y.Bytes()),
			},
		}
		if withEd {
			keys = append(keys, map[string]any{
				"kty": "OKP",
				"kid": "ed-2",
				"use": "sig",
				"alg": "EdDSA",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(edPub),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer jwksSrv.Close()

	_, tsJWKS := newFullServerForTest(t, func(cfg *server.Config) {
		cfg.Auth.External.Mode = config.ExternalAuthModeJWKS
		cfg.Auth.External.Provider = "idp"
		cfg.Auth.External.JWKSURL = jwksSrv.URL
		cfg.Auth.External.Issuer = "https://idp.example.com"
		cfg.Auth.External.Audience = "fusion-control"
	})

	// Setup admin + pre-create shadow user via PUT /v1/users/external
	st, adminSetup := reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/auth/setup", "", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := adminSetup["access_token"].(string)

	st, preUpsert := reqJSON(t, http.MethodPut, tsJWKS.URL+"/v1/users/external", adminTok, map[string]any{
		"authProvider": "idp",
		"authSubject":  "ext-alice-001",
		"username":     "alice",
		"displayName":  "Alice Pre-Created",
		"platformRole": "member",
	})
	if st != http.StatusOK {
		t.Fatalf("PUT /v1/users/external failed: %d %v", st, preUpsert)
	}
	preUserID := preUpsert["id"].(string)

	signExternal := func(method jwt.SigningMethod, kid string, key any, sub, uname string) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{
			"iss":                "https://idp.example.com",
			"aud":                "fusion-control",
			"sub":                sub,
			"preferred_username": uname,
			"name":               "Alice External",
			"email":              "alice@example.com",
			"role":               "member",
			"iat":                time.Now().Unix(),
			"exp":                time.Now().Add(5 * time.Minute).Unix(),
		})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Exchange RS256 token -> MUST match the EXACT same shadow user ID (zero duplicate users!)
	rsTok := signExternal(jwt.SigningMethodRS256, "rsa-1", rsaPriv, "ext-alice-001", "alice")
	st, ex1 := reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": rsTok,
	})
	if st != http.StatusOK {
		t.Fatalf("JWKS RS256 exchange failed: %d %v", st, ex1)
	}
	exUser := ex1["user"].(map[string]any)
	if exUser["id"] != preUserID {
		t.Fatalf("expected idempotent shadow user ID %s, got %v", preUserID, exUser["id"])
	}
	aliceTok := ex1["access_token"].(string)

	// Exchange ES256 token -> works seamlessly
	esTok := signExternal(jwt.SigningMethodES256, "ec-1", ecPriv, "ext-bob-002", "bob")
	st, ex2 := reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": esTok,
	})
	if st != http.StatusOK || ex2["refresh_token"] == "" {
		t.Fatalf("JWKS ES256 exchange failed: %d %v", st, ex2)
	}

	// Rotate JWKS to add EdDSA key (key-miss refresh!)
	jwksMu.Lock()
	includeEd25 = true
	jwksMu.Unlock()
	edTok := signExternal(jwt.SigningMethodEdDSA, "ed-2", edPriv, "ext-carol-003", "carol")
	st, ex3 := reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": edTok,
	})
	if st != http.StatusOK {
		t.Fatalf("JWKS EdDSA key-miss refresh exchange failed: %d %v", st, ex3)
	}

	// Admin-delegated pairing (by external_id AND user_id) vs non-admin 403
	st, _ = reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/pair/start", aliceTok, map[string]any{
		"external_id": "ext-bob-002",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin delegates pairing by external_id, got %d", st)
	}
	st, _ = reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/pair/start", aliceTok, map[string]any{
		"user_id": ex2["user"].(map[string]any)["id"].(string),
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin delegates pairing by another user_id, got %d", st)
	}

	st, delegatedPair := reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/pair/start", adminTok, map[string]any{
		"external_id": "ext-alice-001",
	})
	if st != http.StatusOK || delegatedPair["code"] == "" {
		t.Fatalf("admin delegated pairing by external_id failed: %d %v", st, delegatedPair)
	}
	st, completed := reqJSON(t, http.MethodPost, tsJWKS.URL+"/v1/pair/complete", "", map[string]any{
		"code":   delegatedPair["code"].(string),
		"nodeId": "node-alice-1",
	})
	if st != http.StatusOK || completed["userId"] != preUserID || completed["refresh_token"] == "" {
		t.Fatalf("delegated pair/complete failed: %d %v", st, completed)
	}

	// Part 2: Introspect mode
	introSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer intro-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Token == "valid-ext-tok" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active":       true,
				"external_id":  "ext-intro-99",
				"username":     "dave",
				"display_name": "Dave Introspected",
				"email":        "dave@example.com",
				"role":         "member",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
	}))
	defer introSrv.Close()

	_, tsIntro := newFullServerForTest(t, func(cfg *server.Config) {
		cfg.Auth.External.Mode = config.ExternalAuthModeIntrospect
		cfg.Auth.External.Provider = "corp"
		cfg.Auth.External.IntrospectURL = introSrv.URL
		cfg.Auth.External.IntrospectAuth = "Bearer intro-secret"
	})

	st, inOK := reqJSON(t, http.MethodPost, tsIntro.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": "valid-ext-tok",
	})
	if st != http.StatusOK || inOK["user"].(map[string]any)["authSubject"] != "ext-intro-99" {
		t.Fatalf("introspect exchange failed: %d %v", st, inOK)
	}
	st, _ = reqJSON(t, http.MethodPost, tsIntro.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": "revoked-ext-tok",
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for inactive introspect token, got %d", st)
	}
}

func TestTruthfulRemoteAccessDERPKeyAndRealtimeRevocationPush(t *testing.T) {
	_, ts := newFullServerForTest(t, nil)

	// Setup admin (User A) and member (User B)
	st, adminResp := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "alice",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	aliceTok := adminResp["access_token"].(string)
	aliceID := adminResp["user"].(map[string]any)["id"].(string)

	st, bobUser := reqJSON(t, http.MethodPost, ts.URL+"/v1/users", aliceTok, map[string]any{
		"username":     "bob",
		"password":     "Password123!",
		"platformRole": "member",
	})
	if st != http.StatusCreated {
		t.Fatalf("create bob failed: %d %v", st, bobUser)
	}
	bobID := bobUser["id"].(string)
	st, bobLogin := reqJSON(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "Password123!",
	})
	if st != http.StatusOK {
		t.Fatalf("bob login failed: %d", st)
	}
	bobTok := bobLogin["access_token"].(string)

	// 1. Register Node A with allow_remote_access=false and explicit Curve25519 derp_public_key
	derpKey1 := strings.Repeat("ab", 32)
	allowFalse := false
	nodeAID, _, wsURLA, wsTokA := registerClosureTestNode(t, ts.URL, aliceTok, "term-alice", "boot-a1", "nodekey:"+strings.ToUpper(derpKey1), &allowFalse)

	// Verify truthful allow_remote_access=false and normalized lowercase derp_public_key in NodeView & MeshDevices
	st, nodeAView := reqJSON(t, http.MethodGet, ts.URL+"/v1/nodes/"+nodeAID, aliceTok, nil)
	if st != http.StatusOK || nodeAView["allowRemoteAccess"] != false || nodeAView["derpPublicKey"] != derpKey1 {
		t.Fatalf("expected allowRemoteAccess=false & normalized derpPublicKey, got %d %v", st, nodeAView)
	}
	st, aliceDevs := reqJSON(t, http.MethodGet, ts.URL+"/v1/mesh/devicenet/devices", aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("list mesh devices failed: %d", st)
	}
	devA := aliceDevs["devices"].([]any)[0].(map[string]any)
	if devA["allow_remote_access"] != false || devA["derp_public_key"] != derpKey1 || devA["is_owned"] != true {
		t.Fatalf("expected truthful mesh device fields, got %v", devA)
	}

	// 2. Policy Ticket MUST be rejected 403 remote_access_disabled while allow_remote_access==false
	st, rejTicket := reqJSON(t, http.MethodPost, ts.URL+"/v1/policy/tickets", aliceTok, map[string]any{
		"nodeId": nodeAID,
		"domain": "mesh",
	})
	if st != http.StatusForbidden || rejTicket["code"] != "remote_access_disabled" {
		t.Fatalf("expected 403 remote_access_disabled, got %d %v", st, rejTicket)
	}

	// 3. DERP /internal/derp/verify verifies Curve25519 derp_public_key on active node & rotates via heartbeat
	verifyDERP := func(nodePub string) bool {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/internal/derp/verify", strings.NewReader(`{"NodePublic":"`+nodePub+`","Source":"127.0.0.1"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Derp-Verify-Token", "derp-test-secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Allow bool `json:"Allow"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Allow
	}
	if !verifyDERP("nodekey:" + derpKey1) {
		t.Fatal("expected /internal/derp/verify Allow=true for registered derp_public_key")
	}
	derpKey2 := strings.Repeat("cd", 32)
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/ready", aliceTok, map[string]any{
		"terminal_id":     "term-alice",
		"boot_id":         "boot-a1",
		"derp_public_key": "nodekey:" + derpKey2,
	})
	if st != http.StatusOK {
		t.Fatalf("ready heartbeat derp key rotation failed: %d", st)
	}
	if !verifyDERP("nodekey:"+derpKey2) || verifyDERP("nodekey:"+derpKey1) {
		t.Fatal("expected rotated derp_public_key to be allowed and old key rejected")
	}

	// 4. Enable allow_remote_access=true via PUT /v1/nodes/:id/access -> ticket succeeds with revocation_epoch
	st, enabledA := reqJSON(t, http.MethodPut, ts.URL+"/v1/nodes/"+nodeAID+"/access", aliceTok, map[string]any{
		"allow_remote_access": true,
	})
	if st != http.StatusOK || enabledA["allowRemoteAccess"] != true {
		t.Fatalf("enable remote access failed: %d %v", st, enabledA)
	}
	st, okTicket := reqJSON(t, http.MethodPost, ts.URL+"/v1/policy/tickets", aliceTok, map[string]any{
		"nodeId": nodeAID,
		"domain": "mesh",
	})
	if st != http.StatusOK {
		t.Fatalf("expected ticket issuance to succeed when remote access enabled, got %d %v", st, okTicket)
	}
	claims := okTicket["claims"].(map[string]any)
	initialEpoch := int64(claims["revocation_epoch"].(float64))
	if initialEpoch < 1 {
		t.Fatalf("expected positive revocation_epoch in ticket claims, got %v", claims)
	}

	// 5. Register Node B (owned by Bob), grant Bob mesh:connect policy on Node A, verify trusted peer metadata
	_, _, wsURLB, wsTokB := registerClosureTestNode(t, ts.URL, bobTok, "term-bob", "boot-b1", "", nil)

	st, polResp := reqJSON(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"source":       "owner",
		"domain":       "mesh",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   nodeAID,
		"action":       "connect",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("create policy failed: %d %v", st, polResp)
	}
	polID := polResp["id"].(string)

	st, bobDevs := reqJSON(t, http.MethodGet, ts.URL+"/v1/mesh/devicenet/devices", bobTok, nil)
	if st != http.StatusOK {
		t.Fatalf("bob list mesh devices failed: %d", st)
	}
	var sawOwn, sawTrusted bool
	for _, raw := range bobDevs["devices"].([]any) {
		d := raw.(map[string]any)
		if d["terminal_id"] == "term-bob" && d["is_owned"] == true {
			sawOwn = true
		}
		if d["node_id"] == nodeAID {
			sawTrusted = true
			if d["is_owned"] != false || d["owner_user_id"] != aliceID || d["derp_public_key"] != derpKey2 {
				t.Fatalf("unexpected trusted peer metadata: %v", d)
			}
			grants, _ := d["granted_policies"].([]any)
			if len(grants) == 0 {
				t.Fatalf("expected granted_policies on trusted peer, got %v", d)
			}
		}
	}
	if !sawOwn || !sawTrusted {
		t.Fatalf("expected Bob to see own + trusted peer devices, got %v", bobDevs)
	}

	// 6. Connect WS subscribers for both Node A and Node B and verify real-time revocation push
	wsA, _, err := websocket.DefaultDialer.Dial(wsURLA+"?token="+wsTokA, nil)
	if err != nil {
		t.Fatalf("dial wsA: %v", err)
	}
	defer wsA.Close()
	wsB, _, err := websocket.DefaultDialer.Dial(wsURLB+"?token="+wsTokB, nil)
	if err != nil {
		t.Fatalf("dial wsB: %v", err)
	}
	defer wsB.Close()

	readEnv := func(conn *websocket.Conn, label string) map[string]any {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read %s ws event: %v", label, err)
		}
		var env map[string]any
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("unmarshal %s ws event: %v", label, err)
		}
		return env
	}

	// 6a. Delete policy -> BOTH Node A and Node B immediately receive policy.revoked with bumped epoch!
	st, _ = reqJSON(t, http.MethodDelete, ts.URL+"/v1/policies/"+polID, aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("delete policy failed: %d", st)
	}
	envA := readEnv(wsA, "NodeA-policy-revoked")
	envB := readEnv(wsB, "NodeB-policy-revoked")
	if envA["kind"] != "policy.revoked" || envB["kind"] != "policy.revoked" {
		t.Fatalf("expected policy.revoked on both nodes, got A=%v B=%v", envA, envB)
	}
	payA := envA["payload"].(map[string]any)
	epochAfterPolicy := int64(payA["revocation_epoch"].(float64))
	if epochAfterPolicy <= initialEpoch {
		t.Fatalf("expected revocation_epoch to increase after policy delete: %d <= %d", epochAfterPolicy, initialEpoch)
	}

	// Re-grant policy so Bob is again an affected peer, then disable allow_remote_access -> node.access_changed!
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"source":       "owner",
		"domain":       "mesh",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   nodeAID,
		"action":       "connect",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("re-create policy failed: %d", st)
	}

	st, disabledA := reqJSON(t, http.MethodPut, ts.URL+"/v1/nodes/"+nodeAID+"/access", aliceTok, map[string]any{
		"allow_remote_access": false,
	})
	if st != http.StatusOK || disabledA["allowRemoteAccess"] != false {
		t.Fatalf("disable remote access failed: %d %v", st, disabledA)
	}
	accA := readEnv(wsA, "NodeA-access-changed")
	accB := readEnv(wsB, "NodeB-access-changed")
	if accA["kind"] != "node.access_changed" || accB["kind"] != "node.access_changed" {
		t.Fatalf("expected node.access_changed on both nodes, got A=%v B=%v", accA, accB)
	}
	accPay := accA["payload"].(map[string]any)
	if accPay["allow_remote_access"] != false || int64(accPay["revocation_epoch"].(float64)) <= epochAfterPolicy {
		t.Fatalf("expected allow_remote_access=false and bumped epoch, got %v", accPay)
	}

	// Archive node -> /internal/derp/verify immediately fails closed (Allow=false)
	st, _ = reqJSON(t, http.MethodPost, ts.URL+"/v1/nodes/"+nodeAID+"/archive", aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("archive node failed: %d", st)
	}
	if verifyDERP("nodekey:" + derpKey2) {
		t.Fatal("expected archived node to be rejected by /internal/derp/verify")
	}
}
