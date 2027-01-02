package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/FusionSync/fusion-control/internal/control/config"
	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/internal/control/policy"
	"github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/pkg/server"
)

func newRemediationServer(t *testing.T, mutate func(*server.Config)) (*server.Server, *httptest.Server) {
	t.Helper()
	ctx := context.Background()
	cfg := server.DefaultConfig()
	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		cleanWebhookPostgresDB(t, pgDSN)
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = pgDSN
	}
	if redisURL := os.Getenv("TEST_REDIS_URL"); redisURL != "" {
		cfg.Redis.URL = redisURL
		cfg.Redis.KeyPrefix = "rem_" + store.NewUUIDv7().String()[:8]
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	srv.SetPublicWSURL("ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws")
	return srv, ts
}

// TestCP01RefreshTokenConcurrentReplayFamilyRevocation verifies that concurrent
// refresh token replay persists family-wide revocation outside the rolled-back
// transaction so even the winning rotated nextRT is immediately invalidated.
func TestCP01RefreshTokenConcurrentReplayFamilyRevocation(t *testing.T) {
	_, ts := newRemediationServer(t, nil)

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	rt0 := setupResp["refresh_token"].(string)

	// Fire 4 concurrent refresh requests with the exact same refresh token.
	const workers = 4
	startGate := make(chan struct{})
	type result struct {
		status int
		body   map[string]any
	}
	results := make([]result, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			code, body := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
				"refresh_token": rt0,
			})
			results[idx] = result{status: code, body: body}
		}(i)
	}
	close(startGate)
	wg.Wait()

	var (
		wins        int
		reusedCount int
		winningNext string
	)
	for _, r := range results {
		if r.status == http.StatusOK {
			wins++
			winningNext, _ = r.body["refresh_token"].(string)
		} else if r.status == http.StatusUnauthorized && r.body["code"] == "refresh_token_reused" {
			reusedCount++
		}
	}
	if wins != 1 {
		t.Fatalf("expected exactly 1 winning refresh, got wins=%d results=%+v", wins, results)
	}
	if reusedCount == 0 {
		t.Fatalf("expected at least 1 refresh_token_reused rejection under concurrent replay, got %+v", results)
	}
	if winningNext == "" {
		t.Fatal("winning refresh response missing rotated refresh_token")
	}

	// Because replay occurred, the winning rotated nextRT MUST already be revoked in DB!
	st, afterBody := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": winningNext,
	})
	if st != http.StatusUnauthorized || afterBody["code"] != "refresh_token_reused" {
		t.Fatalf("expected winning nextRT to be revoked after concurrent replay, got %d %v", st, afterBody)
	}
}

// TestCP02DisabledUserGuestTicketRevokeDERPAndNoDBMutation verifies:
//   - Disabling a user bumps revocation_epoch and pushes policy.revoked (reason=user_disabled)
//     to cross-user target nodes where the disabled user held policies.
//   - /internal/derp/verify requires BOTH nodes.status='active' AND users.status='active'
//     (tested on both derp_public_key and fallback public_key paths).
//   - /v1/auth/exchange rejects disabled external users WITHOUT mutating DB fields.
func TestCP02DisabledUserGuestTicketRevokeDERPAndNoDBMutation(t *testing.T) {
	introSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":       true,
			"external_id":  "ext-disabled-bob",
			"username":     "mutated_bob",
			"display_name": "Mutated Name Attempt",
			"email":        "mutated@example.com",
		})
	}))
	defer introSrv.Close()

	_, ts := newRemediationServer(t, func(cfg *server.Config) {
		cfg.DERP.VerifyEnabled = true
		cfg.DERP.VerifyToken = "derp-secret"
		cfg.Auth.External.Mode = config.ExternalAuthModeIntrospect
		cfg.Auth.External.Provider = "corp"
		cfg.Auth.External.IntrospectURL = introSrv.URL
	})

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "alice",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	aliceTok := setupResp["access_token"].(string)

	// Create local user Bob + external user Carol
	st, bobUser := doJSONReq(t, http.MethodPost, ts.URL+"/v1/users", aliceTok, map[string]any{
		"username":    "bob",
		"password":    "Password123!",
		"displayName": "Bob Local",
	})
	if st != http.StatusCreated {
		t.Fatalf("create bob failed: %d %v", st, bobUser)
	}
	bobID := bobUser["id"].(string)
	st, bobLogin := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "Password123!",
	})
	if st != http.StatusOK {
		t.Fatalf("bob login failed: %d", st)
	}
	bobTok := bobLogin["access_token"].(string)

	// Alice registers Node A and connects WS
	aliceNodeID, _, aliceWSTok, _ := registerTestNodeViaHTTP(t, ts.URL, aliceTok, "alice-host", "boot-a")
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws?token=" + aliceWSTok
	aliceWS, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial alice ws: %v", err)
	}
	defer aliceWS.Close()

	// Bob registers two nodes: one with dedicated derp_public_key and one using raw public_key fallback
	var derpKeyBytes [32]byte
	_, _ = rand.Read(derpKeyBytes[:])
	derpKeyHex := "nodekey:" + hex.EncodeToString(derpKeyBytes[:])

	bobPub1, bobPriv1, _ := ed25519.GenerateKey(rand.Reader)
	sum1 := sha256.Sum256(bobPub1)
	dn1 := "dn_" + hex.EncodeToString(sum1[:])[:32]
	st, ch1 := doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/challenge", bobTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("bob ch1 failed: %d", st)
	}
	nonce1, _ := base64.StdEncoding.DecodeString(ch1["nonce"].(string))
	st, reg1 := doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/register", bobTok, map[string]any{
		"terminal_id":     "bob-derp-1",
		"device_net_id":   dn1,
		"public_key":      base64.StdEncoding.EncodeToString(bobPub1),
		"derp_public_key": derpKeyHex,
		"nonce":           ch1["nonce"].(string),
		"signature":       base64.StdEncoding.EncodeToString(ed25519.Sign(bobPriv1, nonce1)),
		"boot_id":         "boot-b1",
	})
	if st != http.StatusOK {
		t.Fatalf("bob reg1 failed: %d %v", st, reg1)
	}

	bobNode2ID, _, _, _ := registerTestNodeViaHTTP(t, ts.URL, bobTok, "bob-derp-2", "boot-b2")
	st, bobNode2View := doJSONReq(t, http.MethodGet, ts.URL+"/v1/nodes/"+bobNode2ID, bobTok, nil)
	if st != http.StatusOK {
		t.Fatalf("get bobNode2 failed: %d", st)
	}
	bobPub2Raw, _ := base64.StdEncoding.DecodeString(bobNode2View["publicKey"].(string))
	bobPub2Key := "nodekey:" + hex.EncodeToString(bobPub2Raw)

	// Confirm DERP verify allows BOTH Bob's nodes while Bob is active
	verifyDERP := func(nodePub string) bool {
		reqBody, _ := json.Marshal(map[string]any{"NodePublic": nodePub})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/internal/derp/verify", strings.NewReader(string(reqBody)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer derp-secret")
		resp, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("derp verify request: %v", rerr)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		allow, _ := out["Allow"].(bool)
		return allow
	}
	if !verifyDERP(derpKeyHex) || !verifyDERP(bobPub2Key) {
		t.Fatal("expected DERP verify to allow both active nodes of active user Bob")
	}

	// Alice grants Bob cross-user tunnel access on Node A
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"domain":       "tunnel",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "tunnel:tcp",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("grant bob tunnel failed: %d", st)
	}

	// Snapshot Alice's node revocationEpoch before disabling Bob
	st, nodeBefore := doJSONReq(t, http.MethodGet, ts.URL+"/v1/nodes/"+aliceNodeID, aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("get alice node: %d", st)
	}
	epochBefore := int64(nodeBefore["revocationEpoch"].(float64))

	// Disable Bob!
	st, _ = doJSONReq(t, http.MethodPatch, ts.URL+"/v1/users/"+bobID, aliceTok, map[string]any{
		"status": "disabled",
	})
	if st != http.StatusOK {
		t.Fatalf("disable bob failed: %d", st)
	}

	// 1. Alice's Node A MUST receive real-time policy.revoked (reason="user_disabled") with bumped epoch!
	_ = aliceWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, rawMsg, rerr := aliceWS.ReadMessage()
	if rerr != nil {
		t.Fatalf("expected policy.revoked on Alice's node when guest Bob was disabled: %v", rerr)
	}
	var env signal.Envelope
	if err := json.Unmarshal(rawMsg, &env); err != nil || env.Kind != mesh.SignalKindPolicyRevoked {
		t.Fatalf("expected policy.revoked envelope, got %s (err=%v)", string(rawMsg), err)
	}
	var payload map[string]any
	_ = json.Unmarshal(env.Payload, &payload)
	if payload["reason"] != "user_disabled" || payload["subject_id"] != bobID {
		t.Fatalf("unexpected revocation payload: %v", payload)
	}
	if int64(payload["revocation_epoch"].(float64)) <= epochBefore {
		t.Fatalf("expected bumped revocation_epoch > %d, got %v", epochBefore, payload["revocation_epoch"])
	}

	// 2. DERP verify MUST immediately reject BOTH of Bob's active nodes because Bob is disabled!
	if verifyDERP(derpKeyHex) {
		t.Fatal("expected DERP verify (derp_public_key) to deny node of disabled user")
	}
	if verifyDERP(bobPub2Key) {
		t.Fatal("expected DERP verify (public_key fallback) to deny node of disabled user")
	}

	// 3. Disabled external user attempting /v1/auth/exchange must NOT mutate DB display_name/username/extra!
	st, extUser := doJSONReq(t, http.MethodPut, ts.URL+"/v1/users/external", aliceTok, map[string]any{
		"authProvider": "corp",
		"authSubject":  "ext-disabled-bob",
		"username":     "original_bob",
		"displayName":  "Original Bob",
		"status":       "disabled",
		"extra":        map[string]any{"email": "original@example.com"},
	})
	if st != http.StatusOK {
		t.Fatalf("create disabled external user failed: %d %v", st, extUser)
	}
	extID := extUser["id"].(string)

	st, exResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": "some-valid-token",
	})
	if st != http.StatusForbidden || exResp["code"] != "user_disabled" {
		t.Fatalf("expected 403 user_disabled on exchange, got %d %v", st, exResp)
	}

	st, afterExt := doJSONReq(t, http.MethodGet, ts.URL+"/v1/users/"+extID, aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("get external user failed: %d", st)
	}
	if afterExt["displayName"] != "Original Bob" || afterExt["username"] != "original_bob" {
		t.Fatalf("disabled external user DB fields were mutated: %v", afterExt)
	}
	if extraMap, _ := afterExt["extra"].(map[string]any); extraMap["email"] != "original@example.com" {
		t.Fatalf("disabled external user extra was mutated: %v", afterExt["extra"])
	}
}

// TestCP04ExternalJWKSExpIssuerAndClaimRoleIsolation verifies:
//   - config.Validate requires FUSION_EXTERNAL_ISSUER in jwks mode.
//   - Default ClaimRole is "" (never auto-promotes "role":"admin").
//   - JWKS tokens without exp are rejected.
//   - Custom ClaimRole and ClaimSub never fall back to "role" / "sub".
func TestCP04ExternalJWKSExpIssuerAndClaimRoleIsolation(t *testing.T) {
	// 1. Config validation: jwks mode requires non-empty FUSION_EXTERNAL_ISSUER; default ClaimRole is ""
	defCfg := config.Defaults()
	if defCfg.Auth.External.ClaimRole != "" {
		t.Fatalf("expected default ClaimRole to be empty, got %q", defCfg.Auth.External.ClaimRole)
	}
	_, err := config.LoadFrom(func(k string) (string, bool) {
		switch k {
		case "FUSION_EXTERNAL_AUTH_MODE":
			return "jwks", true
		case "FUSION_EXTERNAL_JWKS_URL":
			return "https://idp.example.com/.well-known/jwks.json", true
		default:
			return "", false
		}
	})
	if err == nil {
		t.Fatal("expected config validation error when jwks mode has empty FUSION_EXTERNAL_ISSUER")
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP",
				"kid": "k1",
				"use": "sig",
				"alg": "EdDSA",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(edPub),
			}},
		})
	}))
	defer jwksSrv.Close()

	signClaims := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
		tok.Header["kid"] = "k1"
		s, serr := tok.SignedString(edPriv)
		if serr != nil {
			t.Fatal(serr)
		}
		return s
	}

	// Server 1: default ClaimRole="" -> external "role":"admin" MUST NOT promote to admin!
	_, tsDefault := newRemediationServer(t, func(cfg *server.Config) {
		cfg.Auth.External.Mode = config.ExternalAuthModeJWKS
		cfg.Auth.External.Provider = "idp"
		cfg.Auth.External.JWKSURL = jwksSrv.URL
		cfg.Auth.External.Issuer = "https://idp.example.com"
	})

	// Missing exp claim -> MUST reject 401
	noExpTok := signClaims(jwt.MapClaims{
		"iss":  "https://idp.example.com",
		"sub":  "no-exp-user",
		"role": "admin",
	})
	st, _ := doJSONReq(t, http.MethodPost, tsDefault.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": noExpTok,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for JWKS token without exp, got %d", st)
	}

	// Valid exp + "role":"admin" with default ClaimRole="" -> MUST remain member!
	adminClaimTok := signClaims(jwt.MapClaims{
		"iss":  "https://idp.example.com",
		"sub":  "ext-nonadmin",
		"role": "admin",
		"exp":  time.Now().Add(5 * time.Minute).Unix(),
	})
	st, exDefault := doJSONReq(t, http.MethodPost, tsDefault.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": adminClaimTok,
	})
	if st != http.StatusOK {
		t.Fatalf("exchange failed: %d %v", st, exDefault)
	}
	if exDefault["user"].(map[string]any)["platformRole"] != "member" {
		t.Fatalf("expected default ClaimRole='' to NOT promote external role=admin, got %v", exDefault["user"])
	}

	// Server 2: custom ClaimSub="custom_uid" and ClaimRole="custom_role" -> MUST NOT fall back to "sub"/"role"!
	_, tsCustom := newRemediationServer(t, func(cfg *server.Config) {
		cfg.Auth.External.Mode = config.ExternalAuthModeJWKS
		cfg.Auth.External.Provider = "idp"
		cfg.Auth.External.JWKSURL = jwksSrv.URL
		cfg.Auth.External.Issuer = "https://idp.example.com"
		cfg.Auth.External.ClaimSub = "custom_uid"
		cfg.Auth.External.ClaimRole = "custom_role"
	})

	// Missing custom_uid (even though "sub" is present) -> MUST reject 401!
	fallbackSubTok := signClaims(jwt.MapClaims{
		"iss":  "https://idp.example.com",
		"sub":  "fallback-sub-should-not-match",
		"role": "admin",
		"exp":  time.Now().Add(5 * time.Minute).Unix(),
	})
	st, _ = doJSONReq(t, http.MethodPost, tsCustom.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": fallbackSubTok,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 when custom ClaimSub missing (must not fall back to sub), got %d", st)
	}

	// Present custom_uid, missing custom_role (even though "role":"admin" is present) -> MUST remain member!
	fallbackRoleTok := signClaims(jwt.MapClaims{
		"iss":        "https://idp.example.com",
		"custom_uid": "u-999",
		"role":       "admin",
		"exp":        time.Now().Add(5 * time.Minute).Unix(),
	})
	st, exCustom := doJSONReq(t, http.MethodPost, tsCustom.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": fallbackRoleTok,
	})
	if st != http.StatusOK {
		t.Fatalf("custom sub exchange failed: %d %v", st, exCustom)
	}
	uCustom := exCustom["user"].(map[string]any)
	if uCustom["authSubject"] != "u-999" || uCustom["platformRole"] != "member" {
		t.Fatalf("expected authSubject=u-999 and platformRole=member (no fallback to 'role'), got %v", uCustom)
	}
}

// TestCP05PairingTTLBoundsAndDeviceAuthBaseURLTrust verifies:
//   - /v1/pair/start clamps ttlSeconds to [30s, 1800s].
//   - /v1/pair/exchange clamps ttlSeconds to <= min(tokenTTL, 24h).
//   - /v1/auth/device/start prefers configured PublicBaseURL over spoofed Host/X-Forwarded-Proto,
//     and when PublicBaseURL is empty, only allows http/https schemes.
func TestCP05PairingTTLBoundsAndDeviceAuthBaseURLTrust(t *testing.T) {
	_, ts := newRemediationServer(t, func(cfg *server.Config) {
		cfg.Auth.TokenTTL = 1 * time.Hour
		cfg.PublicBaseURL = "https://control.trusted.example"
	})

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := setupResp["access_token"].(string)

	// 1. Pair start lower clamp (5s -> 30s) & upper clamp (999999s -> 1800s)
	now := time.Now().UTC()
	st, pLow := doJSONReq(t, http.MethodPost, ts.URL+"/v1/pair/start", adminTok, map[string]any{
		"ttlSeconds": 5,
	})
	if st != http.StatusOK {
		t.Fatalf("pair/start low failed: %d", st)
	}
	expLow, _ := time.Parse(time.RFC3339Nano, pLow["expiresAt"].(string))
	if expLow.Sub(now) < 25*time.Second || expLow.Sub(now) > 40*time.Second {
		t.Fatalf("expected pair/start lower clamp ~30s, got %v", expLow.Sub(now))
	}

	st, pHigh := doJSONReq(t, http.MethodPost, ts.URL+"/v1/pair/start", adminTok, map[string]any{
		"ttlSeconds": 999999,
	})
	if st != http.StatusOK {
		t.Fatalf("pair/start high failed: %d", st)
	}
	expHigh, _ := time.Parse(time.RFC3339Nano, pHigh["expiresAt"].(string))
	if expHigh.Sub(now) > 1810*time.Second || expHigh.Sub(now) < 1790*time.Second {
		t.Fatalf("expected pair/start upper clamp ~1800s, got %v", expHigh.Sub(now))
	}

	// 2. Pair exchange ceiling clamp (99999999s -> <= tokenTTL=1h)
	st, exResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/pair/exchange", "", map[string]any{
		"code":       pHigh["code"].(string),
		"nodeId":     "node-1",
		"ttlSeconds": 99999999,
	})
	if st != http.StatusOK {
		t.Fatalf("pair/exchange failed: %d %v", st, exResp)
	}
	expEx, _ := time.Parse(time.RFC3339Nano, exResp["expiresAt"].(string))
	if expEx.Sub(now) > 61*time.Minute {
		t.Fatalf("expected pair/exchange TTL clamped to <=1h, got %v", expEx.Sub(now))
	}

	// 3. StartDeviceAuth prefers PublicBaseURL over spoofed Host / X-Forwarded-Proto
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/auth/device/start", strings.NewReader(`{"client_name":"cli"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "javascript")
	req.Host = "evil.attacker.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("device/start request: %v", err)
	}
	defer resp.Body.Close()
	var devStart map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&devStart)
	if got := devStart["verification_uri"].(string); got != "https://control.trusted.example/console/authorize" {
		t.Fatalf("expected configured PublicBaseURL, got %q", got)
	}

	// 4. Fallback deriveRequestBaseURL strictly allows only http/https
	_, tsEmptyBase := newRemediationServer(t, func(cfg *server.Config) {
		cfg.PublicBaseURL = ""
	})
	req2, _ := http.NewRequest(http.MethodPost, tsEmptyBase.URL+"/v1/auth/device/start", strings.NewReader(`{}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Forwarded-Proto", "javascript")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("device/start fallback request: %v", err)
	}
	defer resp2.Body.Close()
	var devStart2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&devStart2)
	uri2 := devStart2["verification_uri"].(string)
	if !strings.HasPrefix(uri2, "http://") {
		t.Fatalf("expected fallback to reject non-http/https X-Forwarded-Proto, got %q", uri2)
	}
}

// TestP01PolicyTicketOwnerDenyConditionsIntersectionAndDeviceBinding verifies:
//   - Owner matched by explicit Deny * gets 403 (no is_owner bypass).
//   - Explicit conditions attached to owner rules are preserved.
//   - Disjoint cross-action conditions keep exact per-action conditions in claims.rules,
//     preserve readonly=true in claims.conditions, and never emit an unrestricted summary.
//   - subject_device_net_ids embeds caller's active nodes' device_net_ids.
func TestP01PolicyTicketOwnerDenyConditionsIntersectionAndDeviceBinding(t *testing.T) {
	_, ts := newRemediationServer(t, nil)

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "alice",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	aliceTok := setupResp["access_token"].(string)
	aliceID := setupResp["user"].(map[string]any)["id"].(string)

	st, bobUser := doJSONReq(t, http.MethodPost, ts.URL+"/v1/users", aliceTok, map[string]any{
		"username": "bob",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("create bob failed: %d", st)
	}
	bobID := bobUser["id"].(string)
	st, bobLogin := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "Password123!",
	})
	if st != http.StatusOK {
		t.Fatalf("bob login failed: %d", st)
	}
	bobTok := bobLogin["access_token"].(string)

	// Register custom "files" domain with read & write actions
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policy/capabilities", aliceTok, map[string]any{
		"domain":      "files",
		"description": "File operations",
		"capabilities": []map[string]any{
			{"action": "files:read", "conditions": []string{"paths", "readonly"}},
			{"action": "files:write", "conditions": []string{"paths", "readonly"}},
		},
	})
	if st != http.StatusOK {
		t.Fatalf("register files capability failed: %d", st)
	}

	aliceNodeID, _, _, _ := registerTestNodeViaHTTP(t, ts.URL, aliceTok, "alice-files", "boot-af")
	_, bobDN1, _, _ := registerTestNodeViaHTTP(t, ts.URL, bobTok, "bob-laptop", "boot-bl1")
	bobNode2ID, bobDN2, _, _ := registerTestNodeViaHTTP(t, ts.URL, bobTok, "bob-archived", "boot-bl2")
	// Archive Bob's second node so only active nodes appear in subject_device_net_ids
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/nodes/"+bobNode2ID+"/archive", bobTok, nil)
	if st != http.StatusOK {
		t.Fatalf("archive bob node2 failed: %d", st)
	}

	// 1. Disjoint cross-action conditions for Bob on Alice's node:
	//    files:read  -> paths: ["/docs"], readonly: true
	//    files:write -> paths: ["/tmp"]
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"domain":       "files",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "files:read",
		"effect":       "allow",
		"conditions":   map[string]any{"paths": []string{"/docs"}, "readonly": true},
	})
	if st != http.StatusOK {
		t.Fatalf("grant files:read failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"domain":       "files",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "files:write",
		"effect":       "allow",
		"conditions":   map[string]any{"paths": []string{"/tmp"}},
	})
	if st != http.StatusOK {
		t.Fatalf("grant files:write failed: %d", st)
	}

	st, bobTicket := doJSONReq(t, http.MethodPost, ts.URL+"/v1/policy/ticket", bobTok, map[string]any{
		"nodeId": aliceNodeID,
		"domain": "files",
	})
	if st != http.StatusOK {
		t.Fatalf("issue bob ticket failed: %d %v", st, bobTicket)
	}
	claims := bobTicket["claims"].(map[string]any)
	// Verify subject_device_net_ids contains active bobDN1 and NOT archived bobDN2!
	dnList, _ := claims["subject_device_net_ids"].([]any)
	if len(dnList) != 1 || dnList[0].(string) != bobDN1 {
		t.Fatalf("expected subject_device_net_ids=[%s] (excluding archived %s), got %v", bobDN1, bobDN2, dnList)
	}
	// Verify top-level conditions preserved readonly=true and per_action_conditions=true
	topCond, _ := claims["conditions"].(map[string]any)
	if topCond["readonly"] != true {
		t.Fatalf("expected readonly=true preserved in top-level conditions on cross-action conflict, got %v", topCond)
	}
	if topCond["per_action_conditions"] != true {
		t.Fatalf("expected per_action_conditions=true in top-level conditions, got %v", topCond)
	}
	// Verify per-action rules retained exact paths!
	rulesRaw, _ := claims["rules"].([]any)
	foundRead, foundWrite := false, false
	for _, rr := range rulesRaw {
		rm := rr.(map[string]any)
		rc, _ := rm["conditions"].(map[string]any)
		if rm["action"] == "files:read" {
			foundRead = true
			if rc["readonly"] != true || len(rc["paths"].([]any)) != 1 || rc["paths"].([]any)[0] != "/docs" {
				t.Fatalf("unexpected files:read per-action conditions: %v", rc)
			}
		}
		if rm["action"] == "files:write" {
			foundWrite = true
			if len(rc["paths"].([]any)) != 1 || rc["paths"].([]any)[0] != "/tmp" {
				t.Fatalf("unexpected files:write per-action conditions: %v", rc)
			}
		}
	}
	if !foundRead || !foundWrite {
		t.Fatalf("missing per-action rules in claims: %v", rulesRaw)
	}

	// 2. Owner explicit allow rule with conditions MUST NOT be skipped!
	st, ownerRule := doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"domain":       "files",
		"subjectType":  "user",
		"subjectId":    aliceID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "*",
		"effect":       "allow",
		"conditions":   map[string]any{"paths": []string{"/safe"}, "readonly": true},
	})
	if st != http.StatusOK {
		t.Fatalf("create owner allow rule failed: %d %v", st, ownerRule)
	}
	st, aliceTicket := doJSONReq(t, http.MethodPost, ts.URL+"/v1/policy/ticket", aliceTok, map[string]any{
		"nodeId": aliceNodeID,
		"domain": "files",
	})
	if st != http.StatusOK {
		t.Fatalf("issue owner ticket failed: %d %v", st, aliceTicket)
	}
	ownerTopCond := aliceTicket["claims"].(map[string]any)["conditions"].(map[string]any)
	if ownerTopCond["readonly"] != true || ownerTopCond["paths"].([]any)[0] != "/safe" {
		t.Fatalf("expected owner explicit conditions preserved, got %v", ownerTopCond)
	}

	// 3. Owner matched by explicit Deny * MUST be rejected (no is_owner bypass)!
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"domain":       "files",
		"subjectType":  "user",
		"subjectId":    aliceID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "*",
		"effect":       "deny",
	})
	if st != http.StatusOK {
		t.Fatalf("create owner deny * rule failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policy/ticket", aliceTok, map[string]any{
		"nodeId": aliceNodeID,
		"domain": "files",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for owner matched by Deny *, got %d", st)
	}
}

// TestP03SendSignalSpoofArchivedImmutabilityAndConnectionsOwnership verifies:
//   - SendSignal rejects reserved kinds (policy.revoked, node.access_changed, control.*, system.*)
//     and rejects control-plane / unowned / unknown from_terminal_id.
//   - PATCH /v1/nodes/:id and PUT /v1/nodes/:id/access return 409 Conflict on archived nodes.
//   - Non-admin /v1/connections/report & /v1/mesh/devicenet/audit/report enforce srcNodeId ownership,
//     force srcOwnerID=caller, derive dstOwnerID from DB, and scope close updates.
func TestP03SendSignalSpoofArchivedImmutabilityAndConnectionsOwnership(t *testing.T) {
	_, ts := newRemediationServer(t, nil)

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "alice",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	aliceTok := setupResp["access_token"].(string)
	aliceID := setupResp["user"].(map[string]any)["id"].(string)

	st, bobUser := doJSONReq(t, http.MethodPost, ts.URL+"/v1/users", aliceTok, map[string]any{
		"username": "bob",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("create bob failed: %d", st)
	}
	bobID := bobUser["id"].(string)
	st, bobLogin := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "Password123!",
	})
	if st != http.StatusOK {
		t.Fatalf("bob login failed: %d", st)
	}
	bobTok := bobLogin["access_token"].(string)

	aliceNodeID, _, _, _ := registerTestNodeViaHTTP(t, ts.URL, aliceTok, "alice-n1", "boot-a1")
	bobNodeID, _, _, _ := registerTestNodeViaHTTP(t, ts.URL, bobTok, "bob-n1", "boot-b1")

	// Grant Bob mesh:connect on Alice's node so policy itself allows signaling
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", aliceTok, map[string]any{
		"domain":       "mesh",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "connect",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("grant mesh:connect failed: %d", st)
	}

	// 1. SendSignal reserved kinds MUST be rejected 403
	for _, reservedKind := range []string{"policy.revoked", "node.access_changed", "control.reload", "system.shutdown"} {
		st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/signal", bobTok, map[string]any{
			"from_terminal_id": "bob-n1",
			"to_terminal_id":   "alice-n1",
			"kind":             reservedKind,
			"payload":          map[string]any{},
		})
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 for reserved signal kind %q, got %d", reservedKind, st)
		}
	}

	// 2. SendSignal spoofed from_terminal_id MUST be rejected 403
	for _, badFrom := range []string{"", "control-plane", "nonexistent-node", "alice-n1"} {
		st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/signal", bobTok, map[string]any{
			"from_terminal_id": badFrom,
			"to_terminal_id":   "alice-n1",
			"kind":             "offer",
			"payload":          map[string]any{"sdp": "x"},
		})
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 for spoofed from_terminal_id=%q, got %d", badFrom, st)
		}
	}

	// Valid from_terminal_id owned by Bob succeeds!
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/signal", bobTok, map[string]any{
		"from_terminal_id": "bob-n1",
		"to_terminal_id":   "alice-n1",
		"kind":             "offer",
		"payload":          map[string]any{"sdp": "ok"},
	})
	if st != http.StatusOK {
		t.Fatalf("expected 200 for legitimate signal, got %d", st)
	}

	// 3. Connections report ownership & close scoping (C-P1-2)
	// Alice opens a connection between Alice's own node and itself
	st, aliceConn := doJSONReq(t, http.MethodPost, ts.URL+"/v1/connections/report", aliceTok, map[string]any{
		"connectionId": "conn-alice-private",
		"srcNodeId":    aliceNodeID,
		"dstNodeId":    aliceNodeID,
		"pathKind":     "p2p",
		"status":       "active",
	})
	if st != http.StatusCreated {
		t.Fatalf("alice connection report failed: %d %v", st, aliceConn)
	}

	// Bob CANNOT report a connection with Alice's srcNodeId -> 403
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/connections/report", bobTok, map[string]any{
		"connectionId": "conn-spoof-src",
		"srcNodeId":    aliceNodeID,
		"dstNodeId":    bobNodeID,
		"pathKind":     "p2p",
		"status":       "active",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob reports Alice's srcNodeId, got %d", st)
	}

	// Bob reports his own srcNodeId -> srcOwnerId forced to bobID, dstOwnerId derived from DB (aliceID)
	fakeUUID := uuid.New().String()
	st, bobConn := doJSONReq(t, http.MethodPost, ts.URL+"/v1/connections/report", bobTok, map[string]any{
		"connectionId": "conn-bob-to-alice",
		"srcNodeId":    bobNodeID,
		"srcOwnerId":   fakeUUID,
		"dstNodeId":    aliceNodeID,
		"dstOwnerId":   fakeUUID,
		"pathKind":     "derp",
		"status":       "active",
	})
	if st != http.StatusCreated {
		t.Fatalf("bob valid connection report failed: %d %v", st, bobConn)
	}
	if bobConn["srcOwnerId"] != bobID || bobConn["dstOwnerId"] != aliceID {
		t.Fatalf("expected forced srcOwnerId=%s and DB dstOwnerId=%s, got %v", bobID, aliceID, bobConn)
	}

	// Bob CANNOT close Alice's private connection -> 403
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/connections/report", bobTok, map[string]any{
		"connectionId": "conn-alice-private",
		"srcNodeId":    bobNodeID,
		"dstNodeId":    aliceNodeID,
		"pathKind":     "p2p",
		"status":       "closed",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob tries to close Alice's connection, got %d", st)
	}

	// Bob CANNOT submit audit/report with Alice's terminal_id -> 403
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/audit/report", bobTok, map[string]any{
		"terminal_id": "alice-n1",
		"event":       "connection_closed",
		"detail":      map[string]any{"connection_id": "conn-alice-private"},
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob spoofs terminal_id on audit/report, got %d", st)
	}

	// 4. Archived node immutability: PATCH /v1/nodes/:id and PUT /v1/nodes/:id/access return 409!
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/nodes/"+bobNodeID+"/archive", bobTok, nil)
	if st != http.StatusOK {
		t.Fatalf("archive bob node failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPatch, ts.URL+"/v1/nodes/"+bobNodeID, bobTok, map[string]any{
		"displayName": "Mutate Archived",
	})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on PATCH archived node, got %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPut, ts.URL+"/v1/nodes/"+bobNodeID+"/access", bobTok, map[string]any{
		"allow_remote_access": true,
	})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on PUT /access on archived node, got %d", st)
	}
}

// TestCP15AndCP17AuthHygieneAndAtomicTicketKey verifies:
//   - Password change & admin password reset revoke all active refresh tokens.
//   - Non-admin cannot mutate users.extra or enumerate external users via /v1/policies.
//   - Disabled user login with wrong password returns 401 (not 403), right password returns 403.
//   - Ed25519 ticket key file is written atomically with 0600 permissions.
func TestCP15AndCP17AuthHygieneAndAtomicTicketKey(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "keys", "ticket.pem")
	signer, err := policy.LoadOrCreateTicketSigner(keyPath, nil)
	if err != nil || signer == nil {
		t.Fatalf("LoadOrCreateTicketSigner: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat ticket key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on ticket key, got %o", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(keyPath))
	if len(entries) != 1 {
		t.Fatalf("expected no leftover temp files in key dir, got %d entries", len(entries))
	}

	_, ts := newRemediationServer(t, nil)

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := setupResp["access_token"].(string)

	st, bobUser := doJSONReq(t, http.MethodPost, ts.URL+"/v1/users", adminTok, map[string]any{
		"username": "bob",
		"password": "OldPassword1!",
	})
	if st != http.StatusCreated {
		t.Fatalf("create bob failed: %d", st)
	}
	bobID := bobUser["id"].(string)

	st, bobLogin1 := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "OldPassword1!",
	})
	if st != http.StatusOK {
		t.Fatalf("bob login failed: %d", st)
	}
	bobTok := bobLogin1["access_token"].(string)
	bobRT1 := bobLogin1["refresh_token"].(string)

	// Non-admin cannot mutate users.extra
	st, _ = doJSONReq(t, http.MethodPatch, ts.URL+"/v1/users/"+bobID, bobTok, map[string]any{
		"extra": map[string]any{"injected": true},
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin mutates users.extra, got %d", st)
	}

	// Non-admin cannot enumerate external users via /v1/policies
	st, _ = doJSONReq(t, http.MethodGet, ts.URL+"/v1/policies?subject_external_id=ext-probe", bobTok, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin queries policies by subject_external_id, got %d", st)
	}

	// ChangePassword revokes existing refresh tokens!
	st, _ = doJSONReq(t, http.MethodPut, ts.URL+"/v1/auth/password", bobTok, map[string]any{
		"oldPassword": "OldPassword1!",
		"newPassword": "NewPassword2!",
	})
	if st != http.StatusOK {
		t.Fatalf("change password failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": bobRT1,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected old refresh token revoked after ChangePassword, got %d", st)
	}

	// Login with new password, then admin ResetPassword revokes that refresh token too!
	st, bobLogin2 := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "NewPassword2!",
	})
	if st != http.StatusOK {
		t.Fatalf("bob login2 failed: %d", st)
	}
	bobRT2 := bobLogin2["refresh_token"].(string)

	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/users/"+bobID+"/reset-password", adminTok, map[string]any{
		"newPassword": "ResetPassword3!",
	})
	if st != http.StatusOK {
		t.Fatalf("admin reset password failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": bobRT2,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected refresh token revoked after admin ResetPassword, got %d", st)
	}

	// Disable Bob: wrong password -> 401 (no state leak), correct password -> 403
	st, _ = doJSONReq(t, http.MethodPatch, ts.URL+"/v1/users/"+bobID, adminTok, map[string]any{
		"status": "disabled",
	})
	if st != http.StatusOK {
		t.Fatalf("disable bob failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "WrongPassword!",
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for disabled user with wrong password, got %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "ResetPassword3!",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled user with valid password, got %d", st)
	}
}

// TestCP16MetricsMethodCardinalityBounded verifies that non-standard HTTP methods
// are normalized to "OTHER" in /metrics to prevent label cardinality explosions.
func TestCP16MetricsMethodCardinalityBounded(t *testing.T) {
	_, ts := newRemediationServer(t, nil)

	req, err := http.NewRequest("ARBITRARY_FUZZ_METHOD", ts.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	_ = resp.Body.Close()

	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()
	buf := make([]byte, 64*1024)
	n, _ := mResp.Body.Read(buf)
	text := string(buf[:n])
	if strings.Contains(text, "ARBITRARY_FUZZ_METHOD") {
		t.Fatalf("expected non-standard HTTP method to be normalized, leaked raw method in /metrics:\n%s", text)
	}
	if !strings.Contains(text, `method="OTHER"`) {
		t.Fatalf("expected method=\"OTHER\" in /metrics output:\n%s", text)
	}
}

// TestCP15MultiReplicaRedisChallengeAndWSDisconnectGuard runs against real Redis 7 + PostgreSQL 16
// (when TEST_POSTGRES_DSN and TEST_REDIS_URL are set) to prove:
//   - DeviceNet challenge nonces are shared across replicas via Redis ChallengeStore.
//   - Disconnecting a node's WS on Replica 1 does NOT clobber live online presence held on Replica 2.
func TestCP15MultiReplicaRedisChallengeAndWSDisconnectGuard(t *testing.T) {
	pgDSN := strings.TrimSpace(os.Getenv("TEST_POSTGRES_DSN"))
	redisURL := strings.TrimSpace(os.Getenv("TEST_REDIS_URL"))
	if pgDSN == "" || redisURL == "" {
		t.Skip("requires TEST_POSTGRES_DSN and TEST_REDIS_URL")
	}
	cleanWebhookPostgresDB(t, pgDSN)
	prefix := "rem_mr_" + store.NewUUIDv7().String()[:8]
	sharedSecret := "multi-replica-shared-jwt-secret-0123456789"

	ctx := context.Background()
	makeReplica := func() (*server.Server, *httptest.Server) {
		cfg := server.DefaultConfig()
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = pgDSN
		cfg.Redis.URL = redisURL
		cfg.Redis.KeyPrefix = prefix
		cfg.Auth.JWTSecret = sharedSecret
		srv, err := server.New(ctx, cfg)
		if err != nil {
			t.Fatalf("server.New replica: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		srv.SetPublicWSURL("ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws")
		return srv, ts
	}

	_, ts1 := makeReplica()
	_, ts2 := makeReplica()

	st, setupResp := doJSONReq(t, http.MethodPost, ts1.URL+"/v1/auth/setup", "", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := setupResp["access_token"].(string)

	// 1. Challenge on Replica 1 -> Register on Replica 2 (proves Redis ChallengeStore)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dnID, _, _ := mesh.DeriveDeviceNetID(pub)
	st, chal := doJSONReq(t, http.MethodPost, ts1.URL+"/v1/mesh/devicenet/challenge", adminTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("challenge on replica 1 failed: %d", st)
	}
	nonceBytes, _ := base64.StdEncoding.DecodeString(chal["nonce"].(string))
	sig := ed25519.Sign(priv, nonceBytes)
	st, reg := doJSONReq(t, http.MethodPost, ts2.URL+"/v1/mesh/devicenet/register", adminTok, map[string]any{
		"terminal_id":   "mr-node-1",
		"device_net_id": dnID,
		"public_key":    base64.StdEncoding.EncodeToString(pub),
		"nonce":         chal["nonce"].(string),
		"signature":     base64.StdEncoding.EncodeToString(sig),
		"boot_id":       "boot-mr-1",
	})
	if st != http.StatusOK {
		t.Fatalf("register on replica 2 with replica 1 challenge failed: %d %v", st, reg)
	}
	nodeID := reg["node_id"].(string)
	wsTok := reg["control_plane"].(map[string]any)["token"].(string)

	// 2. Connect WS to BOTH Replica 1 and Replica 2 (using Sec-WebSocket-Protocol token.<jwt>!)
	dialProto := func(baseURL string) *websocket.Conn {
		wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/v1/signal/ws"
		dialer := websocket.Dialer{Subprotocols: []string{"token." + wsTok}}
		c, resp, err := dialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial %s: %v", wsURL, err)
		}
		if resp.Header.Get("Sec-WebSocket-Protocol") != "token."+wsTok {
			t.Fatalf("expected echoed Sec-WebSocket-Protocol, got %q", resp.Header.Get("Sec-WebSocket-Protocol"))
		}
		return c
	}

	ws1 := dialProto(ts1.URL)
	ws2 := dialProto(ts2.URL)
	defer ws2.Close()

	// Close WS on Replica 1 -> Replica 2 is still connected, so node MUST remain online!
	_ = ws1.Close()
	time.Sleep(250 * time.Millisecond)

	st, nodeView := doJSONReq(t, http.MethodGet, ts2.URL+"/v1/nodes/"+nodeID, adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("get node failed: %d", st)
	}
	if nodeView["presence"] != "online" {
		t.Fatalf("expected node to remain online while Replica 2 WS is active, got presence=%v", nodeView["presence"])
	}

	// Close WS on Replica 2 -> now no replica has an active connection -> node transitions to offline!
	_ = ws2.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, nodeView = doJSONReq(t, http.MethodGet, ts2.URL+"/v1/nodes/"+nodeID, adminTok, nil)
		if st == http.StatusOK && nodeView["presence"] == "offline" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("expected node to become offline once all replicas disconnected, got presence=%v", nodeView["presence"])
}
