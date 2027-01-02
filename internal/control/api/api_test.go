package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/FusionSync/fusion-control/internal/control/api"
	"github.com/FusionSync/fusion-control/internal/control/auth"
	"github.com/FusionSync/fusion-control/internal/control/config"
	ctli18n "github.com/FusionSync/fusion-control/internal/control/i18n"
	"github.com/FusionSync/fusion-control/internal/control/ice"
	"github.com/FusionSync/fusion-control/internal/control/lease"
	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/internal/control/policy"
	"github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
)

type testEnv struct {
	srv          *api.Server
	ts           *httptest.Server
	db           *store.DB
	redisMgr     *lease.RedisManager
	policyEngine *policy.Engine
}

type testEnvOptions struct {
	derpVerifyEnabled bool
	derpVerifyToken   string
	derpVerifyMode    string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWithOptions(t, testEnvOptions{})
}

func newTestEnvWithOptions(t *testing.T, opts testEnvOptions) *testEnv {
	t.Helper()
	ctx := context.Background()
	clk := clock.Real()

	var (
		db  *store.DB
		err error
	)
	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		db, err = store.Open(ctx, store.DBConfig{Driver: store.DriverPostgres, DSN: pgDSN, QuietLog: true})
		if err != nil {
			t.Fatalf("open test postgres: %v", err)
		}
		// Clean core tables for isolated test runs on shared postgres test DB.
		for _, tbl := range []string{
			"policy_capabilities",
			"webhook_deliveries",
			"webhook_subscriptions",
			"auth_preauth_keys",
			"auth_device_codes",
			"auth_refresh_tokens",
			"policy_rules",
			"connection_records",
			"relay_endpoints",
			"nodes",
			"users",
		} {
			if err := db.GORM.Exec("DELETE FROM " + tbl).Error; err != nil {
				t.Fatalf("clean table %s: %v", tbl, err)
			}
		}
	} else {
		db, err = store.Open(ctx, store.DBConfig{Driver: store.DriverSQLite, DSN: ":memory:", QuietLog: true})
		if err != nil {
			t.Fatalf("open test sqlite: %v", err)
		}
	}
	t.Cleanup(func() { _ = db.Close() })

	memPresence := lease.NewMemoryPresence(clk)
	var (
		presenceStore lease.PresenceStore = memPresence
		pairingStore  lease.PairingStore  = memPresence
		redisMgr      *lease.RedisManager
	)
	if rURL := os.Getenv("TEST_REDIS_URL"); rURL != "" {
		redisMgr, err = lease.NewRedisManager(lease.RedisConfig{
			URL:       rURL,
			KeyPrefix: "htest_" + store.NewUUIDv7().String()[:8],
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("init test redis: %v", err)
		}
		if err := redisMgr.Ping(ctx); err != nil {
			t.Fatalf("ping test redis: %v", err)
		}
		t.Cleanup(func() { _ = redisMgr.Close() })
		presenceStore = redisMgr
		pairingStore = redisMgr
	}

	authSvc, err := auth.NewService(auth.Config{
		DB:        db.GORM,
		JWTSecret: []byte("test-jwt-secret-32-bytes-minimum"),
		Pairing:   pairingStore,
		Clock:     clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := store.NewAuthConfigCipher([]byte("test-relay-key"))
	if err != nil {
		t.Fatal(err)
	}
	iceSvc, err := ice.NewService(db.GORM, cipher, time.Hour, clk)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := policy.NewTicketSigner(nil, nil, clk)
	if err != nil {
		t.Fatal(err)
	}
	polEngine := policy.NewEngine(db.GORM, policy.NewRegistry(), signer, clk)
	i18nCat := ctli18n.NewCatalog()
	sigHub, err := signal.NewHub("/v1/signal/ws", []byte("test-signal-secret"), clk)
	if err != nil {
		t.Fatal(err)
	}
	meshSvc := mesh.NewService(db.GORM, presenceStore, polEngine, sigHub, clk)
	if err := meshSvc.RegisterPolicy(polEngine); err != nil {
		t.Fatal(err)
	}

	verifyMode := opts.derpVerifyMode
	if verifyMode == "" {
		verifyMode = config.DERPVerifyModeExtraOrPubkey
	}

	srv := api.NewServer(api.Deps{
		Auth:              authSvc,
		Mesh:              meshSvc,
		ICE:               iceSvc,
		Policy:            polEngine,
		Signal:            sigHub,
		I18n:              i18nCat,
		CompatPrefixes:    []string{"/client"},
		DERPVerifyEnabled: opts.derpVerifyEnabled,
		DERPVerifyToken:   opts.derpVerifyToken,
		DERPVerifyMode:    verifyMode,
		Readiness: func(rctx context.Context) error {
			if err := db.Ping(rctx); err != nil {
				return err
			}
			if redisMgr != nil {
				return redisMgr.Ping(rctx)
			}
			return nil
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sigHub.SetPublicWSURL("ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws")

	return &testEnv{
		srv:          srv,
		ts:           ts,
		db:           db,
		redisMgr:     redisMgr,
		policyEngine: polEngine,
	}
}

func doJSON(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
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
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func registerTestNode(t *testing.T, baseURL, token, terminalID string, extra map[string]any) (nodeID string, deviceNetID string, pubKey ed25519.PublicKey, regResp meshv1.RegisterResponse) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dn, _, err := mesh.DeriveDeviceNetID(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	st, chMap := doJSON(t, http.MethodPost, baseURL+"/v1/mesh/devicenet/challenge", token, map[string]any{
		"terminal_id":   terminalID,
		"device_net_id": dn,
		"public_key":    pubB64,
	})
	if st != http.StatusOK {
		t.Fatalf("challenge status=%d body=%v", st, chMap)
	}
	nonceB64 := chMap["nonce"].(string)
	nonceBytes, _ := base64.StdEncoding.DecodeString(nonceB64)
	sigB64 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, nonceBytes))

	payload := map[string]any{
		"terminal_id":   terminalID,
		"device_net_id": dn,
		"public_key":    pubB64,
		"nonce":         nonceB64,
		"signature":     sigB64,
		"boot_id":       "boot-" + terminalID,
		"kind":          "desktop",
		"display_name":  "Device " + terminalID,
		"capabilities":  []string{"mesh-v1"},
	}
	if len(extra) > 0 {
		payload["extra"] = extra
	}
	rawBody, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/mesh/devicenet/register", bytes.NewReader(rawBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("register status=%v err=%v", resp.StatusCode, err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
		t.Fatal(err)
	}
	return regResp.NodeID, dn, pub, regResp
}

func TestFullControlPlaneLifecycleAndInvariants(t *testing.T) {
	env := newTestEnv(t)
	base := env.ts.URL

	// 0. Health & readiness
	st, _ := doJSON(t, http.MethodGet, base+"/healthz", "", nil)
	if st != http.StatusOK {
		t.Fatalf("healthz: %d", st)
	}
	st, _ = doJSON(t, http.MethodGet, base+"/readyz", "", nil)
	if st != http.StatusOK {
		t.Fatalf("readyz: %d", st)
	}

	// 1. Auth: setup-status -> setup -> 409 lock -> login -> me -> change password
	st, body := doJSON(t, http.MethodGet, base+"/v1/auth/setup-status", "", nil)
	if st != http.StatusOK || body["initialized"] != false {
		t.Fatalf("expected initialized=false before setup: %d %v", st, body)
	}
	st, setupResp := doJSON(t, http.MethodPost, base+"/v1/auth/setup", "", map[string]any{
		"username":    "rootadmin",
		"password":    "Secret123!",
		"displayName": "Root Admin",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	adminTok := setupResp["token"].(string)
	adminID := setupResp["user"].(map[string]any)["id"].(string)

	// Second setup MUST return 409 Conflict
	st, _ = doJSON(t, http.MethodPost, base+"/v1/auth/setup", "", map[string]any{
		"username": "second",
		"password": "Secret123!",
	})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate setup, got %d", st)
	}

	// Login & change password
	st, loginResp := doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"username": "rootadmin",
		"password": "Secret123!",
	})
	if st != http.StatusOK || loginResp["token"] == "" {
		t.Fatalf("login failed: %d %v", st, loginResp)
	}
	st, _ = doJSON(t, http.MethodPut, base+"/v1/auth/password", adminTok, map[string]any{
		"oldPassword": "Secret123!",
		"newPassword": "NewSecret456!",
	})
	if st != http.StatusOK {
		t.Fatalf("change password failed: %d", st)
	}
	st, _ = doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"username": "rootadmin",
		"password": "NewSecret456!",
	})
	if st != http.StatusOK {
		t.Fatalf("login with new password failed: %d", st)
	}

	// 2. Users: create local member Bob, upsert external OIDC shadow user Carol, reject password reset for external user.
	st, bobUser := doJSON(t, http.MethodPost, base+"/v1/users", adminTok, map[string]any{
		"username":    "bob",
		"password":    "BobPass123!",
		"displayName": "Bob Member",
	})
	if st != http.StatusCreated {
		t.Fatalf("create bob failed: %d %v", st, bobUser)
	}
	bobID := bobUser["id"].(string)
	_, bobLogin := doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "BobPass123!",
	})
	bobTok := bobLogin["token"].(string)

	st, extUser := doJSON(t, http.MethodPut, base+"/v1/users/external", adminTok, map[string]any{
		"authProvider": "oidc",
		"authSubject":  "oidc-sub-carol",
		"displayName":  "Carol External",
	})
	if st != http.StatusOK {
		t.Fatalf("upsert external user failed: %d %v", st, extUser)
	}
	carolID := extUser["id"].(string)
	// Idempotent upsert returns same UUID
	st, extUser2 := doJSON(t, http.MethodPut, base+"/v1/users/external", adminTok, map[string]any{
		"authProvider": "oidc",
		"authSubject":  "oidc-sub-carol",
		"displayName":  "Carol Updated",
	})
	if st != http.StatusOK || extUser2["id"].(string) != carolID {
		t.Fatalf("external user upsert not idempotent: %v vs %v", carolID, extUser2)
	}
	// Reset password on external user MUST fail 400
	st, _ = doJSON(t, http.MethodPost, base+"/v1/users/"+carolID+"/reset-password", adminTok, map[string]any{
		"newPassword": "CannotSetPassword123",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 when resetting password on external user, got %d", st)
	}

	// 3. Relays: create primary DERP + TURN (encrypted auth_config) + STUN -> verify dynamic register config!
	st, derpResp := doJSON(t, http.MethodPost, base+"/v1/relays", adminTok, map[string]any{
		"name":     "Primary DERP",
		"kind":     "derp",
		"endpoint": "http://10.0.0.5/derp",
		"region":   "dc-1",
		"weight":   300,
	})
	if st != http.StatusCreated || derpResp["kind"] != "derp" {
		t.Fatalf("create derp relay failed: %d %v", st, derpResp)
	}

	st, relayResp := doJSON(t, http.MethodPost, base+"/v1/relays", adminTok, map[string]any{
		"name":     "Secondary TURN",
		"kind":     "turn",
		"endpoint": "turn:turn.example.com:3478?transport=udp",
		"region":   "ap-east",
		"weight":   200,
		"authConfig": map[string]any{
			"sharedSecret": "super-coturn-secret",
		},
	})
	if st != http.StatusCreated || relayResp["hasAuthConfig"] != true {
		t.Fatalf("create turn relay failed: %d %v", st, relayResp)
	}
	if _, leaked := relayResp["authConfig"]; leaked {
		t.Fatal("relay response must NEVER leak plaintext authConfig")
	}

	// 4. Nodes + DeviceNet + WS Signaling + Archive (never hard delete)
	aliceNodeID, _, _, aliceReg := registerTestNode(t, base, adminTok, "alice-desk", nil)
	if len(aliceReg.RelayURLs) != 1 || aliceReg.RelayURLs[0] != "http://10.0.0.5/derp" {
		t.Fatalf("expected DERP relay URL in register response, got %+v", aliceReg.RelayURLs)
	}
	if len(aliceReg.RelayServices) != 1 || aliceReg.RelayServices[0].Kind != "derp" || aliceReg.RelayServices[0].URL != "http://10.0.0.5/derp" {
		t.Fatalf("expected DERP RelayService in register response, got %+v", aliceReg.RelayServices)
	}
	if len(aliceReg.ICEServers) == 0 || aliceReg.ICEServers[0].Username == "" {
		t.Fatalf("expected dynamic TURN credentials from relay_endpoints: %+v", aliceReg.ICEServers)
	}
	if !ice.VerifyTURNCredential([]byte("super-coturn-secret"), aliceReg.ICEServers[0].Username, aliceReg.ICEServers[0].Credential, time.Now().UTC()) {
		t.Fatalf("coturn TURN HMAC-SHA1 verification failed for %+v", aliceReg.ICEServers[0])
	}
	bobNodeID, _, _, _ := registerTestNode(t, base, bobTok, "bob-desk", nil)

	// Connect Alice to gorilla/websocket signaling hub
	wsConn, _, err := websocket.DefaultDialer.Dial(aliceReg.ControlPlane.WebsocketURL+"?token="+aliceReg.ControlPlane.Token, nil)
	if err != nil {
		t.Fatalf("dial signal ws: %v", err)
	}
	defer wsConn.Close()

	// 5. Policy Center: Source Priority + Deny-Overrides + Dynamic Runtime Capability Registration + Signed Ticket
	// Before any policy rule, Bob (non-owner) is DENIED signaling Alice's node
	st, _ = doJSON(t, http.MethodPost, base+"/v1/mesh/devicenet/signal", bobTok, map[string]any{
		"from_terminal_id": "bob-desk",
		"to_terminal_id":   "alice-desk",
		"kind":             "offer",
		"payload":          map[string]string{"sdp": "denied"},
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 default deny before policy allow, got %d", st)
	}

	// Alice (owner) grants Bob mesh:connect
	st, allowRule := doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "owner",
		"domain":       "mesh",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "connect",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("create owner allow rule failed: %d %v", st, allowRule)
	}

	// Now Bob CAN signal Alice, and Alice receives it live over gorilla/websocket!
	st, _ = doJSON(t, http.MethodPost, base+"/v1/mesh/devicenet/signal", bobTok, map[string]any{
		"from_terminal_id": "bob-desk",
		"to_terminal_id":   "alice-desk",
		"kind":             "offer",
		"payload":          map[string]string{"sdp": "allowed-offer"},
	})
	if st != http.StatusOK {
		t.Fatalf("expected 200 signal after allow policy, got %d", st)
	}
	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msgBytes, err := wsConn.ReadMessage()
	if err != nil || !strings.Contains(string(msgBytes), "allowed-offer") {
		t.Fatalf("expected WS signal delivery, got %q err=%v", string(msgBytes), err)
	}

	// Admin creates a DENY rule with extra.reason -> Deny ALWAYS overrides, even over owner allow!
	st, denyRule := doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "admin",
		"domain":       "mesh",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "connect",
		"effect":       "deny",
		"extra":        map[string]any{"reason": "security_quarantine"},
	})
	if st != http.StatusOK {
		t.Fatalf("create admin deny rule failed: %d %v", st, denyRule)
	}
	denyRuleID := denyRule["id"].(string)

	// Bob (lower source) CANNOT delete admin's rule (403)!
	st, _ = doJSON(t, http.MethodDelete, base+"/v1/policies/"+denyRuleID, bobTok, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when lower source tries to delete admin rule, got %d", st)
	}

	// Bob's signal is now denied with reason "security_quarantine"!
	st, errBody := doJSON(t, http.MethodPost, base+"/v1/mesh/devicenet/signal", bobTok, map[string]any{
		"from_terminal_id": "bob-desk",
		"to_terminal_id":   "alice-desk",
		"kind":             "offer",
		"payload":          map[string]string{"sdp": "blocked"},
	})
	if st != http.StatusForbidden || !strings.Contains(errBody["message"].(string), "security_quarantine") {
		t.Fatalf("expected 403 with security_quarantine reason, got %d %v", st, errBody)
	}

	// Bare L1 control plane exposes ONLY the core "mesh" domain by default!
	st, capsBody := doJSON(t, http.MethodGet, base+"/v1/policy/capabilities", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("list capabilities: %d %v", st, capsBody)
	}
	rawDomains := capsBody["domains"].([]any)
	if len(rawDomains) != 1 || rawDomains[0].(map[string]any)["domain"] != "mesh" {
		t.Fatalf("expected ONLY [mesh] built-in domain in L1 control plane, got %v", rawDomains)
	}

	// Dynamically register an external capability domain via POST /v1/policy/capabilities (idempotent).
	extSpec := map[string]any{
		"domain":      "remote_files",
		"description": "External remote file access capabilities",
		"capabilities": []map[string]any{
			{"action": "files:read", "label": "Read Files", "conditions": []string{"paths", "readonly"}},
			{"action": "shell:*", "label": "Shell Commands", "conditions": []string{"paths"}},
		},
	}
	for i := 0; i < 2; i++ {
		st, regCap := doJSON(t, http.MethodPost, base+"/v1/policy/capabilities", adminTok, extSpec)
		if st != http.StatusOK || regCap["domain"] != "remote_files" {
			t.Fatalf("dynamic capability registration attempt %d failed: %d %v", i+1, st, regCap)
		}
	}

	// Fine-grained rules + strictest path/readonly intersection on signed Ed25519 ticket!
	_, _ = doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "owner",
		"domain":       "remote_files",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "files:read",
		"effect":       "allow",
		"conditions":   map[string]any{"paths": []string{"/workspace/docs", "/workspace/src"}, "readonly": true},
	})
	_, _ = doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "external",
		"domain":       "remote_files",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "files:read",
		"effect":       "allow",
		"conditions":   map[string]any{"paths": []string{"/workspace/docs/public"}},
	})
	_, _ = doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "admin",
		"domain":       "remote_files",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "shell:*",
		"effect":       "deny",
		"extra":        map[string]any{"reason": "no_shell_for_guests"},
	})

	// Missing domain on ticket request returns 400 validation_error
	st, missingDom := doJSON(t, http.MethodPost, base+"/v1/policy/ticket", bobTok, map[string]any{
		"nodeId": aliceNodeID,
	})
	if st != http.StatusBadRequest || missingDom["code"] != "validation_error" {
		t.Fatalf("expected 400 validation_error when domain omitted on ticket, got %d %v", st, missingDom)
	}

	// Bob requests a signed policy ticket for Alice's node -> verify EdDSA signature & strictest intersection!
	st, ticketResp := doJSON(t, http.MethodPost, base+"/v1/policy/ticket", bobTok, map[string]any{
		"nodeId":    aliceNodeID,
		"domain":    "remote_files",
		"sessionId": "sess-99",
	})
	if st != http.StatusOK {
		t.Fatalf("issue policy ticket failed: %d %v", st, ticketResp)
	}
	claims, err := env.policyEngine.Signer().Verify(ticketResp["ticket"].(string))
	if err != nil {
		t.Fatalf("verify Ed25519 policy ticket failed: %v", err)
	}
	if claims.Domain != "remote_files" || claims.IsOwner {
		t.Fatalf("unexpected ticket claims: %+v", claims)
	}
	// Strictest path intersection of [/workspace/docs, /workspace/src] ∩ [/workspace/docs/public] = [/workspace/docs/public]!
	if len(claims.Conditions.Paths) != 1 || claims.Conditions.Paths[0] != "/workspace/docs/public" {
		t.Fatalf("expected intersected path [/workspace/docs/public], got %+v", claims.Conditions.Paths)
	}
	if claims.Conditions.ReadOnly == nil || !*claims.Conditions.ReadOnly {
		t.Fatalf("expected intersected readonly=true, got %+v", claims.Conditions)
	}

	// 6. Real Connection Audit: both /v1/connections/report (with derp path) and /v1/mesh/devicenet/audit/report
	rtt := 18
	st, connRec := doJSON(t, http.MethodPost, base+"/v1/connections/report", adminTok, map[string]any{
		"connectionId":  "conn-audit-1",
		"srcNodeId":     bobNodeID,
		"srcOwnerId":    bobID,
		"dstNodeId":     aliceNodeID,
		"dstOwnerId":    adminID,
		"capability":    "mesh-v1",
		"pathKind":      "derp",
		"relayEndpoint": "http://10.0.0.5/derp",
		"rttMs":         rtt,
		"status":        "active",
	})
	if st != http.StatusCreated || connRec["connectionId"] != "conn-audit-1" || connRec["pathKind"] != "derp" {
		t.Fatalf("report connection failed: %d %v", st, connRec)
	}
	// Close it via DeviceNet wire audit/report!
	st, _ = doJSON(t, http.MethodPost, base+"/v1/mesh/devicenet/audit/report", adminTok, map[string]any{
		"terminal_id": "bob-desk",
		"event":       "connection_closed",
		"detail": map[string]any{
			"connection_id": "conn-audit-1",
			"close_reason":  "idle_timeout",
		},
	})
	if st != http.StatusOK {
		t.Fatalf("mesh audit report failed: %d", st)
	}
	st, connsResp := doJSON(t, http.MethodGet, base+"/v1/connections?status=closed&path_kind=derp", adminTok, nil)
	if st != http.StatusOK || len(connsResp["connections"].([]any)) != 1 {
		t.Fatalf("expected 1 closed derp connection record, got %d %v", st, connsResp)
	}

	// 7. Archive node preserves row (never hard deleted)
	st, archAlice := doJSON(t, http.MethodPost, base+"/v1/nodes/"+aliceNodeID+"/archive", adminTok, nil)
	if st != http.StatusOK || archAlice["status"] != store.NodeStatusArchived {
		t.Fatalf("archive alice node failed: %d %v", st, archAlice)
	}

	// Verify UUIDv7 format on generated IDs
	if parsed, err := uuid.Parse(aliceNodeID); err != nil || parsed.Version() != 7 {
		t.Fatalf("expected UUIDv7 for node id %q, got version %v", aliceNodeID, parsed.Version())
	}
}

func TestDERPVerifyEndpoint(t *testing.T) {
	// 1. Disabled by default (fail-closed: 404 + Allow=false)
	disabledEnv := newTestEnvWithOptions(t, testEnvOptions{derpVerifyEnabled: false})
	st, body := doJSON(t, http.MethodPost, disabledEnv.ts.URL+controlv1.RouteDERPVerify, "", map[string]any{
		"NodePublic": "nodekey:" + strings.Repeat("aa", 32),
		"Source":     "10.0.0.2",
	})
	if st != http.StatusNotFound || body["Allow"] != false {
		t.Fatalf("expected 404 Allow=false when disabled, got %d %v", st, body)
	}

	// 2. Enabled with shared token & extra_or_pubkey matching
	env := newTestEnvWithOptions(t, testEnvOptions{
		derpVerifyEnabled: true,
		derpVerifyToken:   "derper-shared-token",
		derpVerifyMode:    config.DERPVerifyModeExtraOrPubkey,
	})
	base := env.ts.URL

	st, setupResp := doJSON(t, http.MethodPost, base+"/v1/auth/setup", "", map[string]any{
		"username": "derpadmin",
		"password": "Secret123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := setupResp["token"].(string)

	// Register node with an explicit Curve25519 derp_node_key in extra
	derpKeyHex := strings.Repeat("1a", 32)
	node1ID, _, node1Pub, _ := registerTestNode(t, base, adminTok, "derp-node-1", map[string]any{
		"derp_node_key": "nodekey:" + derpKeyHex,
	})

	callVerify := func(headerToken string, payload any) (int, map[string]any) {
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, base+controlv1.RouteDERPVerify, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if headerToken != "" {
			req.Header.Set("X-Derp-Verify-Token", headerToken)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Wrong/missing token -> 401 Allow=false
	st, resp := callVerify("wrong-token", map[string]any{"NodePublic": "nodekey:" + derpKeyHex, "Source": "10.0.0.9"})
	if st != http.StatusUnauthorized || resp["Allow"] != false {
		t.Fatalf("expected 401 Allow=false with wrong token, got %d %v", st, resp)
	}

	// Valid extra.derp_node_key on active node -> 200 Allow=true
	st, resp = callVerify("derper-shared-token", map[string]any{"NodePublic": "nodekey:" + derpKeyHex, "Source": "10.0.0.9"})
	if st != http.StatusOK || resp["Allow"] != true {
		t.Fatalf("expected 200 Allow=true for registered derp_node_key, got %d %v", st, resp)
	}

	// Direct 32-byte public_key hex match (extra_or_pubkey mode) -> 200 Allow=true
	st, resp = callVerify("derper-shared-token", map[string]any{"NodePublic": "nodekey:" + hex.EncodeToString(node1Pub), "Source": "10.0.0.9"})
	if st != http.StatusOK || resp["Allow"] != true {
		t.Fatalf("expected 200 Allow=true for direct public_key match, got %d %v", st, resp)
	}

	// Unknown key -> 200 Allow=false
	st, resp = callVerify("derper-shared-token", map[string]any{"NodePublic": "nodekey:" + strings.Repeat("ff", 32), "Source": "10.0.0.9"})
	if st != http.StatusOK || resp["Allow"] != false {
		t.Fatalf("expected 200 Allow=false for unknown key, got %d %v", st, resp)
	}

	// Archive node1 -> MUST immediately be denied (Allow=false)!
	st, _ = doJSON(t, http.MethodPost, base+"/v1/nodes/"+node1ID+"/archive", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("archive node1 failed: %d", st)
	}
	st, resp = callVerify("derper-shared-token", map[string]any{"NodePublic": "nodekey:" + derpKeyHex, "Source": "10.0.0.9"})
	if st != http.StatusOK || resp["Allow"] != false {
		t.Fatalf("expected 200 Allow=false for archived node, got %d %v", st, resp)
	}
}

func TestConsoleModulesNavFiltering(t *testing.T) {
	env := newTestEnv(t)
	base := env.ts.URL

	env.srv.RegisterConsoleNav(
		controlv1.ConsoleModuleNav{ID: "pub-mod", Module: "notes", Group: "Extensions", Label: "Notes", Path: "/console/ext/notes/", AdminOnly: false, Order: 1},
		controlv1.ConsoleModuleNav{ID: "adm-mod", Module: "ops", Group: "Extensions", Label: "Ops", Path: "/console/ext/ops/", AdminOnly: true, Order: 2},
	)

	st, setupResp := doJSON(t, http.MethodPost, base+"/v1/auth/setup", "", map[string]any{
		"username": "modadmin",
		"password": "Secret123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := setupResp["token"].(string)

	_, _ = doJSON(t, http.MethodPost, base+"/v1/users", adminTok, map[string]any{
		"username": "modmember",
		"password": "MemberPass123!",
	})
	_, memberLogin := doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"username": "modmember",
		"password": "MemberPass123!",
	})
	memberTok := memberLogin["token"].(string)

	// Admin sees both modules
	st, adminMods := doJSON(t, http.MethodGet, base+"/v1/console/modules", adminTok, nil)
	if st != http.StatusOK || len(adminMods["modules"].([]any)) != 2 {
		t.Fatalf("admin expected 2 modules, got %d %v", st, adminMods)
	}
	// Member sees only non-admin module
	st, memberMods := doJSON(t, http.MethodGet, base+"/v1/console/modules", memberTok, nil)
	if st != http.StatusOK || len(memberMods["modules"].([]any)) != 1 {
		t.Fatalf("member expected 1 module, got %d %v", st, memberMods)
	}
}

func TestEmbeddedConsoleServingAndAPIIsolation(t *testing.T) {
	env := newTestEnv(t)
	base := env.ts.URL

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// GET / redirects to /console/
	resp, err := noRedirect.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/console/" {
		t.Fatalf("GET / expected 302 -> /console/, got %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// GET /console/ returns embedded index.html
	resp, err = http.Get(base + "/console/")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(htmlBytes), `<div id="root"></div>`) {
		t.Fatalf("GET /console/ unexpected status=%d body=%q", resp.StatusCode, string(htmlBytes))
	}

	// GET /console/nodes SPA fallback returns 200 index.html
	resp, err = http.Get(base + "/console/nodes")
	if err != nil {
		t.Fatal(err)
	}
	spaBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(spaBytes), `<div id="root"></div>`) {
		t.Fatalf("GET /console/nodes expected 200 SPA index.html, got %d", resp.StatusCode)
	}

	// Embedded JS and CSS assets return 200
	assetRe := regexp.MustCompile(`(?:src|href)="(/console/assets/[^"]+)"`)
	matches := assetRe.FindAllStringSubmatch(string(htmlBytes), -1)
	if len(matches) < 2 {
		t.Fatalf("expected embedded JS & CSS references in /console/ HTML, got %d", len(matches))
	}
	for _, m := range matches {
		ar, err := http.Get(base + m[1])
		if err != nil {
			t.Fatal(err)
		}
		ab, _ := io.ReadAll(ar.Body)
		ar.Body.Close()
		if ar.StatusCode != http.StatusOK || len(ab) == 0 {
			t.Fatalf("GET %s expected 200 non-empty asset, got %d len=%d", m[1], ar.StatusCode, len(ab))
		}
	}

	// Ensure /v1/*, /healthz, /readyz remain unaffected
	st, _ := doJSON(t, http.MethodGet, base+"/healthz", "", nil)
	if st != http.StatusOK {
		t.Fatalf("healthz status=%d", st)
	}
	st, _ = doJSON(t, http.MethodGet, base+"/readyz", "", nil)
	if st != http.StatusOK {
		t.Fatalf("readyz status=%d", st)
	}
	st, setupStatus := doJSON(t, http.MethodGet, base+"/v1/auth/setup-status", "", nil)
	if st != http.StatusOK || setupStatus["initialized"] != false {
		t.Fatalf("setup-status unexpected: %d %v", st, setupStatus)
	}
}

func TestPolicyRulePatchLifecycleAndGuards(t *testing.T) {
	env := newTestEnv(t)
	base := env.ts.URL

	// Setup admin + member Bob
	st, setupResp := doJSON(t, http.MethodPost, base+"/v1/auth/setup", "", map[string]any{
		"username":    "policyadmin",
		"password":    "Secret123!",
		"displayName": "Policy Admin",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	adminTok := setupResp["token"].(string)

	st, bobUser := doJSON(t, http.MethodPost, base+"/v1/users", adminTok, map[string]any{
		"username":    "policybob",
		"password":    "BobPass123!",
		"displayName": "Policy Bob",
	})
	if st != http.StatusCreated {
		t.Fatalf("create bob failed: %d %v", st, bobUser)
	}
	bobID := bobUser["id"].(string)
	_, bobLogin := doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"username": "policybob",
		"password": "BobPass123!",
	})
	bobTok := bobLogin["token"].(string)

	aliceNodeID, _, _, _ := registerTestNode(t, base, adminTok, "patch-alice-node", nil)
	bobNodeID, _, _, _ := registerTestNode(t, base, bobTok, "patch-bob-node", nil)

	// 1. Admin creates an admin rule with expiration
	expStr := time.Now().UTC().Add(4 * time.Hour).Format(time.RFC3339)
	st, adminRule := doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "admin",
		"domain":       "mesh",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "connect",
		"effect":       "allow",
		"expiresAt":    expStr,
	})
	if st != http.StatusOK {
		t.Fatalf("create admin rule failed: %d %v", st, adminRule)
	}
	adminRuleID := adminRule["id"].(string)

	// 2. Non-admin (owner) CANNOT patch an admin rule -> 403 Forbidden
	st, _ = doJSON(t, http.MethodPatch, base+"/v1/policies/"+adminRuleID, bobTok, map[string]any{
		"effect": "deny",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when member patches admin rule, got %d", st)
	}

	// 3. Admin creates an external rule on Bob's node -> Bob CANNOT patch external rule (50 > 10) -> 403
	st, extRule := doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "external",
		"domain":       "mesh",
		"subjectType":  "any",
		"subjectId":    "*",
		"resourceType": "node",
		"resourceId":   bobNodeID,
		"action":       "signal",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("create external rule failed: %d %v", st, extRule)
	}
	st, _ = doJSON(t, http.MethodPatch, base+"/v1/policies/"+extRule["id"].(string), bobTok, map[string]any{
		"effect": "deny",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when member patches external rule, got %d", st)
	}

	// 4. Admin updates adminRule: changes domain/action/effect/conditions/extra and clears expiresAt=null
	st, patched := doJSON(t, http.MethodPatch, base+"/v1/policies/"+adminRuleID, adminTok, map[string]any{
		"domain":     "remote_files",
		"action":     "files:read",
		"effect":     "deny",
		"conditions": map[string]any{"paths": []string{"/workspace/docs"}, "readonly": true},
		"expiresAt":  nil,
		"extra":      map[string]any{"reason": "updated_restriction"},
	})
	if st != http.StatusOK {
		t.Fatalf("admin PATCH rule failed: %d %v", st, patched)
	}
	if patched["domain"] != "remote_files" || patched["action"] != "files:read" || patched["effect"] != "deny" {
		t.Fatalf("unexpected patched fields: %v", patched)
	}
	if _, hasExp := patched["expiresAt"]; hasExp && patched["expiresAt"] != nil {
		t.Fatalf("expected expiresAt cleared to null/omitted, got %v", patched["expiresAt"])
	}
	extraMap, _ := patched["extra"].(map[string]any)
	if extraMap["reason"] != "updated_restriction" {
		t.Fatalf("expected updated extra.reason, got %v", extraMap)
	}

	// 5. Unique 7-column key conflict returns 409 Conflict
	st, secondRule := doJSON(t, http.MethodPost, base+"/v1/policies", adminTok, map[string]any{
		"source":       "admin",
		"domain":       "remote_files",
		"subjectType":  "user",
		"subjectId":    bobID,
		"resourceType": "node",
		"resourceId":   aliceNodeID,
		"action":       "shell:*",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("create second rule failed: %d %v", st, secondRule)
	}
	st, _ = doJSON(t, http.MethodPatch, base+"/v1/policies/"+secondRule["id"].(string), adminTok, map[string]any{
		"action": "files:read",
	})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on 7-column key collision, got %d", st)
	}

	// 6. Member CAN create and edit their own owner rule on their own node, but CANNOT retarget it to Alice's node
	st, bobRule := doJSON(t, http.MethodPost, base+"/v1/policies", bobTok, map[string]any{
		"source":       "owner",
		"domain":       "mesh",
		"subjectType":  "any",
		"subjectId":    "*",
		"resourceType": "node",
		"resourceId":   bobNodeID,
		"action":       "connect",
		"effect":       "deny",
		"extra":        map[string]any{"reason": "paused"},
	})
	if st != http.StatusOK {
		t.Fatalf("bob create owner rule failed: %d %v", st, bobRule)
	}
	bobRuleID := bobRule["id"].(string)

	st, bobPatched := doJSON(t, http.MethodPatch, base+"/v1/policies/"+bobRuleID, bobTok, map[string]any{
		"effect": "allow",
		"extra":  map[string]any{},
	})
	if st != http.StatusOK || bobPatched["effect"] != "allow" {
		t.Fatalf("bob patch own rule failed: %d %v", st, bobPatched)
	}

	st, _ = doJSON(t, http.MethodPatch, base+"/v1/policies/"+bobRuleID, bobTok, map[string]any{
		"resourceId": aliceNodeID,
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when member retargets rule to another user's node, got %d", st)
	}

	// 7. Unknown rule UUID returns 404
	st, _ = doJSON(t, http.MethodPatch, base+"/v1/policies/"+uuid.New().String(), adminTok, map[string]any{
		"effect": "deny",
	})
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown policy rule id, got %d", st)
	}
}
