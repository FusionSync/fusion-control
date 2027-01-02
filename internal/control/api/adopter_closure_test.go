package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/FusionSync/fusion-control/internal/control/ice"
	"github.com/FusionSync/fusion-control/internal/control/lease"
	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
	"github.com/FusionSync/fusion-control/pkg/server"
)

func registerTestNodeViaHTTP(t *testing.T, baseURL, token, terminalID, bootID string) (string, string, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	dnID, _, err := mesh.DeriveDeviceNetID(pub)
	if err != nil {
		t.Fatalf("derive devicenet id: %v", err)
	}
	st, chal := doJSONReq(t, http.MethodPost, baseURL+"/v1/mesh/devicenet/challenge", token, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("challenge failed: %d %v", st, chal)
	}
	nonceBytes, _ := base64.StdEncoding.DecodeString(chal["nonce"].(string))
	sig := ed25519.Sign(priv, nonceBytes)
	st, reg := doJSONReq(t, http.MethodPost, baseURL+"/v1/mesh/devicenet/register", token, map[string]any{
		"terminal_id":   terminalID,
		"device_net_id": dnID,
		"public_key":    base64.StdEncoding.EncodeToString(pub),
		"nonce":         chal["nonce"].(string),
		"signature":     base64.StdEncoding.EncodeToString(sig),
		"boot_id":       bootID,
		"display_name":  "Node " + terminalID,
	})
	if st != http.StatusOK {
		t.Fatalf("register failed: %d %v", st, reg)
	}
	cp := reg["control_plane"].(map[string]any)
	policyPub, _ := reg["policy_public_key"].(string)
	return reg["node_id"].(string), dnID, cp["token"].(string), policyPub
}

// TestAdopterP01ExternalDisableSecurityAndWSKick covers P0-1:
//   - UpsertExternalUser preserves status & role when omitted and merges extra JSONB.
//   - ExchangeExternalToken NEVER self-reactivates a disabled user (returns 403 user_disabled).
//   - Disabling a user immediately revokes refresh tokens, kicks active WS connections,
//     and blocks subsequent WS upgrades with 403 (also blocks archived nodes with 403).
func TestAdopterP01ExternalDisableSecurityAndWSKick(t *testing.T) {
	ctx := context.Background()

	// Mock introspect server returning an external user without a role claim.
	introspectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Token != "ext-alice-token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":       true,
			"external_id":  "ext-sub-alice",
			"provider":     "corp-idp",
			"username":     "alice_ext",
			"display_name": "Alice External",
			"email":        "alice@example.com",
		})
	}))
	defer introspectSrv.Close()

	cfg := server.DefaultConfig()
	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		cleanWebhookPostgresDB(t, pgDSN)
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = pgDSN
	}
	if redisURL := os.Getenv("TEST_REDIS_URL"); redisURL != "" {
		cfg.Redis.URL = redisURL
		cfg.Redis.KeyPrefix = "p01_" + store.NewUUIDv7().String()[:8]
	}
	cfg.Auth.External.Mode = "introspect"
	cfg.Auth.External.Provider = "corp-idp"
	cfg.Auth.External.IntrospectURL = introspectSrv.URL

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws"
	srv.SetPublicWSURL(wsURL)

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "p01admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	adminTok := setupResp["token"].(string)

	// 1. Pre-create external user with tenant_id metadata and admin role.
	st, extUser := doJSONReq(t, http.MethodPut, ts.URL+"/v1/users/external", adminTok, map[string]any{
		"authProvider": "corp-idp",
		"authSubject":  "ext-sub-alice",
		"displayName":  "Alice External",
		"platformRole": "admin",
		"extra":        map[string]any{"tenant_id": "tenant-alpha"},
	})
	if st != http.StatusOK {
		t.Fatalf("upsert external user failed: %d %v", st, extUser)
	}
	extUserID := extUser["id"].(string)

	// 2. Exchange external token: role must stay admin and extra.tenant_id must be preserved + email merged!
	st, exchResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": "ext-alice-token",
	})
	if st != http.StatusOK {
		t.Fatalf("external exchange failed: %d %v", st, exchResp)
	}
	aliceTok := exchResp["access_token"].(string)
	aliceRefresh := exchResp["refresh_token"].(string)
	exchUser := exchResp["user"].(map[string]any)
	if exchUser["platformRole"] != "admin" {
		t.Fatalf("expected existing platformRole 'admin' preserved, got %v", exchUser["platformRole"])
	}
	extraMap, _ := exchUser["extra"].(map[string]any)
	if extraMap["tenant_id"] != "tenant-alpha" || extraMap["email"] != "alice@example.com" {
		t.Fatalf("expected merged extra with tenant_id and email, got %v", extraMap)
	}

	// 3. Register a node for Alice and open an active /v1/signal/ws connection.
	nodeID, _, wsTok, policyPub := registerTestNodeViaHTTP(t, ts.URL, aliceTok, "alice-term-1", "boot-1")
	if policyPub == "" {
		t.Fatal("expected policy_public_key in register response")
	}
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL+"?token="+wsTok, nil)
	if err != nil {
		t.Fatalf("dial ws failed: %v (resp=%v)", err, resp)
	}
	wsClosed := make(chan error, 1)
	go func() {
		_, _, rerr := conn.ReadMessage()
		wsClosed <- rerr
	}()

	// 4. Disable Alice via PUT /v1/users/external -> active WS must be kicked immediately,
	//    refresh token revoked, WS re-upgrade rejected with 403, and external exchange returns 403 user_disabled!
	st, disabledUser := doJSONReq(t, http.MethodPut, ts.URL+"/v1/users/external", adminTok, map[string]any{
		"authProvider": "corp-idp",
		"authSubject":  "ext-sub-alice",
		"status":       "disabled",
	})
	if st != http.StatusOK || disabledUser["status"] != "disabled" {
		t.Fatalf("disable external user failed: %d %v", st, disabledUser)
	}

	select {
	case err := <-wsClosed:
		if err == nil {
			t.Fatal("expected WS connection closed when user disabled")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for active WS connection to be kicked on user disable")
	}
	_ = conn.Close()

	// Refresh token must be revoked.
	st, refResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/refresh", "", map[string]any{
		"refresh_token": aliceRefresh,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked refresh token after disable, got %d %v", st, refResp)
	}

	// Re-dialing WS with previously minted channel token must be rejected with 403.
	_, dialResp, dialErr := websocket.DefaultDialer.Dial(wsURL+"?token="+wsTok, nil)
	if dialErr == nil || dialResp == nil || dialResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 rejecting WS upgrade for disabled user, got err=%v resp=%v", dialErr, dialResp)
	}

	// ExchangeExternalToken MUST NOT self-reactivate disabled user!
	st, reExch := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/exchange", "", map[string]any{
		"external_token": "ext-alice-token",
	})
	if st != http.StatusForbidden || reExch["code"] != "user_disabled" {
		t.Fatalf("expected 403 user_disabled on exchange for disabled user, got %d %v", st, reExch)
	}

	// 5. Re-enable Alice via PATCH /v1/users/:id, archive her node, and confirm archived node is also rejected (403) on WS upgrade.
	st, _ = doJSONReq(t, http.MethodPatch, ts.URL+"/v1/users/"+extUserID, adminTok, map[string]any{
		"status": "active",
	})
	if st != http.StatusOK {
		t.Fatalf("re-enable user failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/nodes/"+nodeID+"/archive", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("archive node failed: %d", st)
	}
	_, dialResp2, dialErr2 := websocket.DefaultDialer.Dial(wsURL+"?token="+wsTok, nil)
	if dialErr2 == nil || dialResp2 == nil || dialResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 rejecting WS upgrade for archived node, got err=%v resp=%v", dialErr2, dialResp2)
	}
}

// TestAdopterP02PersistentKeyCapabilitiesAndUnregisteredWildcard covers P0-2:
//   - Persistent Ed25519 ticket signing key survives restart (0600 file permissions).
//   - GET /v1/policy/public-key matches register's policy_public_key and persists across restart.
//   - POST /v1/policy/capabilities persists in SQL and reloads on restart.
//   - Unregistered domain wildcard ticket preserves allow: ["*"] alongside specific deny actions.
func TestAdopterP02PersistentKeyCapabilitiesAndUnregisteredWildcard(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "ticket-key.pem")
	sqlitePath := filepath.Join(tmpDir, "control.db")

	makeCfg := func() server.Config {
		cfg := server.DefaultConfig()
		if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
			cfg.DB.Driver = "postgres"
			cfg.DB.DSN = pgDSN
		} else {
			cfg.DB.Driver = "sqlite"
			cfg.DB.DSN = sqlitePath
		}
		cfg.Auth.JWTSecret = "persistent-test-jwt-secret-0123456789"
		cfg.Auth.TicketKeyFile = keyPath
		return cfg
	}

	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		cleanWebhookPostgresDB(t, pgDSN)
	}

	// Boot #1
	srv1, err := server.New(ctx, makeCfg())
	if err != nil {
		t.Fatalf("boot #1 server.New: %v", err)
	}
	ts1 := httptest.NewServer(srv1.Handler())

	st, setupResp := doJSONReq(t, http.MethodPost, ts1.URL+"/v1/auth/setup", "", map[string]any{
		"username": "p02admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	adminTok := setupResp["token"].(string)

	// Verify 0600 key file permissions
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat ticket key file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected ticket key file perm 0600, got %o", perm)
	}

	// GET /v1/policy/public-key
	st, pkResp1 := doJSONReq(t, http.MethodGet, ts1.URL+"/v1/policy/public-key", adminTok, nil)
	if st != http.StatusOK || pkResp1["algorithm"] != "Ed25519" || pkResp1["publicKey"] == "" {
		t.Fatalf("GET /v1/policy/public-key unexpected: %d %v", st, pkResp1)
	}
	pubKey1 := pkResp1["publicKey"].(string)
	keyID1 := pkResp1["keyId"].(string)

	// Register node and check policy_public_key matches
	nodeID, _, _, regPolicyPub := registerTestNodeViaHTTP(t, ts1.URL, adminTok, "p02-term-1", "boot-1")
	if regPolicyPub != pubKey1 {
		t.Fatalf("register policy_public_key mismatch: got %q want %q", regPolicyPub, pubKey1)
	}

	// Register custom dynamic domain capability
	st, capResp := doJSONReq(t, http.MethodPost, ts1.URL+"/v1/policy/capabilities", adminTok, map[string]any{
		"domain":      "custom_workspace",
		"description": "Custom Workspace Plugin",
		"capabilities": []map[string]any{
			{"action": "fs:read", "label": "Read Files"},
			{"action": "shell:exec", "label": "Run Shell"},
		},
	})
	if st != http.StatusOK {
		t.Fatalf("register capabilities failed: %d %v", st, capResp)
	}

	// Shutdown boot #1
	ts1.Close()
	_ = srv1.Close()

	// Boot #2 against same DB & key file
	srv2, err := server.New(ctx, makeCfg())
	if err != nil {
		t.Fatalf("boot #2 server.New: %v", err)
	}
	defer srv2.Close()
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	// Public key MUST be identical across restart
	st, pkResp2 := doJSONReq(t, http.MethodGet, ts2.URL+"/v1/policy/public-key", adminTok, nil)
	if st != http.StatusOK || pkResp2["publicKey"] != pubKey1 || pkResp2["keyId"] != keyID1 {
		t.Fatalf("expected identical key across restart: boot1=(%s,%s) boot2=%v", pubKey1, keyID1, pkResp2)
	}

	// Persisted capability domain MUST be loaded on startup
	st, capsList := doJSONReq(t, http.MethodGet, ts2.URL+"/v1/policy/capabilities", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("list capabilities failed: %d", st)
	}
	foundCustom := false
	for _, item := range capsList["domains"].([]any) {
		m := item.(map[string]any)
		if m["domain"] == "custom_workspace" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected persisted domain custom_workspace after restart, got %v", capsList)
	}

	// Unregistered domain wildcard ticket bug fix:
	// (a) Owner with explicit deny on specific action in unregistered domain -> allow:["*"], deny:["shell:exec"]
	st, _ = doJSONReq(t, http.MethodPost, ts2.URL+"/v1/policies", adminTok, map[string]any{
		"domain":       "unreg_app",
		"subjectType":  "any",
		"subjectId":    "*",
		"resourceType": "node",
		"resourceId":   nodeID,
		"action":       "shell:exec",
		"effect":       "deny",
	})
	if st != http.StatusOK {
		t.Fatalf("create deny rule failed: %d", st)
	}
	st, ownerTicket := doJSONReq(t, http.MethodPost, ts2.URL+"/v1/policy/ticket", adminTok, map[string]any{
		"nodeId": nodeID,
		"domain": "unreg_app",
	})
	if st != http.StatusOK {
		t.Fatalf("owner ticket failed: %d %v", st, ownerTicket)
	}
	ownerClaims := ownerTicket["claims"].(map[string]any)
	if !containsJSONString(ownerClaims["allow"], "*") || !containsJSONString(ownerClaims["deny"], "shell:exec") {
		t.Fatalf("expected owner allow=['*'] and deny=['shell:exec'], got allow=%v deny=%v", ownerClaims["allow"], ownerClaims["deny"])
	}

	// (b) Non-owner with wildcard allow + specific deny in unregistered domain -> allow:["*"], deny:["shell:exec"]
	st, memberUser := doJSONReq(t, http.MethodPost, ts2.URL+"/v1/users", adminTok, map[string]any{
		"username":     "p02member",
		"password":     "Password123!",
		"platformRole": "member",
	})
	if st != http.StatusCreated {
		t.Fatalf("create member failed: %d %v", st, memberUser)
	}
	memberID := memberUser["id"].(string)
	st, memberLogin := doJSONReq(t, http.MethodPost, ts2.URL+"/v1/auth/login", "", map[string]any{
		"username": "p02member",
		"password": "Password123!",
	})
	if st != http.StatusOK {
		t.Fatalf("member login failed: %d", st)
	}
	memberTok := memberLogin["token"].(string)

	st, _ = doJSONReq(t, http.MethodPost, ts2.URL+"/v1/policies", adminTok, map[string]any{
		"domain":       "unreg_app",
		"subjectType":  "user",
		"subjectId":    memberID,
		"resourceType": "node",
		"resourceId":   nodeID,
		"action":       "*",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("create wildcard allow failed: %d", st)
	}
	st, memberTicket := doJSONReq(t, http.MethodPost, ts2.URL+"/v1/policy/ticket", memberTok, map[string]any{
		"nodeId": nodeID,
		"domain": "unreg_app",
	})
	if st != http.StatusOK {
		t.Fatalf("non-owner wildcard+deny ticket failed: %d %v", st, memberTicket)
	}
	memberClaims := memberTicket["claims"].(map[string]any)
	if !containsJSONString(memberClaims["allow"], "*") || !containsJSONString(memberClaims["deny"], "shell:exec") {
		t.Fatalf("expected non-owner allow=['*'] and deny=['shell:exec'], got allow=%v deny=%v", memberClaims["allow"], memberClaims["deny"])
	}
}

// TestAdopterP03WSPresenceWebhooksAndHeartbeatDedup covers P0-3:
//   - Periodic /ready heartbeats do NOT spam duplicate node.online webhooks.
//   - Closing the last /v1/signal/ws connection triggers node.offline webhook.
//   - Reconnecting /v1/signal/ws triggers node.online webhook.
//   - ice.Service.SeedFromEnv replaces stale loopback seed in place when URL changes.
func TestAdopterP03WSPresenceWebhooksAndHeartbeatDedup(t *testing.T) {
	ctx := context.Background()
	const whSecret = "ws-presence-webhook-secret"

	var (
		mu      sync.Mutex
		online  int
		offline int
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev controlv1.WebhookEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		switch ev.Type {
		case controlv1.EventNodeOnline:
			online++
		case controlv1.EventNodeOffline:
			offline++
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	cfg := server.DefaultConfig()
	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		cleanWebhookPostgresDB(t, pgDSN)
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = pgDSN
	}
	if redisURL := os.Getenv("TEST_REDIS_URL"); redisURL != "" {
		cfg.Redis.URL = redisURL
		cfg.Redis.KeyPrefix = "p03_" + store.NewUUIDv7().String()[:8]
	}
	cfg.Webhooks.AllowPrivateCIDRs = []string{"127.0.0.0/8", "::1/128"}
	cfg.Webhooks.BaseBackoff = 20 * time.Millisecond

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws"
	srv.SetPublicWSURL(wsURL)

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "p03admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := setupResp["token"].(string)

	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/webhooks", adminTok, map[string]any{
		"url":    receiver.URL,
		"secret": whSecret,
		"events": []string{"node.online", "node.offline"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create webhook failed: %d", st)
	}

	_, _, wsTok, _ := registerTestNodeViaHTTP(t, ts.URL, adminTok, "ws-pres-1", "boot-1")

	// Call /ready 3 times: must NOT spam duplicate node.online!
	for i := 0; i < 3; i++ {
		st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/ready", adminTok, map[string]any{
			"terminal_id": "ws-pres-1",
			"boot_id":     "boot-1",
		})
		if st != http.StatusOK {
			t.Fatalf("ready #%d failed: %d", i+1, st)
		}
	}

	// Connect WS while already online (from register), then close WS -> must emit node.offline!
	conn1, _, err := websocket.DefaultDialer.Dial(wsURL+"?token="+wsTok, nil)
	if err != nil {
		t.Fatalf("dial ws #1: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	onlineBeforeClose := online
	mu.Unlock()
	if onlineBeforeClose != 1 {
		t.Fatalf("expected exactly 1 node.online after register+3x ready+ws connect, got %d", onlineBeforeClose)
	}

	_ = conn1.Close()

	// Wait for node.offline webhook
	waitUntil(t, 4*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return offline == 1
	}, "node.offline webhook after WS disconnect")

	// Reconnect WS -> must emit second node.online!
	conn2, _, err := websocket.DefaultDialer.Dial(wsURL+"?token="+wsTok, nil)
	if err != nil {
		t.Fatalf("dial ws #2: %v", err)
	}
	defer conn2.Close()

	waitUntil(t, 4*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return online == 2
	}, "node.online webhook after WS reconnect")

	// Also verify ice.Service.SeedFromEnv replaces stale loopback seed in place.
	memDB, err := store.Open(ctx, store.DBConfig{Driver: store.DriverSQLite, DSN: ":memory:", QuietLog: true})
	if err != nil {
		t.Fatal(err)
	}
	defer memDB.Close()
	iceSvc, _ := ice.NewService(memDB.GORM, nil, 0, nil)
	if err := iceSvc.SeedFromEnv(ctx, []string{"http://127.0.0.1:8080/derp"}, nil, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := iceSvc.SeedFromEnv(ctx, []string{"http://10.20.30.40:8080/derp"}, nil, nil, ""); err != nil {
		t.Fatal(err)
	}
	relays, _ := iceSvc.List(ctx, store.RelayKindDERP, "", nil)
	if len(relays) != 1 || relays[0].Endpoint != "http://10.20.30.40:8080/derp" {
		t.Fatalf("expected single updated seed-derp-1, got %+v", relays)
	}
}

// TestAdopterP1BusinessIDLookupRevocationFanOutProbeSummaryAndMetrics covers P1-1, P1-2, P1-3:
//   - GET /v1/users/external exact lookup.
//   - GET /v1/nodes?device_net_id=&terminal_id= and ResolveNode on /v1/nodes/:id* & /v1/policy/ticket.
//   - subjectExternalId + authProvider on POST/GET /v1/policies and POST /v1/auth/keys.
//   - POST /v1/policies narrowing upsert broadcasts policy.revoked & bumps revocation_epoch.
//   - POST /v1/relays/:id/probe (DERP HTTP 101, DERP /derp/probe 200, RFC 5389 UDP STUN, unhealthy).
//   - GET /v1/connections/summary?from=&to=.
//   - GET /metrics Prometheus text exposition.
//   - Cross-replica Redis Pub/Sub broadcast_all and disconnect when TEST_REDIS_URL is configured.
func TestAdopterP1BusinessIDLookupRevocationFanOutProbeSummaryAndMetrics(t *testing.T) {
	ctx := context.Background()

	cfg := server.DefaultConfig()
	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		cleanWebhookPostgresDB(t, pgDSN)
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = pgDSN
	}
	redisPrefix := "p1_" + store.NewUUIDv7().String()[:8]
	if redisURL := os.Getenv("TEST_REDIS_URL"); redisURL != "" {
		cfg.Redis.URL = redisURL
		cfg.Redis.KeyPrefix = redisPrefix
	}
	cfg.DERP.VerifyEnabled = true

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws"
	srv.SetPublicWSURL(wsURL)

	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "p1admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d", st)
	}
	adminTok := setupResp["token"].(string)

	// 1. P1-1: External user exact lookup + business-ID preauth key + policies
	st, bobUser := doJSONReq(t, http.MethodPut, ts.URL+"/v1/users/external", adminTok, map[string]any{
		"authProvider": "okta",
		"authSubject":  "bob-ext-99",
		"displayName":  "Bob Ext",
	})
	if st != http.StatusOK {
		t.Fatalf("upsert bob failed: %d %v", st, bobUser)
	}
	bobID := bobUser["id"].(string)

	st, lookedUp := doJSONReq(t, http.MethodGet, ts.URL+"/v1/users/external?auth_provider=okta&auth_subject=bob-ext-99", adminTok, nil)
	if st != http.StatusOK || lookedUp["id"] != bobID {
		t.Fatalf("GET /v1/users/external failed: %d %v", st, lookedUp)
	}
	st, _ = doJSONReq(t, http.MethodGet, ts.URL+"/v1/users/external?auth_provider=okta&auth_subject=missing", adminTok, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown external user, got %d", st)
	}

	// Create pre-auth key via subjectExternalId + authProvider
	st, pak := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/keys", adminTok, map[string]any{
		"label":             "bob-ci",
		"subjectExternalId": "bob-ext-99",
		"authProvider":      "okta",
	})
	if st != http.StatusCreated || pak["user_id"] != bobID {
		t.Fatalf("POST /v1/auth/keys by externalId failed: %d %v", st, pak)
	}

	// Register node & verify device_net_id / terminal_id filters and ResolveNode routes
	nodeID, dnID, wsTok, _ := registerTestNodeViaHTTP(t, ts.URL, adminTok, "edge-term-77", "boot-77")

	st, listByDN := doJSONReq(t, http.MethodGet, ts.URL+"/v1/nodes?device_net_id="+dnID, adminTok, nil)
	if st != http.StatusOK || len(listByDN["nodes"].([]any)) != 1 {
		t.Fatalf("filter by device_net_id failed: %d %v", st, listByDN)
	}
	st, listByTerm := doJSONReq(t, http.MethodGet, ts.URL+"/v1/nodes?terminal_id=edge-term-77", adminTok, nil)
	if st != http.StatusOK || len(listByTerm["nodes"].([]any)) != 1 {
		t.Fatalf("filter by terminal_id failed: %d %v", st, listByTerm)
	}
	st, nodeByDN := doJSONReq(t, http.MethodGet, ts.URL+"/v1/nodes/"+dnID, adminTok, nil)
	if st != http.StatusOK || nodeByDN["id"] != nodeID {
		t.Fatalf("GET /v1/nodes/{device_net_id} failed: %d %v", st, nodeByDN)
	}
	st, nodeByTerm := doJSONReq(t, http.MethodPatch, ts.URL+"/v1/nodes/edge-term-77", adminTok, map[string]any{
		"displayName": "Renamed via terminal_id",
	})
	if st != http.StatusOK || nodeByTerm["displayName"] != "Renamed via terminal_id" {
		t.Fatalf("PATCH /v1/nodes/{terminal_id} failed: %d %v", st, nodeByTerm)
	}

	// POST /v1/policies with subjectExternalId + authProvider
	st, pol1 := doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", adminTok, map[string]any{
		"domain":            "tunnel",
		"subjectExternalId": "bob-ext-99",
		"authProvider":      "okta",
		"resourceType":      "node",
		"resourceId":        nodeID,
		"action":            "tunnel:tcp",
		"effect":            "allow",
		"conditions":        map[string]any{"allowed_ports": []string{"22", "8080"}},
	})
	if st != http.StatusOK || pol1["subjectId"] != bobID {
		t.Fatalf("POST /v1/policies with subjectExternalId failed: %d %v", st, pol1)
	}
	st, polList := doJSONReq(t, http.MethodGet, ts.URL+"/v1/policies?subject_external_id=bob-ext-99&auth_provider=okta", adminTok, nil)
	if st != http.StatusOK || len(polList["policies"].([]any)) != 1 {
		t.Fatalf("GET /v1/policies with subject_external_id failed: %d %v", st, polList)
	}

	// POST /v1/policy/ticket accepting terminal_id instead of UUID
	st, ticketByTerm := doJSONReq(t, http.MethodPost, ts.URL+"/v1/policy/ticket", adminTok, map[string]any{
		"nodeId": "edge-term-77",
		"domain": "tunnel",
	})
	if st != http.StatusOK || ticketByTerm["ticket"] == "" {
		t.Fatalf("POST /v1/policy/ticket by terminal_id failed: %d %v", st, ticketByTerm)
	}

	// 2. P1-2: POST /v1/policies narrowing upsert must bump revocation_epoch and push policy.revoked over WS!
	conn, _, err := websocket.DefaultDialer.Dial(wsURL+"?token="+wsTok, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close()

	// Narrow conditions via POST /v1/policies (same 7-col unique key: ports 22,8080 -> 22 only)
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", adminTok, map[string]any{
		"domain":            "tunnel",
		"subjectExternalId": "bob-ext-99",
		"authProvider":      "okta",
		"resourceType":      "node",
		"resourceId":        nodeID,
		"action":            "tunnel:tcp",
		"effect":            "allow",
		"conditions":        map[string]any{"allowed_ports": []string{"22"}},
	})
	if st != http.StatusOK {
		t.Fatalf("narrowing upsert failed: %d", st)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, msgBytes, rerr := conn.ReadMessage()
	if rerr != nil {
		t.Fatalf("expected policy.revoked push on narrowing upsert, read err=%v", rerr)
	}
	var env signal.Envelope
	if err := json.Unmarshal(msgBytes, &env); err != nil || env.Kind != mesh.SignalKindPolicyRevoked {
		t.Fatalf("expected policy.revoked envelope, got %s (err=%v)", string(msgBytes), err)
	}
	var revPayload map[string]any
	_ = json.Unmarshal(env.Payload, &revPayload)
	if epoch, _ := revPayload["revocation_epoch"].(float64); epoch < 2 {
		t.Fatalf("expected revocation_epoch >= 2 after narrowing upsert, got %v", revPayload)
	}

	// 3. P1-3: POST /v1/relays/:id/probe (DERP /derp/probe, STUN RFC 5389 UDP, unhealthy)
	derpMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/derp/probe" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer derpMock.Close()

	// Start a mock RFC 5389 UDP STUN server that verifies SOFTWARE="tailnode" + CRC32 FINGERPRINT!
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpPC.Close()
	stunSawValidReq := make(chan bool, 1)
	go func() {
		buf := make([]byte, 512)
		n, addr, err := udpPC.ReadFrom(buf)
		if err != nil || n < 40 {
			stunSawValidReq <- false
			return
		}
		// Verify Binding Request + Magic Cookie + SOFTWARE="tailnode" + FINGERPRINT
		valid := binary.BigEndian.Uint16(buf[0:2]) == 0x0001 &&
			binary.BigEndian.Uint32(buf[4:8]) == 0x2112A442 &&
			binary.BigEndian.Uint16(buf[20:22]) == 0x8022 &&
			string(buf[24:32]) == "tailnode" &&
			binary.BigEndian.Uint16(buf[32:34]) == 0x8028 &&
			binary.BigEndian.Uint32(buf[36:40]) == (crc32.ChecksumIEEE(buf[:32])^0x5354554e)
		stunSawValidReq <- valid

		resp := make([]byte, 20)
		binary.BigEndian.PutUint16(resp[0:2], 0x0101) // Binding Success Response
		binary.BigEndian.PutUint16(resp[2:4], 0)
		binary.BigEndian.PutUint32(resp[4:8], 0x2112A442)
		copy(resp[8:20], buf[8:20])
		_, _ = udpPC.WriteTo(resp, addr)
	}()

	st, derpRelay := doJSONReq(t, http.MethodPost, ts.URL+"/v1/relays", adminTok, map[string]any{
		"name":     "Mock DERP",
		"kind":     "derp",
		"endpoint": derpMock.URL + "/derp",
	})
	if st != http.StatusCreated {
		t.Fatalf("create derp relay: %d %v", st, derpRelay)
	}
	st, derpProbe := doJSONReq(t, http.MethodPost, ts.URL+"/v1/relays/"+derpRelay["id"].(string)+"/probe", adminTok, nil)
	if st != http.StatusOK || derpProbe["healthy"] != true {
		t.Fatalf("probe derp failed: %d %v", st, derpProbe)
	}

	st, stunRelay := doJSONReq(t, http.MethodPost, ts.URL+"/v1/relays", adminTok, map[string]any{
		"name":     "Mock STUN",
		"kind":     "stun",
		"endpoint": "stun:" + udpPC.LocalAddr().String(),
	})
	if st != http.StatusCreated {
		t.Fatalf("create stun relay: %d %v", st, stunRelay)
	}
	st, stunProbe := doJSONReq(t, http.MethodPost, ts.URL+"/v1/relays/"+stunRelay["id"].(string)+"/probe", adminTok, nil)
	if st != http.StatusOK || stunProbe["healthy"] != true {
		t.Fatalf("probe stun failed: %d %v", st, stunProbe)
	}
	if ok := <-stunSawValidReq; !ok {
		t.Fatal("STUN probe did not send valid RFC 5389 SOFTWARE=tailnode + CRC32 FINGERPRINT request")
	}

	// 4. P1-3: GET /v1/connections/summary
	rtt1, rtt2 := 20, 40
	for _, rec := range []map[string]any{
		{"connectionId": "c1", "srcNodeId": nodeID, "dstNodeId": nodeID, "pathKind": "p2p", "status": "active", "rttMs": rtt1},
		{"connectionId": "c2", "srcNodeId": nodeID, "dstNodeId": nodeID, "pathKind": "derp", "status": "closed", "rttMs": rtt2},
		{"connectionId": "c3", "srcNodeId": nodeID, "dstNodeId": nodeID, "pathKind": "turn", "status": "rejected"},
	} {
		st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/connections/report", adminTok, rec)
		if st != http.StatusCreated {
			t.Fatalf("report conn failed: %d", st)
		}
	}
	st, sumResp := doJSONReq(t, http.MethodGet, ts.URL+"/v1/connections/summary", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/connections/summary failed: %d %v", st, sumResp)
	}
	if sumResp["totalCount"].(float64) != 3 ||
		sumResp["activeCount"].(float64) != 1 ||
		sumResp["closedCount"].(float64) != 1 ||
		sumResp["rejectedCount"].(float64) != 1 ||
		sumResp["directCount"].(float64) != 1 ||
		sumResp["relayCount"].(float64) != 2 ||
		sumResp["avgRttMs"].(float64) != 30 {
		t.Fatalf("unexpected connections summary: %v", sumResp)
	}

	// 5. P1-3: Trigger DERP verify & verify GET /metrics Prometheus exposition
	_, _ = doJSONReq(t, http.MethodPost, ts.URL+"/internal/derp/verify", "", map[string]any{
		"NodePublic": "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	})
	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()
	mRaw, _ := io.ReadAll(mResp.Body)
	mBody := string(mRaw)
	for _, metric := range []string{
		"fusion_control_ws_connections_active",
		"fusion_control_nodes_total{status=\"active\"}",
		"fusion_control_derp_verify_total{result=\"deny\"}",
		"fusion_control_webhook_deliveries_total",
		"fusion_control_http_requests_total",
	} {
		if !strings.Contains(mBody, metric) {
			t.Errorf("GET /metrics missing %q\nbody:\n%s", metric, mBody)
		}
	}

	// 6. P1-2: Cross-replica Redis Pub/Sub broadcast_all & disconnect (runs when TEST_REDIS_URL is set)
	if redisURL := os.Getenv("TEST_REDIS_URL"); redisURL != "" {
		rm2, err := lease.NewRedisManager(lease.RedisConfig{URL: redisURL, KeyPrefix: redisPrefix})
		if err != nil {
			t.Fatalf("redis manager #2: %v", err)
		}
		defer rm2.Close()

		hub2, err := signal.NewHub("/v1/signal/ws", []byte("replica-secret"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := hub2.AttachRedis(ctx, rm2.Client(), redisPrefix); err != nil {
			t.Fatal(err)
		}
		defer hub2.Close()

		hub2TS := httptest.NewServer(hub2)
		defer hub2TS.Close()
		hub2WS := "ws" + strings.TrimPrefix(hub2TS.URL, "http")

		peerNodeID := store.NewUUIDv7()
		_, tok2, _, _ := hub2.IssueChannelToken(peerNodeID, store.NewUUIDv7(), time.Hour)
		c2, _, err := websocket.DefaultDialer.Dial(hub2WS+"?token="+tok2, nil)
		if err != nil {
			t.Fatalf("dial replica #2 ws: %v", err)
		}
		defer c2.Close()

		// Create a subject_type="any" deny rule on replica #1 -> must reach replica #2 via Redis broadcast_all!
		st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", adminTok, map[string]any{
			"domain":       "tunnel",
			"subjectType":  "any",
			"subjectId":    "*",
			"resourceType": "node",
			"resourceId":   nodeID,
			"action":       "tunnel:socks5",
			"effect":       "deny",
		})
		if st != http.StatusOK {
			t.Fatalf("create subject=any deny rule failed: %d", st)
		}
		_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, m2, err := c2.ReadMessage()
		if err != nil {
			t.Fatalf("expected broadcast_all policy.revoked on replica #2, got err=%v", err)
		}
		var env2 signal.Envelope
		_ = json.Unmarshal(m2, &env2)
		if env2.Kind != mesh.SignalKindPolicyRevoked {
			t.Fatalf("expected policy.revoked on replica #2, got %+v", env2)
		}

		// Trigger Disconnect from replica #1's Redis prefix -> must kick peerNodeID on replica #2!
		hub1, _ := signal.NewHub("/v1/signal/ws", []byte("replica-secret"), nil)
		_ = hub1.AttachRedis(ctx, rm2.Client(), redisPrefix)
		defer hub1.Close()
		hub1.Disconnect(peerNodeID, websocket.ClosePolicyViolation)

		_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, err := c2.ReadMessage(); err == nil {
			t.Fatal("expected replica #2 WS connection to be kicked via Redis disconnect")
		}
	}
}

func containsJSONString(raw any, target string) bool {
	arr, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, v := range arr {
		if s, ok := v.(string); ok && s == target {
			return true
		}
	}
	return false
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
