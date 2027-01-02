package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
	"github.com/FusionSync/fusion-control/pkg/server"
)

func doJSONReq(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func cleanWebhookPostgresDB(t *testing.T, pgDSN string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.DBConfig{Driver: store.DriverPostgres, DSN: pgDSN, QuietLog: true})
	if err != nil {
		t.Fatalf("open pg for cleanup: %v", err)
	}
	defer db.Close()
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
}

// TestWebhookEndToEndAll7EventsRetryAndSSRF verifies the complete webhook engine against
// SQLite (default) or real PostgreSQL 16 + Redis 7 (when TEST_POSTGRES_DSN & TEST_REDIS_URL are set):
//  1. SSRF default-deny blocks loopback/private targets while FUSION_WEBHOOK_ALLOW_PRIVATE_CIDRS permits configured ranges.
//  2. All 7 core lifecycle events (node.registered, node.online, node.offline, node.archived,
//     policy.changed, connection.opened, connection.closed) + webhook.test fire asynchronously
//     and pass controlv1.HMACWebhookVerifier with zero modification.
//  3. Downstream HTTP 500 triggers exponential backoff retry and succeeds once downstream recovers.
func TestWebhookEndToEndAll7EventsRetryAndSSRF(t *testing.T) {
	ctx := context.Background()
	const webhookSecret = "integration-webhook-secret-42"
	verifier := controlv1.NewWebhookVerifier([]byte(webhookSecret), 5*time.Minute)

	// 1. Verify SSRF blocks loopback by default (without AllowPrivateCIDRs).
	{
		cfgStrict := server.DefaultConfig()
		cfgStrict.DB.Driver = "sqlite"
		cfgStrict.DB.DSN = ":memory:"
		strictSrv, err := server.New(ctx, cfgStrict)
		if err != nil {
			t.Fatalf("server.New strict: %v", err)
		}
		strictTS := httptest.NewServer(strictSrv.Handler())
		st, setupResp := doJSONReq(t, http.MethodPost, strictTS.URL+"/v1/auth/setup", "", map[string]any{
			"username": "strictadmin",
			"password": "Password123!",
		})
		if st != http.StatusCreated {
			t.Fatalf("strict setup failed: %d %v", st, setupResp)
		}
		tok := setupResp["token"].(string)

		for _, blockedURL := range []string{
			"http://127.0.0.1:18888/hook",
			"http://169.254.169.254/latest/meta-data/",
			"http://10.0.0.5/hook",
		} {
			st, resp := doJSONReq(t, http.MethodPost, strictTS.URL+"/v1/webhooks", tok, map[string]any{
				"url":    blockedURL,
				"secret": webhookSecret,
				"events": []string{"*"},
			})
			if st != http.StatusBadRequest || resp["code"] != "webhook_url_blocked" {
				t.Fatalf("expected 400 webhook_url_blocked for %s, got %d %v", blockedURL, st, resp)
			}
		}
		strictTS.Close()
		_ = strictSrv.Close()
	}

	// 2. Start downstream receiver that fails first 2 deliveries for `policy.changed` with HTTP 500
	//    to prove exponential retry + recovery, and verifies every single HMAC signature.
	var (
		mu             sync.Mutex
		eventsByType   = make(map[controlv1.WebhookEventType][]controlv1.WebhookEvent)
		policyFailures atomic.Int32
		policyAttempts atomic.Int32
	)
	policyFailures.Store(2)

	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ev, err := verifier.Verify(
			r.Header.Get(controlv1.HeaderWebhookID),
			r.Header.Get(controlv1.HeaderWebhookTimestamp),
			r.Header.Get(controlv1.HeaderWebhookSignature),
			body,
		)
		if err != nil {
			t.Errorf("downstream signature verification failed: %v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if ev.Type == controlv1.EventPolicyChanged {
			policyAttempts.Add(1)
			if policyFailures.Add(-1) >= 0 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("simulated 500"))
				return
			}
		}
		mu.Lock()
		eventsByType[ev.Type] = append(eventsByType[ev.Type], ev)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	// 3. Boot full server (PG16 + Redis7 if env set, otherwise SQLite + memory) with
	//    AllowPrivateCIDRs permitting loopback (127.0.0.0/8, ::1/128) and fast retry backoff.
	cfg := server.DefaultConfig()
	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		cleanWebhookPostgresDB(t, pgDSN)
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = pgDSN
	}
	if redisURL := os.Getenv("TEST_REDIS_URL"); redisURL != "" {
		cfg.Redis.URL = redisURL
		cfg.Redis.KeyPrefix = "whint_" + store.NewUUIDv7().String()[:8]
	}
	cfg.Webhooks.AllowPrivateCIDRs = []string{"127.0.0.0/8", "::1/128"}
	cfg.Webhooks.BaseBackoff = 25 * time.Millisecond
	cfg.Webhooks.MaxAttempts = 5
	cfg.Webhooks.Workers = 4

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Setup admin
	st, setupResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", map[string]any{
		"username": "whadmin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	adminTok := setupResp["token"].(string)

	// Confirm disallowed private CIDR (192.168.1.50) is STILL blocked even when 127.0.0.0/8 is allowed.
	st, blockedResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/webhooks", adminTok, map[string]any{
		"url":    "http://192.168.1.50/hook",
		"secret": webhookSecret,
	})
	if st != http.StatusBadRequest || blockedResp["code"] != "webhook_url_blocked" {
		t.Fatalf("expected 192.168.1.50 blocked, got %d %v", st, blockedResp)
	}

	// Create subscription targeting loopback receiver using Go SDK HTTPClient!
	sdk := controlv1.NewHTTPClient(ts.URL, controlv1.WithBearerToken(adminTok))
	sub, err := sdk.CreateWebhook(ctx, controlv1.CreateWebhookRequest{
		URL:         receiver.URL,
		Secret:      webhookSecret,
		Events:      []string{"*"},
		Description: "integration all-events receiver",
	})
	if err != nil {
		t.Fatalf("CreateWebhook: %v", err)
	}
	if sub.Secret != "" || !sub.HasSecret {
		t.Fatalf("expected caller-supplied secret omitted, got %+v", sub)
	}

	// Trigger POST /v1/webhooks/{id}/test -> webhook.test
	testDelivery, err := sdk.TestWebhook(ctx, sub.ID)
	if err != nil {
		t.Fatalf("TestWebhook: %v", err)
	}
	if testDelivery.Status != "delivered" || testDelivery.EventType != string(controlv1.EventWebhookTest) {
		t.Fatalf("unexpected test delivery: %+v", testDelivery)
	}

	// Trigger 1 & 2: node.registered + node.online (challenge -> register -> ready)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dnID, _, err := mesh.DeriveDeviceNetID(pub)
	if err != nil {
		t.Fatalf("DeriveDeviceNetID: %v", err)
	}
	st, chal := doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/challenge", adminTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("challenge: %d %v", st, chal)
	}
	nonceBytes, _ := base64.StdEncoding.DecodeString(chal["nonce"].(string))
	sig := ed25519.Sign(priv, nonceBytes)

	st, regResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/register", adminTok, map[string]any{
		"terminal_id":   "wh-term-1",
		"device_net_id": dnID,
		"public_key":    base64.StdEncoding.EncodeToString(pub),
		"nonce":         chal["nonce"].(string),
		"signature":     base64.StdEncoding.EncodeToString(sig),
		"boot_id":       "boot-wh-1",
		"display_name":  "Webhook Test Node",
	})
	if st != http.StatusOK {
		t.Fatalf("register: %d %v", st, regResp)
	}
	nodeID := regResp["node_id"].(string)

	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/ready", adminTok, map[string]any{
		"terminal_id": "wh-term-1",
		"boot_id":     "boot-wh-1",
	})
	if st != http.StatusOK {
		t.Fatalf("ready failed: %d", st)
	}

	// Trigger 3 & 4: connection.opened + connection.closed
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/connections/report", adminTok, map[string]any{
		"connectionId": "conn-wh-1",
		"srcNodeId":    nodeID,
		"dstNodeId":    nodeID,
		"pathKind":     "derp",
		"status":       "active",
	})
	if st != http.StatusCreated {
		t.Fatalf("report open connection failed: %d", st)
	}
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/connections/report", adminTok, map[string]any{
		"connectionId": "conn-wh-1",
		"srcNodeId":    nodeID,
		"dstNodeId":    nodeID,
		"pathKind":     "derp",
		"status":       "closed",
		"closeReason":  "normal",
	})
	if st != http.StatusCreated {
		t.Fatalf("report close connection failed: %d", st)
	}

	// Trigger 5: policy.changed (will fail HTTP 500 twice, retry with exponential backoff, and recover on attempt 3)
	st, polResp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/policies", adminTok, map[string]any{
		"domain":       "mesh",
		"subjectType":  "any",
		"subjectId":    "*",
		"resourceType": "node",
		"resourceId":   nodeID,
		"action":       "connect",
		"effect":       "allow",
	})
	if st != http.StatusOK {
		t.Fatalf("upsert policy failed: %d %v", st, polResp)
	}

	// Trigger 6: node.offline (mesh close without peer_id marks node offline)
	st, _ = doJSONReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/close", adminTok, map[string]any{
		"terminal_id": "wh-term-1",
	})
	if st != http.StatusOK {
		t.Fatalf("close node failed: %d", st)
	}

	// Trigger 7: node.archived
	if _, err := sdk.ArchiveNode(ctx, nodeID); err != nil {
		t.Fatalf("ArchiveNode: %v", err)
	}

	expectedTypes := []controlv1.WebhookEventType{
		controlv1.EventNodeRegistered,
		controlv1.EventNodeOnline,
		controlv1.EventNodeOffline,
		controlv1.EventNodeArchived,
		controlv1.EventPolicyChanged,
		controlv1.EventConnectionOpened,
		controlv1.EventConnectionClosed,
		controlv1.EventWebhookTest,
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		allPresent := true
		for _, et := range expectedTypes {
			if len(eventsByType[et]) == 0 {
				allPresent = false
				break
			}
		}
		mu.Unlock()
		if allPresent {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	mu.Lock()
	for _, et := range expectedTypes {
		if len(eventsByType[et]) == 0 {
			t.Errorf("missing expected webhook event type %q (got keys: %v)", et, mapKeys(eventsByType))
		}
	}
	// Check policy.changed payload includes action="created"
	if evs := eventsByType[controlv1.EventPolicyChanged]; len(evs) > 0 {
		var data map[string]any
		_ = json.Unmarshal(evs[0].Data, &data)
		if data["action"] != "created" {
			t.Errorf("expected policy.changed data.action=created, got %v", data)
		}
	}
	mu.Unlock()

	if got := policyAttempts.Load(); got < 3 {
		t.Fatalf("expected policy.changed retry recovery (>=3 attempts), got %d", got)
	}

	// Verify delivery logs persisted in DB via GET /v1/webhooks/{id}/deliveries
	deliveries, err := sdk.ListWebhookDeliveries(ctx, sub.ID, 50)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(deliveries) < len(expectedTypes) {
		t.Fatalf("expected >=%d persisted deliveries, got %d", len(expectedTypes), len(deliveries))
	}
	foundRetriedPolicy := false
	for _, d := range deliveries {
		if d.EventType == string(controlv1.EventPolicyChanged) && d.Status == "delivered" && d.Attempt == 3 {
			foundRetriedPolicy = true
		}
	}
	if !foundRetriedPolicy {
		t.Fatalf("expected policy.changed delivery log showing status=delivered attempt=3, got %+v", deliveries)
	}
}

func mapKeys(m map[controlv1.WebhookEventType][]controlv1.WebhookEvent) []controlv1.WebhookEventType {
	out := make([]controlv1.WebhookEventType, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
