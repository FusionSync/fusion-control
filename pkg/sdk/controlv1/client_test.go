package controlv1

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestHTTPClientV1Routes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == RouteNodes:
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": []NodeView{{ID: "node-1", Status: "active"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/node-1/archive":
			_ = json.NewEncoder(w).Encode(NodeView{ID: "node-1", Status: "archived"})
		case r.Method == http.MethodGet && r.URL.Path == RouteRelays:
			_ = json.NewEncoder(w).Encode(map[string]any{"relays": []RelayView{{ID: "rel-1", Kind: "derp", Endpoint: "http://10.0.0.5/derp"}}})
		case r.Method == http.MethodGet && r.URL.Path == RouteConsoleModules:
			_ = json.NewEncoder(w).Encode(map[string]any{"modules": []ConsoleModuleNav{{ID: "toy-home", Module: "toy", Label: "Toy", Path: "/console/ext/toy/"}}})
		case r.Method == http.MethodGet && r.URL.Path == RouteWebhooks:
			_ = json.NewEncoder(w).Encode(map[string]any{"webhooks": []WebhookSubscriptionView{{ID: "wh-1", URL: "https://hooks.example.com/events", Events: []string{"*"}, Enabled: true, HasSecret: true}}})
		case r.Method == http.MethodPost && r.URL.Path == RouteWebhooks:
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(WebhookSubscriptionView{ID: "wh-1", URL: "https://hooks.example.com/events", Events: []string{"node.registered"}, Enabled: true, HasSecret: true})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/webhooks/wh-1":
			_ = json.NewEncoder(w).Encode(WebhookSubscriptionView{ID: "wh-1", URL: "https://hooks.example.com/events", Events: []string{"*"}, Enabled: false, HasSecret: true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/webhooks/wh-1/test":
			_ = json.NewEncoder(w).Encode(WebhookDeliveryView{ID: "del-1", SubscriptionID: "wh-1", EventID: "evt-1", EventType: string(EventWebhookTest), Status: "delivered", Attempt: 1})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/webhooks/wh-1/deliveries":
			_ = json.NewEncoder(w).Encode(map[string]any{"deliveries": []WebhookDeliveryView{{ID: "del-1", SubscriptionID: "wh-1", EventType: string(EventNodeOnline), Status: "delivered", Attempt: 1}}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/webhooks/wh-1":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found","message":"nope"}`))
		}
	}))
	defer srv.Close()

	c := NewHTTPClient(srv.URL, WithBearerToken("tok"))
	ctx := context.Background()

	nodes, err := c.ListNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].ID != "node-1" {
		t.Fatalf("ListNodes: %+v err=%v", nodes, err)
	}
	archived, err := c.ArchiveNode(ctx, "node-1")
	if err != nil || archived.Status != "archived" {
		t.Fatalf("ArchiveNode: %+v err=%v", archived, err)
	}
	relays, err := c.ListRelays(ctx)
	if err != nil || len(relays) != 1 || relays[0].Kind != "derp" {
		t.Fatalf("ListRelays: %+v err=%v", relays, err)
	}
	mods, err := c.ListConsoleModules(ctx)
	if err != nil || len(mods) != 1 || mods[0].Module != "toy" {
		t.Fatalf("ListConsoleModules: %+v err=%v", mods, err)
	}

	whs, err := c.ListWebhooks(ctx)
	if err != nil || len(whs) != 1 || whs[0].ID != "wh-1" {
		t.Fatalf("ListWebhooks: %+v err=%v", whs, err)
	}
	created, err := c.CreateWebhook(ctx, CreateWebhookRequest{URL: "https://hooks.example.com/events", Events: []string{string(EventNodeRegistered)}})
	if err != nil || created.ID != "wh-1" {
		t.Fatalf("CreateWebhook: %+v err=%v", created, err)
	}
	disabled := false
	updated, err := c.UpdateWebhook(ctx, "wh-1", UpdateWebhookRequest{Enabled: &disabled})
	if err != nil || updated.Enabled {
		t.Fatalf("UpdateWebhook: %+v err=%v", updated, err)
	}
	testDel, err := c.TestWebhook(ctx, "wh-1")
	if err != nil || testDel.Status != "delivered" {
		t.Fatalf("TestWebhook: %+v err=%v", testDel, err)
	}
	deliveries, err := c.ListWebhookDeliveries(ctx, "wh-1", 10)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("ListWebhookDeliveries: %+v err=%v", deliveries, err)
	}
	if err := c.DeleteWebhook(ctx, "wh-1"); err != nil {
		t.Fatalf("DeleteWebhook: %v", err)
	}
}

func TestHMACWebhookVerifierAllCoreEventTypes(t *testing.T) {
	secret := []byte("test-hmac-secret-999")
	verifier := NewWebhookVerifier(secret, 5*time.Minute)

	allEvents := []WebhookEventType{
		EventNodeRegistered,
		EventNodeOnline,
		EventNodeOffline,
		EventNodeArchived,
		EventPolicyChanged,
		EventConnectionOpened,
		EventConnectionClosed,
		EventWebhookTest,
	}

	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	for _, evType := range allEvents {
		raw, err := json.Marshal(WebhookEvent{
			ID:         "evt_" + string(evType),
			Type:       evType,
			OccurredAt: time.Now().UTC(),
			Subject:    "subj-1",
			Data:       json.RawMessage(`{"ok":true}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(ts))
		mac.Write([]byte("."))
		mac.Write(raw)
		sig := hex.EncodeToString(mac.Sum(nil))

		verified, err := verifier.Verify("evt_"+string(evType), ts, sig, raw)
		if err != nil {
			t.Fatalf("Verify(%s) failed: %v", evType, err)
		}
		if verified.Type != evType || verified.Subject != "subj-1" {
			t.Fatalf("Verify(%s) decoded mismatch: %+v", evType, verified)
		}
	}

	if _, err := verifier.Verify("evt_bad", ts, "deadbeef", []byte(`{}`)); err != ErrInvalidWebhookSignature {
		t.Fatalf("expected ErrInvalidWebhookSignature, got %v", err)
	}
	staleTS := strconv.FormatInt(time.Now().UTC().Add(-10*time.Minute).Unix(), 10)
	if _, err := verifier.Verify("evt_stale", staleTS, "deadbeef", []byte(`{}`)); err != ErrWebhookTimestampSkew {
		t.Fatalf("expected ErrWebhookTimestampSkew, got %v", err)
	}
}
