package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/FusionSync/harness-control/pkg/server"
)

func doJSON(t *testing.T, method, url, token, lang string, body any) (int, map[string]any) {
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
	if lang != "" {
		req.Header.Set("Accept-Language", lang)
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

func TestRouteContextMeshPresenceSignalArchiveAndI18n(t *testing.T) {
	ctx := context.Background()
	cfg := server.DefaultConfig()
	cfg.DB.Driver = "sqlite"
	cfg.DB.DSN = ":memory:"

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	var captured server.RouteContext
	err = srv.RegisterModule(ctx, server.Module{
		Name: "extcheck",
		I18n: &server.I18nCatalog{
			Messages: map[string]map[string]string{
				"en": {"err.ext_custom": "Custom module error: {{.Detail}}"},
			},
		},
		MountRoutes: func(rc server.RouteContext) error {
			captured = rc
			rc.Authed.GET("/extcheck/error", func(c *gin.Context) {
				rc.WriteLocalizedError(c, http.StatusConflict, "ext_custom", "err.ext_custom", map[string]any{"Detail": "demo"}, "fallback")
			})
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RegisterModule: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws"
	srv.SetPublicWSURL(wsURL)

	// Setup admin
	st, setupResp := doJSON(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", "en", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	tok := setupResp["token"].(string)
	adminID := uuid.MustParse(setupResp["user"].(map[string]any)["id"].(string))

	// 1. WriteLocalizedError resolves module i18n messages
	st, errResp := doJSON(t, http.MethodGet, ts.URL+"/v1/extcheck/error", tok, "en", nil)
	if st != http.StatusConflict || errResp["message"] != "Custom module error: demo" {
		t.Fatalf("unexpected localized error: %d %v", st, errResp)
	}

	// 2. Register node and verify SetPublicWSURL + GetNodePresence + PublishSignal + ArchiveNode
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	dnID := "dn_" + hex.EncodeToString(sum[:])[:32]

	st, ch := doJSON(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/challenge", tok, "en", map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("challenge failed: %d", st)
	}
	nonce, _ := base64.StdEncoding.DecodeString(ch["nonce"].(string))
	sig := ed25519.Sign(priv, nonce)

	st, reg := doJSON(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/register", tok, "en", map[string]any{
		"terminal_id":   "term-ext-1",
		"device_net_id": dnID,
		"public_key":    base64.StdEncoding.EncodeToString(pub),
		"nonce":         ch["nonce"].(string),
		"signature":     base64.StdEncoding.EncodeToString(sig),
		"boot_id":       "boot-alpha",
	})
	if st != http.StatusOK {
		t.Fatalf("register failed: %d %v", st, reg)
	}
	cp := reg["control_plane"].(map[string]any)
	if cp["websocket_url"] != wsURL {
		t.Fatalf("expected SetPublicWSURL %q, got %v", wsURL, cp["websocket_url"])
	}
	nodeID := uuid.MustParse(reg["node_id"].(string))

	pres := captured.GetNodePresence(ctx, nodeID)
	if pres.Presence != "online" || pres.BootID != "boot-alpha" {
		t.Fatalf("unexpected GetNodePresence: %+v", pres)
	}

	ws, _, err := websocket.DefaultDialer.Dial(wsURL+"?token="+cp["token"].(string), nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer ws.Close()

	if err := captured.PublishSignal(ctx, nodeID, server.SignalEnvelope{
		From:         "peer-1",
		To:           dnID,
		TargetBootID: "boot-alpha",
		Kind:         "offer",
		Payload:      json.RawMessage(`{"sdp":"ok"}`),
	}); err != nil {
		t.Fatalf("PublishSignal: %v", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, rawMsg, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read ws message: %v", err)
	}
	var env server.SignalEnvelope
	if err := json.Unmarshal(rawMsg, &env); err != nil || env.Kind != "offer" || env.TargetBootID != "boot-alpha" {
		t.Fatalf("unexpected ws envelope: %s (%v)", string(rawMsg), err)
	}

	if err := captured.ArchiveNode(ctx, adminID, true, nodeID); err != nil {
		t.Fatalf("ArchiveNode: %v", err)
	}
	st, nodeResp := doJSON(t, http.MethodGet, ts.URL+"/v1/nodes/"+nodeID.String(), tok, "en", nil)
	if st != http.StatusOK || nodeResp["status"] != "archived" {
		t.Fatalf("expected archived node, got %d %v", st, nodeResp)
	}
}
