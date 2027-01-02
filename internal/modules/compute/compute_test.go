package compute_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/FusionSync/fusion-control/internal/modules/compute"
	"github.com/FusionSync/fusion-control/pkg/server"
	southboundv1 "github.com/FusionSync/fusion-control/pkg/southbound/v1"
)

func doReq(t *testing.T, method, url, token, lang string, body any) (int, map[string]any, string) {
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
	return resp.StatusCode, out, string(raw)
}

type mockExecutor struct {
	mu         sync.Mutex
	token      string
	slotsTotal int
	slots      map[string]southboundv1.EnsureRequest
	onEnsure   func(req southboundv1.EnsureRequest)
	revokedIDs []string
	drainedIDs []string
	lastEnsure southboundv1.EnsureRequest
	upgrader   websocket.Upgrader
	srv        *httptest.Server
}

func newMockExecutor(t *testing.T, token string, slotsTotal int) *mockExecutor {
	t.Helper()
	m := &mockExecutor{
		token:      token,
		slotsTotal: slotsTotal,
		slots:      make(map[string]southboundv1.EnsureRequest),
		upgrader:   websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
	}
	mux := http.NewServeMux()
	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if m.token != "" && r.Header.Get("Authorization") != "Bearer "+m.token {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(southboundv1.Error{Code: southboundv1.ErrorCodeUnauthenticated, Message: "unauthorized"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /v1/capacity", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		used := len(m.slots)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(southboundv1.Capacity{
			SlotsTotal:     m.slotsTotal,
			SlotsUsed:      used,
			SlotsWarm:      m.slotsTotal - used,
			IsolationLevel: southboundv1.IsolationL1,
		})
	})
	mux.HandleFunc("POST /v1/slots", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		var req southboundv1.EnsureRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.slots[req.InstanceID] = req
		m.lastEnsure = req
		slotIdx := len(m.slots) - 1
		cb := m.onEnsure
		m.mu.Unlock()
		if cb != nil {
			go cb(req)
		}
		_ = json.NewEncoder(w).Encode(southboundv1.EnsureResponse{
			InstanceID:     req.InstanceID,
			Slot:           slotIdx,
			State:          southboundv1.SlotReady,
			IsolationLevel: southboundv1.IsolationL1,
			ProxyBase:      "/v1/slots/" + req.InstanceID + "/proxy",
		})
	})
	mux.HandleFunc("POST /v1/slots/{id}/drain", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		id := r.PathValue("id")
		m.mu.Lock()
		delete(m.slots, id)
		m.drainedIDs = append(m.drainedIDs, id)
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"drained"}`))
	})
	mux.HandleFunc("DELETE /v1/slots/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		id := r.PathValue("id")
		m.mu.Lock()
		delete(m.slots, id)
		m.revokedIDs = append(m.revokedIDs, id)
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"revoked"}`))
	})
	mux.HandleFunc("/v1/slots/{id}/proxy/{path...}", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			conn, err := m.upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for {
				mt, msg, err := conn.ReadMessage()
				if err != nil {
					return
				}
				if err := conn.WriteMessage(mt, msg); err != nil {
					return
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"instanceId": r.PathValue("id"),
			"subPath":    r.PathValue("path"),
		})
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func TestComputeModuleDisabledByDefault(t *testing.T) {
	ctx := context.Background()
	cfg := server.DefaultConfig()
	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	st, setupResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", "en", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	tok := setupResp["token"].(string)

	// No /v1/instances or /v1/hosts routes
	if st, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/instances", tok, "en", nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 for /v1/instances when compute disabled, got %d", st)
	}
	if st, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/hosts", tok, "en", nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 for /v1/hosts when compute disabled, got %d", st)
	}

	// No compute capability domain
	st, caps, _ := doReq(t, http.MethodGet, ts.URL+"/v1/policy/capabilities", tok, "en", nil)
	if st != http.StatusOK {
		t.Fatalf("capabilities failed: %d", st)
	}
	for _, raw := range caps["domains"].([]any) {
		if raw.(map[string]any)["domain"] == "compute" {
			t.Fatal("compute domain must not be registered when module is disabled")
		}
	}

	// No console modules
	st, mods, _ := doReq(t, http.MethodGet, ts.URL+"/v1/console/modules", tok, "en", nil)
	if st != http.StatusOK || len(mods["modules"].([]any)) != 0 {
		t.Fatalf("expected 0 console modules when compute disabled, got %d %v", st, mods)
	}
}

func TestComputeModuleEndToEndLifecycleWakeAndArchive(t *testing.T) {
	ctx := context.Background()
	cfg := server.DefaultConfig()
	cfg.Modules.Compute.Enabled = true
	cfg.Modules.Compute.SupervisorToken = "exec-secret"

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	rt, err := compute.Register(ctx, srv, compute.OptionsFromConfig(cfg))
	if err != nil {
		t.Fatalf("compute.Register: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/signal/ws"
	srv.SetPublicWSURL(wsURL)

	exec1 := newMockExecutor(t, "exec-secret", 2)

	// 1. Setup admin
	st, setupResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", "en", map[string]any{
		"username": "admin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	tok := setupResp["token"].(string)

	// 2. Verify compute domain appears in /v1/policy/capabilities (en)
	st, caps, _ := doReq(t, http.MethodGet, ts.URL+"/v1/policy/capabilities", tok, "en", nil)
	if st != http.StatusOK {
		t.Fatalf("capabilities failed: %d", st)
	}
	foundCompute := false
	for _, raw := range caps["domains"].([]any) {
		if raw.(map[string]any)["domain"] == "compute" {
			foundCompute = true
		}
	}
	if !foundCompute {
		t.Fatal("expected compute domain in /v1/policy/capabilities")
	}

	// 3. Verify console modules list Instances & Hosts
	st, mods, _ := doReq(t, http.MethodGet, ts.URL+"/v1/console/modules", tok, "en", nil)
	if st != http.StatusOK || len(mods["modules"].([]any)) != 2 {
		t.Fatalf("expected 2 compute console modules for admin, got %d %v", st, mods)
	}

	// 4. Policy ValidateRule rejects unknown compute action
	st, _, _ = doReq(t, http.MethodPost, ts.URL+"/v1/policies", tok, "en", map[string]any{
		"source":       "admin",
		"domain":       "compute",
		"subjectType":  "any",
		"subjectId":    "*",
		"resourceType": "instance",
		"resourceId":   "*",
		"action":       "bogus_action",
		"effect":       "allow",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid compute action, got %d", st)
	}

	// 5. Register executor host via POST /v1/hosts/register
	st, hostResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/hosts/register", tok, "en", map[string]any{
		"hostId":   "host-1",
		"baseUrl":  exec1.srv.URL,
		"provider": compute.ProviderSupervisorSlot,
	})
	if st != http.StatusOK || hostResp["hostId"] != "host-1" {
		t.Fatalf("register host failed: %d %v", st, hostResp)
	}

	// 6. Create + start instance -> verify profile and generic mount kinds (`app-home`, `workspace`) sent southbound
	st, instResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/instances", tok, "en", map[string]any{
		"provider": compute.ProviderSupervisorSlot,
		"profile":  "static-web",
		"startNow": true,
	})
	if st != http.StatusCreated || instResp["phase"] != "running" {
		t.Fatalf("create+start instance failed: %d %v", st, instResp)
	}
	if specMap, ok := instResp["spec"].(map[string]any); !ok || specMap["profile"] != "static-web" {
		t.Fatalf("expected spec.profile=static-web, got %v", instResp["spec"])
	}
	instID := instResp["id"].(string)
	exec1.mu.Lock()
	ensReq := exec1.lastEnsure
	exec1.mu.Unlock()
	if ensReq.InstanceID != instID || ensReq.Profile != "static-web" || len(ensReq.Mounts) < 2 ||
		ensReq.Mounts[0].Kind != southboundv1.MountAppHome ||
		ensReq.Mounts[1].Kind != southboundv1.MountWorkspace {
		t.Fatalf("unexpected southbound EnsureRequest: %+v", ensReq)
	}

	// 7. Data-plane HTTP proxy + WebSocket echo
	st, proxyBody, _ := doReq(t, http.MethodGet, ts.URL+"/v1/instances/"+instID+"/proxy/api/ping", tok, "en", nil)
	if st != http.StatusOK || proxyBody["instanceId"] != instID {
		t.Fatalf("instance HTTP proxy failed: %d %v", st, proxyBody)
	}
	wsHdr := http.Header{"Authorization": []string{"Bearer " + tok}}
	proxyWS, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/v1/instances/"+instID+"/proxy/ws", wsHdr)
	if err != nil {
		t.Fatalf("dial instance proxy ws: %v", err)
	}
	defer proxyWS.Close()
	if err := proxyWS.WriteMessage(websocket.TextMessage, []byte("ping-slot")); err != nil {
		t.Fatalf("write proxy ws: %v", err)
	}
	_, echoed, err := proxyWS.ReadMessage()
	if err != nil || string(echoed) != "ping-slot" {
		t.Fatalf("proxy ws echo failed: %q err=%v", string(echoed), err)
	}

	// 8. Enroll in-slot node carrying terminal_id=instID -> auto-backfills instances.node_id (zero FK)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	dnID := "dn_" + hex.EncodeToString(sum[:])[:32]
	registerSlotNode := func(bootID string) (*websocket.Conn, string) {
		st, ch, _ := doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/challenge", tok, "en", map[string]any{})
		if st != http.StatusOK {
			t.Errorf("challenge failed: %d", st)
			return nil, ""
		}
		nonce, _ := base64.StdEncoding.DecodeString(ch["nonce"].(string))
		sig := ed25519.Sign(priv, nonce)
		st, reg, _ := doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/register", tok, "en", map[string]any{
			"terminal_id":   instID,
			"device_net_id": dnID,
			"public_key":    base64.StdEncoding.EncodeToString(pub),
			"nonce":         ch["nonce"].(string),
			"signature":     base64.StdEncoding.EncodeToString(sig),
			"boot_id":       bootID,
		})
		if st != http.StatusOK {
			t.Errorf("register failed: %d %v", st, reg)
			return nil, ""
		}
		cp := reg["control_plane"].(map[string]any)
		conn, _, err := websocket.DefaultDialer.Dial(cp["websocket_url"].(string)+"?token="+cp["token"].(string), nil)
		if err != nil {
			t.Errorf("dial signal ws: %v", err)
			return nil, ""
		}
		st, _, _ = doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/ready", tok, "en", map[string]any{
			"terminal_id": instID,
			"boot_id":     bootID,
		})
		if st != http.StatusOK {
			t.Errorf("ready failed: %d", st)
		}
		return conn, reg["node_id"].(string)
	}

	ws1, nodeID := registerSlotNode("boot-1")
	if ws1 != nil {
		_ = ws1.Close()
	}

	st, refreshed, _ := doReq(t, http.MethodGet, ts.URL+"/v1/instances/"+instID, tok, "en", nil)
	if st != http.StatusOK || refreshed["nodeId"] != nodeID {
		t.Fatalf("expected instances.node_id=%s backfill, got %d %v", nodeID, st, refreshed)
	}

	// 9. Suspend -> Click-to-Wake on signal -> woken slot boots with boot-2 and receives flushed offer!
	st, suspResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/instances/"+instID+"/suspend", tok, "en", nil)
	if st != http.StatusOK || suspResp["phase"] != "suspended" {
		t.Fatalf("suspend failed: %d %v", st, suspResp)
	}

	receivedCh := make(chan server.SignalEnvelope, 1)
	exec1.mu.Lock()
	exec1.onEnsure = func(req southboundv1.EnsureRequest) {
		ws2, _ := registerSlotNode("boot-2")
		if ws2 == nil {
			return
		}
		defer ws2.Close()
		_ = ws2.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, raw, err := ws2.ReadMessage()
		if err == nil {
			var env server.SignalEnvelope
			if json.Unmarshal(raw, &env) == nil {
				receivedCh <- env
			}
		}
	}
	exec1.mu.Unlock()

	// Register caller's desktop node before signaling the suspended slot node.
	deskPub, deskPriv, _ := ed25519.GenerateKey(rand.Reader)
	deskSum := sha256.Sum256(deskPub)
	deskDNID := "dn_" + hex.EncodeToString(deskSum[:])[:32]
	st, deskCh, _ := doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/challenge", tok, "en", map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("desktop challenge failed: %d", st)
	}
	deskNonce, _ := base64.StdEncoding.DecodeString(deskCh["nonce"].(string))
	deskSig := ed25519.Sign(deskPriv, deskNonce)
	st, deskReg, _ := doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/register", tok, "en", map[string]any{
		"terminal_id":   "desktop-1",
		"device_net_id": deskDNID,
		"public_key":    base64.StdEncoding.EncodeToString(deskPub),
		"nonce":         deskCh["nonce"].(string),
		"signature":     base64.StdEncoding.EncodeToString(deskSig),
		"boot_id":       "desk-boot-1",
	})
	if st != http.StatusOK {
		t.Fatalf("desktop register failed: %d %v", st, deskReg)
	}

	st, sigResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/signal", tok, "en", map[string]any{
		"from_terminal_id": "desktop-1",
		"to_terminal_id":   instID,
		"kind":             "offer",
		"payload":          map[string]any{"sdp": "wake-offer"},
	})
	if st != http.StatusAccepted || sigResp["waking"] != true {
		t.Fatalf("expected 202 waking=true, got %d %v", st, sigResp)
	}

	select {
	case env := <-receivedCh:
		if env.Kind != "offer" || env.TargetBootID != "boot-2" {
			t.Fatalf("unexpected flushed envelope: %+v", env)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Click-to-Wake signal flush")
	}

	// 10. Delete instance -> revokes slot & archives linked node (NEVER hard-deletes!)
	st, _, _ = doReq(t, http.MethodDelete, ts.URL+"/v1/instances/"+instID, tok, "en", nil)
	if st != http.StatusOK {
		t.Fatalf("delete instance failed: %d", st)
	}
	st, nodeAfter, _ := doReq(t, http.MethodGet, ts.URL+"/v1/nodes/"+nodeID, tok, "en", nil)
	if st != http.StatusOK || nodeAfter["status"] != "archived" {
		t.Fatalf("expected linked node to be archived, got %d %v", st, nodeAfter)
	}

	if rt.Hosts == nil || rt.Providers == nil || rt.Service == nil {
		t.Fatal("expected non-nil compute.Runtime handles")
	}
}

func TestComputeModulePostgresAndRedisModes(t *testing.T) {
	pgDSN := strings.TrimSpace(os.Getenv("TEST_POSTGRES_DSN"))
	if pgDSN == "" {
		t.Skip("set TEST_POSTGRES_DSN (and optionally TEST_REDIS_URL) to run real PostgreSQL 16 + Redis 7 compute mode parity test")
	}
	redisURL := strings.TrimSpace(os.Getenv("TEST_REDIS_URL"))
	ctx := context.Background()

	resetPublicSchema := func() {
		db, err := sql.Open("pgx", pgDSN)
		if err != nil {
			t.Fatalf("open pgx: %v", err)
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
			t.Fatalf("reset public schema: %v", err)
		}
	}

	listUserTables := func() map[string]bool {
		db, err := sql.Open("pgx", pgDSN)
		if err != nil {
			t.Fatalf("open pgx: %v", err)
		}
		defer db.Close()
		rows, err := db.QueryContext(ctx, `
			SELECT tablename FROM pg_tables
			WHERE schemaname = 'public'
			  AND tablename NOT LIKE 'goose_%'
			  AND tablename NOT LIKE 'connection_records_%'
		`)
		if err != nil {
			t.Fatalf("query pg_tables: %v", err)
		}
		defer rows.Close()
		out := make(map[string]bool)
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			out[name] = true
		}
		return out
	}

	// Mode 1: Compute OFF -> core connectivity, auth, policy_capabilities & webhook tables only (zero instances table!)
	resetPublicSchema()
	cfgOff := server.DefaultConfig()
	cfgOff.DB.Driver = "postgres"
	cfgOff.DB.DSN = pgDSN
	cfgOff.Redis.URL = redisURL
	srvOff, err := server.New(ctx, cfgOff)
	if err != nil {
		t.Fatalf("server.New (compute off): %v", err)
	}
	tablesOff := listUserTables()
	_ = srvOff.Close()
	if len(tablesOff) != 11 || tablesOff["instances"] || !tablesOff["policy_capabilities"] {
		t.Fatalf("expected exactly 11 core tables (incl. policy_capabilities, zero instances) when compute OFF, got %v", tablesOff)
	}

	// Mode 2: Compute ON -> 11 core tables + instances table (12 total) + Redis lease works
	resetPublicSchema()
	cfgOn := server.DefaultConfig()
	cfgOn.DB.Driver = "postgres"
	cfgOn.DB.DSN = pgDSN
	cfgOn.Redis.URL = redisURL
	cfgOn.Modules.Compute.Enabled = true
	srvOn, err := server.New(ctx, cfgOn)
	if err != nil {
		t.Fatalf("server.New (compute on): %v", err)
	}
	defer srvOn.Close()

	if _, err := compute.Register(ctx, srvOn, compute.OptionsFromConfig(cfgOn)); err != nil {
		t.Fatalf("compute.Register (postgres): %v", err)
	}
	tablesOn := listUserTables()
	if len(tablesOn) != 12 || !tablesOn["instances"] {
		t.Fatalf("expected 11 core tables + instances (12 total) with compute ON, got %v", tablesOn)
	}

	// Verify real instance creation against PostgreSQL 16 + Redis 7
	ts := httptest.NewServer(srvOn.Handler())
	defer ts.Close()
	st, setupResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", "en", map[string]any{
		"username": "pgadmin",
		"password": "Password123!",
	})
	if st != http.StatusCreated {
		t.Fatalf("pg setup failed: %d %v", st, setupResp)
	}
	tok := setupResp["token"].(string)
	st, instResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/instances", tok, "en", map[string]any{
		"provider": compute.ProviderSupervisorSlot,
		"startNow": false,
	})
	if st != http.StatusCreated || instResp["phase"] != "suspended" {
		t.Fatalf("pg create instance failed: %d %v", st, instResp)
	}
}
