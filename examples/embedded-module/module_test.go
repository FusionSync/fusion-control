package main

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

	"github.com/FusionSync/harness-control/pkg/server"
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

func TestEmbeddedNotesModuleEndToEnd(t *testing.T) {
	ctx := context.Background()
	cfg := server.DefaultConfig()
	cfg.DB.Driver = "sqlite"
	cfg.DB.DSN = ":memory:"

	srv, err := server.New(ctx, cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	mod, err := NewNotesModule()
	if err != nil {
		t.Fatalf("NewNotesModule: %v", err)
	}
	if err := srv.RegisterModule(ctx, mod); err != nil {
		t.Fatalf("RegisterModule: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Setup admin user
	st, setupResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/auth/setup", "", "en-US", map[string]any{
		"username":    "admin",
		"password":    "Secret123!",
		"displayName": "Admin",
	})
	if st != http.StatusCreated {
		t.Fatalf("setup failed: %d %v", st, setupResp)
	}
	adminTok := setupResp["token"].(string)

	// 2. Module capabilities appear in GET /v1/policy/capabilities with localized labels
	st, capsEn, _ := doReq(t, http.MethodGet, ts.URL+"/v1/policy/capabilities", adminTok, "en-US", nil)
	if st != http.StatusOK {
		t.Fatalf("GET capabilities failed: %d", st)
	}
	foundNotes := false
	for _, rawDom := range capsEn["domains"].([]any) {
		dm := rawDom.(map[string]any)
		if dm["domain"] == "notes" {
			foundNotes = true
			if dm["description"] != "Shared team notes (embedded module example)" {
				t.Fatalf("unexpected notes en description: %v", dm["description"])
			}
		}
	}
	if !foundNotes {
		t.Fatal("expected embedded 'notes' domain in /v1/policy/capabilities")
	}

	// 3. DomainHandler.ValidateRule rejects invalid action in "notes" domain
	st, badRule, _ := doReq(t, http.MethodPost, ts.URL+"/v1/policies", adminTok, "en-US", map[string]any{
		"source":       "admin",
		"domain":       "notes",
		"subjectType":  "any",
		"subjectId":    "*",
		"resourceType": "node",
		"resourceId":   "*",
		"action":       "delete_everything",
		"effect":       "allow",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid notes action, got %d %v", st, badRule)
	}

	// 4. Module routes & isolated goose migration table work (POST + GET /v1/notes)
	st, createdNote, _ := doReq(t, http.MethodPost, ts.URL+"/v1/notes", adminTok, "en-US", map[string]any{
		"title": "Hello Embedded",
		"body":  "Stored in module-owned notes_items table",
	})
	if st != http.StatusCreated || createdNote["title"] != "Hello Embedded" {
		t.Fatalf("POST /v1/notes failed: %d %v", st, createdNote)
	}
	st, listNotes, _ := doReq(t, http.MethodGet, ts.URL+"/v1/notes", adminTok, "en-US", nil)
	if st != http.StatusOK || len(listNotes["notes"].([]any)) != 1 {
		t.Fatalf("GET /v1/notes failed: %d %v", st, listNotes)
	}

	// 5. DomainHandler.EnrichTicket attaches custom claim to Ed25519 ticket
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	dnID := "dn_" + hex.EncodeToString(sum[:])[:32]
	st, chResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/challenge", adminTok, "en-US", map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("challenge failed: %d", st)
	}
	nonceBytes, _ := base64.StdEncoding.DecodeString(chResp["nonce"].(string))
	sig := ed25519.Sign(priv, nonceBytes)
	st, regResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/mesh/devicenet/register", adminTok, "en-US", map[string]any{
		"terminal_id":   "term-notes-1",
		"device_net_id": dnID,
		"public_key":    base64.StdEncoding.EncodeToString(pub),
		"nonce":         chResp["nonce"].(string),
		"signature":     base64.StdEncoding.EncodeToString(sig),
		"boot_id":       "boot-1",
	})
	if st != http.StatusOK {
		t.Fatalf("register node failed: %d %v", st, regResp)
	}
	nodeID := regResp["node_id"].(string)

	st, ticketResp, _ := doReq(t, http.MethodPost, ts.URL+"/v1/policy/ticket", adminTok, "en-US", map[string]any{
		"nodeId": nodeID,
		"domain": "notes",
	})
	if st != http.StatusOK {
		t.Fatalf("issue notes ticket failed: %d %v", st, ticketResp)
	}
	claims := ticketResp["claims"].(map[string]any)
	domainClaims, _ := claims["domain_claims"].(map[string]any)
	if domainClaims["pep"] != "embedded-notes-v1" {
		t.Fatalf("expected enriched domain_claims.pep=embedded-notes-v1, got %v (full claims=%v)", domainClaims, claims)
	}

	// 6. Console nav entry & /console/ext/notes/ HTTP handler work
	st, modsResp, _ := doReq(t, http.MethodGet, ts.URL+"/v1/console/modules", adminTok, "en-US", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/console/modules failed: %d", st)
	}
	mods := modsResp["modules"].([]any)
	if len(mods) != 1 || mods[0].(map[string]any)["module"] != "notes" {
		t.Fatalf("unexpected console modules: %v", mods)
	}

	st, _, rawHTML := doReq(t, http.MethodGet, ts.URL+"/console/ext/notes/", "", "en-US", nil)
	if st != http.StatusOK || !strings.Contains(rawHTML, "Notes Module Extension") {
		t.Fatalf("GET /console/ext/notes/ failed: %d %q", st, rawHTML)
	}
}
