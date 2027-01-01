package controlv1

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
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
}
