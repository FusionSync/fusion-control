package southboundv1_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	southboundv1 "github.com/FusionSync/fusion-control/pkg/southbound/v1"
)

func TestHTTPClientRoundTrip(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/capacity", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(southboundv1.Error{Code: southboundv1.ErrorCodeUnauthenticated, Message: "bad token"})
			return
		}
		_ = json.NewEncoder(w).Encode(southboundv1.Capacity{
			SlotsTotal:     8,
			SlotsUsed:      1,
			SlotsWarm:      7,
			IsolationLevel: southboundv1.IsolationL1,
		})
	})
	mux.HandleFunc("POST /v1/slots", func(w http.ResponseWriter, r *http.Request) {
		var req southboundv1.EnsureRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode ensure: %v", err)
		}
		if req.InstanceID != "inst-1" || req.Profile != "static-web" || len(req.Mounts) != 2 || req.Mounts[0].Kind != southboundv1.MountAppHome {
			t.Fatalf("unexpected ensure req: %+v", req)
		}
		_ = json.NewEncoder(w).Encode(southboundv1.EnsureResponse{
			InstanceID:     req.InstanceID,
			Slot:           0,
			State:          southboundv1.SlotReady,
			IsolationLevel: southboundv1.IsolationL1,
			ProxyBase:      "/v1/slots/inst-1/proxy",
		})
	})
	mux.HandleFunc("GET /v1/slots/{id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(southboundv1.SlotStatus{
			InstanceID: r.PathValue("id"),
			Profile:    "static-web",
			Slot:       0,
			State:      southboundv1.SlotReady,
			LeaseEpoch: 2,
			StartedAt:  time.Now().UTC(),
		})
	})
	mux.HandleFunc("POST /v1/slots/{id}/drain", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"drained"}`))
	})
	mux.HandleFunc("DELETE /v1/slots/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("force") != "true" {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(southboundv1.Error{Code: southboundv1.ErrorCodeStaleEpoch, Message: "stale"})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"revoked"}`))
	})
	mux.HandleFunc("POST /v1/slots/{id}/control/{action}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"action": r.PathValue("action"), "ok": "true"})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := southboundv1.NewHTTPClient(ts.URL, southboundv1.WithBearerToken("test-secret"))
	ctx := context.Background()

	capSnap, err := client.Capacity(ctx)
	if err != nil || capSnap.SlotsTotal != 8 || capSnap.SlotsWarm != 7 {
		t.Fatalf("Capacity: %+v err=%v", capSnap, err)
	}

	ens, err := client.Ensure(ctx, southboundv1.EnsureRequest{
		InstanceID: "inst-1",
		Generation: 2,
		Profile:    "static-web",
		Mode:       southboundv1.ModeCloudHost,
		Mounts: []southboundv1.Mount{
			{Kind: southboundv1.MountAppHome, Source: "instances/inst-1/app-home"},
			{Kind: southboundv1.MountWorkspace, Source: "instances/inst-1/workspace"},
		},
		Lease: southboundv1.Lease{Epoch: 2, Holder: "host-1"},
	})
	if err != nil || ens.State != southboundv1.SlotReady {
		t.Fatalf("Ensure: %+v err=%v", ens, err)
	}

	st, err := client.Get(ctx, "inst-1")
	if err != nil || st.InstanceID != "inst-1" || st.Profile != "static-web" || st.LeaseEpoch != 2 {
		t.Fatalf("Get: %+v err=%v", st, err)
	}

	ctrlResp, err := client.Control(ctx, "inst-1", southboundv1.ControlAuth, json.RawMessage(`{"token":"x"}`))
	if err != nil || len(ctrlResp) == 0 {
		t.Fatalf("Control: %s err=%v", string(ctrlResp), err)
	}

	if err := client.Drain(ctx, "inst-1", southboundv1.DrainRequest{DeadlineSeconds: 5}); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	if err := client.Revoke(ctx, "inst-1", false); err == nil {
		t.Fatal("expected stale_epoch error on non-force revoke")
	} else {
		var apiErr *southboundv1.APIError
		if !errors.As(err, &apiErr) || apiErr.Err.Code != southboundv1.ErrorCodeStaleEpoch {
			t.Fatalf("expected APIError stale_epoch, got %v", err)
		}
	}

	if err := client.Revoke(ctx, "inst-1", true); err != nil {
		t.Fatalf("Revoke force=true: %v", err)
	}

	if got := client.ProxyBase("inst-1"); got != ts.URL+"/v1/slots/inst-1/proxy" {
		t.Fatalf("ProxyBase: %q", got)
	}
}
