package webhook

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
)

func openTestWebhookService(t *testing.T, allowCIDRs []string, baseBackoff time.Duration, maxAttempts int) (*Service, *store.DB) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.DBConfig{Driver: store.DriverSQLite, DSN: ":memory:", QuietLog: true})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cipher, err := store.NewAuthConfigCipher([]byte("test-webhook-cipher-key"))
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	svc, err := NewService(Config{
		DB:                db.GORM,
		Cipher:            cipher,
		AllowPrivateCIDRs: allowCIDRs,
		Workers:           2,
		MaxAttempts:       maxAttempts,
		BaseBackoff:       baseBackoff,
		Timeout:           3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc, db
}

func TestSSRFBlocksPrivateAndLoopbackByDefault(t *testing.T) {
	v, err := NewSSRFValidator(nil)
	if err != nil {
		t.Fatal(err)
	}
	blocked := []string{
		"http://127.0.0.1:8080/hook",
		"http://localhost:8080/hook",
		"http://[::1]:8080/hook",
		"http://10.0.0.5/hook",
		"http://172.16.0.1/hook",
		"http://192.168.1.10/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/hook",
		"ftp://example.com/hook",
		"https://user:pass@example.com/hook",
	}
	for _, u := range blocked {
		if _, err := v.ValidateURL(u); !errors.Is(err, ErrURLBlocked) {
			t.Errorf("expected ErrURLBlocked for %q, got %v", u, err)
		}
	}

	if _, err := v.ValidateURL("https://hooks.example.com/fusion"); err != nil {
		t.Errorf("expected public https URL allowed, got %v", err)
	}

	// Explicit CIDR allowlist permits configured private ranges only.
	allow, err := NewSSRFValidator([]string{"127.0.0.0/8", "10.20.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allow.ValidateURL("http://127.0.0.1:9999/hook"); err != nil {
		t.Errorf("expected 127.0.0.1 allowed by 127.0.0.0/8, got %v", err)
	}
	if _, err := allow.ValidateURL("http://10.20.1.5/hook"); err != nil {
		t.Errorf("expected 10.20.1.5 allowed by 10.20.0.0/16, got %v", err)
	}
	if _, err := allow.ValidateURL("http://169.254.169.254/latest/meta-data/"); !errors.Is(err, ErrURLBlocked) {
		t.Errorf("expected metadata IP still blocked, got %v", err)
	}
	if _, err := allow.ValidateURL("http://192.168.1.5/hook"); !errors.Is(err, ErrURLBlocked) {
		t.Errorf("expected unlisted private IP still blocked, got %v", err)
	}
}

func TestWebhookDispatchSignatureRetryAndDeadLetter(t *testing.T) {
	ctx := context.Background()
	const secret = "super-secret-hmac-key-1234"
	verifier := controlv1.NewWebhookVerifier([]byte(secret), 5*time.Minute)

	var (
		mu       sync.Mutex
		received []controlv1.WebhookEvent
		attempts atomic.Int32
		failNext atomic.Int32
	)
	failNext.Store(2) // First 2 attempts return HTTP 500, 3rd succeeds!

	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ev, err := verifier.Verify(
			r.Header.Get(controlv1.HeaderWebhookID),
			r.Header.Get(controlv1.HeaderWebhookTimestamp),
			r.Header.Get(controlv1.HeaderWebhookSignature),
			body,
		)
		if err != nil {
			t.Errorf("HMACWebhookVerifier failed: %v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		attempts.Add(1)
		if failNext.Add(-1) >= 0 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("transient failure"))
			return
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	svc, _ := openTestWebhookService(t, []string{"127.0.0.0/8", "::1/128"}, 25*time.Millisecond, 5)

	sub, err := svc.Create(ctx, nil, CreateInput{
		URL:         receiver.URL,
		Secret:      secret,
		Events:      []string{string(controlv1.EventNodeRegistered), string(controlv1.EventPolicyChanged)},
		Description: "test receiver",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sub.Secret != "" || !sub.HasSecret {
		t.Fatalf("expected caller-supplied secret not echoed and hasSecret=true, got %+v", sub)
	}

	// Emit subscribed event -> should fail twice (500), retry exponentially, and succeed on attempt 3.
	svc.Emit(ctx, controlv1.EventNodeRegistered, "node-123", map[string]any{"nodeId": "node-123"})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	if len(received) != 1 || received[0].Type != controlv1.EventNodeRegistered || received[0].Subject != "node-123" {
		t.Fatalf("unexpected received events: %+v", received)
	}
	mu.Unlock()

	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts (2 x HTTP 500 + 1 x HTTP 200), got %d", got)
	}

	subID, _ := uuid.Parse(sub.ID)
	deliveries, err := svc.ListDeliveries(ctx, subID, 10)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("ListDeliveries: %+v err=%v", deliveries, err)
	}
	if deliveries[0].Status != store.WebhookDeliveryDelivered || deliveries[0].Attempt != 3 {
		t.Fatalf("expected delivered on attempt 3, got %+v", deliveries[0])
	}

	// Test dead-letter on persistent 500 exhaustion.
	deadReceiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer deadReceiver.Close()

	deadSub, err := svc.Create(ctx, nil, CreateInput{
		URL:    deadReceiver.URL,
		Events: []string{string(controlv1.EventConnectionClosed)},
	})
	if err != nil {
		t.Fatalf("Create dead sub: %v", err)
	}
	if deadSub.Secret == "" || !deadSub.HasSecret {
		t.Fatalf("expected auto-generated secret returned once on Create, got %+v", deadSub)
	}
	// GET must never return secret.
	deadSubID, _ := uuid.Parse(deadSub.ID)
	fetched, err := svc.Get(ctx, deadSubID)
	if err != nil || fetched.Secret != "" || !fetched.HasSecret {
		t.Fatalf("expected secret omitted on Get, got %+v err=%v", fetched, err)
	}

	svc.Emit(ctx, controlv1.EventConnectionClosed, "conn-999", map[string]any{"connectionId": "conn-999"})

	deadline = time.Now().Add(5 * time.Second)
	var deadDelivery controlv1.WebhookDeliveryView
	for time.Now().Before(deadline) {
		list, err := svc.ListDeliveries(ctx, deadSubID, 10)
		if err == nil && len(list) == 1 && list[0].Status == store.WebhookDeliveryDeadLetter {
			deadDelivery = list[0]
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if deadDelivery.Status != store.WebhookDeliveryDeadLetter || deadDelivery.Attempt != 5 {
		t.Fatalf("expected dead_letter after 5 attempts, got %+v", deadDelivery)
	}
}

func TestBootstrapFromEnvIdempotent(t *testing.T) {
	ctx := context.Background()
	svc, _ := openTestWebhookService(t, []string{"127.0.0.0/8"}, 10*time.Millisecond, 3)

	if err := svc.BootstrapFromEnv(ctx, "http://127.0.0.1:19999/hook", "bootstrap-secret-1", []string{"node.registered", "node.online"}); err != nil {
		t.Fatalf("BootstrapFromEnv 1: %v", err)
	}
	if err := svc.BootstrapFromEnv(ctx, "http://127.0.0.1:19999/hook", "bootstrap-secret-2", []string{"*"}); err != nil {
		t.Fatalf("BootstrapFromEnv 2: %v", err)
	}
	subs, err := svc.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(subs) != 1 || len(subs[0].Events) != 1 || subs[0].Events[0] != "*" {
		t.Fatalf("expected single idempotent env subscription updated to [*], got %+v", subs)
	}
}
