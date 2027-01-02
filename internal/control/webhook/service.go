package webhook

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
)

// Sentinel errors for webhook subscription management.
var (
	ErrSubscriptionNotFound = errors.New("webhook: subscription not found")
	ErrInvalidInput         = errors.New("webhook: invalid input")
)

// KnownEventTypes is the canonical set of core event types plus wildcard and test event.
var KnownEventTypes = map[string]bool{
	"*":                                     true,
	string(controlv1.EventNodeRegistered):   true,
	string(controlv1.EventNodeOnline):       true,
	string(controlv1.EventNodeOffline):      true,
	string(controlv1.EventNodeArchived):     true,
	string(controlv1.EventPolicyChanged):    true,
	string(controlv1.EventConnectionOpened): true,
	string(controlv1.EventConnectionClosed): true,
	string(controlv1.EventWebhookTest):      true,
}

// Config configures the webhook Service & async dispatcher.
type Config struct {
	DB                *gorm.DB
	Cipher            *store.AuthConfigCipher
	Clock             clock.Clock
	Logger            *slog.Logger
	AllowPrivateCIDRs []string
	Workers           int
	MaxAttempts       int
	BaseBackoff       time.Duration
	Timeout           time.Duration
	HTTPClient        *http.Client // optional test override; defaults to SSRF-protected client
}

// CreateInput creates a persisted webhook subscription.
type CreateInput struct {
	URL         string
	Secret      string
	Events      []string
	Enabled     *bool
	Description string
	Extra       map[string]any
}

// UpdateInput modifies an existing webhook subscription.
type UpdateInput struct {
	URL         *string
	Secret      *string
	Events      []string
	Enabled     *bool
	Description *string
}

type queuedEvent struct {
	event controlv1.WebhookEvent
	body  []byte
}

type deliveryJob struct {
	deliveryID uuid.UUID
	sub        store.WebhookSubscription
	event      controlv1.WebhookEvent
	body       []byte
	attempt    int
}

// Service manages webhook subscriptions, delivery logs, SSRF validation,
// static env bootstrap, and the asynchronous signed delivery worker pool.
type Service struct {
	db          *gorm.DB
	cipher      *store.AuthConfigCipher
	clk         clock.Clock
	logger      *slog.Logger
	ssrf        *SSRFValidator
	httpClient  *http.Client
	workers     int
	maxAttempts int
	baseBackoff time.Duration

	eventQueue chan queuedEvent
	jobQueue   chan deliveryJob

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// NewService constructs and starts the webhook Service and its background worker pool.
// Call Close() during graceful server shutdown.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("webhook: nil database")
	}
	cipher := cfg.Cipher
	if cipher == nil {
		var err error
		cipher, err = store.NewAuthConfigCipher(nil)
		if err != nil {
			return nil, err
		}
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.Real()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ssrf, err := NewSSRFValidator(cfg.AllowPrivateCIDRs)
	if err != nil {
		return nil, err
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = 4
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = time.Second
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = ssrf.NewHTTPClient(timeout)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		db:          cfg.DB,
		cipher:      cipher,
		clk:         clk,
		logger:      logger,
		ssrf:        ssrf,
		httpClient:  httpClient,
		workers:     workers,
		maxAttempts: maxAttempts,
		baseBackoff: baseBackoff,
		eventQueue:  make(chan queuedEvent, 1024),
		jobQueue:    make(chan deliveryJob, 2048),
		ctx:         ctx,
		cancel:      cancel,
	}

	s.startWorkers()
	return s, nil
}

// Close cancels background workers and waits for in-flight deliveries and retry timers to finish.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.cancel()
		s.wg.Wait()
	})
}

// BootstrapFromEnv idempotently creates or updates a static webhook subscription configured
// via FUSION_WEBHOOK_URL, FUSION_WEBHOOK_SECRET, and FUSION_WEBHOOK_EVENTS.
func (s *Service) BootstrapFromEnv(ctx context.Context, rawURL, rawSecret string, events []string) error {
	targetURL := strings.TrimSpace(rawURL)
	if targetURL == "" {
		return nil
	}
	if _, err := s.ssrf.ValidateURL(targetURL); err != nil {
		return err
	}
	normEvents, err := normalizeEvents(events)
	if err != nil {
		return err
	}
	secret := strings.TrimSpace(rawSecret)
	if secret == "" {
		secret, err = generateWebhookSecret()
		if err != nil {
			return err
		}
	}
	encSecret, err := s.cipher.Encrypt([]byte(secret))
	if err != nil {
		return fmt.Errorf("webhook: encrypt bootstrap secret: %w", err)
	}
	eventsJSON, _ := json.Marshal(normEvents)

	// Look for an existing env-bootstrapped subscription targeting the same URL.
	var rows []store.WebhookSubscription
	if err := s.db.WithContext(ctx).Where("url = ?", targetURL).Find(&rows).Error; err != nil {
		return err
	}
	for _, row := range rows {
		if src, _ := row.ExtraMap()["bootstrap"].(string); src == "env" {
			return s.db.WithContext(ctx).Model(&row).Updates(map[string]any{
				"secret_encrypted": encSecret,
				"events":           datatypes.JSON(eventsJSON),
				"enabled":          true,
				"updated_at":       s.clk.Now().UTC(),
			}).Error
		}
	}

	extraBytes, _ := json.Marshal(map[string]any{"bootstrap": "env"})
	sub := store.WebhookSubscription{
		BaseModel: store.BaseModel{
			Extra: datatypes.JSON(extraBytes),
		},
		URL:             targetURL,
		SecretEncrypted: encSecret,
		Events:          datatypes.JSON(eventsJSON),
		Enabled:         true,
		Description:     "Bootstrapped from environment",
	}
	return s.db.WithContext(ctx).Create(&sub).Error
}

// List returns all webhook subscriptions ordered newest first.
func (s *Service) List(ctx context.Context) ([]controlv1.WebhookSubscriptionView, error) {
	var rows []store.WebhookSubscription
	if err := s.db.WithContext(ctx).Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]controlv1.WebhookSubscriptionView, 0, len(rows))
	for _, r := range rows {
		out = append(out, toSubscriptionView(r, ""))
	}
	return out, nil
}

// Get returns one webhook subscription by ID (without secret).
func (s *Service) Get(ctx context.Context, id uuid.UUID) (controlv1.WebhookSubscriptionView, error) {
	var row store.WebhookSubscription
	if err := s.db.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return controlv1.WebhookSubscriptionView{}, ErrSubscriptionNotFound
		}
		return controlv1.WebhookSubscriptionView{}, err
	}
	return toSubscriptionView(row, ""), nil
}

// Create validates URL (including SSRF checks), encrypts the signing secret, and persists
// a new webhook subscription. If secret is empty, a random whsec_ secret is generated and
// returned once in the response; caller-supplied secrets are never echoed back.
func (s *Service) Create(ctx context.Context, actorID *uuid.UUID, in CreateInput) (controlv1.WebhookSubscriptionView, error) {
	targetURL := strings.TrimSpace(in.URL)
	if _, err := s.ssrf.ValidateURL(targetURL); err != nil {
		return controlv1.WebhookSubscriptionView{}, err
	}
	normEvents, err := normalizeEvents(in.Events)
	if err != nil {
		return controlv1.WebhookSubscriptionView{}, err
	}
	desc := strings.TrimSpace(in.Description)
	if len(desc) > 255 {
		return controlv1.WebhookSubscriptionView{}, fmt.Errorf("%w: description exceeds 255 characters", ErrInvalidInput)
	}

	secret := strings.TrimSpace(in.Secret)
	generatedSecret := ""
	if secret == "" {
		generatedSecret, err = generateWebhookSecret()
		if err != nil {
			return controlv1.WebhookSubscriptionView{}, err
		}
		secret = generatedSecret
	} else if len(secret) < 8 {
		return controlv1.WebhookSubscriptionView{}, fmt.Errorf("%w: secret must be at least 8 characters", ErrInvalidInput)
	}

	encSecret, err := s.cipher.Encrypt([]byte(secret))
	if err != nil {
		return controlv1.WebhookSubscriptionView{}, fmt.Errorf("webhook: encrypt secret: %w", err)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	eventsJSON, _ := json.Marshal(normEvents)
	extraJSON := datatypes.JSON([]byte("{}"))
	if len(in.Extra) > 0 {
		if raw, merr := json.Marshal(in.Extra); merr == nil {
			extraJSON = datatypes.JSON(raw)
		}
	}

	row := store.WebhookSubscription{
		BaseModel: store.BaseModel{
			CreatedBy: actorID,
			UpdatedBy: actorID,
			Extra:     extraJSON,
		},
		URL:             targetURL,
		SecretEncrypted: encSecret,
		Events:          datatypes.JSON(eventsJSON),
		Enabled:         enabled,
		Description:     desc,
	}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return controlv1.WebhookSubscriptionView{}, err
	}
	if !enabled {
		// GORM skips zero-value booleans on Create when tag has default:true.
		if err := s.db.WithContext(ctx).Model(&row).Update("enabled", false).Error; err != nil {
			return controlv1.WebhookSubscriptionView{}, err
		}
		row.Enabled = false
	}
	return toSubscriptionView(row, generatedSecret), nil
}

// Update modifies a webhook subscription by UUID.
func (s *Service) Update(ctx context.Context, actorID uuid.UUID, id uuid.UUID, in UpdateInput) (controlv1.WebhookSubscriptionView, error) {
	var row store.WebhookSubscription
	if err := s.db.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return controlv1.WebhookSubscriptionView{}, ErrSubscriptionNotFound
		}
		return controlv1.WebhookSubscriptionView{}, err
	}

	updates := map[string]any{
		"updated_by": actorID,
		"updated_at": s.clk.Now().UTC(),
	}
	if in.URL != nil {
		targetURL := strings.TrimSpace(*in.URL)
		if _, err := s.ssrf.ValidateURL(targetURL); err != nil {
			return controlv1.WebhookSubscriptionView{}, err
		}
		updates["url"] = targetURL
	}
	if in.Secret != nil {
		secret := strings.TrimSpace(*in.Secret)
		if len(secret) < 8 {
			return controlv1.WebhookSubscriptionView{}, fmt.Errorf("%w: secret must be at least 8 characters", ErrInvalidInput)
		}
		enc, err := s.cipher.Encrypt([]byte(secret))
		if err != nil {
			return controlv1.WebhookSubscriptionView{}, fmt.Errorf("webhook: encrypt secret: %w", err)
		}
		updates["secret_encrypted"] = enc
	}
	if in.Events != nil {
		normEvents, err := normalizeEvents(in.Events)
		if err != nil {
			return controlv1.WebhookSubscriptionView{}, err
		}
		raw, _ := json.Marshal(normEvents)
		updates["events"] = datatypes.JSON(raw)
	}
	if in.Enabled != nil {
		updates["enabled"] = *in.Enabled
	}
	if in.Description != nil {
		desc := strings.TrimSpace(*in.Description)
		if len(desc) > 255 {
			return controlv1.WebhookSubscriptionView{}, fmt.Errorf("%w: description exceeds 255 characters", ErrInvalidInput)
		}
		updates["description"] = desc
	}

	if err := s.db.WithContext(ctx).Model(&row).Updates(updates).Error; err != nil {
		return controlv1.WebhookSubscriptionView{}, err
	}
	if err := s.db.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		return controlv1.WebhookSubscriptionView{}, err
	}
	return toSubscriptionView(row, ""), nil
}

// Delete removes a webhook subscription and its associated delivery logs.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	var row store.WebhookSubscription
	if err := s.db.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrSubscriptionNotFound
		}
		return err
	}
	if err := s.db.WithContext(ctx).Delete(&store.WebhookDelivery{}, "subscription_id = ?", id).Error; err != nil {
		return err
	}
	return s.db.WithContext(ctx).Delete(&store.WebhookSubscription{}, "id = ?", id).Error
}

// ListDeliveries returns recent delivery logs for a subscription ordered newest first.
func (s *Service) ListDeliveries(ctx context.Context, subscriptionID uuid.UUID, limit int) ([]controlv1.WebhookDeliveryView, error) {
	var sub store.WebhookSubscription
	if err := s.db.WithContext(ctx).First(&sub, "id = ?", subscriptionID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrSubscriptionNotFound
		}
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows []store.WebhookDelivery
	if err := s.db.WithContext(ctx).
		Where("subscription_id = ?", subscriptionID).
		Order("created_at DESC").
		Limit(limit).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]controlv1.WebhookDeliveryView, 0, len(rows))
	for _, r := range rows {
		out = append(out, toDeliveryView(r))
	}
	return out, nil
}

// DeliveryStatusCounts returns delivery counts grouped by status (for /metrics).
func (s *Service) DeliveryStatusCounts(ctx context.Context) (map[string]int64, error) {
	type row struct {
		Status string
		Count  int64
	}
	var rows []row
	if err := s.db.WithContext(ctx).
		Model(&store.WebhookDelivery{}).
		Select("status, COUNT(*) AS count").
		Group("status").
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := map[string]int64{
		store.WebhookDeliveryPending:    0,
		store.WebhookDeliveryRetrying:   0,
		store.WebhookDeliveryDelivered:  0,
		store.WebhookDeliveryDeadLetter: 0,
	}
	for _, r := range rows {
		out[r.Status] = r.Count
	}
	return out, nil
}

func normalizeEvents(events []string) ([]string, error) {
	if len(events) == 0 {
		return []string{"*"}, nil
	}
	seen := make(map[string]bool, len(events))
	out := make([]string, 0, len(events))
	for _, raw := range events {
		ev := strings.TrimSpace(raw)
		if ev == "" {
			continue
		}
		if !KnownEventTypes[ev] {
			return nil, fmt.Errorf("%w: unsupported webhook event type %q", ErrInvalidInput, ev)
		}
		if !seen[ev] {
			seen[ev] = true
			out = append(out, ev)
		}
	}
	if len(out) == 0 {
		return []string{"*"}, nil
	}
	return out, nil
}

func subscriptionMatchesEvent(sub store.WebhookSubscription, eventType controlv1.WebhookEventType) bool {
	if !sub.Enabled {
		return false
	}
	for _, ev := range sub.EventList() {
		if ev == "*" || ev == string(eventType) {
			return true
		}
	}
	return false
}

func generateWebhookSecret() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("webhook: generate secret: %w", err)
	}
	return "whsec_" + hex.EncodeToString(raw[:]), nil
}

func toSubscriptionView(r store.WebhookSubscription, generatedSecret string) controlv1.WebhookSubscriptionView {
	return controlv1.WebhookSubscriptionView{
		ID:          r.ID.String(),
		URL:         r.URL,
		Events:      r.EventList(),
		Enabled:     r.Enabled,
		Description: r.Description,
		HasSecret:   len(r.SecretEncrypted) > 0,
		Secret:      generatedSecret,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
}

func toDeliveryView(d store.WebhookDelivery) controlv1.WebhookDeliveryView {
	return controlv1.WebhookDeliveryView{
		ID:             d.ID.String(),
		SubscriptionID: d.SubscriptionID.String(),
		EventID:        d.EventID,
		EventType:      d.EventType,
		Status:         d.Status,
		Attempt:        d.Attempt,
		HTTPStatus:     d.HTTPStatus,
		Error:          d.Error,
		NextRetryAt:    d.NextRetryAt,
		DeliveredAt:    d.DeliveredAt,
		CreatedAt:      d.CreatedAt,
	}
}
