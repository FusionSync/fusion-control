package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
)

// Sign computes the canonical HMAC-SHA256 hex signature matching controlv1.HMACWebhookVerifier:
// hex(HMAC-SHA256(secret, "<timestamp>.<body>")).
func Sign(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// Emit asynchronously queues an event for delivery to all matching enabled webhook
// subscriptions. It never blocks the calling HTTP handler on DB writes or network I/O.
func (s *Service) Emit(_ context.Context, eventType controlv1.WebhookEventType, subject string, data any) {
	if s == nil {
		return
	}
	var rawData json.RawMessage
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			rawData = b
		}
	}
	ev := controlv1.WebhookEvent{
		ID:         "evt_" + store.NewUUIDv7().String(),
		Type:       eventType,
		OccurredAt: s.clk.Now().UTC(),
		Subject:    subject,
		Data:       rawData,
	}
	body, err := json.Marshal(ev)
	if err != nil {
		s.logger.Error("webhook: marshal event failed", "eventType", eventType, "err", err)
		return
	}

	select {
	case <-s.ctx.Done():
		return
	case s.eventQueue <- queuedEvent{event: ev, body: body}:
	default:
		s.logger.Warn("webhook: event queue full, dropping event", "eventId", ev.ID, "eventType", ev.Type)
	}
}

// TestSubscription sends a single signed `webhook.test` event synchronously to the
// target subscription, persists the delivery record, and returns its outcome.
func (s *Service) TestSubscription(ctx context.Context, id uuid.UUID) (controlv1.WebhookDeliveryView, error) {
	var sub store.WebhookSubscription
	if err := s.db.WithContext(ctx).First(&sub, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return controlv1.WebhookDeliveryView{}, ErrSubscriptionNotFound
		}
		return controlv1.WebhookDeliveryView{}, err
	}

	payloadData, _ := json.Marshal(map[string]any{
		"subscriptionId": sub.ID.String(),
		"message":        "fusion-control webhook test delivery",
	})
	ev := controlv1.WebhookEvent{
		ID:         "evt_" + store.NewUUIDv7().String(),
		Type:       controlv1.EventWebhookTest,
		OccurredAt: s.clk.Now().UTC(),
		Subject:    sub.ID.String(),
		Data:       payloadData,
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return controlv1.WebhookDeliveryView{}, err
	}

	delivery := store.WebhookDelivery{
		SubscriptionID: sub.ID,
		EventID:        ev.ID,
		EventType:      string(ev.Type),
		Status:         store.WebhookDeliveryPending,
		Attempt:        0,
		CreatedAt:      s.clk.Now().UTC(),
	}
	if err := s.db.WithContext(ctx).Create(&delivery).Error; err != nil {
		return controlv1.WebhookDeliveryView{}, err
	}

	httpStatus, deliverErr := s.deliverOnce(ctx, sub, ev, body)
	now := s.clk.Now().UTC()
	delivery.Attempt = 1
	delivery.HTTPStatus = httpStatus
	if deliverErr == nil {
		delivery.Status = store.WebhookDeliveryDelivered
		delivery.Error = ""
		delivery.DeliveredAt = &now
		delivery.NextRetryAt = nil
	} else {
		delivery.Status = store.WebhookDeliveryDeadLetter
		delivery.Error = deliverErr.Error()
		delivery.NextRetryAt = nil
	}
	if uerr := s.db.WithContext(ctx).Model(&delivery).Updates(map[string]any{
		"status":        delivery.Status,
		"attempt":       delivery.Attempt,
		"http_status":   delivery.HTTPStatus,
		"error":         delivery.Error,
		"delivered_at":  delivery.DeliveredAt,
		"next_retry_at": nil,
	}).Error; uerr != nil {
		return controlv1.WebhookDeliveryView{}, uerr
	}
	return toDeliveryView(delivery), nil
}

func (s *Service) startWorkers() {
	// Event fan-out dispatcher goroutine.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			select {
			case <-s.ctx.Done():
				return
			case item := <-s.eventQueue:
				s.fanOutEvent(item)
			}
		}
	}()

	// Delivery worker pool.
	for i := 0; i < s.workers; i++ {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for {
				select {
				case <-s.ctx.Done():
					return
				case job := <-s.jobQueue:
					s.executeJob(job)
				}
			}
		}()
	}
}

func (s *Service) fanOutEvent(item queuedEvent) {
	var subs []store.WebhookSubscription
	if err := s.db.WithContext(s.ctx).Where("enabled = ?", true).Find(&subs).Error; err != nil {
		if s.ctx.Err() == nil {
			s.logger.Error("webhook: query subscriptions failed", "err", err)
		}
		return
	}

	now := s.clk.Now().UTC()
	for _, sub := range subs {
		if !subscriptionMatchesEvent(sub, item.event.Type) {
			continue
		}
		rec := store.WebhookDelivery{
			SubscriptionID: sub.ID,
			EventID:        item.event.ID,
			EventType:      string(item.event.Type),
			Status:         store.WebhookDeliveryPending,
			Attempt:        0,
			CreatedAt:      now,
		}
		if err := s.db.WithContext(s.ctx).Create(&rec).Error; err != nil {
			if s.ctx.Err() == nil {
				s.logger.Error("webhook: insert delivery record failed", "subscriptionId", sub.ID, "err", err)
			}
			continue
		}
		job := deliveryJob{
			deliveryID: rec.ID,
			sub:        sub,
			event:      item.event,
			body:       item.body,
			attempt:    0,
		}
		select {
		case <-s.ctx.Done():
			return
		case s.jobQueue <- job:
		default:
			s.logger.Warn("webhook: delivery job queue full, marking dead_letter", "deliveryId", rec.ID)
			_ = s.db.WithContext(s.ctx).Model(&store.WebhookDelivery{}).
				Where("id = ?", rec.ID).
				Updates(map[string]any{
					"status": store.WebhookDeliveryDeadLetter,
					"error":  "delivery queue saturated",
				}).Error
		}
	}
}

func (s *Service) executeJob(job deliveryJob) {
	if s.ctx.Err() != nil {
		return
	}
	job.attempt++
	httpStatus, deliverErr := s.deliverOnce(s.ctx, job.sub, job.event, job.body)
	if s.ctx.Err() != nil {
		return
	}

	now := s.clk.Now().UTC()
	if deliverErr == nil {
		_ = s.db.WithContext(s.ctx).Model(&store.WebhookDelivery{}).
			Where("id = ?", job.deliveryID).
			Updates(map[string]any{
				"status":        store.WebhookDeliveryDelivered,
				"attempt":       job.attempt,
				"http_status":   httpStatus,
				"error":         "",
				"delivered_at":  &now,
				"next_retry_at": nil,
			}).Error
		return
	}

	// SSRF blocks are permanent policy denials; dead-letter immediately without burning retries.
	if errors.Is(deliverErr, ErrURLBlocked) || job.attempt >= s.maxAttempts {
		_ = s.db.WithContext(s.ctx).Model(&store.WebhookDelivery{}).
			Where("id = ?", job.deliveryID).
			Updates(map[string]any{
				"status":        store.WebhookDeliveryDeadLetter,
				"attempt":       job.attempt,
				"http_status":   httpStatus,
				"error":         deliverErr.Error(),
				"next_retry_at": nil,
			}).Error
		return
	}

	// Exponential backoff: baseBackoff * 2^(attempt-1) (e.g., 1s, 2s, 4s, 8s).
	delay := s.baseBackoff << (job.attempt - 1)
	nextRetry := now.Add(delay)
	_ = s.db.WithContext(s.ctx).Model(&store.WebhookDelivery{}).
		Where("id = ?", job.deliveryID).
		Updates(map[string]any{
			"status":        store.WebhookDeliveryRetrying,
			"attempt":       job.attempt,
			"http_status":   httpStatus,
			"error":         deliverErr.Error(),
			"next_retry_at": &nextRetry,
		}).Error

	s.wg.Add(1)
	go func(retryJob deliveryJob, wait time.Duration) {
		defer s.wg.Done()
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
		}
		select {
		case <-s.ctx.Done():
			return
		case s.jobQueue <- retryJob:
		}
	}(job, delay)
}

func (s *Service) deliverOnce(ctx context.Context, sub store.WebhookSubscription, ev controlv1.WebhookEvent, body []byte) (*int, error) {
	if _, err := s.ssrf.ValidateURL(sub.URL); err != nil {
		return nil, err
	}
	secret, err := s.cipher.Decrypt(sub.SecretEncrypted)
	if err != nil {
		return nil, fmt.Errorf("webhook: decrypt secret: %w", err)
	}
	timestamp := strconv.FormatInt(s.clk.Now().UTC().Unix(), 10)
	signature := Sign(secret, timestamp, body)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.URL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("webhook: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "fusion-control-webhook/1.0")
	req.Header.Set(controlv1.HeaderWebhookID, ev.ID)
	req.Header.Set(controlv1.HeaderWebhookTimestamp, timestamp)
	req.Header.Set(controlv1.HeaderWebhookSignature, signature)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))

	code := resp.StatusCode
	if code >= 200 && code < 300 {
		return &code, nil
	}
	return &code, fmt.Errorf("downstream returned HTTP %d", code)
}
