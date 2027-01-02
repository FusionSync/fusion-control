package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/FusionSync/fusion-control/internal/control/webhook"
)

// -----------------------------------------------------------------------------
// 8. Admin-Only Webhooks (/v1/webhooks)
// -----------------------------------------------------------------------------

func (s *Server) ensureWebhooksEnabled(c *gin.Context) bool {
	if s.deps.Webhooks == nil {
		writeLocalizedErr(c, http.StatusServiceUnavailable, "webhooks_unavailable", "err.webhooks_unavailable", nil, "webhook dispatcher is not configured")
		return false
	}
	return true
}

func (s *Server) handleListWebhooks(c *gin.Context) {
	if !s.ensureWebhooksEnabled(c) {
		return
	}
	list, err := s.deps.Webhooks.List(c.Request.Context())
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"webhooks": list})
}

type createWebhookRequest struct {
	URL         string   `json:"url" validate:"required,min=1,max=1024"`
	Secret      string   `json:"secret"`
	Events      []string `json:"events"`
	Enabled     *bool    `json:"enabled"`
	Description string   `json:"description" validate:"max=255"`
}

func (s *Server) handleCreateWebhook(c *gin.Context) {
	if !s.ensureWebhooksEnabled(c) {
		return
	}
	p := mustPrincipal(c)
	var req createWebhookRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.validate.Struct(req); err != nil {
		writeErr(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	view, err := s.deps.Webhooks.Create(c.Request.Context(), &p.UserID, webhook.CreateInput{
		URL:         req.URL,
		Secret:      req.Secret,
		Events:      req.Events,
		Enabled:     req.Enabled,
		Description: req.Description,
	})
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusCreated, view)
}

type updateWebhookRequest struct {
	URL         *string  `json:"url"`
	Secret      *string  `json:"secret"`
	Events      []string `json:"events"`
	Enabled     *bool    `json:"enabled"`
	Description *string  `json:"description"`
}

func (s *Server) handleUpdateWebhook(c *gin.Context) {
	if !s.ensureWebhooksEnabled(c) {
		return
	}
	p := mustPrincipal(c)
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	var req updateWebhookRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	view, err := s.deps.Webhooks.Update(c.Request.Context(), p.UserID, id, webhook.UpdateInput{
		URL:         req.URL,
		Secret:      req.Secret,
		Events:      req.Events,
		Enabled:     req.Enabled,
		Description: req.Description,
	})
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) handleDeleteWebhook(c *gin.Context) {
	if !s.ensureWebhooksEnabled(c) {
		return
	}
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	if err := s.deps.Webhooks.Delete(c.Request.Context(), id); err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleTestWebhook(c *gin.Context) {
	if !s.ensureWebhooksEnabled(c) {
		return
	}
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	delivery, err := s.deps.Webhooks.TestSubscription(c.Request.Context(), id)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, delivery)
}

func (s *Server) handleListWebhookDeliveries(c *gin.Context) {
	if !s.ensureWebhooksEnabled(c) {
		return
	}
	id, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	deliveries, err := s.deps.Webhooks.ListDeliveries(c.Request.Context(), id, limit)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deliveries": deliveries})
}
