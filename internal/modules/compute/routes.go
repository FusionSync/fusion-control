package compute

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/pkg/server"
	southboundv1 "github.com/FusionSync/fusion-control/pkg/southbound/v1"
)

type routes struct {
	svc      *Service
	hosts    *HostRegistry
	proxy    *dataPlaneProxy
	rc       server.RouteContext
	validate *validator.Validate
}

func mountComputeRoutes(rc server.RouteContext, svc *Service, hosts *HostRegistry, supervisorToken string) {
	px := newDataPlaneProxy(svc, supervisorToken, rc)
	svc.SetOnCloseProxy(func(instanceID uuid.UUID) {
		px.CloseAll(instanceID.String())
	})

	h := &routes{
		svc:      svc,
		hosts:    hosts,
		proxy:    px,
		rc:       rc,
		validate: validator.New(),
	}

	// Authenticated instance lifecycle & data-plane proxy (/v1/instances)
	rc.Authed.GET("/instances", h.handleListInstances)
	rc.Authed.POST("/instances", h.handleCreateInstance)
	rc.Authed.GET("/instances/:id", h.handleGetInstance)
	rc.Authed.DELETE("/instances/:id", h.handleDeleteInstance)
	rc.Authed.POST("/instances/:id/start", h.handleStartInstance)
	rc.Authed.POST("/instances/:id/suspend", h.handleSuspendInstance)
	rc.Authed.POST("/instances/:id/stop", h.handleStopInstance)
	rc.Authed.Any("/instances/:id/proxy/*path", h.handleInstanceProxy)

	// Admin-only executor host registry (/v1/hosts)
	rc.Admin.GET("/hosts", h.handleListHosts)
	rc.Admin.POST("/hosts/register", h.handleRegisterHost)
	rc.Admin.POST("/hosts/heartbeat", h.handleHeartbeatHost)
}

func (h *routes) handleListInstances(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	f := ListFilter{
		Phase:    strings.TrimSpace(c.Query("phase")),
		Provider: strings.TrimSpace(c.Query("provider")),
	}
	if raw := strings.TrimSpace(c.Query("owner_id")); raw != "" {
		uid, err := uuid.Parse(raw)
		if err != nil {
			h.rc.WriteLocalizedError(c, http.StatusBadRequest, "bad_request", "err.invalid_uuid", map[string]any{"Param": "owner_id"}, "invalid owner_id uuid")
			return
		}
		f.OwnerID = &uid
	}
	views, err := h.svc.List(c.Request.Context(), p, f)
	if err != nil {
		writeComputeErr(h.rc, c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"instances": views})
}

type createInstanceRequest struct {
	OwnerID      string         `json:"ownerId"`
	NodeID       string         `json:"nodeId"`
	Provider     string         `json:"provider" validate:"omitempty,min=1,max=32"`
	Profile      string         `json:"profile" validate:"omitempty,min=1,max=64"`
	DesiredState string         `json:"desiredState" validate:"omitempty,oneof=running stopped"`
	Spec         InstanceSpec   `json:"spec"`
	Extra        map[string]any `json:"extra"`
	StartNow     bool           `json:"startNow"`
}

func (h *routes) handleCreateInstance(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	var req createInstanceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.rc.WriteError(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		h.rc.WriteError(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	spec := req.Spec
	if strings.TrimSpace(spec.Profile) == "" && strings.TrimSpace(req.Profile) != "" {
		spec.Profile = strings.TrimSpace(req.Profile)
	}
	in := CreateInput{
		Provider:     req.Provider,
		DesiredState: req.DesiredState,
		Spec:         spec,
		Extra:        req.Extra,
		StartNow:     req.StartNow,
	}
	if req.OwnerID != "" {
		uid, err := uuid.Parse(req.OwnerID)
		if err != nil {
			h.rc.WriteLocalizedError(c, http.StatusBadRequest, "bad_request", "err.invalid_uuid", map[string]any{"Param": "ownerId"}, "invalid ownerId uuid")
			return
		}
		in.OwnerID = uid
	}
	if req.NodeID != "" {
		nid, err := uuid.Parse(req.NodeID)
		if err != nil {
			h.rc.WriteLocalizedError(c, http.StatusBadRequest, "bad_request", "err.invalid_uuid", map[string]any{"Param": "nodeId"}, "invalid nodeId uuid")
			return
		}
		in.NodeID = &nid
	}
	view, err := h.svc.Create(c.Request.Context(), p, in)
	if err != nil {
		writeComputeErr(h.rc, c, err)
		return
	}
	c.JSON(http.StatusCreated, view)
}

func (h *routes) handleGetInstance(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	id, ok := parseUUID(h.rc, c, "id")
	if !ok {
		return
	}
	view, err := h.svc.Get(c.Request.Context(), p, id)
	if err != nil {
		writeComputeErr(h.rc, c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (h *routes) handleDeleteInstance(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	id, ok := parseUUID(h.rc, c, "id")
	if !ok {
		return
	}
	if err := h.svc.Delete(c.Request.Context(), p, id); err != nil {
		writeComputeErr(h.rc, c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *routes) handleStartInstance(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	id, ok := parseUUID(h.rc, c, "id")
	if !ok {
		return
	}
	view, err := h.svc.Start(c.Request.Context(), p, id)
	if err != nil {
		writeComputeErr(h.rc, c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (h *routes) handleSuspendInstance(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	id, ok := parseUUID(h.rc, c, "id")
	if !ok {
		return
	}
	view, err := h.svc.Suspend(c.Request.Context(), p, id)
	if err != nil {
		writeComputeErr(h.rc, c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (h *routes) handleStopInstance(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	id, ok := parseUUID(h.rc, c, "id")
	if !ok {
		return
	}
	view, err := h.svc.Stop(c.Request.Context(), p, id)
	if err != nil {
		writeComputeErr(h.rc, c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (h *routes) handleInstanceProxy(c *gin.Context) {
	p, ok := h.rc.Principal(c)
	if !ok {
		h.rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
		return
	}
	id, ok := parseUUID(h.rc, c, "id")
	if !ok {
		return
	}
	subPath := c.Param("path")
	if subPath == "" {
		subPath = "/"
	}
	h.proxy.ServeProxy(c, p, id, subPath)
}

// Executor host registry endpoints (/v1/hosts)

func (h *routes) handleListHosts(c *gin.Context) {
	if h.hosts == nil {
		c.JSON(http.StatusOK, gin.H{"hosts": []HostNode{}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"hosts": h.hosts.List()})
}

type registerHostRequest struct {
	HostID   string                `json:"hostId" validate:"required"`
	BaseURL  string                `json:"baseUrl" validate:"required"`
	Provider string                `json:"provider"`
	Capacity southboundv1.Capacity `json:"capacity"`
}

func (h *routes) handleRegisterHost(c *gin.Context) {
	var req registerHostRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.rc.WriteError(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		h.rc.WriteError(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	host := h.hosts.Register(req.HostID, req.BaseURL, req.Provider, req.Capacity)
	c.JSON(http.StatusOK, host)
}

type heartbeatHostRequest struct {
	HostID        string                `json:"hostId" validate:"required"`
	BaseURL       string                `json:"baseUrl"`
	Capacity      southboundv1.Capacity `json:"capacity"`
	MemoryUsedMiB int64                 `json:"memoryUsedMib"`
	MemoryCapMiB  int64                 `json:"memoryCapMib"`
}

func (h *routes) handleHeartbeatHost(c *gin.Context) {
	var req heartbeatHostRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.rc.WriteError(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		h.rc.WriteError(c, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	host := h.hosts.Heartbeat(req.HostID, req.BaseURL, req.Capacity, req.MemoryUsedMiB, req.MemoryCapMiB)
	c.JSON(http.StatusOK, host)
}

func parseUUID(rc server.RouteContext, c *gin.Context, param string) (uuid.UUID, bool) {
	raw := strings.TrimSpace(c.Param(param))
	id, err := uuid.Parse(raw)
	if err != nil {
		rc.WriteLocalizedError(c, http.StatusBadRequest, "bad_request", "err.invalid_uuid", map[string]any{"Param": param}, "invalid UUID parameter: "+param)
		return uuid.Nil, false
	}
	return id, true
}

func writeComputeErr(rc server.RouteContext, c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		rc.WriteLocalizedError(c, http.StatusNotFound, "not_found", "err.instance_not_found", nil, err.Error())
	case errors.Is(err, ErrForbidden):
		if reason := strings.TrimSpace(strings.TrimPrefix(err.Error(), ErrForbidden.Error()+":")); reason != "" && reason != err.Error() {
			rc.WriteLocalizedError(c, http.StatusForbidden, "forbidden", "err.forbidden_reason", map[string]any{"Reason": reason}, err.Error())
		} else {
			rc.WriteLocalizedError(c, http.StatusForbidden, "forbidden", "err.forbidden", nil, err.Error())
		}
	case errors.Is(err, ErrConflict), errors.Is(err, ErrLeaseHeld):
		rc.WriteLocalizedError(c, http.StatusConflict, "conflict", "err.instance_conflict", nil, err.Error())
	case errors.Is(err, ErrNoCapacity):
		rc.WriteLocalizedError(c, http.StatusServiceUnavailable, "no_capacity", "err.no_capacity", nil, err.Error())
	case errors.Is(err, ErrUnsupportedProvider):
		rc.WriteLocalizedError(c, http.StatusBadRequest, "unsupported_provider", "err.unsupported_provider", nil, err.Error())
	case errors.Is(err, ErrProviderNotImplemented):
		rc.WriteLocalizedError(c, http.StatusNotImplemented, "not_implemented", "err.not_implemented", nil, err.Error())
	default:
		msg := err.Error()
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "unique") || strings.Contains(lower, "duplicate key") {
			rc.WriteLocalizedError(c, http.StatusConflict, "conflict", "err.conflict", nil, msg)
			return
		}
		if strings.Contains(lower, "check constraint") {
			rc.WriteLocalizedError(c, http.StatusBadRequest, "constraint_violation", "err.constraint_violation", nil, msg)
			return
		}
		rc.WriteLocalizedError(c, http.StatusInternalServerError, "internal", "err.internal", nil, msg)
	}
}
