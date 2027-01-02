package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
)

// -----------------------------------------------------------------------------
// 3. Nodes REST API (/v1/nodes)
// -----------------------------------------------------------------------------

func (s *Server) handleListNodes(c *gin.Context) {
	p := mustPrincipal(c)
	filter := mesh.ListNodesFilter{
		Status:      strings.TrimSpace(c.Query("status")),
		DeviceNetID: firstNonEmpty(c.Query("device_net_id"), c.Query("deviceNetId")),
		TerminalID:  firstNonEmpty(c.Query("terminal_id"), c.Query("terminalId")),
	}
	if rawIDs := strings.TrimSpace(c.Query("ids")); rawIDs != "" {
		for _, part := range strings.Split(rawIDs, ",") {
			if part = strings.TrimSpace(part); part != "" {
				uid, err := uuid.Parse(part)
				if err != nil {
					writeErr(c, http.StatusBadRequest, "bad_request", "invalid uuid in ids: "+part)
					return
				}
				filter.IDs = append(filter.IDs, uid)
			}
		}
	}
	if rawOwner := strings.TrimSpace(c.Query("owner_id")); rawOwner != "" {
		uid, err := uuid.Parse(rawOwner)
		if err != nil {
			writeErr(c, http.StatusBadRequest, "bad_request", "invalid owner_id uuid")
			return
		}
		filter.OwnerID = &uid
	}

	nodes, err := s.deps.Mesh.ListNodes(c.Request.Context(), p, filter)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes})
}

// resolveNodeIDParam resolves a `:id` path parameter accepting UUID, device_net_id, or terminal_id.
func (s *Server) resolveNodeIDParam(c *gin.Context, param string) (uuid.UUID, bool) {
	raw := strings.TrimSpace(c.Param(param))
	if raw == "" {
		writeLocalizedErr(c, http.StatusBadRequest, "bad_request", "err.bad_request", nil, "node identifier is required")
		return uuid.Nil, false
	}
	if uid, err := uuid.Parse(raw); err == nil {
		return uid, true
	}
	n, err := s.deps.Mesh.ResolveNode(c.Request.Context(), raw)
	if err != nil {
		mapDomainErr(c, err)
		return uuid.Nil, false
	}
	return n.ID, true
}

func (s *Server) handleGetNode(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := s.resolveNodeIDParam(c, "id")
	if !ok {
		return
	}
	view, err := s.deps.Mesh.GetNode(c.Request.Context(), p, id)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

type updateNodeRequest struct {
	DisplayName            *string        `json:"displayName"`
	Capabilities           []string       `json:"capabilities"`
	AllowRemoteAccess      *bool          `json:"allowRemoteAccess"`
	AllowRemoteAccessSnake *bool          `json:"allow_remote_access"`
	DERPPublicKey          *string        `json:"derpPublicKey"`
	DERPPublicKeySnake     *string        `json:"derp_public_key"`
	Extra                  map[string]any `json:"extra"`
}

func (s *Server) handleUpdateNode(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := s.resolveNodeIDParam(c, "id")
	if !ok {
		return
	}
	var req updateNodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	allowRemote := req.AllowRemoteAccess
	if allowRemote == nil {
		allowRemote = req.AllowRemoteAccessSnake
	}
	derpKey := req.DERPPublicKey
	if derpKey == nil {
		derpKey = req.DERPPublicKeySnake
	}
	view, err := s.deps.Mesh.UpdateNode(c.Request.Context(), p, id, mesh.UpdateNodeInput{
		DisplayName:       req.DisplayName,
		Capabilities:      req.Capabilities,
		AllowRemoteAccess: allowRemote,
		DERPPublicKey:     derpKey,
		Extra:             req.Extra,
	})
	if err != nil {
		if errors.Is(err, mesh.ErrNodeArchived) {
			writeLocalizedErr(c, http.StatusConflict, "node_archived", "err.node_archived", nil, err.Error())
			return
		}
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) handleUpdateNodeAccess(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := s.resolveNodeIDParam(c, "id")
	if !ok {
		return
	}
	var req struct {
		AllowRemoteAccess      *bool `json:"allowRemoteAccess"`
		AllowRemoteAccessSnake *bool `json:"allow_remote_access"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	allow := req.AllowRemoteAccess
	if allow == nil {
		allow = req.AllowRemoteAccessSnake
	}
	if allow == nil {
		writeErr(c, http.StatusBadRequest, "validation_error", "allow_remote_access is required")
		return
	}
	view, err := s.deps.Mesh.SetNodeRemoteAccess(c.Request.Context(), p, id, *allow)
	if err != nil {
		if errors.Is(err, mesh.ErrNodeArchived) {
			writeLocalizedErr(c, http.StatusConflict, "node_archived", "err.node_archived", nil, err.Error())
			return
		}
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) handleArchiveNode(c *gin.Context) {
	p := mustPrincipal(c)
	id, ok := s.resolveNodeIDParam(c, "id")
	if !ok {
		return
	}
	view, err := s.deps.Mesh.ArchiveNode(c.Request.Context(), p.UserID, p.IsAdmin(), id)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// -----------------------------------------------------------------------------
// DeviceNet Wire Protocol (/v1/mesh/devicenet/* & compat /client/devicenet/*)
// -----------------------------------------------------------------------------

func (s *Server) handleMeshChallenge(c *gin.Context) {
	p := mustPrincipal(c)
	var req meshv1.ChallengeRequest
	_ = c.ShouldBindJSON(&req)
	nonce, exp, err := s.deps.Mesh.Challenge(c.Request.Context(), p)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, meshv1.ChallengeResponse{
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		ExpiresAt: exp,
	})
}

func (s *Server) handleMeshRegister(c *gin.Context) {
	p := mustPrincipal(c)
	var req meshv1.RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	pubKey, err := mesh.DecodeFlexibleBytes(req.PublicKey)
	if err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid public_key encoding")
		return
	}
	nonce, err := mesh.DecodeFlexibleBytes(req.Nonce)
	if err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid nonce encoding")
		return
	}
	sig, err := mesh.DecodeFlexibleBytes(req.Signature)
	if err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid signature encoding")
		return
	}

	node, err := s.deps.Mesh.Register(c.Request.Context(), p, mesh.RegisterInput{
		TerminalID:        req.TerminalID,
		DeviceNetID:       req.DeviceNetID,
		PublicKey:         pubKey,
		DERPPublicKey:     req.DERPPublicKey,
		AllowRemoteAccess: req.AllowRemoteAccess,
		Nonce:             nonce,
		Signature:         sig,
		BootID:            req.BootID,
		Kind:              req.Kind,
		DisplayName:       req.DisplayName,
		Hostname:          req.Hostname,
		Capabilities:      req.Capabilities,
		Endpoints:         req.Endpoints,
		Extra:             req.Extra,
	})
	if err != nil {
		mapDomainErr(c, err)
		return
	}

	var cp meshv1.ControlPlane
	if s.deps.Signal != nil {
		wsURL, tok, exp, err := s.deps.Signal.IssueChannelToken(node.ID, node.OwnerID, time.Hour)
		if err != nil {
			mapDomainErr(c, err)
			return
		}
		cp = meshv1.ControlPlane{WebsocketURL: wsURL, Token: tok, ExpiresAt: exp}
	}

	var (
		iceServers    []meshv1.ICEServer
		relayURLs     []string
		relayServices []meshv1.RelayService
	)
	if s.deps.ICE != nil {
		iceServers, relayURLs, relayServices, err = s.deps.ICE.BuildClientICE(c.Request.Context(), node.ID.String(), 0)
		if err != nil {
			mapDomainErr(c, err)
			return
		}
	}

	var policyPubKey string
	if s.deps.Policy != nil && s.deps.Policy.Signer() != nil {
		policyPubKey = s.deps.Policy.Signer().PublicKeyBase64()
	}

	c.JSON(http.StatusOK, meshv1.RegisterResponse{
		NodeID:          node.ID.String(),
		PolicyPublicKey: policyPubKey,
		ControlPlane:    cp,
		ICEServers:      iceServers,
		RelayURLs:       relayURLs,
		RelayServices:   relayServices,
		ConfigVersion:   1,
	})
}

func (s *Server) handleMeshEndpoints(c *gin.Context) {
	p := mustPrincipal(c)
	var req meshv1.EndpointsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if err := s.deps.Mesh.UpdateEndpoints(c.Request.Context(), p, req.TerminalID, req.BootID, req.Endpoints, req.DERPPublicKey); err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleMeshReady(c *gin.Context) {
	p := mustPrincipal(c)
	var req meshv1.ReadyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if _, err := s.deps.Mesh.Ready(c.Request.Context(), p, req.TerminalID, req.BootID, req.DERPPublicKey); err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleMeshToken(c *gin.Context) {
	p := mustPrincipal(c)
	var req struct {
		TerminalID string `json:"terminal_id"`
	}
	_ = c.ShouldBindJSON(&req)
	ident := strings.TrimSpace(req.TerminalID)
	if ident == "" {
		ident = p.Subject
	}
	node, err := s.deps.Mesh.ResolveNode(c.Request.Context(), ident)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	if node.OwnerID != p.UserID && !p.IsAdmin() {
		writeErr(c, http.StatusForbidden, "forbidden", "cannot issue signaling token for another user's node")
		return
	}
	wsURL, tok, exp, err := s.deps.Signal.IssueChannelToken(node.ID, node.OwnerID, time.Hour)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, meshv1.TokenResponse{
		ControlPlane: meshv1.ControlPlane{
			WebsocketURL: wsURL,
			Token:        tok,
			ExpiresAt:    exp,
		},
	})
}

func (s *Server) handleMeshICEServers(c *gin.Context) {
	p := mustPrincipal(c)
	var req struct {
		TerminalID string `json:"terminal_id"`
	}
	_ = c.ShouldBindJSON(&req)
	label := strings.TrimSpace(req.TerminalID)
	if label == "" {
		label = p.UserID.String()
	}
	servers, _, _, err := s.deps.ICE.BuildClientICE(c.Request.Context(), label, 0)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, meshv1.ICEServersResponse{ICEServers: servers})
}

func (s *Server) handleMeshDevices(c *gin.Context) {
	p := mustPrincipal(c)
	devices, err := s.deps.Mesh.ListMeshDevices(c.Request.Context(), p)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, meshv1.DevicesResponse{Devices: devices})
}

func (s *Server) handleMeshSignal(c *gin.Context) {
	p := mustPrincipal(c)
	var req meshv1.SignalRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if strings.TrimSpace(req.ToTerminalID) == "" {
		writeErr(c, http.StatusBadRequest, "bad_request", "to_terminal_id is required")
		return
	}
	res, err := s.deps.Mesh.SendSignal(c.Request.Context(), p, req.FromTerminalID, req.ToTerminalID, req.ToBootID, req.Kind, req.Payload)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	if res.Rejected {
		writeErr(c, http.StatusConflict, "signal_rejected", res.Reason)
		return
	}
	if res.Waking {
		retryMs := res.RetryAfter.Milliseconds()
		if retryMs <= 0 {
			retryMs = 1500
		}
		c.JSON(http.StatusAccepted, meshv1.SignalResponse{
			OK:           true,
			Waking:       true,
			RetryAfterMs: retryMs,
		})
		return
	}
	c.JSON(http.StatusOK, meshv1.SignalResponse{OK: true})
}

func (s *Server) handleMeshClose(c *gin.Context) {
	p := mustPrincipal(c)
	var req meshv1.CloseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if req.PeerID != "" {
		payload, _ := json.Marshal(map[string]string{"reason": req.Reason})
		_, _ = s.deps.Mesh.SendSignal(c.Request.Context(), p, req.TerminalID, req.PeerID, "", "close", payload)
	} else if req.TerminalID != "" {
		_ = s.deps.Mesh.MarkOffline(c.Request.Context(), p, req.TerminalID)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleMeshAuditReport(c *gin.Context) {
	p := mustPrincipal(c)
	var req meshv1.AuditReport
	if err := c.ShouldBindJSON(&req); err != nil {
		writeErr(c, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	rec, err := s.deps.Mesh.ReportMeshAudit(c.Request.Context(), p, req)
	if err != nil {
		mapDomainErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "record": rec})
}
