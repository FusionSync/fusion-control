package api

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
)

// handleDERPVerify implements the Tailscale derper --verify-client-url admission callback.
//
// Request:  POST /internal/derp/verify  {"NodePublic": "nodekey:<64-hex>", "Source": "1.2.3.4"}
// Response: 200 OK                      {"Allow": true | false}
//
// Security invariant: strictly fail-closed. When FUSION_CONTROL_DERP_VERIFY_ENABLED is false,
// when the optional shared token does not match, or when the key is malformed / unknown /
// belongs to an archived node, admission is denied.
func (s *Server) handleDERPVerify(c *gin.Context) {
	if !s.deps.DERPVerifyEnabled {
		c.JSON(http.StatusNotFound, gin.H{
			"Allow":   false,
			"code":    "not_found",
			"message": "DERP client verification is disabled",
		})
		return
	}

	if expected := strings.TrimSpace(s.deps.DERPVerifyToken); expected != "" {
		got := strings.TrimSpace(c.GetHeader("X-Derp-Verify-Token"))
		if got == "" {
			got = extractBearerToken(c.Request)
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			c.JSON(http.StatusUnauthorized, gin.H{
				"Allow":   false,
				"code":    "unauthenticated",
				"message": "invalid DERP verify token",
			})
			return
		}
	}

	var req controlv1.DERPVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, controlv1.DERPVerifyResponse{Allow: false})
		return
	}

	allow, err := s.deps.Mesh.VerifyDERPClient(c.Request.Context(), req.NodePublic, s.deps.DERPVerifyMode)
	if err != nil {
		if s.metrics != nil {
			s.metrics.derpVerifyError.Add(1)
		}
		// Fail-closed on internal storage errors.
		c.JSON(http.StatusInternalServerError, controlv1.DERPVerifyResponse{Allow: false})
		return
	}
	if s.metrics != nil {
		if allow {
			s.metrics.derpVerifyAllow.Add(1)
		} else {
			s.metrics.derpVerifyDeny.Add(1)
		}
	}
	c.JSON(http.StatusOK, controlv1.DERPVerifyResponse{Allow: allow})
}

// handleListConsoleModules returns navigation entries registered by embedded modules
// for the authenticated user's role.
func (s *Server) handleListConsoleModules(c *gin.Context) {
	p := mustPrincipal(c)
	s.extMu.RLock()
	out := make([]controlv1.ConsoleModuleNav, 0, len(s.consoleModules))
	for _, entry := range s.consoleModules {
		if entry.AdminOnly && !p.IsAdmin() {
			continue
		}
		out = append(out, entry)
	}
	s.extMu.RUnlock()
	c.JSON(http.StatusOK, gin.H{"modules": out})
}
