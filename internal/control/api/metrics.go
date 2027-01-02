package api

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gin-gonic/gin"
)

type httpMetricKey struct {
	method string
	path   string
	status string
}

type apiMetrics struct {
	derpVerifyAllow atomic.Int64
	derpVerifyDeny  atomic.Int64
	derpVerifyError atomic.Int64

	mu           sync.Mutex
	httpRequests map[httpMetricKey]int64
}

func newAPIMetrics() *apiMetrics {
	return &apiMetrics{
		httpRequests: make(map[httpMetricKey]int64),
	}
}

func normalizeMetricMethod(method string) string {
	switch method {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

func (m *apiMetrics) incHTTP(method, path string, status int) {
	if path == "" {
		path = "unmatched"
	}
	k := httpMetricKey{
		method: normalizeMetricMethod(method),
		path:   path,
		status: strconv.Itoa(status),
	}
	m.mu.Lock()
	m.httpRequests[k]++
	m.mu.Unlock()
}

func (s *Server) metricsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if s.metrics != nil {
			s.metrics.incHTTP(c.Request.Method, c.FullPath(), c.Writer.Status())
		}
	}
}

// handleMetrics exposes Prometheus text exposition format metrics at GET /metrics.
func (s *Server) handleMetrics(c *gin.Context) {
	var sb strings.Builder

	// 1. Active signaling WebSocket connections
	wsActive := 0
	if s.deps.Signal != nil {
		wsActive = s.deps.Signal.TotalSubscriberCount()
	}
	sb.WriteString("# HELP fusion_control_ws_connections_active Current number of active signaling WebSocket connections.\n")
	sb.WriteString("# TYPE fusion_control_ws_connections_active gauge\n")
	fmt.Fprintf(&sb, "fusion_control_ws_connections_active %d\n", wsActive)

	// 2. Nodes count by status
	var activeNodes, archivedNodes int64
	if s.deps.Mesh != nil {
		if a, ar, err := s.deps.Mesh.NodeStatusCounts(c.Request.Context()); err == nil {
			activeNodes = a
			archivedNodes = ar
		}
	}
	sb.WriteString("# HELP fusion_control_nodes_total Total registered DeviceNet nodes partitioned by status.\n")
	sb.WriteString("# TYPE fusion_control_nodes_total gauge\n")
	fmt.Fprintf(&sb, "fusion_control_nodes_total{status=\"active\"} %d\n", activeNodes)
	fmt.Fprintf(&sb, "fusion_control_nodes_total{status=\"archived\"} %d\n", archivedNodes)

	// 3. DERP client verify counts
	var allowCnt, denyCnt, errCnt int64
	if s.metrics != nil {
		allowCnt = s.metrics.derpVerifyAllow.Load()
		denyCnt = s.metrics.derpVerifyDeny.Load()
		errCnt = s.metrics.derpVerifyError.Load()
	}
	sb.WriteString("# HELP fusion_control_derp_verify_total Total /internal/derp/verify decisions by result.\n")
	sb.WriteString("# TYPE fusion_control_derp_verify_total counter\n")
	fmt.Fprintf(&sb, "fusion_control_derp_verify_total{result=\"allow\"} %d\n", allowCnt)
	fmt.Fprintf(&sb, "fusion_control_derp_verify_total{result=\"deny\"} %d\n", denyCnt)
	fmt.Fprintf(&sb, "fusion_control_derp_verify_total{result=\"error\"} %d\n", errCnt)

	// 4. Webhook deliveries by status
	deliveryCounts := map[string]int64{
		"pending":     0,
		"retrying":    0,
		"delivered":   0,
		"dead_letter": 0,
	}
	if s.deps.Webhooks != nil {
		if counts, err := s.deps.Webhooks.DeliveryStatusCounts(c.Request.Context()); err == nil {
			for k, v := range counts {
				deliveryCounts[k] = v
			}
		}
	}
	sb.WriteString("# HELP fusion_control_webhook_deliveries_total Total webhook deliveries grouped by status.\n")
	sb.WriteString("# TYPE fusion_control_webhook_deliveries_total gauge\n")
	statuses := make([]string, 0, len(deliveryCounts))
	for k := range deliveryCounts {
		statuses = append(statuses, k)
	}
	sort.Strings(statuses)
	for _, st := range statuses {
		fmt.Fprintf(&sb, "fusion_control_webhook_deliveries_total{status=%q} %d\n", st, deliveryCounts[st])
	}

	// 5. HTTP requests counter
	sb.WriteString("# HELP fusion_control_http_requests_total Total HTTP requests handled by fusion-control.\n")
	sb.WriteString("# TYPE fusion_control_http_requests_total counter\n")
	if s.metrics != nil {
		s.metrics.mu.Lock()
		keys := make([]httpMetricKey, 0, len(s.metrics.httpRequests))
		for k := range s.metrics.httpRequests {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].method != keys[j].method {
				return keys[i].method < keys[j].method
			}
			if keys[i].path != keys[j].path {
				return keys[i].path < keys[j].path
			}
			return keys[i].status < keys[j].status
		})
		for _, k := range keys {
			fmt.Fprintf(&sb, "fusion_control_http_requests_total{method=%q,path=%q,status=%q} %d\n",
				k.method, k.path, k.status, s.metrics.httpRequests[k])
		}
		s.metrics.mu.Unlock()
	}

	c.Data(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", []byte(sb.String()))
}
