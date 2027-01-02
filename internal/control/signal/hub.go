package signal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"

	"github.com/FusionSync/fusion-control/internal/pkg/clock"
)

// ErrChannelUnauthorized is returned when a signaling WS channel token is invalid or expired.
var ErrChannelUnauthorized = errors.New("signal: invalid or expired channel token")

// Envelope is one real-time signaling message pushed over WebSocket to a node.
type Envelope struct {
	From         string          `json:"from"`
	To           string          `json:"to"`
	TargetBootID string          `json:"targetBootId,omitempty"`
	Kind         string          `json:"kind"`
	Payload      json.RawMessage `json:"payload"`
	CreatedAt    time.Time       `json:"createdAt"`
}

const (
	redisActionPublish      = "publish"
	redisActionBroadcastAll = "broadcast_all"
	redisActionDisconnect   = "disconnect"

	maxWSReadBytes = 64 * 1024
	wsWriteWait    = 5 * time.Second
	wsPongWait     = 60 * time.Second
	wsPingPeriod   = 25 * time.Second
	wsLiveTTL      = 3 * wsPongWait
)

type redisSignalMessage struct {
	OriginID  string    `json:"originId"`
	Action    string    `json:"action,omitempty"`
	NodeID    uuid.UUID `json:"nodeId,omitempty"`
	CloseCode int       `json:"closeCode,omitempty"`
	Envelope  Envelope  `json:"envelope,omitempty"`
}

// ConnectionVerifier validates that a node and its owning user are active during WS upgrade.
type ConnectionVerifier func(ctx context.Context, nodeID, ownerID uuid.UUID) error

type channelClaims struct {
	NodeID  string `json:"nid"`
	OwnerID string `json:"oid"`
	jwt.RegisteredClaims
}

type wsClient struct {
	id      uint64
	nodeID  uuid.UUID
	ownerID uuid.UUID
	conn    *websocket.Conn
	wmu     sync.Mutex
	closed  bool
}

func (c *wsClient) sendText(data []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return errors.New("signal: ws closed")
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	return c.conn.WriteMessage(websocket.TextMessage, data)
}

func (c *wsClient) sendPing() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return errors.New("signal: ws closed")
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	return c.conn.WriteMessage(websocket.PingMessage, nil)
}

func (c *wsClient) closeWithCode(code int, reason string) {
	c.wmu.Lock()
	if c.closed {
		c.wmu.Unlock()
		return
	}
	c.closed = true
	if code > 0 {
		msg := websocket.FormatCloseMessage(code, reason)
		_ = c.conn.WriteControl(websocket.CloseMessage, msg, time.Now().Add(150*time.Millisecond))
	}
	c.wmu.Unlock()
	_ = c.conn.Close()
}

// Hub is a gorilla/websocket signaling hub with golang-jwt/jwt/v5 channel tokens
// and optional Redis Pub/Sub cross-replica fan-out.
type Hub struct {
	upgrader    websocket.Upgrader
	publicWSURL string
	signingKey  []byte
	clk         clock.Clock
	originID    string

	mu                sync.RWMutex
	nextID            uint64
	subs              map[uuid.UUID]map[uint64]*wsClient
	verifier          ConnectionVerifier
	onConnectHooks    []func(nodeID uuid.UUID)
	onDisconnectHooks []func(nodeID uuid.UUID)
	redisClient       *redis.Client
	redisPrefix       string
	redisChan         string
	redisCancel       context.CancelFunc
	redisWG           sync.WaitGroup
}

// SetVerifier configures an optional callback invoked during WS upgrade to confirm
// that both the target node and its owning user are active.
func (h *Hub) SetVerifier(fn ConnectionVerifier) {
	h.mu.Lock()
	h.verifier = fn
	h.mu.Unlock()
}

// OnConnect registers a callback fired when a node transitions from 0 to 1 active WS connection.
func (h *Hub) OnConnect(fn func(nodeID uuid.UUID)) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	h.onConnectHooks = append(h.onConnectHooks, fn)
	h.mu.Unlock()
}

// OnDisconnect registers a callback fired when a node's last active WS connection closes (1 to 0).
func (h *Hub) OnDisconnect(fn func(nodeID uuid.UUID)) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	h.onDisconnectHooks = append(h.onDisconnectHooks, fn)
	h.mu.Unlock()
}

func (h *Hub) notifyConnect(nodeID uuid.UUID) {
	h.mu.RLock()
	hooks := append([]func(uuid.UUID){}, h.onConnectHooks...)
	h.mu.RUnlock()
	for _, fn := range hooks {
		fn(nodeID)
	}
}

func (h *Hub) notifyDisconnect(nodeID uuid.UUID) {
	h.mu.RLock()
	hooks := append([]func(uuid.UUID){}, h.onDisconnectHooks...)
	h.mu.RUnlock()
	for _, fn := range hooks {
		fn(nodeID)
	}
}

// NewHub constructs a gorilla/websocket signaling Hub.
func NewHub(publicWSURL string, signingKey []byte, clk clock.Clock) (*Hub, error) {
	if clk == nil {
		clk = clock.Real()
	}
	if len(signingKey) == 0 {
		signingKey = make([]byte, 32)
		if _, err := rand.Read(signingKey); err != nil {
			return nil, fmt.Errorf("signal: generate key: %w", err)
		}
	}
	if publicWSURL == "" {
		publicWSURL = "/v1/signal/ws"
	}
	var oid [8]byte
	_, _ = rand.Read(oid[:])
	return &Hub{
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin:     func(_ *http.Request) bool { return true },
		},
		publicWSURL: publicWSURL,
		signingKey:  append([]byte(nil), signingKey...),
		clk:         clk,
		originID:    hex.EncodeToString(oid[:]),
		subs:        make(map[uuid.UUID]map[uint64]*wsClient),
	}, nil
}

// AttachRedis connects the Hub to Redis Pub/Sub so Publish broadcasts signaling and
// real-time revocation events across multiple control-plane replicas.
func (h *Hub) AttachRedis(ctx context.Context, client *redis.Client, keyPrefix string) error {
	if client == nil {
		return nil
	}
	prefix := strings.TrimRight(strings.TrimSpace(keyPrefix), ":")
	if prefix == "" {
		prefix = "fusion"
	}
	chName := prefix + ":signal:events"

	subCtx, cancel := context.WithCancel(context.Background())
	ps := client.Subscribe(subCtx, chName)
	if _, err := ps.Receive(ctx); err != nil {
		cancel()
		_ = ps.Close()
		return fmt.Errorf("signal: subscribe redis channel %s: %w", chName, err)
	}

	h.mu.Lock()
	if h.redisCancel != nil {
		h.redisCancel()
	}
	h.redisClient = client
	h.redisPrefix = prefix
	h.redisChan = chName
	h.redisCancel = cancel
	h.redisWG.Add(1)
	h.mu.Unlock()

	go func() {
		defer h.redisWG.Done()
		defer func() { _ = ps.Close() }()
		ch := ps.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				var wire redisSignalMessage
				if err := json.Unmarshal([]byte(msg.Payload), &wire); err != nil {
					continue
				}
				if wire.OriginID == h.originID {
					continue
				}
				switch wire.Action {
				case redisActionBroadcastAll:
					_ = h.broadcastAllLocal(wire.Envelope)
				case redisActionDisconnect:
					if wire.NodeID != uuid.Nil {
						code := wire.CloseCode
						if code <= 0 {
							code = websocket.ClosePolicyViolation
						}
						h.disconnectLocal(wire.NodeID, code)
					}
				default:
					if wire.NodeID != uuid.Nil {
						_ = h.publishLocal(wire.NodeID, wire.Envelope)
					}
				}
			}
		}
	}()
	return nil
}

// Close stops any attached Redis Pub/Sub listener.
func (h *Hub) Close() {
	h.mu.Lock()
	cancel := h.redisCancel
	h.redisCancel = nil
	h.redisClient = nil
	h.mu.Unlock()
	if cancel != nil {
		cancel()
		h.redisWG.Wait()
	}
}

// SetPublicWSURL updates the advertised WebSocket URL.
func (h *Hub) SetPublicWSURL(u string) {
	h.mu.Lock()
	h.publicWSURL = u
	h.mu.Unlock()
}

// IssueChannelToken signs a channel JWT bound to nodeID and ownerID.
func (h *Hub) IssueChannelToken(nodeID, ownerID uuid.UUID, ttl time.Duration) (string, string, time.Time, error) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	now := h.clk.Now().UTC()
	exp := now.Add(ttl)
	claims := channelClaims{
		NodeID:  nodeID.String(),
		OwnerID: ownerID.String(),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   nodeID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(h.signingKey)
	if err != nil {
		return "", "", time.Time{}, err
	}
	h.mu.RLock()
	wsURL := h.publicWSURL
	h.mu.RUnlock()
	return wsURL, signed, exp, nil
}

// VerifyChannelToken validates a signaling channel JWT.
func (h *Hub) VerifyChannelToken(tok string) (uuid.UUID, uuid.UUID, error) {
	var claims channelClaims
	parsed, err := jwt.ParseWithClaims(strings.TrimSpace(tok), &claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected alg: %v", token.Header["alg"])
		}
		return h.signingKey, nil
	}, jwt.WithTimeFunc(func() time.Time { return h.clk.Now().UTC() }))
	if err != nil || !parsed.Valid {
		return uuid.Nil, uuid.Nil, ErrChannelUnauthorized
	}
	nid, err := uuid.Parse(claims.NodeID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrChannelUnauthorized
	}
	oid, _ := uuid.Parse(claims.OwnerID)
	return nid, oid, nil
}

// Publish pushes an Envelope JSON text frame to all active WebSocket connections for nodeID,
// and fans out via Redis Pub/Sub when attached.
func (h *Hub) Publish(ctx context.Context, nodeID uuid.UUID, env Envelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if env.CreatedAt.IsZero() {
		env.CreatedAt = h.clk.Now().UTC()
	}
	if err := h.publishLocal(nodeID, env); err != nil {
		return err
	}

	h.mu.RLock()
	rc := h.redisClient
	ch := h.redisChan
	h.mu.RUnlock()
	if rc != nil && ch != "" {
		wire, err := json.Marshal(redisSignalMessage{
			OriginID: h.originID,
			Action:   redisActionPublish,
			NodeID:   nodeID,
			Envelope: env,
		})
		if err == nil {
			_ = rc.Publish(ctx, ch, wire).Err()
		}
	}
	return nil
}

// BroadcastAll pushes an Envelope to every WebSocket connection across this hub and all
// peer replicas attached to Redis Pub/Sub (used for subject_type="any" revocations).
func (h *Hub) BroadcastAll(ctx context.Context, env Envelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if env.CreatedAt.IsZero() {
		env.CreatedAt = h.clk.Now().UTC()
	}
	if err := h.broadcastAllLocal(env); err != nil {
		return err
	}

	h.mu.RLock()
	rc := h.redisClient
	ch := h.redisChan
	h.mu.RUnlock()
	if rc != nil && ch != "" {
		wire, err := json.Marshal(redisSignalMessage{
			OriginID: h.originID,
			Action:   redisActionBroadcastAll,
			Envelope: env,
		})
		if err == nil {
			_ = rc.Publish(ctx, ch, wire).Err()
		}
	}
	return nil
}

func (h *Hub) broadcastAllLocal(env Envelope) error {
	nodeIDs := h.ConnectedNodeIDs()
	for _, nid := range nodeIDs {
		ev := env
		ev.To = nid.String()
		_ = h.publishLocal(nid, ev)
	}
	return nil
}

func (h *Hub) publishLocal(nodeID uuid.UUID, env Envelope) error {
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}

	h.mu.RLock()
	m := h.subs[nodeID]
	targets := make([]*wsClient, 0, len(m))
	for _, c := range m {
		targets = append(targets, c)
	}
	h.mu.RUnlock()

	var failed []*wsClient
	for _, c := range targets {
		if err := c.sendText(data); err != nil {
			failed = append(failed, c)
		}
	}
	for _, c := range failed {
		becameEmpty := h.unregister(c)
		c.closeWithCode(websocket.CloseGoingAway, "write_error")
		h.markRedisConnClosed(c)
		if becameEmpty && !h.hasLiveRemoteConnection(c.nodeID) {
			h.notifyDisconnect(c.nodeID)
		}
	}
	return nil
}

// Disconnect closes all active signaling WS connections for nodeID (e.g. code 1008 on archive
// or user disable) locally and fans out a Redis Pub/Sub disconnect control message to peers.
func (h *Hub) Disconnect(nodeID uuid.UUID, closeCode int) int {
	h.clearRedisLiveNode(nodeID)
	n := h.disconnectLocal(nodeID, closeCode)

	h.mu.RLock()
	rc := h.redisClient
	ch := h.redisChan
	h.mu.RUnlock()
	if rc != nil && ch != "" {
		wire, err := json.Marshal(redisSignalMessage{
			OriginID:  h.originID,
			Action:    redisActionDisconnect,
			NodeID:    nodeID,
			CloseCode: closeCode,
		})
		if err == nil {
			pubCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = rc.Publish(pubCtx, ch, wire).Err()
			cancel()
		}
	}
	return n
}

func (h *Hub) disconnectLocal(nodeID uuid.UUID, closeCode int) int {
	h.mu.Lock()
	m := h.subs[nodeID]
	delete(h.subs, nodeID)
	h.mu.Unlock()
	for _, c := range m {
		h.markRedisConnClosed(c)
		c.closeWithCode(closeCode, "disconnected")
	}
	if len(m) > 0 && !h.hasLiveRemoteConnection(nodeID) {
		h.notifyDisconnect(nodeID)
	}
	return len(m)
}

// SubscriberCount reports live WebSocket connections for nodeID.
func (h *Hub) SubscriberCount(nodeID uuid.UUID) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs[nodeID])
}

// TotalSubscriberCount reports the total number of live WebSocket connections on this hub.
func (h *Hub) TotalSubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	total := 0
	for _, m := range h.subs {
		total += len(m)
	}
	return total
}

// ConnectedNodeIDs returns all node IDs currently connected to this hub instance.
func (h *Hub) ConnectedNodeIDs() []uuid.UUID {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]uuid.UUID, 0, len(h.subs))
	for id := range h.subs {
		out = append(out, id)
	}
	return out
}

// ServeHTTP handles GET /v1/signal/ws upgrades using gorilla/websocket.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tok := extractToken(r)
	nodeID, ownerID, err := h.VerifyChannelToken(tok)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"unauthenticated","message":"invalid signaling channel token"}`))
		return
	}

	h.mu.RLock()
	verifier := h.verifier
	h.mu.RUnlock()
	if verifier != nil {
		if verr := verifier(r.Context(), nodeID, ownerID); verr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			body, _ := json.Marshal(map[string]string{
				"code":    "forbidden",
				"message": verr.Error(),
			})
			_, _ = w.Write(body)
			return
		}
	}

	var respHeader http.Header
	if proto := extractTokenSubprotocol(r); proto != "" {
		respHeader = http.Header{"Sec-WebSocket-Protocol": []string{proto}}
	}
	conn, err := h.upgrader.Upgrade(w, r, respHeader)
	if err != nil {
		return
	}

	client, first := h.register(nodeID, ownerID, conn)
	h.markRedisConnOpen(client)
	if first {
		h.notifyConnect(nodeID)
	}
	done := make(chan struct{})
	defer func() {
		close(done)
		becameEmpty := h.unregister(client)
		h.markRedisConnClosed(client)
		client.closeWithCode(websocket.CloseNormalClosure, "")
		if becameEmpty && !h.hasLiveRemoteConnection(nodeID) {
			h.notifyDisconnect(nodeID)
		}
	}()

	conn.SetReadLimit(maxWSReadBytes)
	_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		h.markRedisConnOpen(client)
		return nil
	})
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		h.markRedisConnOpen(client)
		client.wmu.Lock()
		defer client.wmu.Unlock()
		if client.closed {
			return nil
		}
		return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(wsWriteWait))
	})

	go func() {
		ticker := time.NewTicker(wsPingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if err := client.sendPing(); err != nil {
					return
				}
			}
		}
	}()

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
	}
}

func (h *Hub) redisLiveKey(nodeID uuid.UUID) (client *redis.Client, key string) {
	h.mu.RLock()
	rc := h.redisClient
	prefix := h.redisPrefix
	h.mu.RUnlock()
	if rc == nil {
		return nil, ""
	}
	if prefix == "" {
		prefix = "fusion"
	}
	return rc, prefix + ":signal:live:" + nodeID.String()
}

func (h *Hub) redisConnField(c *wsClient) string {
	return fmt.Sprintf("%s:%d", h.originID, c.id)
}

func (h *Hub) markRedisConnOpen(c *wsClient) {
	rc, key := h.redisLiveKey(c.nodeID)
	if rc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pipe := rc.Pipeline()
	pipe.HSet(ctx, key, h.redisConnField(c), h.clk.Now().UTC().Unix())
	pipe.Expire(ctx, key, wsLiveTTL)
	_, _ = pipe.Exec(ctx)
}

func (h *Hub) markRedisConnClosed(c *wsClient) {
	rc, key := h.redisLiveKey(c.nodeID)
	if rc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = rc.HDel(ctx, key, h.redisConnField(c)).Err()
}

func (h *Hub) clearRedisLiveNode(nodeID uuid.UUID) {
	rc, key := h.redisLiveKey(nodeID)
	if rc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = rc.Del(ctx, key).Err()
}

// hasLiveRemoteConnection reports whether another replica (or local reconnect) still holds
// an active non-stale signaling WS connection for nodeID in Redis.
func (h *Hub) hasLiveRemoteConnection(nodeID uuid.UUID) bool {
	if h.SubscriberCount(nodeID) > 0 {
		return true
	}
	rc, key := h.redisLiveKey(nodeID)
	if rc == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	entries, err := rc.HGetAll(ctx, key).Result()
	if err != nil || len(entries) == 0 {
		return false
	}
	cutoff := h.clk.Now().UTC().Add(-wsLiveTTL).Unix()
	var staleFields []string
	live := false
	for field, tsStr := range entries {
		var ts int64
		_, _ = fmt.Sscan(tsStr, &ts)
		if ts > 0 && ts < cutoff {
			staleFields = append(staleFields, field)
			continue
		}
		live = true
	}
	if len(staleFields) > 0 {
		_ = rc.HDel(ctx, key, staleFields...).Err()
	}
	return live
}

func (h *Hub) register(nodeID, ownerID uuid.UUID, conn *websocket.Conn) (*wsClient, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextID++
	c := &wsClient{id: h.nextID, nodeID: nodeID, ownerID: ownerID, conn: conn}
	if h.subs[nodeID] == nil {
		h.subs[nodeID] = make(map[uint64]*wsClient)
	}
	h.subs[nodeID][c.id] = c
	return c, len(h.subs[nodeID]) == 1
}

func (h *Hub) unregister(c *wsClient) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m, ok := h.subs[c.nodeID]; ok {
		if _, exists := m[c.id]; !exists {
			return false
		}
		delete(m, c.id)
		if len(m) == 0 {
			delete(h.subs, c.nodeID)
			return true
		}
	}
	return false
}

func extractTokenSubprotocol(r *http.Request) string {
	if proto := r.Header.Get("Sec-WebSocket-Protocol"); proto != "" {
		for _, p := range strings.Split(proto, ",") {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "token.") && len(p) > len("token.") {
				return p
			}
		}
	}
	return ""
}

func extractToken(r *http.Request) string {
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	if proto := extractTokenSubprotocol(r); proto != "" {
		return strings.TrimPrefix(proto, "token.")
	}
	if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
		return q
	}
	return ""
}
