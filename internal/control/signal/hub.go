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
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return c.conn.WriteMessage(websocket.TextMessage, data)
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
		if becameEmpty {
			h.notifyDisconnect(c.nodeID)
		}
	}
	return nil
}

// Disconnect closes all active signaling WS connections for nodeID (e.g. code 1008 on archive
// or user disable) locally and fans out a Redis Pub/Sub disconnect control message to peers.
func (h *Hub) Disconnect(nodeID uuid.UUID, closeCode int) int {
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
		c.closeWithCode(closeCode, "disconnected")
	}
	if len(m) > 0 {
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

	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	client, first := h.register(nodeID, ownerID, conn)
	if first {
		h.notifyConnect(nodeID)
	}
	defer func() {
		becameEmpty := h.unregister(client)
		client.closeWithCode(websocket.CloseNormalClosure, "")
		if becameEmpty {
			h.notifyDisconnect(nodeID)
		}
	}()

	conn.SetPingHandler(func(appData string) error {
		client.wmu.Lock()
		defer client.wmu.Unlock()
		if client.closed {
			return nil
		}
		return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(5*time.Second))
	})

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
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

func extractToken(r *http.Request) string {
	if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
		return q
	}
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	if proto := r.Header.Get("Sec-WebSocket-Protocol"); proto != "" {
		for _, p := range strings.Split(proto, ",") {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "token.") {
				return strings.TrimPrefix(p, "token.")
			}
		}
	}
	return ""
}
