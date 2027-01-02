package mesh

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/FusionSync/fusion-control/internal/control/auth"
	"github.com/FusionSync/fusion-control/internal/control/lease"
	"github.com/FusionSync/fusion-control/internal/control/policy"
	"github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
)

// Sentinel errors for Mesh / Node / Connection services.
var (
	ErrNodeNotFound         = errors.New("mesh: node not found")
	ErrNodeArchived         = errors.New("mesh: node is archived")
	ErrRemoteAccessDisabled = errors.New("mesh: target node has disabled remote access")
	ErrInvalidDERPKey       = errors.New("mesh: invalid DERP Curve25519 public key")
	ErrStaleBoot            = errors.New("mesh: stale boot_id")
	ErrForbidden            = errors.New("mesh: forbidden")
	ErrInvalidInput         = errors.New("mesh: invalid input")
)

// ReadyEvent is emitted whenever a node completes /devicenet/ready.
type ReadyEvent struct {
	NodeID   uuid.UUID
	OwnerID  uuid.UUID
	BootID   string
	Terminal string
}

// WakeResult is returned by a WakeHook when intercepting a signal to an offline/suspended node.
type WakeResult struct {
	Handled    bool
	Waking     bool
	RetryAfter time.Duration
	Rejected   bool
	Reason     string
}

// OnRegisterEvent is emitted whenever a node completes /devicenet/register.
type OnRegisterEvent struct {
	Node  store.Node
	Extra map[string]any
}

// WakeHook is an optional callback registered by an embedded module so dialing an
// offline node can trigger asynchronous wake/activation without coupling L1 to higher layers.
type WakeHook func(ctx context.Context, target store.Node, env signal.Envelope) (WakeResult, error)

// NodeView combines persistent `nodes` columns with live Redis/memory presence metadata.
type NodeView struct {
	ID                uuid.UUID      `json:"id"`
	DeviceNetID       string         `json:"deviceNetId"`
	PublicKey         string         `json:"publicKey"`
	DERPPublicKey     string         `json:"derpPublicKey,omitempty"`
	OwnerID           uuid.UUID      `json:"ownerId"`
	DisplayName       string         `json:"displayName"`
	Capabilities      []string       `json:"capabilities"`
	Status            string         `json:"status"`
	AllowRemoteAccess bool           `json:"allowRemoteAccess"`
	RevocationEpoch   int64          `json:"revocationEpoch"`
	Presence          string         `json:"presence"`
	BootID            string         `json:"bootId,omitempty"`
	Endpoints         []string       `json:"endpoints,omitempty"`
	LastSeenAt        *time.Time     `json:"lastSeenAt,omitempty"`
	Extra             map[string]any `json:"extra,omitempty"`
	CreatedAt         time.Time      `json:"createdAt"`
	UpdatedAt         time.Time      `json:"updatedAt"`
}

// RegisterInput is the decoded input for POST /v1/mesh/devicenet/register.
type RegisterInput struct {
	TerminalID        string
	DeviceNetID       string
	PublicKey         []byte
	DERPPublicKey     string
	AllowRemoteAccess *bool
	Nonce             []byte
	Signature         []byte
	BootID            string
	Kind              string
	DisplayName       string
	Hostname          string
	Capabilities      []string
	Endpoints         []string
	Extra             map[string]any
}

// ListNodesFilter filters GET /v1/nodes.
type ListNodesFilter struct {
	Status      string // "active" | "archived" | "" (all)
	IDs         []uuid.UUID
	OwnerID     *uuid.UUID
	DeviceNetID string
	TerminalID  string
}

// ConnectionSummary aggregates connection_records counts, direct/relay ratios, and average RTT.
type ConnectionSummary struct {
	TotalCount    int64   `json:"totalCount"`
	ActiveCount   int64   `json:"activeCount"`
	ClosedCount   int64   `json:"closedCount"`
	RejectedCount int64   `json:"rejectedCount"`
	DirectCount   int64   `json:"directCount"`
	RelayCount    int64   `json:"relayCount"`
	DirectRate    float64 `json:"directRate"`
	RelayRate     float64 `json:"relayRate"`
	AvgRTTMs      float64 `json:"avgRttMs"`
}

// ConnectionFilter filters GET /v1/connections.
type ConnectionFilter struct {
	Status   string
	NodeID   *uuid.UUID
	PathKind string
	From     *time.Time
	To       *time.Time
	Limit    int
	Offset   int
}

// ConnectionReportInput inserts or updates a connection_records fact row.
type ConnectionReportInput struct {
	ConnectionID  string
	SrcNodeID     uuid.UUID
	SrcOwnerID    uuid.UUID
	DstNodeID     uuid.UUID
	DstOwnerID    uuid.UUID
	ScopeOwnerID  *uuid.UUID
	Capability    string
	PathKind      string
	RelayEndpoint string
	RTTMs         *int
	Status        string
	CloseReason   string
	StartedAt     *time.Time
	EndedAt       *time.Time
}

type challengeEntry struct {
	nonce     []byte
	ownerID   uuid.UUID
	expiresAt time.Time
}

// Service manages `nodes` (never hard-deleted), DeviceNet wire protocol,
// live presence (Redis/memory), signal routing + WakeHook, and `connection_records` audit.
type Service struct {
	db       *gorm.DB
	presence lease.PresenceStore
	policy   *policy.Engine
	hub      *signal.Hub
	clk      clock.Clock

	mu                sync.Mutex
	challenges        map[string]challengeEntry // base64(nonce) -> entry
	wakeHook          WakeHook
	onArchiveHooks    []func(ctx context.Context, node store.Node)
	onReadyHooks      []func(ctx context.Context, ev ReadyEvent)
	onRegisterHooks   []func(ctx context.Context, ev OnRegisterEvent)
	onPresenceHooks   []func(ctx context.Context, nodeID uuid.UUID, prevPresence, nextPresence, bootID string)
	onConnectionHooks []func(ctx context.Context, rec store.ConnectionRecord)
}

// NewService constructs a mesh.Service.
func NewService(db *gorm.DB, presence lease.PresenceStore, pol *policy.Engine, hub *signal.Hub, clk clock.Clock) *Service {
	if clk == nil {
		clk = clock.Real()
	}
	if presence == nil {
		presence = lease.NewMemoryPresence(clk)
	}
	return &Service{
		db:         db,
		presence:   presence,
		policy:     pol,
		hub:        hub,
		clk:        clk,
		challenges: make(map[string]challengeEntry),
	}
}

// SetWakeHook installs the optional Click-to-Wake hook for offline nodes linked to instances.
func (s *Service) SetWakeHook(fn WakeHook) {
	s.mu.Lock()
	s.wakeHook = fn
	s.mu.Unlock()
}

// SetOnArchive installs a callback invoked when a node is archived.
func (s *Service) SetOnArchive(fn func(ctx context.Context, node store.Node)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.onArchiveHooks = append(s.onArchiveHooks, fn)
	s.mu.Unlock()
}

// OnArchive registers a callback invoked whenever a node is archived.
func (s *Service) OnArchive(fn func(ctx context.Context, node store.Node)) {
	s.SetOnArchive(fn)
}

// OnPresenceChange registers a callback invoked when a node transitions presence via SetPresence.
func (s *Service) OnPresenceChange(fn func(ctx context.Context, nodeID uuid.UUID, prevPresence, nextPresence, bootID string)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.onPresenceHooks = append(s.onPresenceHooks, fn)
	s.mu.Unlock()
}

// OnConnection registers a callback invoked whenever a connection_records row is opened or closed.
func (s *Service) OnConnection(fn func(ctx context.Context, rec store.ConnectionRecord)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.onConnectionHooks = append(s.onConnectionHooks, fn)
	s.mu.Unlock()
}

// OnReady registers a callback invoked whenever a node completes /devicenet/ready.
func (s *Service) OnReady(fn func(ctx context.Context, ev ReadyEvent)) {
	s.mu.Lock()
	s.onReadyHooks = append(s.onReadyHooks, fn)
	s.mu.Unlock()
}

// OnRegister registers a callback invoked whenever a node completes /devicenet/register.
func (s *Service) OnRegister(fn func(ctx context.Context, ev OnRegisterEvent)) {
	s.mu.Lock()
	s.onRegisterHooks = append(s.onRegisterHooks, fn)
	s.mu.Unlock()
}

// Challenge issues a single-use 32-byte random nonce (valid 2 minutes).
// Uses the shared ChallengeStore (Redis when configured) so multi-replica deployments
// verify challenges across instances, falling back to in-memory storage otherwise.
func (s *Service) Challenge(ctx context.Context, p auth.Principal) (nonce []byte, expiresAt time.Time, err error) {
	nonce = make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return nil, time.Time{}, err
	}
	now := s.clk.Now().UTC()
	ttl := 2 * time.Minute
	expiresAt = now.Add(ttl)
	key := base64.StdEncoding.EncodeToString(nonce)

	if cs, ok := s.presence.(lease.ChallengeStore); ok {
		payload, _ := json.Marshal(struct {
			OwnerID   uuid.UUID `json:"ownerId"`
			ExpiresAt time.Time `json:"expiresAt"`
		}{
			OwnerID:   p.UserID,
			ExpiresAt: expiresAt,
		})
		if err := cs.SetChallenge(ctx, key, payload, ttl); err != nil {
			return nil, time.Time{}, err
		}
		return nonce, expiresAt, nil
	}

	s.mu.Lock()
	for k, v := range s.challenges {
		if !now.Before(v.expiresAt) {
			delete(s.challenges, k)
		}
	}
	s.challenges[key] = challengeEntry{
		nonce:     nonce,
		ownerID:   p.UserID,
		expiresAt: expiresAt,
	}
	s.mu.Unlock()
	return nonce, expiresAt, nil
}

func (s *Service) consumeChallenge(ctx context.Context, ownerID uuid.UUID, nonce []byte) error {
	key := base64.StdEncoding.EncodeToString(nonce)
	now := s.clk.Now().UTC()

	if cs, ok := s.presence.(lease.ChallengeStore); ok {
		raw, found, err := cs.TakeChallenge(ctx, key)
		if err != nil || !found {
			return ErrBadProof
		}
		var entry struct {
			OwnerID   uuid.UUID `json:"ownerId"`
			ExpiresAt time.Time `json:"expiresAt"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return ErrBadProof
		}
		if !now.Before(entry.ExpiresAt) || entry.OwnerID != ownerID {
			return ErrBadProof
		}
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.challenges[key]
	if !ok {
		return ErrBadProof
	}
	delete(s.challenges, key)
	if !now.Before(entry.expiresAt) || entry.ownerID != ownerID {
		return ErrBadProof
	}
	return nil
}

// Register verifies the Ed25519 signature over a fresh challenge nonce, enforces
// device_net_id == derive(public_key), creates or updates the active `nodes` record,
// caches boot_id/endpoints in PresenceStore, and notifies OnRegister hooks.
func (s *Service) Register(ctx context.Context, p auth.Principal, in RegisterInput) (store.Node, error) {
	derivedID, rawPub, err := VerifyDeviceNetID(in.PublicKey, in.DeviceNetID)
	if err != nil {
		return store.Node{}, err
	}
	if err := s.consumeChallenge(ctx, p.UserID, in.Nonce); err != nil {
		return store.Node{}, err
	}
	if err := VerifyEd25519Proof(rawPub, in.Nonce, in.Signature); err != nil {
		return store.Node{}, err
	}

	caps := in.Capabilities
	if caps == nil {
		caps = []string{}
	}
	capsJSON, _ := json.Marshal(caps)

	extraMap := map[string]any{}
	for k, v := range in.Extra {
		extraMap[k] = v
	}
	if in.TerminalID != "" {
		extraMap["terminal_id"] = in.TerminalID
	}
	if in.Kind != "" {
		extraMap["kind"] = in.Kind
	}
	if in.Hostname != "" {
		extraMap["hostname"] = in.Hostname
	}

	rawDERPKey := strings.TrimSpace(in.DERPPublicKey)
	if rawDERPKey == "" {
		if v, ok := extraMap["derp_public_key"].(string); ok && strings.TrimSpace(v) != "" {
			rawDERPKey = strings.TrimSpace(v)
		} else if v, ok := extraMap["derp_node_key"].(string); ok && strings.TrimSpace(v) != "" {
			rawDERPKey = strings.TrimSpace(v)
		}
	}
	var derpKeyPtr *string
	if rawDERPKey != "" {
		normDERP, nerr := NormalizeDERPPublicKey(rawDERPKey)
		if nerr != nil {
			return store.Node{}, fmt.Errorf("%w: %v", ErrInvalidDERPKey, nerr)
		}
		derpKeyPtr = &normDERP
	}

	var (
		node                store.Node
		accessChanged       bool
		newAllowRemoteState bool
	)
	err = s.db.WithContext(ctx).Where("device_net_id = ?", derivedID).First(&node).Error
	if err == nil {
		if node.Status == store.NodeStatusArchived {
			return store.Node{}, ErrNodeArchived
		}
		if node.OwnerID != p.UserID && !p.IsAdmin() {
			return store.Node{}, ErrForbidden
		}
		mergedExtra := node.ExtraMap()
		for k, v := range extraMap {
			mergedExtra[k] = v
		}
		extraBytes, _ := json.Marshal(mergedExtra)
		disp := node.DisplayName
		if strings.TrimSpace(in.DisplayName) != "" {
			disp = strings.TrimSpace(in.DisplayName)
		}
		updates := map[string]any{
			"public_key":   rawPub,
			"display_name": disp,
			"capabilities": datatypes.JSON(capsJSON),
			"extra":        datatypes.JSON(extraBytes),
			"updated_by":   p.UserID,
			"updated_at":   s.clk.Now().UTC(),
		}
		if derpKeyPtr != nil {
			updates["derp_public_key"] = *derpKeyPtr
		}
		if in.AllowRemoteAccess != nil && *in.AllowRemoteAccess != node.AllowRemoteAccess {
			updates["allow_remote_access"] = *in.AllowRemoteAccess
			accessChanged = true
			newAllowRemoteState = *in.AllowRemoteAccess
			if !*in.AllowRemoteAccess {
				updates["revocation_epoch"] = gorm.Expr("revocation_epoch + 1")
			}
		}
		if uerr := s.db.WithContext(ctx).Model(&node).Updates(updates).Error; uerr != nil {
			return store.Node{}, uerr
		}
		if ferr := s.db.WithContext(ctx).First(&node, "id = ?", node.ID).Error; ferr != nil {
			return store.Node{}, ferr
		}
	} else if errors.Is(err, gorm.ErrRecordNotFound) {
		extraBytes, _ := json.Marshal(extraMap)
		disp := strings.TrimSpace(in.DisplayName)
		if disp == "" {
			disp = strings.TrimSpace(in.Hostname)
		}
		if disp == "" {
			disp = derivedID
		}
		allowRemote := true
		if in.AllowRemoteAccess != nil {
			allowRemote = *in.AllowRemoteAccess
		}
		node = store.Node{
			BaseModel: store.BaseModel{
				CreatedBy: &p.UserID,
				UpdatedBy: &p.UserID,
				Extra:     datatypes.JSON(extraBytes),
			},
			DeviceNetID:       derivedID,
			PublicKey:         rawPub,
			DERPPublicKey:     derpKeyPtr,
			OwnerID:           p.UserID,
			DisplayName:       disp,
			Capabilities:      datatypes.JSON(capsJSON),
			Status:            store.NodeStatusActive,
			AllowRemoteAccess: allowRemote,
			RevocationEpoch:   1,
		}
		// GORM skips zero-value booleans on Create when the struct tag has default:true;
		// force explicit column selection so allow_remote_access=false persists truthfully!
		if cerr := s.db.WithContext(ctx).Create(&node).Error; cerr != nil {
			return store.Node{}, cerr
		}
		if !allowRemote {
			if uerr := s.db.WithContext(ctx).Model(&node).Update("allow_remote_access", false).Error; uerr != nil {
				return store.Node{}, uerr
			}
			node.AllowRemoteAccess = false
		}
	} else {
		return store.Node{}, err
	}

	if accessChanged {
		s.BroadcastNodeAccessChanged(ctx, node, newAllowRemoteState, "register_update")
	}

	// Update live presence cache with fresh boot_id and endpoints.
	bootID := strings.TrimSpace(in.BootID)
	if bootID == "" {
		bootID = store.NewUUIDv7().String()
	}
	prevSt, prevOk, _ := s.presence.GetPresence(ctx, node.ID.String())
	prevPresence := ""
	if prevOk {
		prevPresence = prevSt.Presence
	}
	_ = s.presence.SetPresence(ctx, node.ID.String(), lease.PresenceState{
		Presence:   "online",
		BootID:     bootID,
		Endpoints:  append([]string(nil), in.Endpoints...),
		LastSeenAt: s.clk.Now().UTC(),
	}, 5*time.Minute)
	if prevPresence != "online" {
		s.notifyPresenceChange(ctx, node.ID, prevPresence, "online", bootID)
	}

	s.mu.Lock()
	regHooks := append([]func(context.Context, OnRegisterEvent){}, s.onRegisterHooks...)
	s.mu.Unlock()
	if len(regHooks) > 0 {
		ev := OnRegisterEvent{Node: node, Extra: extraMap}
		for _, fn := range regHooks {
			fn(ctx, ev)
		}
	}

	return node, nil
}

// ResolveNode locates an active node by UUID, device_net_id, or extra.terminal_id.
func (s *Service) ResolveNode(ctx context.Context, identifier string) (store.Node, error) {
	idStr := strings.TrimSpace(identifier)
	if idStr == "" {
		return store.Node{}, ErrNodeNotFound
	}
	var node store.Node
	if uid, err := uuid.Parse(idStr); err == nil {
		if err := s.db.WithContext(ctx).First(&node, "id = ?", uid).Error; err == nil {
			return node, nil
		}
	}
	if err := s.db.WithContext(ctx).Where("device_net_id = ?", idStr).First(&node).Error; err == nil {
		return node, nil
	}
	// Fallback: match extra.terminal_id across active nodes (for DeviceNet wire compat).
	var candidates []store.Node
	if err := s.db.WithContext(ctx).Where("status = ?", store.NodeStatusActive).Find(&candidates).Error; err == nil {
		for _, c := range candidates {
			em := c.ExtraMap()
			if tid, _ := em["terminal_id"].(string); tid == idStr {
				return c, nil
			}
		}
	}
	return store.Node{}, ErrNodeNotFound
}

// VerifyDERPClient checks whether a Tailscale derper Curve25519 NodePublic key belongs to
// a registered, active non-archived node. Fail-closed: malformed, unknown, or archived keys
// always return false.
//
// Lookup order:
//  1. Indexed `nodes.derp_public_key` column on active nodes (O(1) ADR-0004 closure).
//  2. Legacy `nodes.extra["derp_node_key"]` on active nodes.
//  3. When matchMode is empty or "extra_or_pubkey", falls back to exact 32-byte `nodes.public_key`.
func (s *Service) VerifyDERPClient(ctx context.Context, nodePublic, matchMode string) (bool, error) {
	normHex, rawKey, ok := normalizeDERPNodePublic(nodePublic)
	if !ok {
		return false, nil
	}

	// 1. O(1) indexed lookup on dedicated Curve25519 `derp_public_key` column
	// (requires BOTH nodes.status = 'active' AND owning users.status = 'active').
	var exactCount int64
	if err := s.db.WithContext(ctx).Model(&store.Node{}).
		Joins("JOIN users ON users.id = nodes.owner_id").
		Where("nodes.status = ? AND users.status = ? AND nodes.derp_public_key = ?", store.NodeStatusActive, store.UserStatusActive, normHex).
		Count(&exactCount).Error; err != nil {
		return false, err
	}
	if exactCount > 0 {
		return true, nil
	}

	// 2. Backwards-compatible fallback for legacy extra["derp_node_key"] and optional public_key match
	// (also requiring BOTH nodes.status = 'active' AND users.status = 'active').
	var activeNodes []store.Node
	if err := s.db.WithContext(ctx).
		Joins("JOIN users ON users.id = nodes.owner_id").
		Where("nodes.status = ? AND users.status = ?", store.NodeStatusActive, store.UserStatusActive).
		Find(&activeNodes).Error; err != nil {
		return false, err
	}

	allowPubKeyFallback := matchMode == "" || matchMode == "extra_or_pubkey"
	for _, n := range activeNodes {
		em := n.ExtraMap()
		if rawExtra, exists := em["derp_node_key"].(string); exists && strings.TrimSpace(rawExtra) != "" {
			if extraHex, _, valid := normalizeDERPNodePublic(rawExtra); valid && extraHex == normHex {
				return true, nil
			}
		}
		if allowPubKeyFallback && len(rawKey) == 32 && len(n.PublicKey) == 32 && string(n.PublicKey) == string(rawKey) {
			return true, nil
		}
	}
	return false, nil
}

// UpdateEndpoints updates cached multiaddr endpoints (and optional Curve25519 DERP key) if boot_id matches.
func (s *Service) UpdateEndpoints(ctx context.Context, p auth.Principal, identifier, bootID string, endpoints []string, derpPublicKey ...string) error {
	node, err := s.ResolveNode(ctx, identifier)
	if err != nil {
		return err
	}
	if node.Status == store.NodeStatusArchived {
		return ErrNodeArchived
	}
	if node.OwnerID != p.UserID && !p.IsAdmin() {
		return ErrForbidden
	}
	st, ok, _ := s.presence.GetPresence(ctx, node.ID.String())
	if ok && st.BootID != "" && bootID != "" && st.BootID != bootID {
		return ErrStaleBoot
	}
	if len(derpPublicKey) > 0 && strings.TrimSpace(derpPublicKey[0]) != "" {
		normDERP, nerr := NormalizeDERPPublicKey(derpPublicKey[0])
		if nerr != nil {
			return fmt.Errorf("%w: %v", ErrInvalidDERPKey, nerr)
		}
		if err := s.db.WithContext(ctx).Model(&node).Updates(map[string]any{
			"derp_public_key": normDERP,
			"updated_by":      p.UserID,
			"updated_at":      s.clk.Now().UTC(),
		}).Error; err != nil {
			return err
		}
	}
	st.Endpoints = append([]string(nil), endpoints...)
	if bootID != "" {
		st.BootID = bootID
	}
	st.LastSeenAt = s.clk.Now().UTC()
	return s.presence.SetPresence(ctx, node.ID.String(), st, 5*time.Minute)
}

// Ready marks a node online if boot_id matches current boot generation, refreshes presence TTL,
// optionally updates Curve25519 DERP public key, and notifies Ready hooks (flushing held Click-to-Wake signals).
func (s *Service) Ready(ctx context.Context, p auth.Principal, identifier, bootID string, derpPublicKey ...string) (store.Node, error) {
	node, err := s.ResolveNode(ctx, identifier)
	if err != nil {
		return store.Node{}, err
	}
	if node.Status == store.NodeStatusArchived {
		return store.Node{}, ErrNodeArchived
	}
	if node.OwnerID != p.UserID && !p.IsAdmin() {
		return store.Node{}, ErrForbidden
	}
	st, ok, _ := s.presence.GetPresence(ctx, node.ID.String())
	if ok && st.BootID != "" && bootID != "" && st.BootID != bootID {
		return store.Node{}, ErrStaleBoot
	}
	prevPresence := ""
	if ok {
		prevPresence = st.Presence
	}
	if len(derpPublicKey) > 0 && strings.TrimSpace(derpPublicKey[0]) != "" {
		normDERP, nerr := NormalizeDERPPublicKey(derpPublicKey[0])
		if nerr != nil {
			return store.Node{}, fmt.Errorf("%w: %v", ErrInvalidDERPKey, nerr)
		}
		if err := s.db.WithContext(ctx).Model(&node).Updates(map[string]any{
			"derp_public_key": normDERP,
			"updated_by":      p.UserID,
			"updated_at":      s.clk.Now().UTC(),
		}).Error; err != nil {
			return store.Node{}, err
		}
		node.DERPPublicKey = &normDERP
	}
	if bootID != "" {
		st.BootID = bootID
	}
	st.Presence = "online"
	st.LastSeenAt = s.clk.Now().UTC()
	if err := s.presence.SetPresence(ctx, node.ID.String(), st, 5*time.Minute); err != nil {
		return store.Node{}, err
	}
	if prevPresence != "online" {
		s.notifyPresenceChange(ctx, node.ID, prevPresence, "online", st.BootID)
	}

	ev := ReadyEvent{
		NodeID:   node.ID,
		OwnerID:  node.OwnerID,
		BootID:   st.BootID,
		Terminal: terminalAlias(node),
	}
	s.mu.Lock()
	hooks := append([]func(context.Context, ReadyEvent){}, s.onReadyHooks...)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn(ctx, ev)
	}
	return node, nil
}

// MarkOffline marks a node offline in the live presence store.
func (s *Service) MarkOffline(ctx context.Context, p auth.Principal, identifier string) error {
	node, err := s.ResolveNode(ctx, identifier)
	if err != nil {
		return err
	}
	if node.OwnerID != p.UserID && !p.IsAdmin() {
		return ErrForbidden
	}
	return s.SetPresence(ctx, node.ID, "offline", "")
}

// SetPresence updates a node's live presence state (used by instance suspend/wake/stop).
func (s *Service) SetPresence(ctx context.Context, nodeID uuid.UUID, presence, bootID string) error {
	st, ok, _ := s.presence.GetPresence(ctx, nodeID.String())
	prevPresence := ""
	if ok {
		prevPresence = st.Presence
	}
	st.Presence = presence
	if bootID != "" {
		st.BootID = bootID
	}
	st.LastSeenAt = s.clk.Now().UTC()
	ttl := 24 * time.Hour
	if presence == "online" {
		ttl = 5 * time.Minute
	}
	if err := s.presence.SetPresence(ctx, nodeID.String(), st, ttl); err != nil {
		return err
	}
	if prevPresence != presence {
		s.notifyPresenceChange(ctx, nodeID, prevPresence, presence, st.BootID)
	}
	return nil
}

func (s *Service) notifyPresenceChange(ctx context.Context, nodeID uuid.UUID, prevPresence, nextPresence, bootID string) {
	s.mu.Lock()
	hooks := append([]func(context.Context, uuid.UUID, string, string, string){}, s.onPresenceHooks...)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn(ctx, nodeID, prevPresence, nextPresence, bootID)
	}
}

// VerifyWSConnection validates during /v1/signal/ws upgrade that both the target node
// (status == 'active') and its owning user (status == 'active') are active.
func (s *Service) VerifyWSConnection(ctx context.Context, nodeID, ownerID uuid.UUID) error {
	var n store.Node
	if err := s.db.WithContext(ctx).First(&n, "id = ?", nodeID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNodeNotFound
		}
		return err
	}
	if n.Status != store.NodeStatusActive {
		return ErrNodeArchived
	}
	if ownerID != uuid.Nil && n.OwnerID != ownerID {
		return ErrForbidden
	}
	var u store.User
	if err := s.db.WithContext(ctx).First(&u, "id = ?", n.OwnerID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return auth.ErrUserNotFound
		}
		return err
	}
	if u.Status != store.UserStatusActive {
		return auth.ErrUserDisabled
	}
	return nil
}

// DisconnectUserNodes immediately severs all active /v1/signal/ws connections for every
// node owned by userID (including Redis Pub/Sub cross-replica fan-out) and marks them offline.
func (s *Service) DisconnectUserNodes(ctx context.Context, userID uuid.UUID, closeCode int) int {
	if userID == uuid.Nil {
		return 0
	}
	if closeCode <= 0 {
		closeCode = websocket.ClosePolicyViolation
	}
	var nodes []store.Node
	if err := s.db.WithContext(ctx).Select("id").Where("owner_id = ?", userID).Find(&nodes).Error; err != nil {
		return 0
	}
	total := 0
	for _, n := range nodes {
		if s.hub != nil {
			total += s.hub.Disconnect(n.ID, closeCode)
		}
		_ = s.SetPresence(ctx, n.ID, "offline", "")
	}
	return total
}

// NodeStatusCounts returns total node counts partitioned by status (for /metrics).
func (s *Service) NodeStatusCounts(ctx context.Context) (active, archived int64, err error) {
	if err = s.db.WithContext(ctx).Model(&store.Node{}).Where("status = ?", store.NodeStatusActive).Count(&active).Error; err != nil {
		return 0, 0, err
	}
	if err = s.db.WithContext(ctx).Model(&store.Node{}).Where("status = ?", store.NodeStatusArchived).Count(&archived).Error; err != nil {
		return 0, 0, err
	}
	return active, archived, nil
}

// GetPresence retrieves a node's live presence state.
func (s *Service) GetPresence(ctx context.Context, nodeID uuid.UUID) lease.PresenceState {
	st, ok, _ := s.presence.GetPresence(ctx, nodeID.String())
	if !ok {
		return lease.PresenceState{Presence: "offline"}
	}
	return st
}

// GetNode fetches a node by UUID with authorization check.
func (s *Service) GetNode(ctx context.Context, p auth.Principal, id uuid.UUID) (NodeView, error) {
	var n store.Node
	if err := s.db.WithContext(ctx).First(&n, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return NodeView{}, ErrNodeNotFound
		}
		return NodeView{}, err
	}
	if !p.IsAdmin() && n.OwnerID != p.UserID {
		dec, err := s.policy.Evaluate(ctx, policy.EvalRequest{
			SubjectID:    p.UserID,
			Domain:       "mesh",
			ResourceType: store.PolicyResourceNode,
			ResourceID:   n.ID.String(),
			OwnerID:      n.OwnerID,
			Action:       "connect",
		})
		if err != nil || !dec.Allowed {
			return NodeView{}, ErrForbidden
		}
	}
	return s.ToNodeView(ctx, n), nil
}

// ListNodes returns nodes matching filter scoped to caller's visibility (own + policy-allowed, or all for admin).
func (s *Service) ListNodes(ctx context.Context, p auth.Principal, f ListNodesFilter) ([]NodeView, error) {
	tx := s.db.WithContext(ctx).Model(&store.Node{})
	if f.Status != "" {
		tx = tx.Where("status = ?", f.Status)
	}
	if len(f.IDs) > 0 {
		tx = tx.Where("id IN ?", f.IDs)
	}
	if f.OwnerID != nil {
		tx = tx.Where("owner_id = ?", *f.OwnerID)
	}
	if dn := strings.TrimSpace(f.DeviceNetID); dn != "" {
		tx = tx.Where("device_net_id = ?", dn)
	}
	var rows []store.Node
	if err := tx.Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, err
	}

	termFilter := strings.TrimSpace(f.TerminalID)
	var out []NodeView
	for _, n := range rows {
		if termFilter != "" {
			tid, _ := n.ExtraMap()["terminal_id"].(string)
			if tid != termFilter {
				continue
			}
		}
		if !p.IsAdmin() && n.OwnerID != p.UserID {
			if n.Status != store.NodeStatusActive {
				continue
			}
			dec, err := s.policy.Evaluate(ctx, policy.EvalRequest{
				SubjectID:    p.UserID,
				Domain:       "mesh",
				ResourceType: store.PolicyResourceNode,
				ResourceID:   n.ID.String(),
				OwnerID:      n.OwnerID,
				Action:       "connect",
			})
			if err != nil || !dec.Allowed {
				continue
			}
		}
		out = append(out, s.ToNodeView(ctx, n))
	}
	if out == nil {
		out = []NodeView{}
	}
	return out, nil
}

// UpdateNodeInput carries mutable fields for PATCH /v1/nodes/:id.
type UpdateNodeInput struct {
	DisplayName       *string
	Capabilities      []string
	AllowRemoteAccess *bool
	DERPPublicKey     *string
	Extra             map[string]any
}

// UpdateNode patches display_name, capabilities, allow_remote_access, derp_public_key, and/or extra on a node.
func (s *Service) UpdateNode(ctx context.Context, p auth.Principal, id uuid.UUID, in UpdateNodeInput) (NodeView, error) {
	var n store.Node
	if err := s.db.WithContext(ctx).First(&n, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return NodeView{}, ErrNodeNotFound
		}
		return NodeView{}, err
	}
	if n.OwnerID != p.UserID && !p.IsAdmin() {
		return NodeView{}, ErrForbidden
	}
	if n.Status == store.NodeStatusArchived {
		return NodeView{}, ErrNodeArchived
	}
	updates := map[string]any{
		"updated_by": p.UserID,
		"updated_at": s.clk.Now().UTC(),
	}
	if in.DisplayName != nil {
		updates["display_name"] = strings.TrimSpace(*in.DisplayName)
	}
	if in.Capabilities != nil {
		raw, _ := json.Marshal(in.Capabilities)
		updates["capabilities"] = datatypes.JSON(raw)
	}
	if in.DERPPublicKey != nil {
		trimmed := strings.TrimSpace(*in.DERPPublicKey)
		if trimmed == "" {
			updates["derp_public_key"] = nil
		} else {
			normDERP, nerr := NormalizeDERPPublicKey(trimmed)
			if nerr != nil {
				return NodeView{}, fmt.Errorf("%w: %v", ErrInvalidDERPKey, nerr)
			}
			updates["derp_public_key"] = normDERP
		}
	}
	accessChanged := false
	nextAllow := n.AllowRemoteAccess
	if in.AllowRemoteAccess != nil && *in.AllowRemoteAccess != n.AllowRemoteAccess {
		accessChanged = true
		nextAllow = *in.AllowRemoteAccess
		updates["allow_remote_access"] = nextAllow
		if !nextAllow {
			updates["revocation_epoch"] = gorm.Expr("revocation_epoch + 1")
		}
	}
	if in.Extra != nil {
		merged := n.ExtraMap()
		for k, v := range in.Extra {
			merged[k] = v
		}
		raw, _ := json.Marshal(merged)
		updates["extra"] = datatypes.JSON(raw)
	}
	if err := s.db.WithContext(ctx).Model(&n).Updates(updates).Error; err != nil {
		return NodeView{}, err
	}
	if err := s.db.WithContext(ctx).First(&n, "id = ?", id).Error; err != nil {
		return NodeView{}, err
	}
	if accessChanged {
		s.BroadcastNodeAccessChanged(ctx, n, nextAllow, "node_access_updated")
	}
	return s.ToNodeView(ctx, n), nil
}

// SetNodeRemoteAccess updates a node's persisted allow_remote_access flag (owner or admin),
// bumping revocation_epoch and broadcasting real-time node.access_changed events when changed.
func (s *Service) SetNodeRemoteAccess(ctx context.Context, p auth.Principal, id uuid.UUID, allow bool) (NodeView, error) {
	return s.UpdateNode(ctx, p, id, UpdateNodeInput{AllowRemoteAccess: &allow})
}

// ArchiveNode marks a node status='archived' — NEVER hard-deleting the row!
// Bumps revocation_epoch, broadcasts real-time node.access_changed to peers,
// immediately severs active signaling WebSocket connections (1008), and invokes onArchive hook.
func (s *Service) ArchiveNode(ctx context.Context, actorID uuid.UUID, isAdmin bool, id uuid.UUID) (NodeView, error) {
	var n store.Node
	if err := s.db.WithContext(ctx).First(&n, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return NodeView{}, ErrNodeNotFound
		}
		return NodeView{}, err
	}
	if n.OwnerID != actorID && !isAdmin {
		return NodeView{}, ErrForbidden
	}
	if err := s.db.WithContext(ctx).Model(&n).Updates(map[string]any{
		"status":              store.NodeStatusArchived,
		"allow_remote_access": false,
		"revocation_epoch":    gorm.Expr("revocation_epoch + 1"),
		"updated_by":          actorID,
		"updated_at":          s.clk.Now().UTC(),
	}).Error; err != nil {
		return NodeView{}, err
	}
	if err := s.db.WithContext(ctx).First(&n, "id = ?", id).Error; err != nil {
		return NodeView{}, err
	}
	_ = s.SetPresence(ctx, n.ID, "offline", "")
	s.BroadcastNodeAccessChanged(ctx, n, false, "node_archived")
	if s.hub != nil {
		s.hub.Disconnect(n.ID, websocket.ClosePolicyViolation)
	}
	s.mu.Lock()
	archiveHooks := append([]func(context.Context, store.Node){}, s.onArchiveHooks...)
	s.mu.Unlock()
	for _, cb := range archiveHooks {
		cb(ctx, n)
	}
	return s.ToNodeView(ctx, n), nil
}

func isReservedControlPlaneSignalKind(kind string) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" {
		return false
	}
	if k == SignalKindPolicyRevoked || k == SignalKindNodeAccessChanged {
		return true
	}
	return strings.HasPrefix(k, "control.") || strings.HasPrefix(k, "system.")
}

// SendSignal evaluates policy_rules (domain='mesh', action='connect'), enforces truthful
// allow_remote_access, rejects reserved control-plane signal kinds and spoofed source identities,
// checks WakeHook for offline/suspended nodes linked via instances.node_id,
// and delivers over WebSocket Hub.
func (s *Service) SendSignal(ctx context.Context, p auth.Principal, fromIdent, toIdent, toBootID, kind string, payload json.RawMessage) (WakeResult, error) {
	if isReservedControlPlaneSignalKind(kind) {
		return WakeResult{Rejected: true, Reason: "reserved_signal_kind"}, fmt.Errorf("%w: reserved control-plane signal kind %q", ErrForbidden, strings.TrimSpace(kind))
	}

	fromTrim := strings.TrimSpace(fromIdent)
	if fromTrim == "" || strings.EqualFold(fromTrim, "control-plane") {
		return WakeResult{Rejected: true, Reason: "invalid_source_node"}, fmt.Errorf("%w: invalid source node identity", ErrForbidden)
	}
	srcNode, serr := s.ResolveNode(ctx, fromTrim)
	if serr != nil {
		return WakeResult{Rejected: true, Reason: "unknown_source_node"}, fmt.Errorf("%w: source node not found", ErrForbidden)
	}
	if srcNode.Status != store.NodeStatusActive {
		return WakeResult{Rejected: true, Reason: "source_node_archived"}, ErrNodeArchived
	}
	if srcNode.OwnerID != p.UserID {
		return WakeResult{Rejected: true, Reason: "source_node_not_owned"}, fmt.Errorf("%w: source node is not owned by caller", ErrForbidden)
	}

	target, err := s.ResolveNode(ctx, toIdent)
	if err != nil {
		return WakeResult{}, ErrNodeNotFound
	}
	if target.Status == store.NodeStatusArchived {
		return WakeResult{}, ErrNodeArchived
	}
	if !target.AllowRemoteAccess {
		return WakeResult{Rejected: true, Reason: "remote_access_disabled"}, ErrRemoteAccessDisabled
	}

	// Enforce 4 Policy Iron Laws (Deny overrides even for owner; non-owner requires Allow).
	dec, err := s.policy.Evaluate(ctx, policy.EvalRequest{
		SubjectID:    p.UserID,
		Domain:       "mesh",
		ResourceType: store.PolicyResourceNode,
		ResourceID:   target.ID.String(),
		OwnerID:      target.OwnerID,
		Action:       "connect",
	})
	if err != nil {
		return WakeResult{}, err
	}
	if !dec.Allowed {
		return WakeResult{Rejected: true, Reason: dec.Reason}, fmt.Errorf("%w: %s", ErrForbidden, dec.Reason)
	}

	env := signal.Envelope{
		From:         fromIdent,
		To:           toIdent,
		TargetBootID: toBootID,
		Kind:         kind,
		Payload:      payload,
		CreatedAt:    s.clk.Now().UTC(),
	}

	st := s.GetPresence(ctx, target.ID)
	if st.Presence != "online" {
		s.mu.Lock()
		hook := s.wakeHook
		s.mu.Unlock()
		if hook != nil {
			wr, werr := hook(ctx, target, env)
			if werr != nil {
				return wr, werr
			}
			if wr.Handled {
				return wr, nil
			}
		}
	}

	if s.hub != nil {
		if err := s.hub.Publish(ctx, target.ID, env); err != nil {
			return WakeResult{}, err
		}
	}
	return WakeResult{}, nil
}

// ListMeshDevices returns active nodes visible to caller in DeviceNet wire format (`meshv1.Device`).
func (s *Service) ListMeshDevices(ctx context.Context, p auth.Principal) ([]meshv1.Device, error) {
	views, err := s.ListNodes(ctx, p, ListNodesFilter{Status: store.NodeStatusActive})
	if err != nil {
		return nil, err
	}
	out := make([]meshv1.Device, 0, len(views))
	for _, v := range views {
		termID := v.ID.String()
		kind := "desktop"
		hostname := v.DisplayName
		if v.Extra != nil {
			if t, ok := v.Extra["terminal_id"].(string); ok && t != "" {
				termID = t
			}
			if k, ok := v.Extra["kind"].(string); ok && k != "" {
				kind = k
			}
			if h, ok := v.Extra["hostname"].(string); ok && h != "" {
				hostname = h
			}
		}
		out = append(out, meshv1.Device{
			NodeID:            v.ID.String(),
			TerminalID:        termID,
			DeviceNetID:       v.DeviceNetID,
			PublicKey:         v.PublicKey,
			DERPPublicKey:     v.DERPPublicKey,
			OwnerUserID:       v.OwnerID.String(),
			IsOwned:           v.OwnerID == p.UserID,
			Kind:              kind,
			DisplayName:       v.DisplayName,
			Hostname:          hostname,
			Capabilities:      v.Capabilities,
			Online:            v.Presence == "online",
			Presence:          v.Presence,
			AllowRemoteAccess: v.AllowRemoteAccess,
			RevocationEpoch:   v.RevocationEpoch,
			GrantedPolicies:   s.grantedPoliciesForPeer(ctx, p.UserID, v.ID),
			Endpoints:         v.Endpoints,
		})
	}
	return out, nil
}

// ToNodeView enriches a persistent store.Node with live presence metadata.
func (s *Service) ToNodeView(ctx context.Context, n store.Node) NodeView {
	st := s.GetPresence(ctx, n.ID)
	var lastSeen *time.Time
	if !st.LastSeenAt.IsZero() {
		t := st.LastSeenAt
		lastSeen = &t
	}
	caps := n.CapabilityList()
	if caps == nil {
		caps = []string{}
	}
	var derpPub string
	if n.DERPPublicKey != nil {
		derpPub = *n.DERPPublicKey
	}
	epoch := n.RevocationEpoch
	if epoch <= 0 {
		epoch = 1
	}
	return NodeView{
		ID:                n.ID,
		DeviceNetID:       n.DeviceNetID,
		PublicKey:         base64.StdEncoding.EncodeToString(n.PublicKey),
		DERPPublicKey:     derpPub,
		OwnerID:           n.OwnerID,
		DisplayName:       n.DisplayName,
		Capabilities:      caps,
		Status:            n.Status,
		AllowRemoteAccess: n.AllowRemoteAccess,
		RevocationEpoch:   epoch,
		Presence:          st.Presence,
		BootID:            st.BootID,
		Endpoints:         st.Endpoints,
		LastSeenAt:        lastSeen,
		Extra:             n.ExtraMap(),
		CreatedAt:         n.CreatedAt,
		UpdatedAt:         n.UpdatedAt,
	}
}

// -----------------------------------------------------------------------------
// Real Connection Audit (`connection_records` partitioned fact table)
// -----------------------------------------------------------------------------

// RecordConnection inserts a new connection_records row or updates an existing active
// connection_id when closing it.
func (s *Service) RecordConnection(ctx context.Context, in ConnectionReportInput) (store.ConnectionRecord, error) {
	in.ConnectionID = strings.TrimSpace(in.ConnectionID)
	if in.ConnectionID == "" {
		in.ConnectionID = "conn_" + store.NewUUIDv7().String()
	}
	if in.PathKind == "" {
		in.PathKind = store.PathKindP2P
	}
	if in.PathKind != store.PathKindLAN &&
		in.PathKind != store.PathKindP2P &&
		in.PathKind != store.PathKindTURN &&
		in.PathKind != store.PathKindDERP &&
		in.PathKind != store.PathKindRelay {
		return store.ConnectionRecord{}, fmt.Errorf("%w: invalid path_kind %q", ErrInvalidInput, in.PathKind)
	}
	if in.Status == "" {
		in.Status = store.ConnStatusActive
	}
	if in.Status != store.ConnStatusActive && in.Status != store.ConnStatusClosed && in.Status != store.ConnStatusRejected {
		return store.ConnectionRecord{}, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, in.Status)
	}

	now := s.clk.Now().UTC()

	// If closing an existing active connection_id, update that row in place (preserving started_at partition key).
	if in.Status == store.ConnStatusClosed {
		var existing store.ConnectionRecord
		q := s.db.WithContext(ctx).Where("connection_id = ?", in.ConnectionID)
		if in.ScopeOwnerID != nil {
			q = q.Where("src_owner_id = ? OR dst_owner_id = ?", *in.ScopeOwnerID, *in.ScopeOwnerID)
		}
		err := q.Order("started_at DESC").First(&existing).Error
		if err == nil {
			ended := now
			if in.EndedAt != nil {
				ended = in.EndedAt.UTC()
			}
			updates := map[string]any{
				"status":       store.ConnStatusClosed,
				"close_reason": in.CloseReason,
				"ended_at":     &ended,
			}
			if in.RTTMs != nil {
				updates["rtt_ms"] = in.RTTMs
			}
			if in.RelayEndpoint != "" {
				updates["relay_endpoint"] = in.RelayEndpoint
			}
			updateQ := s.db.WithContext(ctx).Model(&store.ConnectionRecord{}).
				Where("id = ? AND started_at = ?", existing.ID, existing.StartedAt)
			if in.ScopeOwnerID != nil {
				updateQ = updateQ.Where("src_owner_id = ? OR dst_owner_id = ?", *in.ScopeOwnerID, *in.ScopeOwnerID)
			}
			if uerr := updateQ.Updates(updates).Error; uerr != nil {
				return store.ConnectionRecord{}, uerr
			}
			existing.Status = store.ConnStatusClosed
			existing.CloseReason = in.CloseReason
			existing.EndedAt = &ended
			if in.RTTMs != nil {
				existing.RTTMs = in.RTTMs
			}
			s.notifyConnection(ctx, existing)
			return existing, nil
		}
		if in.ScopeOwnerID != nil && errors.Is(err, gorm.ErrRecordNotFound) {
			var otherCount int64
			if cerr := s.db.WithContext(ctx).Model(&store.ConnectionRecord{}).
				Where("connection_id = ?", in.ConnectionID).
				Count(&otherCount).Error; cerr == nil && otherCount > 0 {
				return store.ConnectionRecord{}, fmt.Errorf("%w: cannot close another user's connection", ErrForbidden)
			}
		}
	}

	startedAt := now
	if in.StartedAt != nil && !in.StartedAt.IsZero() {
		startedAt = in.StartedAt.UTC()
	}
	endedAt := in.EndedAt
	if in.Status == store.ConnStatusClosed && endedAt == nil {
		t := now
		endedAt = &t
	}
	rec := store.ConnectionRecord{
		ID:            store.NewUUIDv7(),
		StartedAt:     startedAt,
		ConnectionID:  in.ConnectionID,
		SrcNodeID:     in.SrcNodeID,
		SrcOwnerID:    in.SrcOwnerID,
		DstNodeID:     in.DstNodeID,
		DstOwnerID:    in.DstOwnerID,
		Capability:    in.Capability,
		PathKind:      in.PathKind,
		RelayEndpoint: in.RelayEndpoint,
		RTTMs:         in.RTTMs,
		Status:        in.Status,
		CloseReason:   in.CloseReason,
		EndedAt:       endedAt,
	}
	if err := s.db.WithContext(ctx).Create(&rec).Error; err != nil {
		return store.ConnectionRecord{}, err
	}
	s.notifyConnection(ctx, rec)
	return rec, nil
}

func (s *Service) notifyConnection(ctx context.Context, rec store.ConnectionRecord) {
	s.mu.Lock()
	hooks := append([]func(context.Context, store.ConnectionRecord){}, s.onConnectionHooks...)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn(ctx, rec)
	}
}

// ReportMeshAudit translates DeviceNet wire `meshv1.AuditReport` into a genuine `connection_records` write.
func (s *Service) ReportMeshAudit(ctx context.Context, p auth.Principal, rep meshv1.AuditReport) (store.ConnectionRecord, error) {
	var detail struct {
		ConnectionID  string `json:"connection_id"`
		PeerID        string `json:"peer_id"`
		DstNodeID     string `json:"dst_node_id"`
		Capability    string `json:"capability"`
		PathKind      string `json:"path_kind"`
		RelayEndpoint string `json:"relay_endpoint"`
		RTTMs         *int   `json:"rtt_ms"`
		CloseReason   string `json:"close_reason"`
		Reason        string `json:"reason"`
	}
	if len(rep.Detail) > 0 {
		_ = json.Unmarshal(rep.Detail, &detail)
	}

	srcNode, err := s.ResolveNode(ctx, rep.TerminalID)
	srcID, srcOwner := uuid.Nil, p.UserID
	if !p.IsAdmin() {
		if err != nil || srcNode.OwnerID != p.UserID {
			return store.ConnectionRecord{}, fmt.Errorf("%w: source node is not owned by caller", ErrForbidden)
		}
		srcID = srcNode.ID
		srcOwner = p.UserID
	} else if err == nil {
		srcID = srcNode.ID
		srcOwner = srcNode.OwnerID
	}

	dstIdent := detail.DstNodeID
	if dstIdent == "" {
		dstIdent = detail.PeerID
	}
	dstID, dstOwner := srcID, srcOwner
	if dstIdent != "" {
		if dstNode, derr := s.ResolveNode(ctx, dstIdent); derr == nil {
			dstID = dstNode.ID
			dstOwner = dstNode.OwnerID
		} else if parsed, perr := uuid.Parse(dstIdent); perr == nil {
			dstID = parsed
			if !p.IsAdmin() {
				dstOwner = uuid.Nil
			}
		}
	}

	var scopeOwner *uuid.UUID
	if !p.IsAdmin() {
		uid := p.UserID
		scopeOwner = &uid
	}

	status := store.ConnStatusActive
	evLower := strings.ToLower(strings.TrimSpace(rep.Event))
	switch {
	case strings.Contains(evLower, "close") || strings.Contains(evLower, "disconnect") || strings.Contains(evLower, "end"):
		status = store.ConnStatusClosed
	case strings.Contains(evLower, "reject") || strings.Contains(evLower, "deny") || strings.Contains(evLower, "fail"):
		status = store.ConnStatusRejected
	}

	reason := detail.CloseReason
	if reason == "" {
		reason = detail.Reason
	}
	var startedAt *time.Time
	if !rep.At.IsZero() {
		t := rep.At.UTC()
		startedAt = &t
	}
	return s.RecordConnection(ctx, ConnectionReportInput{
		ConnectionID:  detail.ConnectionID,
		SrcNodeID:     srcID,
		SrcOwnerID:    srcOwner,
		DstNodeID:     dstID,
		DstOwnerID:    dstOwner,
		ScopeOwnerID:  scopeOwner,
		Capability:    detail.Capability,
		PathKind:      detail.PathKind,
		RelayEndpoint: detail.RelayEndpoint,
		RTTMs:         detail.RTTMs,
		Status:        status,
		CloseReason:   reason,
		StartedAt:     startedAt,
	})
}

// ListConnections queries real `connection_records` with pagination and filters.
func (s *Service) ListConnections(ctx context.Context, p auth.Principal, f ConnectionFilter) ([]store.ConnectionRecord, int64, error) {
	tx := s.db.WithContext(ctx).Model(&store.ConnectionRecord{})
	if !p.IsAdmin() {
		tx = tx.Where("src_owner_id = ? OR dst_owner_id = ?", p.UserID, p.UserID)
	}
	if f.Status != "" {
		tx = tx.Where("status = ?", f.Status)
	}
	if f.NodeID != nil && *f.NodeID != uuid.Nil {
		tx = tx.Where("src_node_id = ? OR dst_node_id = ?", *f.NodeID, *f.NodeID)
	}
	if f.PathKind != "" {
		tx = tx.Where("path_kind = ?", f.PathKind)
	}
	if f.From != nil {
		tx = tx.Where("started_at >= ?", f.From.UTC())
	}
	if f.To != nil {
		tx = tx.Where("started_at <= ?", f.To.UTC())
	}

	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var rows []store.ConnectionRecord
	if err := tx.Order("started_at DESC").Limit(limit).Offset(offset).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	if rows == nil {
		rows = []store.ConnectionRecord{}
	}
	return rows, total, nil
}

// SummarizeConnections computes aggregate connection metrics over connection_records.
func (s *Service) SummarizeConnections(ctx context.Context, p auth.Principal, f ConnectionFilter) (ConnectionSummary, error) {
	tx := s.db.WithContext(ctx).Model(&store.ConnectionRecord{})
	if !p.IsAdmin() {
		tx = tx.Where("src_owner_id = ? OR dst_owner_id = ?", p.UserID, p.UserID)
	}
	if f.NodeID != nil && *f.NodeID != uuid.Nil {
		tx = tx.Where("src_node_id = ? OR dst_node_id = ?", *f.NodeID, *f.NodeID)
	}
	if f.From != nil {
		tx = tx.Where("started_at >= ?", f.From.UTC())
	}
	if f.To != nil {
		tx = tx.Where("started_at <= ?", f.To.UTC())
	}

	var rows []store.ConnectionRecord
	if err := tx.Select("status, path_kind, rtt_ms").Find(&rows).Error; err != nil {
		return ConnectionSummary{}, err
	}

	var (
		sum      ConnectionSummary
		rttTotal int64
		rttCount int64
	)
	for _, r := range rows {
		sum.TotalCount++
		switch r.Status {
		case store.ConnStatusActive:
			sum.ActiveCount++
		case store.ConnStatusClosed:
			sum.ClosedCount++
		case store.ConnStatusRejected:
			sum.RejectedCount++
		}
		switch r.PathKind {
		case store.PathKindLAN, store.PathKindP2P:
			sum.DirectCount++
		case store.PathKindDERP, store.PathKindTURN, store.PathKindRelay:
			sum.RelayCount++
		}
		if r.RTTMs != nil {
			rttTotal += int64(*r.RTTMs)
			rttCount++
		}
	}
	if sum.TotalCount > 0 {
		sum.DirectRate = float64(sum.DirectCount) / float64(sum.TotalCount)
		sum.RelayRate = float64(sum.RelayCount) / float64(sum.TotalCount)
	}
	if rttCount > 0 {
		sum.AvgRTTMs = float64(rttTotal) / float64(rttCount)
	}
	return sum, nil
}

func terminalAlias(n store.Node) string {
	if t, ok := n.ExtraMap()["terminal_id"].(string); ok && t != "" {
		return t
	}
	return n.ID.String()
}
