package compute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/FusionSync/harness-control/internal/pkg/clock"
	"github.com/FusionSync/harness-control/pkg/server"
)

var (
	ErrNotFound  = errors.New("compute: instance not found")
	ErrForbidden = errors.New("compute: forbidden")
	ErrConflict  = errors.New("compute: lease epoch CAS conflict")
	ErrLeaseHeld = errors.New("compute: instance lease already held")
)

// CreateInput creates a new `instances` row.
type CreateInput struct {
	OwnerID      uuid.UUID
	NodeID       *uuid.UUID // optional loose link (zero DB FK!)
	Provider     string
	DesiredState string
	Spec         InstanceSpec
	Extra        map[string]any
	StartNow     bool
}

// ListFilter filters GET /v1/instances.
type ListFilter struct {
	OwnerID  *uuid.UUID
	Phase    string
	Provider string
}

// InstanceView is the API representation of a compute instance.
type InstanceView struct {
	ID           uuid.UUID      `json:"id"`
	OwnerID      uuid.UUID      `json:"ownerId"`
	NodeID       *uuid.UUID     `json:"nodeId,omitempty"`
	Provider     string         `json:"provider"`
	ProviderRef  string         `json:"providerRef"`
	DesiredState string         `json:"desiredState"`
	Phase        string         `json:"phase"`
	LeaseEpoch   int64          `json:"leaseEpoch"`
	Spec         InstanceSpec   `json:"spec"`
	TunnelBase   string         `json:"tunnelBase"`
	Extra        map[string]any `json:"extra,omitempty"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
}

type activeLease struct {
	key   string
	owner string
	epoch int64
}

type pendingSignal struct {
	env       server.SignalEnvelope
	prevBoot  string
	expiresAt time.Time
}

type wakeFlight struct {
	done      chan struct{}
	placement Placement
	err       error
}

// Service manages `instances` lifecycle, single-writer Redis/memory leases + DB CAS epoch fencing,
// Click-to-Wake (`WakeHook`) via loose `instances.node_id` lookup, and archival of linked nodes on delete.
type Service struct {
	db            *gorm.DB
	providers     *ProviderRegistry
	hosts         *HostRegistry
	publicBaseURL string
	leaseTTL      time.Duration
	wakeHoldTTL   time.Duration
	wakeRetry     time.Duration
	clk           clock.Clock

	// Bridges provided by harness-control's pkg/server.RouteContext
	evalPolicy      func(ctx context.Context, req server.EvalRequest) (server.EvalDecision, error)
	acquireLease    func(ctx context.Context, key, owner string, ttl time.Duration) (int64, bool, error)
	releaseLeaseFn  func(ctx context.Context, key, owner string, epoch int64) error
	getNodePresence func(ctx context.Context, nodeID uuid.UUID) server.NodePresence
	setNodePresence func(ctx context.Context, nodeID uuid.UUID, presence, bootID string) error
	archiveNode     func(ctx context.Context, actorID uuid.UUID, isAdmin bool, nodeID uuid.UUID) error
	publishSignal   func(ctx context.Context, nodeID uuid.UUID, env server.SignalEnvelope) error

	onCloseProxy func(instanceID uuid.UUID)

	mu            sync.Mutex
	activeLeases  map[uuid.UUID]activeLease
	inFlightWakes map[uuid.UUID]*wakeFlight
	heldSignals   map[uuid.UUID][]pendingSignal // keyed by target node_id
}

// ServiceConfig configures compute.Service.
type ServiceConfig struct {
	DB               *gorm.DB
	Hosts            *HostRegistry
	ProviderRegistry *ProviderRegistry
	PublicBaseURL    string
	LeaseTTL         time.Duration
	WakeHoldTTL      time.Duration
	WakeRetry        time.Duration
	Clock            clock.Clock

	EvalPolicy      func(ctx context.Context, req server.EvalRequest) (server.EvalDecision, error)
	AcquireLease    func(ctx context.Context, key, owner string, ttl time.Duration) (int64, bool, error)
	ReleaseLease    func(ctx context.Context, key, owner string, epoch int64) error
	GetNodePresence func(ctx context.Context, nodeID uuid.UUID) server.NodePresence
	SetNodePresence func(ctx context.Context, nodeID uuid.UUID, presence, bootID string) error
	ArchiveNode     func(ctx context.Context, actorID uuid.UUID, isAdmin bool, nodeID uuid.UUID) error
	PublishSignal   func(ctx context.Context, nodeID uuid.UUID, env server.SignalEnvelope) error
}

// NewService constructs a compute.Service.
func NewService(cfg ServiceConfig) *Service {
	clk := cfg.Clock
	if clk == nil {
		clk = clock.Real()
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = 30 * time.Second
	}
	if cfg.WakeHoldTTL <= 0 {
		cfg.WakeHoldTTL = 30 * time.Second
	}
	if cfg.WakeRetry <= 0 {
		cfg.WakeRetry = 1500 * time.Millisecond
	}
	reg := cfg.ProviderRegistry
	if reg == nil {
		reg = NewProviderRegistry()
	}
	return &Service{
		db:              cfg.DB,
		providers:       reg,
		hosts:           cfg.Hosts,
		publicBaseURL:   strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/"),
		leaseTTL:        cfg.LeaseTTL,
		wakeHoldTTL:     cfg.WakeHoldTTL,
		wakeRetry:       cfg.WakeRetry,
		clk:             clk,
		evalPolicy:      cfg.EvalPolicy,
		acquireLease:    cfg.AcquireLease,
		releaseLeaseFn:  cfg.ReleaseLease,
		getNodePresence: cfg.GetNodePresence,
		setNodePresence: cfg.SetNodePresence,
		archiveNode:     cfg.ArchiveNode,
		publishSignal:   cfg.PublishSignal,
		activeLeases:    make(map[uuid.UUID]activeLease),
		inFlightWakes:   make(map[uuid.UUID]*wakeFlight),
		heldSignals:     make(map[uuid.UUID][]pendingSignal),
	}
}

// SetOnCloseProxy installs a callback to immediately sever live proxy streams/WS on stop/delete.
func (s *Service) SetOnCloseProxy(fn func(instanceID uuid.UUID)) {
	s.mu.Lock()
	s.onCloseProxy = fn
	s.mu.Unlock()
}

// Hosts returns the HostRegistry.
func (s *Service) Hosts() *HostRegistry { return s.hosts }

// Providers returns the ProviderRegistry.
func (s *Service) Providers() *ProviderRegistry { return s.providers }

// CheckOwnership reports whether principal p owns the instance identified by resourceID.
func (s *Service) CheckOwnership(ctx context.Context, p server.Principal, resourceID string) (bool, error) {
	id, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return false, err
	}
	inst, err := s.load(ctx, id)
	if err != nil {
		return false, err
	}
	return inst.OwnerID == p.UserID, nil
}

// Create creates a new instance row with normalized technical spec and optional immediate start.
func (s *Service) Create(ctx context.Context, p server.Principal, in CreateInput) (InstanceView, error) {
	ownerID := in.OwnerID
	if ownerID == uuid.Nil {
		ownerID = p.UserID
	}
	if ownerID != p.UserID && !p.IsAdmin() {
		return InstanceView{}, ErrForbidden
	}
	provider := strings.TrimSpace(in.Provider)
	if provider == "" {
		provider = ProviderSupervisorSlot
	}
	if _, ok := s.providers.Get(provider); !ok {
		return InstanceView{}, fmt.Errorf("%w: %s", ErrUnsupportedProvider, provider)
	}
	desired := strings.TrimSpace(in.DesiredState)
	if desired == "" {
		desired = DesiredRunning
	}
	if desired != DesiredRunning && desired != DesiredStopped {
		return InstanceView{}, fmt.Errorf("invalid desired_state %q", desired)
	}

	in.Spec.Normalize()
	specJSON, _ := json.Marshal(in.Spec)
	extraJSON := datatypes.JSON([]byte("{}"))
	if len(in.Extra) > 0 {
		raw, _ := json.Marshal(in.Extra)
		extraJSON = datatypes.JSON(raw)
	}

	phase := PhasePending
	if desired == DesiredRunning && !in.StartNow {
		phase = PhaseSuspended
	} else if desired == DesiredStopped {
		phase = PhaseStopped
	}

	inst := Instance{
		CreatedBy:    &p.UserID,
		UpdatedBy:    &p.UserID,
		Extra:        extraJSON,
		OwnerID:      ownerID,
		NodeID:       in.NodeID,
		Provider:     provider,
		DesiredState: desired,
		Phase:        phase,
		LeaseEpoch:   1,
		Spec:         datatypes.JSON(specJSON),
	}
	if err := s.db.WithContext(ctx).Create(&inst).Error; err != nil {
		return InstanceView{}, err
	}
	if inst.NodeID != nil && s.setNodePresence != nil && phase == PhaseSuspended {
		_ = s.setNodePresence(ctx, *inst.NodeID, "suspended", "")
	}
	if in.StartNow && desired == DesiredRunning {
		return s.Start(ctx, p, inst.ID)
	}
	return s.toView(inst), nil
}

// Get fetches an instance by UUID with policy check.
func (s *Service) Get(ctx context.Context, p server.Principal, id uuid.UUID) (InstanceView, error) {
	inst, err := s.load(ctx, id)
	if err != nil {
		return InstanceView{}, err
	}
	if err := s.authorize(ctx, p, inst, ActionLifecycle); err != nil {
		return InstanceView{}, err
	}
	return s.toView(inst), nil
}

// List returns instances visible to caller.
func (s *Service) List(ctx context.Context, p server.Principal, f ListFilter) ([]InstanceView, error) {
	tx := s.db.WithContext(ctx).Model(&Instance{})
	if f.OwnerID != nil {
		tx = tx.Where("owner_id = ?", *f.OwnerID)
	}
	if f.Phase != "" {
		tx = tx.Where("phase = ?", f.Phase)
	}
	if f.Provider != "" {
		tx = tx.Where("provider = ?", f.Provider)
	}
	var rows []Instance
	if err := tx.Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]InstanceView, 0, len(rows))
	for _, inst := range rows {
		if !p.IsAdmin() && inst.OwnerID != p.UserID {
			if err := s.authorize(ctx, p, inst, ActionLifecycle); err != nil {
				continue
			}
		}
		out = append(out, s.toView(inst))
	}
	return out, nil
}

// Start boots or wakes an instance on its provider with single-writer lease + CAS lease_epoch fencing.
func (s *Service) Start(ctx context.Context, p server.Principal, id uuid.UUID) (InstanceView, error) {
	inst, err := s.load(ctx, id)
	if err != nil {
		return InstanceView{}, err
	}
	if err := s.authorizeAny(ctx, p, inst, ActionStart, ActionLifecycle); err != nil {
		return InstanceView{}, err
	}
	_, updated, err := s.ensureRunning(ctx, p.UserID, inst)
	if err != nil {
		return InstanceView{}, err
	}
	return s.toView(updated), nil
}

// Suspend suspends the running slot while keeping desired_state='running' so Click-to-Wake works.
func (s *Service) Suspend(ctx context.Context, p server.Principal, id uuid.UUID) (InstanceView, error) {
	inst, err := s.load(ctx, id)
	if err != nil {
		return InstanceView{}, err
	}
	if err := s.authorizeAny(ctx, p, inst, ActionSuspend, ActionLifecycle); err != nil {
		return InstanceView{}, err
	}
	if prov, ok := s.providers.Get(inst.Provider); ok && inst.ProviderRef != "" {
		if err := prov.Suspend(ctx, inst); err != nil {
			return InstanceView{}, err
		}
	}
	s.releaseLease(ctx, id)
	s.closeProxy(id)

	if err := s.db.WithContext(ctx).Model(&inst).Updates(map[string]any{
		"phase":      PhaseSuspended,
		"updated_by": p.UserID,
		"updated_at": s.clk.Now().UTC(),
	}).Error; err != nil {
		return InstanceView{}, err
	}
	inst.Phase = PhaseSuspended
	if inst.NodeID != nil && s.setNodePresence != nil {
		_ = s.setNodePresence(ctx, *inst.NodeID, "suspended", "")
	}
	return s.toView(inst), nil
}

// Stop stops the instance and sets desired_state='stopped' and phase='stopped'.
func (s *Service) Stop(ctx context.Context, p server.Principal, id uuid.UUID) (InstanceView, error) {
	inst, err := s.load(ctx, id)
	if err != nil {
		return InstanceView{}, err
	}
	if err := s.authorizeAny(ctx, p, inst, ActionStop, ActionLifecycle); err != nil {
		return InstanceView{}, err
	}
	if prov, ok := s.providers.Get(inst.Provider); ok && inst.ProviderRef != "" {
		if err := prov.Stop(ctx, inst); err != nil {
			return InstanceView{}, err
		}
	}
	s.releaseLease(ctx, id)
	s.closeProxy(id)

	if err := s.db.WithContext(ctx).Model(&inst).Updates(map[string]any{
		"desired_state": DesiredStopped,
		"phase":         PhaseStopped,
		"updated_by":    p.UserID,
		"updated_at":    s.clk.Now().UTC(),
	}).Error; err != nil {
		return InstanceView{}, err
	}
	inst.DesiredState = DesiredStopped
	inst.Phase = PhaseStopped
	if inst.NodeID != nil && s.setNodePresence != nil {
		_ = s.setNodePresence(ctx, *inst.NodeID, "offline", "")
	}
	return s.toView(inst), nil
}

// Delete destroys an instance:
//  1. Severs all live proxy connections (<2s target) and revokes slot on executor.
//  2. Marks any loosely linked `nodes` row status='archived' (NEVER hard-deletes `nodes`!).
//  3. Releases lease and removes the `instances` row.
func (s *Service) Delete(ctx context.Context, p server.Principal, id uuid.UUID) error {
	inst, err := s.load(ctx, id)
	if err != nil {
		return err
	}
	if err := s.authorizeAny(ctx, p, inst, ActionDelete, ActionLifecycle); err != nil {
		return err
	}

	s.closeProxy(id)
	if prov, ok := s.providers.Get(inst.Provider); ok && inst.ProviderRef != "" {
		_ = prov.Revoke(ctx, inst)
	}
	s.releaseLease(ctx, id)

	if inst.NodeID != nil && s.archiveNode != nil {
		_ = s.archiveNode(ctx, p.UserID, true, *inst.NodeID)
	}
	return s.db.WithContext(ctx).Delete(&Instance{}, "id = ?", id).Error
}

// ResolveOrWakeForProxy authorizes compute:proxy, auto-wakes a suspended instance
// (singleflight) when desired_state='running', and returns the executor proxy base URL.
func (s *Service) ResolveOrWakeForProxy(ctx context.Context, p server.Principal, id uuid.UUID) (string, error) {
	inst, err := s.load(ctx, id)
	if err != nil {
		return "", err
	}
	if err := s.authorize(ctx, p, inst, ActionProxy); err != nil {
		return "", err
	}
	prov, ok := s.providers.Get(inst.Provider)
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnsupportedProvider, inst.Provider)
	}
	if inst.Phase == PhaseRunning && inst.ProviderRef != "" {
		if base, err := prov.ResolveProxyBase(inst); err == nil {
			return base, nil
		}
	}
	if inst.DesiredState != DesiredRunning {
		return "", fmt.Errorf("instance is stopped (desired_state=%s)", inst.DesiredState)
	}
	pl, err := s.wakeSingleflight(ctx, p.UserID, inst)
	if err != nil {
		return "", err
	}
	return pl.ProxyBase, nil
}

// HandleNodeRegister backfills `instances.node_id` (zero DB FK) when an in-slot node
// enrolls carrying extra.instance_id or a UUID terminal_id matching an owned instance.
func (s *Service) HandleNodeRegister(ctx context.Context, node server.NodeSummary, extra map[string]any) {
	if s.db == nil || node.ID == uuid.Nil {
		return
	}
	var instID uuid.UUID
	for _, key := range []string{"instance_id", "terminal_id"} {
		if raw, ok := extra[key].(string); ok && strings.TrimSpace(raw) != "" {
			if parsed, err := uuid.Parse(strings.TrimSpace(raw)); err == nil {
				instID = parsed
				break
			}
		}
	}
	if instID == uuid.Nil {
		return
	}
	_ = s.db.WithContext(ctx).Model(&Instance{}).
		Where("id = ? AND owner_id = ? AND (node_id IS NULL OR node_id = ?)", instID, node.OwnerID, node.ID).
		Update("node_id", node.ID).Error
}

// HandleWakeHook intercepts signals to offline/suspended nodes loosely linked to instances.node_id.
func (s *Service) HandleWakeHook(ctx context.Context, target server.NodeSummary, env server.SignalEnvelope) (server.WakeResult, error) {
	var inst Instance
	err := s.db.WithContext(ctx).Where("node_id = ?", target.ID).First(&inst).Error
	if err != nil {
		// Not linked to any compute instance — let normal signaling proceed.
		return server.WakeResult{Handled: false}, nil
	}
	if inst.DesiredState != DesiredRunning {
		return server.WakeResult{
			Handled:  true,
			Rejected: true,
			Reason:   "instance_stopped",
		}, nil
	}

	var prevBoot string
	if s.getNodePresence != nil {
		prevBoot = s.getNodePresence(ctx, target.ID).BootID
	}
	now := s.clk.Now().UTC()
	s.mu.Lock()
	s.heldSignals[target.ID] = append(s.heldSignals[target.ID], pendingSignal{
		env:       env,
		prevBoot:  prevBoot,
		expiresAt: now.Add(s.wakeHoldTTL),
	})
	s.mu.Unlock()

	if s.setNodePresence != nil {
		_ = s.setNodePresence(ctx, target.ID, "waking", prevBoot)
	}

	go func() {
		wctx, cancel := context.WithTimeout(context.Background(), s.wakeHoldTTL)
		defer cancel()
		_, _ = s.wakeSingleflight(wctx, inst.OwnerID, inst)
	}()

	return server.WakeResult{
		Handled:    true,
		Waking:     true,
		RetryAfter: s.wakeRetry,
	}, nil
}

// HandleNodeReady flushes any held Click-to-Wake signals once the woken node reports /ready
// with a fresh boot_id.
func (s *Service) HandleNodeReady(ctx context.Context, nodeID, _ uuid.UUID, bootID string) {
	s.mu.Lock()
	held := s.heldSignals[nodeID]
	delete(s.heldSignals, nodeID)
	s.mu.Unlock()

	if len(held) == 0 || s.publishSignal == nil {
		return
	}
	now := s.clk.Now().UTC()
	var remaining []pendingSignal
	for _, p := range held {
		if !now.Before(p.expiresAt) {
			continue
		}
		if p.prevBoot != "" && bootID == p.prevBoot {
			remaining = append(remaining, p)
			continue
		}
		p.env.TargetBootID = bootID
		_ = s.publishSignal(ctx, nodeID, p.env)
	}
	if len(remaining) > 0 {
		s.mu.Lock()
		s.heldSignals[nodeID] = append(remaining, s.heldSignals[nodeID]...)
		s.mu.Unlock()
	}
}

func (s *Service) ensureRunning(ctx context.Context, actorID uuid.UUID, inst Instance) (Placement, Instance, error) {
	prov, ok := s.providers.Get(inst.Provider)
	if !ok {
		return Placement{}, Instance{}, fmt.Errorf("%w: %s", ErrUnsupportedProvider, inst.Provider)
	}

	var (
		leaseRec activeLease
		hasLease bool
	)
	if s.acquireLease != nil {
		key := "instance:" + inst.ID.String()
		holder := "control-" + NewUUIDv7().String()[:8]
		epoch, acquired, err := s.acquireLease(ctx, key, holder, s.leaseTTL)
		if err != nil {
			return Placement{}, Instance{}, err
		}
		if !acquired {
			return Placement{}, Instance{}, ErrLeaseHeld
		}
		leaseRec = activeLease{key: key, owner: holder, epoch: epoch}
		hasLease = true
	}

	releaseTemp := func() {
		if hasLease && s.releaseLeaseFn != nil {
			_ = s.releaseLeaseFn(ctx, leaseRec.key, leaseRec.owner, leaseRec.epoch)
		}
	}

	// CAS bump lease_epoch in PostgreSQL/SQLite to prevent split-brain.
	nextEpoch := inst.LeaseEpoch + 1
	if leaseRec.epoch > nextEpoch {
		nextEpoch = leaseRec.epoch
	}
	res := s.db.WithContext(ctx).Model(&Instance{}).
		Where("id = ? AND lease_epoch = ?", inst.ID, inst.LeaseEpoch).
		Updates(map[string]any{
			"desired_state": DesiredRunning,
			"lease_epoch":   nextEpoch,
			"updated_by":    actorID,
			"updated_at":    s.clk.Now().UTC(),
		})
	if res.Error != nil {
		releaseTemp()
		return Placement{}, Instance{}, res.Error
	}
	if res.RowsAffected == 0 {
		releaseTemp()
		return Placement{}, Instance{}, ErrConflict
	}
	inst.LeaseEpoch = nextEpoch
	inst.DesiredState = DesiredRunning

	spec, err := inst.ParseSpec()
	if err != nil {
		releaseTemp()
		return Placement{}, Instance{}, err
	}

	pl, err := prov.Start(ctx, inst, spec, nextEpoch)
	if err != nil {
		releaseTemp()
		_ = s.db.WithContext(ctx).Model(&inst).Updates(map[string]any{
			"phase":      PhaseError,
			"updated_at": s.clk.Now().UTC(),
		}).Error
		return Placement{}, Instance{}, err
	}

	if err := s.db.WithContext(ctx).Model(&inst).Updates(map[string]any{
		"provider_ref": pl.ProviderRef,
		"phase":        PhaseRunning,
		"updated_by":   actorID,
		"updated_at":   s.clk.Now().UTC(),
	}).Error; err != nil {
		return Placement{}, Instance{}, err
	}
	inst.ProviderRef = pl.ProviderRef
	inst.Phase = PhaseRunning

	if hasLease {
		s.mu.Lock()
		s.activeLeases[inst.ID] = leaseRec
		s.mu.Unlock()
	}

	return pl, inst, nil
}

func (s *Service) wakeSingleflight(ctx context.Context, actorID uuid.UUID, inst Instance) (Placement, error) {
	s.mu.Lock()
	if fl, ok := s.inFlightWakes[inst.ID]; ok {
		s.mu.Unlock()
		select {
		case <-fl.done:
			return fl.placement, fl.err
		case <-ctx.Done():
			return Placement{}, ctx.Err()
		}
	}
	fl := &wakeFlight{done: make(chan struct{})}
	s.inFlightWakes[inst.ID] = fl
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.inFlightWakes, inst.ID)
			s.mu.Unlock()
			close(fl.done)
		}()
		wctx, cancel := context.WithTimeout(context.Background(), s.wakeHoldTTL)
		defer cancel()
		fresh, err := s.load(wctx, inst.ID)
		if err != nil {
			fl.err = err
			return
		}
		pl, _, err := s.ensureRunning(wctx, actorID, fresh)
		fl.placement = pl
		fl.err = err
	}()

	select {
	case <-fl.done:
		return fl.placement, fl.err
	case <-ctx.Done():
		return Placement{}, ctx.Err()
	}
}

func (s *Service) load(ctx context.Context, id uuid.UUID) (Instance, error) {
	var inst Instance
	if err := s.db.WithContext(ctx).First(&inst, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Instance{}, ErrNotFound
		}
		return Instance{}, err
	}
	return inst, nil
}

func (s *Service) authorize(ctx context.Context, p server.Principal, inst Instance, action string) error {
	if p.IsAdmin() {
		return nil
	}
	if s.evalPolicy == nil {
		if inst.OwnerID == p.UserID {
			return nil
		}
		return fmt.Errorf("%w: default_deny", ErrForbidden)
	}
	dec, err := s.evalPolicy(ctx, server.EvalRequest{
		SubjectID:    p.UserID,
		Domain:       PolicyDomain,
		ResourceType: PolicyResourceInstance,
		ResourceID:   inst.ID.String(),
		OwnerID:      inst.OwnerID,
		Action:       action,
	})
	if err != nil {
		return err
	}
	if !dec.Allowed {
		return fmt.Errorf("%w: %s", ErrForbidden, dec.Reason)
	}
	return nil
}

func (s *Service) authorizeAny(ctx context.Context, p server.Principal, inst Instance, actions ...string) error {
	if p.IsAdmin() {
		return nil
	}
	if s.evalPolicy == nil {
		if inst.OwnerID == p.UserID {
			return nil
		}
		return fmt.Errorf("%w: default_deny", ErrForbidden)
	}
	var allowed bool
	var lastReason string
	for _, action := range actions {
		dec, err := s.evalPolicy(ctx, server.EvalRequest{
			SubjectID:    p.UserID,
			Domain:       PolicyDomain,
			ResourceType: PolicyResourceInstance,
			ResourceID:   inst.ID.String(),
			OwnerID:      inst.OwnerID,
			Action:       action,
		})
		if err != nil {
			return err
		}
		if dec.ExplicitDeny {
			return fmt.Errorf("%w: %s", ErrForbidden, dec.Reason)
		}
		if dec.Allowed {
			allowed = true
		} else {
			lastReason = dec.Reason
		}
	}
	if !allowed {
		return fmt.Errorf("%w: %s", ErrForbidden, lastReason)
	}
	return nil
}

func (s *Service) releaseLease(ctx context.Context, id uuid.UUID) {
	s.mu.Lock()
	l, ok := s.activeLeases[id]
	delete(s.activeLeases, id)
	s.mu.Unlock()
	if ok && s.releaseLeaseFn != nil {
		_ = s.releaseLeaseFn(ctx, l.key, l.owner, l.epoch)
	}
}

func (s *Service) closeProxy(id uuid.UUID) {
	s.mu.Lock()
	fn := s.onCloseProxy
	s.mu.Unlock()
	if fn != nil {
		fn(id)
	}
}

func (s *Service) toView(inst Instance) InstanceView {
	spec, _ := inst.ParseSpec()
	tunnel := "/v1/instances/" + inst.ID.String() + "/proxy"
	if s.publicBaseURL != "" {
		tunnel = s.publicBaseURL + tunnel
	}
	return InstanceView{
		ID:           inst.ID,
		OwnerID:      inst.OwnerID,
		NodeID:       inst.NodeID,
		Provider:     inst.Provider,
		ProviderRef:  inst.ProviderRef,
		DesiredState: inst.DesiredState,
		Phase:        inst.Phase,
		LeaseEpoch:   inst.LeaseEpoch,
		Spec:         spec,
		TunnelBase:   tunnel,
		Extra:        inst.ExtraMap(),
		CreatedAt:    inst.CreatedAt,
		UpdatedAt:    inst.UpdatedAt,
	}
}
