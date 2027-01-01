package compute

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	southboundv1 "github.com/FusionSync/fusion-control/pkg/southbound/v1"
)

var (
	ErrNoCapacity             = errors.New("compute: no host with available slot capacity")
	ErrUnsupportedProvider    = errors.New("compute: provider is not registered")
	ErrProviderNotImplemented = errors.New("compute: provider driver is reserved for future phase and not yet implemented")
)

// Placement describes where an active instance is currently running.
type Placement struct {
	HostID      string
	ProviderRef string // e.g. "sup-01/slot_0"
	ProxyBase   string // e.g. "http://127.0.0.1:8443/v1/slots/<id>/proxy"
	Epoch       int64
}

// Provider abstracts pluggable compute runtime backends.
type Provider interface {
	Kind() string
	Start(ctx context.Context, inst Instance, spec InstanceSpec, epoch int64) (Placement, error)
	Suspend(ctx context.Context, inst Instance) error
	Stop(ctx context.Context, inst Instance) error
	Revoke(ctx context.Context, inst Instance) error
	ResolveProxyBase(inst Instance) (string, error)
}

// ProviderRegistry stores registered compute runtime providers by name.
type ProviderRegistry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

// NewProviderRegistry creates a ProviderRegistry with the reserved future stubs
// (k8s_container, cloud_vm). Concrete drivers such as SupervisorSlotProvider register via Register.
func NewProviderRegistry() *ProviderRegistry {
	r := &ProviderRegistry{
		providers: make(map[string]Provider),
	}
	r.Register(ProviderK8sContainer, NewReservedProvider(ProviderK8sContainer))
	r.Register(ProviderCloudVM, NewReservedProvider(ProviderCloudVM))
	return r
}

// Register binds provider name to p (replacing any existing provider under name).
func (r *ProviderRegistry) Register(name string, p Provider) {
	name = strings.TrimSpace(name)
	if name == "" || p == nil {
		return
	}
	r.mu.Lock()
	r.providers[name] = p
	r.mu.Unlock()
}

// Unregister removes a provider by name.
func (r *ProviderRegistry) Unregister(name string) {
	r.mu.Lock()
	delete(r.providers, strings.TrimSpace(name))
	r.mu.Unlock()
}

// Get retrieves a registered provider by name.
func (r *ProviderRegistry) Get(name string) (Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[strings.TrimSpace(name)]
	return p, ok
}

// Names returns all registered provider names sorted lexicographically.
func (r *ProviderRegistry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.providers))
	for k := range r.providers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ReservedProvider is a stub driver for k8s_container and cloud_vm reserved for future phases.
type ReservedProvider struct {
	kind string
}

func NewReservedProvider(kind string) *ReservedProvider { return &ReservedProvider{kind: kind} }
func (r *ReservedProvider) Kind() string                { return r.kind }
func (r *ReservedProvider) Start(context.Context, Instance, InstanceSpec, int64) (Placement, error) {
	return Placement{}, fmt.Errorf("%w: %s", ErrProviderNotImplemented, r.kind)
}
func (r *ReservedProvider) Suspend(context.Context, Instance) error {
	return fmt.Errorf("%w: %s", ErrProviderNotImplemented, r.kind)
}
func (r *ReservedProvider) Stop(context.Context, Instance) error {
	return fmt.Errorf("%w: %s", ErrProviderNotImplemented, r.kind)
}
func (r *ReservedProvider) Revoke(context.Context, Instance) error {
	return fmt.Errorf("%w: %s", ErrProviderNotImplemented, r.kind)
}
func (r *ReservedProvider) ResolveProxyBase(Instance) (string, error) {
	return "", fmt.Errorf("%w: %s", ErrProviderNotImplemented, r.kind)
}

// SupervisorSlotProvider implements the `supervisor_slot` compute provider driving
// out-of-process executors via pkg/southbound/v1 using domain-agnostic mount kinds
// (`app-home`, `workspace`, `cache`, `shared`).
type SupervisorSlotProvider struct {
	hosts       *HostRegistry
	bearerToken string
	httpClient  *http.Client
}

// NewSupervisorSlotProvider constructs the southbound slot-executor provider.
func NewSupervisorSlotProvider(hosts *HostRegistry, bearerToken string, httpClient *http.Client) *SupervisorSlotProvider {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &SupervisorSlotProvider{
		hosts:       hosts,
		bearerToken: strings.TrimSpace(bearerToken),
		httpClient:  httpClient,
	}
}

func (p *SupervisorSlotProvider) Kind() string { return ProviderSupervisorSlot }

func (p *SupervisorSlotProvider) clientFor(baseURL string) *southboundv1.HTTPClient {
	opts := []southboundv1.ClientOption{southboundv1.WithHTTPClient(p.httpClient)}
	if p.bearerToken != "" {
		opts = append(opts, southboundv1.WithBearerToken(p.bearerToken))
	}
	return southboundv1.NewHTTPClient(baseURL, opts...)
}

// Start picks a host via bin-packing (preferring the fullest non-draining host with warm slots)
// and calls southboundv1.Ensure with CAS lease_epoch fencing and generic mount kinds.
func (p *SupervisorSlotProvider) Start(ctx context.Context, inst Instance, spec InstanceSpec, epoch int64) (Placement, error) {
	if p.hosts == nil {
		return Placement{}, ErrNoCapacity
	}
	hosts := p.hosts.List()
	type candidate struct {
		host HostNode
		cap  southboundv1.Capacity
	}
	var candidates []candidate
	for _, h := range hosts {
		if h.Provider != "" && h.Provider != ProviderSupervisorSlot {
			continue
		}
		if h.Draining {
			continue
		}
		capSnap, err := p.clientFor(h.BaseURL).Capacity(ctx)
		if err != nil {
			continue
		}
		p.hosts.Heartbeat(h.HostID, h.BaseURL, capSnap, 0, 0)
		if capSnap.Draining || capSnap.SlotsWarm <= 0 {
			continue
		}
		candidates = append(candidates, candidate{host: h, cap: capSnap})
	}
	if len(candidates) == 0 {
		return Placement{}, ErrNoCapacity
	}

	// Bin-pack onto the fullest non-draining host with warm slots (tie-break by HostID).
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].cap.SlotsUsed != candidates[j].cap.SlotsUsed {
			return candidates[i].cap.SlotsUsed > candidates[j].cap.SlotsUsed
		}
		return candidates[i].host.HostID < candidates[j].host.HostID
	})

	chosen := candidates[0].host
	instID := inst.ID.String()

	// Domain-agnostic default mounts; the executor maps logical kinds to concrete paths.
	mounts := []southboundv1.Mount{
		{Kind: southboundv1.MountAppHome, Source: "instances/" + instID + "/app-home"},
		{Kind: southboundv1.MountWorkspace, Source: "instances/" + instID + "/workspace"},
	}
	for _, m := range spec.Mounts {
		if m.Source == "" {
			continue
		}
		kind := normalizeMountKind(m.Name)
		mounts = append(mounts, southboundv1.Mount{
			Kind:     kind,
			Source:   m.Source,
			Target:   m.Target,
			ReadOnly: m.ReadOnly,
		})
	}

	client := p.clientFor(chosen.BaseURL)
	resp, err := client.Ensure(ctx, southboundv1.EnsureRequest{
		InstanceID: instID,
		Generation: epoch,
		Profile:    spec.Profile,
		Mode:       southboundv1.ModeCloudHost,
		Mounts:     mounts,
		Limits: southboundv1.Limits{
			CPUMilli:  spec.Limits.CPUMilli,
			MemoryMiB: spec.Limits.MemoryMiB,
			Pids:      spec.Limits.PIDs,
		},
		Idle: southboundv1.IdlePolicy{
			SuspendAfterSeconds: spec.IdleSuspendSeconds,
		},
		Lease: southboundv1.Lease{
			Epoch:  epoch,
			Holder: chosen.HostID,
		},
	})
	if err != nil {
		return Placement{}, err
	}

	if capAfter, cerr := client.Capacity(ctx); cerr == nil {
		p.hosts.Heartbeat(chosen.HostID, chosen.BaseURL, capAfter, 0, 0)
	}

	return Placement{
		HostID:      chosen.HostID,
		ProviderRef: fmt.Sprintf("%s/slot_%d", chosen.HostID, resp.Slot),
		ProxyBase:   client.ProxyBase(instID),
		Epoch:       epoch,
	}, nil
}

func (p *SupervisorSlotProvider) Suspend(ctx context.Context, inst Instance) error {
	host, ok := p.hostFromRef(inst.ProviderRef)
	if !ok {
		return nil
	}
	client := p.clientFor(host.BaseURL)
	err := client.Drain(ctx, inst.ID.String(), southboundv1.DrainRequest{
		DeadlineSeconds: 5,
	})
	if capAfter, cerr := client.Capacity(ctx); cerr == nil {
		p.hosts.Heartbeat(host.HostID, host.BaseURL, capAfter, 0, 0)
	}
	return ignoreNotFound(err)
}

func (p *SupervisorSlotProvider) Stop(ctx context.Context, inst Instance) error {
	host, ok := p.hostFromRef(inst.ProviderRef)
	if !ok {
		return nil
	}
	client := p.clientFor(host.BaseURL)
	err := client.Drain(ctx, inst.ID.String(), southboundv1.DrainRequest{
		DeadlineSeconds: 5,
	})
	if capAfter, cerr := client.Capacity(ctx); cerr == nil {
		p.hosts.Heartbeat(host.HostID, host.BaseURL, capAfter, 0, 0)
	}
	return ignoreNotFound(err)
}

func (p *SupervisorSlotProvider) Revoke(ctx context.Context, inst Instance) error {
	host, ok := p.hostFromRef(inst.ProviderRef)
	if !ok {
		return nil
	}
	client := p.clientFor(host.BaseURL)
	err := client.Revoke(ctx, inst.ID.String(), true)
	if capAfter, cerr := client.Capacity(ctx); cerr == nil {
		p.hosts.Heartbeat(host.HostID, host.BaseURL, capAfter, 0, 0)
	}
	return ignoreNotFound(err)
}

func (p *SupervisorSlotProvider) ResolveProxyBase(inst Instance) (string, error) {
	host, ok := p.hostFromRef(inst.ProviderRef)
	if !ok {
		return "", errors.New("compute: host not found for provider_ref")
	}
	return p.clientFor(host.BaseURL).ProxyBase(inst.ID.String()), nil
}

func (p *SupervisorSlotProvider) hostFromRef(ref string) (HostNode, bool) {
	if p.hosts == nil {
		return HostNode{}, false
	}
	hostID, _, _ := strings.Cut(strings.TrimSpace(ref), "/")
	if hostID == "" {
		return HostNode{}, false
	}
	return p.hosts.Get(hostID)
}

func normalizeMountKind(name string) southboundv1.MountKind {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case string(southboundv1.MountAppHome):
		return southboundv1.MountAppHome
	case string(southboundv1.MountWorkspace):
		return southboundv1.MountWorkspace
	case string(southboundv1.MountCache):
		return southboundv1.MountCache
	default:
		return southboundv1.MountShared
	}
}

func ignoreNotFound(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *southboundv1.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}
