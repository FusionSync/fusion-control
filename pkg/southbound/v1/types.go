package southboundv1

import (
	"encoding/json"
	"time"
)

// APIVersion is the path version segment of this southbound contract.
const APIVersion = "v1"

// Canonical routes implemented by a southbound slot executor. "{id}" is the InstanceID.
const (
	RouteSlots     = "/v1/slots"                       // POST ensure
	RouteSlot      = "/v1/slots/{id}"                  // GET status, DELETE ?force=true revoke
	RouteSlotDrain = "/v1/slots/{id}/drain"            // POST graceful drain
	RouteSlotProxy = "/v1/slots/{id}/proxy/"           // ANY HTTP streaming + WebSocket upgrade
	RouteSlotCtrl  = "/v1/slots/{id}/control/{action}" // POST whitelisted control action
	RouteCapacity  = "/v1/capacity"                    // GET executor capacity snapshot
	RouteMetrics   = "/v1/metrics"                     // GET Prometheus text metrics
	RouteHealthz   = "/healthz"                        // GET liveness
	RouteReadyz    = "/readyz"                         // GET readiness (503 while draining / probe unmet)
)

// Mode is the neutral runtime mode of an isolated execution slot.
type Mode string

const (
	ModeCloudHost       Mode = "cloud_host"       // personal cloud host, owner role
	ModeAutonomousAgent Mode = "autonomous_agent" // platform-managed agent role
	ModeStandalonePair  Mode = "standalone_pair"  // self-hosted single instance (no executor)
)

// IsolationLevel is the security isolation baseline reported by an executor.
type IsolationLevel string

const (
	IsolationL0     IsolationLevel = "L0"  // hostUsers:false + unmasked procMount
	IsolationL1     IsolationLevel = "L1"  // privileged container, non-root UID 1000
	IsolationL1Plus IsolationLevel = "L1+" // L1 + cgroup delegation then setresuid(1000)
	IsolationL2     IsolationLevel = "L2"  // one slot per Pod (gVisor / Kata / microVM)
	IsolationL3     IsolationLevel = "L3"  // emergency fallback, development only
)

// SlotState is a state in the executor slot state machine.
type SlotState string

const (
	SlotFree      SlotState = "Free"
	SlotPreparing SlotState = "Preparing"
	SlotStarting  SlotState = "Starting"
	SlotReady     SlotState = "Ready"
	SlotBusy      SlotState = "Busy"
	SlotDraining  SlotState = "Draining"
	SlotStopping  SlotState = "Stopping"
	SlotRevoking  SlotState = "Revoking"
	SlotFailed    SlotState = "Failed"
)

// NetworkMode selects shared host/Pod netns or a per-slot isolated netns.
type NetworkMode string

const (
	NetworkShared   NetworkMode = "shared"
	NetworkIsolated NetworkMode = "isolated"
)

// MountKind is a domain-agnostic logical storage mount role.
// Concrete in-slot target paths are resolved by each executor's runtime profile.
type MountKind string

const (
	MountAppHome   MountKind = "app-home"  // persistent per-instance application state/home
	MountWorkspace MountKind = "workspace" // persistent per-instance working directory
	MountCache     MountKind = "cache"     // optional persistent cache volume
	MountShared    MountKind = "shared"    // explicit target mount (e.g. shared drive)
)

// ControlAction is a whitelisted action forwarded to a slot's local control channel.
type ControlAction string

const (
	ControlAuth      ControlAction = "auth"      // hot credential injection
	ControlBootstrap ControlAction = "bootstrap" // session bootstrap
)

// Mount describes one storage mount. Source MUST resolve under the executor's
// configured storage root (path traversal is rejected with ErrorCodeInvalidMount).
type Mount struct {
	Kind     MountKind `json:"kind"`
	Source   string    `json:"source"`
	Target   string    `json:"target,omitempty"`
	ReadOnly bool      `json:"readOnly,omitempty"`
}

// Limits are per-slot resource limits.
type Limits struct {
	MemoryMiB int `json:"memoryMiB,omitempty"`
	CPUMilli  int `json:"cpuMilli,omitempty"`
	Pids      int `json:"pids,omitempty"`
	TmpMiB    int `json:"tmpMiB,omitempty"`
	HeapMiB   int `json:"heapMiB,omitempty"`
}

// Lease carries the control-plane single-writer lease used for fencing.
// Executors reject an ensure whose Epoch is lower than the persisted fencing epoch.
type Lease struct {
	Epoch     int64     `json:"epoch"`
	Holder    string    `json:"holder"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// IdlePolicy configures zero-false-kill idle suspension.
type IdlePolicy struct {
	SuspendAfterSeconds int `json:"suspendAfterSeconds,omitempty"`
}

// AuthInjection is delivered to an in-slot runtime over the executor's private
// control channel. Memory only; never logged or persisted to disk.
type AuthInjection struct {
	ControlPlaneURL string          `json:"controlPlaneUrl,omitempty"`
	AccessToken     string          `json:"accessToken,omitempty"`
	TenantID        string          `json:"tenantId,omitempty"`
	Principal       json.RawMessage `json:"principal,omitempty"`
}

// EnsureRequest is the body of POST /v1/slots.
type EnsureRequest struct {
	InstanceID    string          `json:"instanceId"`
	Generation    int64           `json:"generation"`
	Profile       string          `json:"profile,omitempty"`
	Mode          Mode            `json:"mode"`
	Auth          *AuthInjection  `json:"auth,omitempty"`
	PluginContext json.RawMessage `json:"pluginContext,omitempty"`
	Mounts        []Mount         `json:"mounts"`
	Limits        Limits          `json:"limits"`
	Network       NetworkMode     `json:"network,omitempty"`
	Lease         Lease           `json:"lease"`
	Idle          IdlePolicy      `json:"idle,omitempty"`
}

// EnsureResponse is returned by POST /v1/slots.
type EnsureResponse struct {
	InstanceID     string         `json:"instanceId"`
	Slot           int            `json:"slot"`
	State          SlotState      `json:"state"`
	IsolationLevel IsolationLevel `json:"isolationLevel"`
	ProxyBase      string         `json:"proxyBase"`
}

// Usage is a point-in-time resource usage sample of one slot.
type Usage struct {
	MemoryBytes int64   `json:"memoryBytes"`
	Pids        int     `json:"pids"`
	CPUSeconds  float64 `json:"cpuSeconds"`
}

// RuntimeSnapshot mirrors the in-slot runtime state used for safe idle/drain checks.
type RuntimeSnapshot struct {
	ActiveTurns     int  `json:"activeTurns"`
	ActiveTerminals int  `json:"activeTerminals"`
	Draining        bool `json:"draining"`
	LiveStreams     int  `json:"liveStreams"`
}

// SlotStatus is returned by GET /v1/slots/{id}.
type SlotStatus struct {
	InstanceID     string          `json:"instanceId"`
	Generation     int64           `json:"generation"`
	Profile        string          `json:"profile,omitempty"`
	Slot           int             `json:"slot"`
	State          SlotState       `json:"state"`
	Mode           Mode            `json:"mode"`
	Network        NetworkMode     `json:"network"`
	IsolationLevel IsolationLevel  `json:"isolationLevel"`
	LeaseEpoch     int64           `json:"leaseEpoch"`
	StartedAt      time.Time       `json:"startedAt"`
	LastActiveAt   time.Time       `json:"lastActiveAt"`
	Usage          Usage           `json:"usage"`
	Runtime        RuntimeSnapshot `json:"runtime"`
}

// DrainRequest is the body of POST /v1/slots/{id}/drain.
type DrainRequest struct {
	DeadlineSeconds int `json:"deadlineSeconds,omitempty"`
}

// Capacity is returned by GET /v1/capacity and drives scheduling and autoscaling.
type Capacity struct {
	SlotsTotal           int            `json:"slotsTotal"`
	SlotsUsed            int            `json:"slotsUsed"`
	SlotsWarm            int            `json:"slotsWarm"`
	ActiveTurns          int            `json:"activeTurns"`
	Draining             bool           `json:"draining"`
	IsolationLevel       IsolationLevel `json:"isolationLevel"`
	MemoryAvailableBytes int64          `json:"memoryAvailableBytes"`
}

// ErrorCode is a machine-readable southbound error code.
type ErrorCode string

const (
	ErrorCodeUnauthenticated ErrorCode = "unauthenticated"
	ErrorCodeNotFound        ErrorCode = "not_found"
	ErrorCodeConflict        ErrorCode = "conflict"    // generation mismatch
	ErrorCodeStaleEpoch      ErrorCode = "stale_epoch" // fencing rejected
	ErrorCodeNoCapacity      ErrorCode = "no_capacity"
	ErrorCodeInvalidMount    ErrorCode = "invalid_mount"
	ErrorCodeInvalidProfile  ErrorCode = "invalid_profile"
	ErrorCodeModeRejected    ErrorCode = "mode_rejected" // isolation insufficient for mode
	ErrorCodeDraining        ErrorCode = "draining"
	ErrorCodeInternal        ErrorCode = "internal"
)

// Error is the JSON error body of every non-2xx southbound response.
type Error struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}
