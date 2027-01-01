package southboundv1

import (
	"context"
	"encoding/json"
)

// Client is the southbound executor client contract invoked by harness-control's
// optional compute module (and implemented over HTTP by executors such as harness-supervisor).
type Client interface {
	// Ensure is idempotent on (InstanceID, Generation): returns the existing slot
	// or allocates and starts a new one.
	Ensure(ctx context.Context, req EnsureRequest) (EnsureResponse, error)
	// Get returns the current status of a running slot.
	Get(ctx context.Context, instanceID string) (SlotStatus, error)
	// Drain gracefully drains a slot (waits for active turns, bounded by deadline).
	Drain(ctx context.Context, instanceID string, req DrainRequest) error
	// Revoke cuts all connections and terminates the slot process tree in < 2s when force is true.
	Revoke(ctx context.Context, instanceID string, force bool) error
	// Control forwards a whitelisted action to the slot's local control channel.
	Control(ctx context.Context, instanceID string, action ControlAction, body json.RawMessage) (json.RawMessage, error)
	// Capacity reports slot capacity and headroom of this executor host.
	Capacity(ctx context.Context) (Capacity, error)
	// ProxyBase returns the absolute data-plane proxy base URL for an instance slot.
	ProxyBase(instanceID string) string
}
