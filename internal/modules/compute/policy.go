package compute

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/FusionSync/harness-control/pkg/server"
)

// PolicyDomain is the capability domain owned by the optional compute module.
const (
	PolicyDomain = "compute"

	ActionAll       = "*"
	ActionCreate    = "create"
	ActionStart     = "start"
	ActionStop      = "stop"
	ActionSuspend   = "suspend"
	ActionWake      = "wake"
	ActionLifecycle = "lifecycle"
	ActionProxy     = "proxy"
	ActionDelete    = "delete"
)

var validComputeActions = map[string]bool{
	ActionAll:       true,
	ActionCreate:    true,
	ActionStart:     true,
	ActionStop:      true,
	ActionSuspend:   true,
	ActionWake:      true,
	ActionLifecycle: true,
	ActionProxy:     true,
	ActionDelete:    true,
}

// PolicyCapabilities returns the capability catalog owned by internal/modules/compute.
func PolicyCapabilities() server.DomainCapabilities {
	return server.DomainCapabilities{
		Domain:      PolicyDomain,
		Description: "Isolated instance lifecycle, Click-to-Wake, and data-plane proxy",
		Capabilities: []server.CapabilityDefinition{
			{Action: ActionAll, Label: "All Compute Actions", Description: "All compute instance actions"},
			{Action: ActionCreate, Label: "Create Instance", Description: "Provision a new isolated compute instance"},
			{Action: ActionStart, Label: "Start Instance", Description: "Start a stopped or suspended compute instance"},
			{Action: ActionStop, Label: "Stop Instance", Description: "Stop a running compute instance"},
			{Action: ActionSuspend, Label: "Suspend Instance", Description: "Suspend a running compute instance while preserving Click-to-Wake"},
			{Action: ActionWake, Label: "Wake Instance", Description: "Trigger Click-to-Wake on a suspended instance"},
			{Action: ActionLifecycle, Label: "Manage Lifecycle", Description: "Start, suspend, stop, or delete an instance"},
			{Action: ActionProxy, Label: "Data-Plane Proxy", Description: "Access instance HTTP/WS data-plane proxy"},
			{Action: ActionDelete, Label: "Delete Instance", Description: "Destroy a compute instance and archive its linked node"},
		},
	}
}

type computeDomainHandler struct {
	server.BaseDomainHandler
}

// NewDomainHandler constructs the compute module's server.DomainHandler.
func NewDomainHandler() server.DomainHandler {
	return &computeDomainHandler{}
}

// ValidateRule enforces valid compute actions and resource types on policy rules in the "compute" domain.
func (h *computeDomainHandler) ValidateRule(_ context.Context, rule *server.PolicyRule) error {
	act := strings.TrimSpace(rule.Action)
	if !validComputeActions[act] {
		return fmt.Errorf("%w: unsupported compute action %q", server.ErrInvalidPolicyRule, act)
	}
	if rule.ResourceType != PolicyResourceInstance && rule.ResourceType != PolicyResourceAny {
		return fmt.Errorf("%w: compute policy rules must target resource_type 'instance' or '*'", server.ErrInvalidPolicyRule)
	}
	return nil
}

// Evaluate delegates priority ACL (admin > external > owner, Deny-Overrides, expiration)
// to next(ctx, req) and applies same-owner implicit compute instance access when no explicit deny matches.
func (h *computeDomainHandler) Evaluate(ctx context.Context, req server.EvalRequest, next server.EvalFunc) (server.EvalDecision, error) {
	dec, err := next(ctx, req)
	if err != nil {
		return server.EvalDecision{}, err
	}
	if dec.ExplicitDeny || dec.Allowed {
		return dec, nil
	}
	isOwner := req.OwnerID != uuid.Nil && req.OwnerID == req.SubjectID
	if isOwner && dec.Reason == "default_deny" {
		return server.EvalDecision{
			Allowed: true,
			IsOwner: true,
			Reason:  "owner_default_allow",
		}, nil
	}
	return dec, nil
}

// EnrichTicket attaches compute-domain claims before Ed25519 ticket signing.
func (h *computeDomainHandler) EnrichTicket(_ context.Context, req server.TicketRequest, decision server.EvalDecision, claims map[string]any) error {
	claims["pep"] = "compute-runtime"
	claims["allowed_actions"] = append([]string(nil), req.Allow...)
	if len(req.Deny) > 0 {
		claims["denied_actions"] = append([]string(nil), req.Deny...)
	}
	claims["instance_access"] = decision.Allowed || req.IsOwner
	return nil
}
