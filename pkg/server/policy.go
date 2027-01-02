package server

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/policy"
	"github.com/FusionSync/fusion-control/internal/control/store"
)

// ErrInvalidPolicyRule is wrapped when a module's DomainHandler.ValidateRule rejects a rule.
var ErrInvalidPolicyRule = policy.ErrInvalidRule

// CapabilityDefinition describes one registerable permission action inside a domain.
type CapabilityDefinition struct {
	Action      string   `json:"action"`
	Label       string   `json:"label,omitempty"`
	Description string   `json:"description,omitempty"`
	Conditions  []string `json:"conditions,omitempty"`
}

// DomainCapabilities bundles all capability definitions for a policy domain.
type DomainCapabilities struct {
	Domain       string                 `json:"domain"`
	Description  string                 `json:"description,omitempty"`
	Capabilities []CapabilityDefinition `json:"capabilities"`
}

// PolicyConditions represents structured fine-grained constraints attached to a policy rule.
type PolicyConditions struct {
	Paths          []string       `json:"paths,omitempty"`
	ReadOnly       *bool          `json:"readonly,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	SessionIDs     []string       `json:"session_ids,omitempty"`
	AllowedCIDRs   []string       `json:"allowed_cidrs,omitempty"`
	AllowedPorts   []string       `json:"allowed_ports,omitempty"`
	MaxConnections *int           `json:"max_connections,omitempty"`
	Extra          map[string]any `json:"-"`
}

// PolicyRule is the public representation of a rule passed to DomainHandler.ValidateRule.
type PolicyRule struct {
	ID           uuid.UUID
	Source       string
	Domain       string
	SubjectType  string
	SubjectID    string
	ResourceType string
	ResourceID   string
	Action       string
	Effect       string
	Conditions   map[string]any
	ExpiresAt    *time.Time
	Extra        map[string]any
}

// EvalRequest describes an authorization check against the policy engine.
type EvalRequest struct {
	SubjectID    uuid.UUID
	Domain       string
	ResourceType string
	ResourceID   string
	OwnerID      uuid.UUID
	Action       string
	Context      map[string]any
}

// EvalDecision is the authorization result returned by the policy engine.
type EvalDecision struct {
	Allowed       bool             `json:"allowed"`
	IsOwner       bool             `json:"isOwner"`
	Reason        string           `json:"reason,omitempty"`
	MatchedSource string           `json:"matchedSource,omitempty"`
	Conditions    PolicyConditions `json:"conditions,omitempty"`
	ExplicitDeny  bool             `json:"-"`
}

// EvalFunc runs the core priority ACL pipeline (admin > external > owner, Deny-Overrides).
type EvalFunc func(ctx context.Context, req EvalRequest) (EvalDecision, error)

// TicketActionRule summarizes one resolved action rule included in a signed ticket.
type TicketActionRule struct {
	Action     string           `json:"action"`
	Conditions PolicyConditions `json:"conditions,omitempty"`
}

// TicketRequest carries resolved evaluation details for DomainHandler.EnrichTicket.
type TicketRequest struct {
	SubjectID  string
	NodeID     string
	OwnerID    string
	Domain     string
	SessionID  string
	Actions    []string
	Allow      []string
	Deny       []string
	Rules      []TicketActionRule
	Conditions PolicyConditions
	IsOwner    bool
}

// DomainHandler defines per-module policy hooks registered by embedded Go modules.
type DomainHandler interface {
	ValidateRule(ctx context.Context, rule *PolicyRule) error
	Evaluate(ctx context.Context, req EvalRequest, next EvalFunc) (EvalDecision, error)
	EnrichTicket(ctx context.Context, req TicketRequest, decision EvalDecision, claims map[string]any) error
}

// BaseDomainHandler provides safe default implementations of DomainHandler so modules
// can embed it and override only the hooks they need.
type BaseDomainHandler struct{}

func (BaseDomainHandler) ValidateRule(context.Context, *PolicyRule) error { return nil }

func (BaseDomainHandler) Evaluate(ctx context.Context, req EvalRequest, next EvalFunc) (EvalDecision, error) {
	dec, err := next(ctx, req)
	if err != nil {
		return EvalDecision{}, err
	}
	if !dec.Allowed && !dec.ExplicitDeny && dec.IsOwner && dec.Reason == "default_deny" {
		return EvalDecision{
			Allowed: true,
			IsOwner: true,
			Reason:  "owner_default_allow",
		}, nil
	}
	return dec, nil
}

func (BaseDomainHandler) EnrichTicket(context.Context, TicketRequest, EvalDecision, map[string]any) error {
	return nil
}

// PolicyModule pairs a domain's capability dictionary with an optional in-process DomainHandler.
type PolicyModule struct {
	Capabilities DomainCapabilities
	Handler      DomainHandler
}

// domainHandlerAdapter bridges pkg/server.DomainHandler to internal/control/policy.DomainHandler.
type domainHandlerAdapter struct {
	h DomainHandler
}

func (a *domainHandlerAdapter) ValidateRule(ctx context.Context, rule *store.PolicyRule) error {
	if a.h == nil {
		return nil
	}
	conds := map[string]any{}
	if len(rule.Conditions) > 0 {
		_ = json.Unmarshal(rule.Conditions, &conds)
	}
	pub := &PolicyRule{
		ID:           rule.ID,
		Source:       rule.Source,
		Domain:       rule.Domain,
		SubjectType:  rule.SubjectType,
		SubjectID:    rule.SubjectID,
		ResourceType: rule.ResourceType,
		ResourceID:   rule.ResourceID,
		Action:       rule.Action,
		Effect:       rule.Effect,
		Conditions:   conds,
		ExpiresAt:    rule.ExpiresAt,
		Extra:        rule.ExtraMap(),
	}
	if err := a.h.ValidateRule(ctx, pub); err != nil {
		return fmt.Errorf("%w: %v", policy.ErrInvalidRule, err)
	}
	return nil
}

func (a *domainHandlerAdapter) Evaluate(ctx context.Context, req policy.EvalRequest, next policy.EvalFunc) (policy.EvalDecision, error) {
	if a.h == nil {
		return next(ctx, req)
	}
	pubReq := EvalRequest{
		SubjectID:    req.SubjectID,
		Domain:       req.Domain,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		OwnerID:      req.OwnerID,
		Action:       req.Action,
		Context:      req.Context,
	}
	pubNext := func(nctx context.Context, nreq EvalRequest) (EvalDecision, error) {
		dec, err := next(nctx, toInternalEvalRequest(nreq))
		if err != nil {
			return EvalDecision{}, err
		}
		return fromInternalEvalDecision(dec), nil
	}
	dec, err := a.h.Evaluate(ctx, pubReq, pubNext)
	if err != nil {
		return policy.EvalDecision{}, err
	}
	return toInternalEvalDecision(dec), nil
}

func (a *domainHandlerAdapter) EnrichTicket(ctx context.Context, req policy.TicketRequest, decision policy.EvalDecision, claims map[string]any) error {
	if a.h == nil {
		return nil
	}
	rules := make([]TicketActionRule, len(req.Rules))
	for i, r := range req.Rules {
		rules[i] = TicketActionRule{
			Action:     r.Action,
			Conditions: fromInternalConditions(r.Conditions),
		}
	}
	pubReq := TicketRequest{
		SubjectID:  req.SubjectID,
		NodeID:     req.NodeID,
		OwnerID:    req.OwnerID,
		Domain:     req.Domain,
		SessionID:  req.SessionID,
		Actions:    append([]string(nil), req.Actions...),
		Allow:      append([]string(nil), req.Allow...),
		Deny:       append([]string(nil), req.Deny...),
		Rules:      rules,
		Conditions: fromInternalConditions(req.Conditions),
		IsOwner:    req.IsOwner,
	}
	return a.h.EnrichTicket(ctx, pubReq, fromInternalEvalDecision(decision), claims)
}

func toInternalDomainCapabilities(dc DomainCapabilities) policy.DomainCapabilities {
	caps := make([]policy.CapabilityDefinition, len(dc.Capabilities))
	for i, c := range dc.Capabilities {
		caps[i] = policy.CapabilityDefinition{
			Action:      c.Action,
			Label:       c.Label,
			Description: c.Description,
			Conditions:  append([]string(nil), c.Conditions...),
		}
	}
	return policy.DomainCapabilities{
		Domain:       dc.Domain,
		Description:  dc.Description,
		Capabilities: caps,
	}
}

func toInternalEvalRequest(req EvalRequest) policy.EvalRequest {
	return policy.EvalRequest{
		SubjectID:    req.SubjectID,
		Domain:       req.Domain,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		OwnerID:      req.OwnerID,
		Action:       req.Action,
		Context:      req.Context,
	}
}

func fromInternalConditions(c policy.Conditions) PolicyConditions {
	var extra map[string]any
	if len(c.Extra) > 0 {
		extra = make(map[string]any, len(c.Extra))
		for k, v := range c.Extra {
			extra[k] = v
		}
	}
	return PolicyConditions{
		Paths:          append([]string(nil), c.Paths...),
		ReadOnly:       c.ReadOnly,
		SessionID:      c.SessionID,
		SessionIDs:     append([]string(nil), c.SessionIDs...),
		AllowedCIDRs:   append([]string(nil), c.AllowedCIDRs...),
		AllowedPorts:   append([]string(nil), c.AllowedPorts...),
		MaxConnections: c.MaxConnections,
		Extra:          extra,
	}
}

func toInternalConditions(c PolicyConditions) policy.Conditions {
	var extra map[string]any
	if len(c.Extra) > 0 {
		extra = make(map[string]any, len(c.Extra))
		for k, v := range c.Extra {
			extra[k] = v
		}
	}
	return policy.Conditions{
		Paths:          append([]string(nil), c.Paths...),
		ReadOnly:       c.ReadOnly,
		SessionID:      c.SessionID,
		SessionIDs:     append([]string(nil), c.SessionIDs...),
		AllowedCIDRs:   append([]string(nil), c.AllowedCIDRs...),
		AllowedPorts:   append([]string(nil), c.AllowedPorts...),
		MaxConnections: c.MaxConnections,
		Extra:          extra,
	}
}

func fromInternalEvalDecision(d policy.EvalDecision) EvalDecision {
	return EvalDecision{
		Allowed:       d.Allowed,
		IsOwner:       d.IsOwner,
		Reason:        d.Reason,
		MatchedSource: d.MatchedSource,
		Conditions:    fromInternalConditions(d.Conditions),
		ExplicitDeny:  d.ExplicitDeny,
	}
}

func toInternalEvalDecision(d EvalDecision) policy.EvalDecision {
	return policy.EvalDecision{
		Allowed:       d.Allowed,
		IsOwner:       d.IsOwner,
		Reason:        d.Reason,
		MatchedSource: d.MatchedSource,
		Conditions:    toInternalConditions(d.Conditions),
		ExplicitDeny:  d.ExplicitDeny,
	}
}
