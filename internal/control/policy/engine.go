package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
)

// Sentinel errors for Policy Engine operations.
var (
	ErrRuleNotFound        = errors.New("policy: rule not found")
	ErrRuleConflict        = errors.New("policy: updated rule conflicts with an existing policy rule")
	ErrSourcePriorityError = errors.New("policy: lower source cannot modify or delete higher-source rule")
	ErrInvalidRule         = errors.New("policy: invalid policy rule")
	ErrDomainRequired      = errors.New("policy: domain is required")
	ErrTicketDenied        = errors.New("policy: no allowed actions in domain for target resource")
)

// Conditions represents structured fine-grained policy constraints stored in policy_rules.conditions.
// Standard fields cover paths, readonly, session scoping, and network tunnel bounds; any additional
// domain-specific keys are preserved in Extra and flattened during JSON serialization.
type Conditions struct {
	Paths          []string       `json:"paths,omitempty"`
	ReadOnly       *bool          `json:"readonly,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	SessionIDs     []string       `json:"session_ids,omitempty"`
	AllowedCIDRs   []string       `json:"allowed_cidrs,omitempty"`
	AllowedPorts   []string       `json:"allowed_ports,omitempty"`
	MaxConnections *int           `json:"max_connections,omitempty"`
	Extra          map[string]any `json:"-"`
}

var knownConditionKeys = map[string]bool{
	"paths":           true,
	"readonly":        true,
	"session_id":      true,
	"session_ids":     true,
	"allowed_cidrs":   true,
	"allowed_ports":   true,
	"max_connections": true,
}

// MarshalJSON serializes known condition fields alongside any flattened Extra keys.
func (c Conditions) MarshalJSON() ([]byte, error) {
	out := make(map[string]any)
	for k, v := range c.Extra {
		if !knownConditionKeys[k] && v != nil {
			out[k] = v
		}
	}
	if len(c.Paths) > 0 {
		out["paths"] = c.Paths
	}
	if c.ReadOnly != nil {
		out["readonly"] = *c.ReadOnly
	}
	if c.SessionID != "" {
		out["session_id"] = c.SessionID
	}
	if len(c.SessionIDs) > 0 {
		out["session_ids"] = c.SessionIDs
	}
	if len(c.AllowedCIDRs) > 0 {
		out["allowed_cidrs"] = c.AllowedCIDRs
	}
	if len(c.AllowedPorts) > 0 {
		out["allowed_ports"] = c.AllowedPorts
	}
	if c.MaxConnections != nil {
		out["max_connections"] = *c.MaxConnections
	}
	return json.Marshal(out)
}

// UnmarshalJSON decodes known condition fields and preserves any unrecognized domain keys in Extra.
func (c *Conditions) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*c = Conditions{}
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return err
	}
	var decoded Conditions
	for k, rawVal := range rawMap {
		switch k {
		case "paths":
			if err := json.Unmarshal(rawVal, &decoded.Paths); err != nil {
				return err
			}
		case "readonly":
			if err := json.Unmarshal(rawVal, &decoded.ReadOnly); err != nil {
				return err
			}
		case "session_id":
			if err := json.Unmarshal(rawVal, &decoded.SessionID); err != nil {
				return err
			}
		case "session_ids":
			if err := json.Unmarshal(rawVal, &decoded.SessionIDs); err != nil {
				return err
			}
		case "allowed_cidrs":
			if err := json.Unmarshal(rawVal, &decoded.AllowedCIDRs); err != nil {
				return err
			}
		case "allowed_ports":
			var items []any
			if err := json.Unmarshal(rawVal, &items); err != nil {
				return err
			}
			ports := make([]string, 0, len(items))
			for _, item := range items {
				switch v := item.(type) {
				case string:
					ports = append(ports, v)
				case float64:
					if v == float64(int(v)) {
						ports = append(ports, strconv.Itoa(int(v)))
					} else {
						ports = append(ports, fmt.Sprintf("%v", v))
					}
				default:
					return fmt.Errorf("allowed_ports entry must be string or integer")
				}
			}
			decoded.AllowedPorts = ports
		case "max_connections":
			if err := json.Unmarshal(rawVal, &decoded.MaxConnections); err != nil {
				return err
			}
		default:
			var val any
			if err := json.Unmarshal(rawVal, &val); err != nil {
				return err
			}
			if val != nil {
				if decoded.Extra == nil {
					decoded.Extra = make(map[string]any)
				}
				decoded.Extra[k] = val
			}
		}
	}
	*c = decoded
	return nil
}

// EvalRequest describes an authorization check against the policy engine and domain handlers.
type EvalRequest struct {
	SubjectID    uuid.UUID
	Domain       string
	ResourceType string
	ResourceID   string
	OwnerID      uuid.UUID
	Action       string
	Context      map[string]any // optional domain-specific runtime attributes for DomainHandler.Evaluate
}

// EvalDecision is the result of evaluating policy_rules and any registered DomainHandler.
type EvalDecision struct {
	Allowed       bool       `json:"allowed"`
	IsOwner       bool       `json:"isOwner"`
	Reason        string     `json:"reason,omitempty"`
	MatchedSource string     `json:"matchedSource,omitempty"`
	Conditions    Conditions `json:"conditions,omitempty"`
	ExplicitDeny  bool       `json:"-"` // true when an explicit Deny rule matched
}

// UpsertInput defines a policy_rules create/update payload.
type UpsertInput struct {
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

// UpdateInput defines mutable fields for PATCH /v1/policies/:id.
type UpdateInput struct {
	Source        *string
	Domain        *string
	SubjectType   *string
	SubjectID     *string
	ResourceType  *string
	ResourceID    *string
	Action        *string
	Effect        *string
	Conditions    map[string]any
	SetConditions bool
	ExpiresAt     *time.Time
	SetExpiresAt  bool
	Extra         map[string]any
	SetExtra      bool
}

// ListFilter filters GET /v1/policies.
type ListFilter struct {
	Domain       string
	Source       string
	SubjectID    string
	ResourceType string
	ResourceID   string
}

// Engine manages policy_rules CRUD, source priority enforcement, evaluation,
// capability registry, and signed application-domain policy tickets.
type Engine struct {
	db       *gorm.DB
	registry *Registry
	signer   *TicketSigner
	clk      clock.Clock

	hookMu        sync.Mutex
	onChangeHooks []func(ctx context.Context, action string, rule store.PolicyRule)
}

// OnChange registers a callback invoked whenever a policy rule is created, updated, or deleted.
func (e *Engine) OnChange(fn func(ctx context.Context, action string, rule store.PolicyRule)) {
	if fn == nil {
		return
	}
	e.hookMu.Lock()
	e.onChangeHooks = append(e.onChangeHooks, fn)
	e.hookMu.Unlock()
}

func (e *Engine) notifyChange(ctx context.Context, action string, rule store.PolicyRule) {
	e.hookMu.Lock()
	hooks := append([]func(context.Context, string, store.PolicyRule){}, e.onChangeHooks...)
	e.hookMu.Unlock()
	for _, fn := range hooks {
		fn(ctx, action, rule)
	}
}

// NewEngine creates a policy.Engine.
func NewEngine(db *gorm.DB, reg *Registry, signer *TicketSigner, clk clock.Clock) *Engine {
	if reg == nil {
		reg = NewRegistry()
	}
	if clk == nil {
		clk = clock.Real()
	}
	return &Engine{
		db:       db,
		registry: reg,
		signer:   signer,
		clk:      clk,
	}
}

// Registry returns the underlying extensible Capability Registry.
func (e *Engine) Registry() *Registry {
	return e.registry
}

// Signer returns the Ed25519 ticket signer.
func (e *Engine) Signer() *TicketSigner {
	return e.signer
}

// RegisterModule registers a capability domain catalog and its in-process DomainHandler callbacks.
func (e *Engine) RegisterModule(dc DomainCapabilities, handler DomainHandler) error {
	return e.registry.RegisterModule(dc, handler)
}

// RegisterCapability registers or extends a capability domain catalog without an in-process Go handler.
func (e *Engine) RegisterCapability(dc DomainCapabilities) error {
	return e.registry.RegisterCapability(dc)
}

// RegisterAndPersistCapability registers a capability domain catalog in memory and persists it
// to the `policy_capabilities` table so dynamically registered domains survive restarts and
// multi-replica boots.
func (e *Engine) RegisterAndPersistCapability(ctx context.Context, dc DomainCapabilities) (DomainCapabilities, error) {
	if err := e.registry.RegisterCapability(dc); err != nil {
		return DomainCapabilities{}, err
	}
	merged, _ := e.registry.Get(dc.Domain)
	if e.db != nil {
		capsRaw, err := json.Marshal(merged.Capabilities)
		if err != nil {
			return DomainCapabilities{}, err
		}
		now := e.clk.Now().UTC()
		rec := store.PolicyCapabilityRecord{
			Domain:           merged.Domain,
			Description:      merged.Description,
			CapabilitiesJSON: datatypes.JSON(capsRaw),
			UpdatedAt:        now,
		}
		var existing store.PolicyCapabilityRecord
		err = e.db.WithContext(ctx).First(&existing, "domain = ?", merged.Domain).Error
		if err == nil {
			if uerr := e.db.WithContext(ctx).Model(&existing).Updates(map[string]any{
				"description":       rec.Description,
				"capabilities_json": rec.CapabilitiesJSON,
				"updated_at":        rec.UpdatedAt,
			}).Error; uerr != nil {
				return DomainCapabilities{}, uerr
			}
		} else if errors.Is(err, gorm.ErrRecordNotFound) {
			if cerr := e.db.WithContext(ctx).Create(&rec).Error; cerr != nil {
				return DomainCapabilities{}, cerr
			}
		} else {
			return DomainCapabilities{}, err
		}
	}
	return merged, nil
}

// LoadCapabilities loads all persisted dynamic policy domains from `policy_capabilities`
// into the in-memory Registry (called on server startup).
func (e *Engine) LoadCapabilities(ctx context.Context) error {
	if e.db == nil {
		return nil
	}
	var rows []store.PolicyCapabilityRecord
	if err := e.db.WithContext(ctx).Order("domain ASC").Find(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		var caps []CapabilityDefinition
		if err := json.Unmarshal(r.CapabilitiesJSON, &caps); err != nil || len(caps) == 0 {
			continue
		}
		_ = e.registry.RegisterCapability(DomainCapabilities{
			Domain:       r.Domain,
			Description:  r.Description,
			Capabilities: caps,
		})
	}
	return nil
}

// FindByUniqueKey looks up an existing policy rule by its 7-column unique key.
func (e *Engine) FindByUniqueKey(ctx context.Context, source, domain, subjectType, subjectID, resourceType, resourceID, action string) (store.PolicyRule, bool, error) {
	var existing store.PolicyRule
	err := e.db.WithContext(ctx).Where(
		"source = ? AND domain = ? AND subject_type = ? AND subject_id = ? AND resource_type = ? AND resource_id = ? AND action = ?",
		strings.TrimSpace(source),
		strings.TrimSpace(domain),
		strings.TrimSpace(subjectType),
		strings.TrimSpace(subjectID),
		strings.TrimSpace(resourceType),
		strings.TrimSpace(resourceID),
		strings.TrimSpace(action),
	).First(&existing).Error
	if err == nil {
		return existing, true, nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return store.PolicyRule{}, false, nil
	}
	return store.PolicyRule{}, false, err
}

// Upsert idempotently creates or updates a policy rule using the 7-column unique key:
// (source, domain, subject_type, subject_id, resource_type, resource_id, action).
// Enforces that callerMaxSource >= input.Source (lower source cannot write higher source).
func (e *Engine) Upsert(ctx context.Context, actorID uuid.UUID, callerMaxSource string, in UpsertInput) (store.PolicyRule, error) {
	in.Source = strings.TrimSpace(in.Source)
	in.Domain = strings.TrimSpace(in.Domain)
	in.SubjectType = strings.TrimSpace(in.SubjectType)
	in.SubjectID = strings.TrimSpace(in.SubjectID)
	in.ResourceType = strings.TrimSpace(in.ResourceType)
	in.ResourceID = strings.TrimSpace(in.ResourceID)
	in.Action = strings.TrimSpace(in.Action)
	in.Effect = strings.TrimSpace(in.Effect)

	if store.PolicySourceWeight(in.Source) == 0 {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid source %q", ErrInvalidRule, in.Source)
	}
	if store.PolicySourceWeight(callerMaxSource) < store.PolicySourceWeight(in.Source) {
		return store.PolicyRule{}, ErrSourcePriorityError
	}
	if in.Domain == "" || in.Action == "" || in.SubjectID == "" || in.ResourceID == "" {
		return store.PolicyRule{}, fmt.Errorf("%w: domain, subject_id, resource_id, action are required", ErrInvalidRule)
	}
	if in.SubjectType != store.PolicySubjectUser && in.SubjectType != store.PolicySubjectAny {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid subject_type %q", ErrInvalidRule, in.SubjectType)
	}
	if in.ResourceType == "" || len(in.ResourceType) > 32 {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid resource_type %q", ErrInvalidRule, in.ResourceType)
	}
	if in.Effect != store.PolicyEffectAllow && in.Effect != store.PolicyEffectDeny {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid effect %q", ErrInvalidRule, in.Effect)
	}

	condJSON := datatypes.JSON([]byte("{}"))
	if len(in.Conditions) > 0 {
		raw, err := json.Marshal(in.Conditions)
		if err != nil {
			return store.PolicyRule{}, fmt.Errorf("%w: conditions json: %v", ErrInvalidRule, err)
		}
		condJSON = datatypes.JSON(raw)
	}
	extraJSON := datatypes.JSON([]byte("{}"))
	if len(in.Extra) > 0 {
		raw, err := json.Marshal(in.Extra)
		if err != nil {
			return store.PolicyRule{}, fmt.Errorf("%w: extra json: %v", ErrInvalidRule, err)
		}
		extraJSON = datatypes.JSON(raw)
	}

	candidate := store.PolicyRule{
		BaseModel: store.BaseModel{
			CreatedBy: &actorID,
			UpdatedBy: &actorID,
			Extra:     extraJSON,
		},
		Source:       in.Source,
		Domain:       in.Domain,
		SubjectType:  in.SubjectType,
		SubjectID:    in.SubjectID,
		ResourceType: in.ResourceType,
		ResourceID:   in.ResourceID,
		Action:       in.Action,
		Effect:       in.Effect,
		Conditions:   condJSON,
		ExpiresAt:    in.ExpiresAt,
	}
	if err := e.validateWithDomainHandler(ctx, &candidate); err != nil {
		return store.PolicyRule{}, err
	}

	var existing store.PolicyRule
	err := e.db.WithContext(ctx).Where(
		"source = ? AND domain = ? AND subject_type = ? AND subject_id = ? AND resource_type = ? AND resource_id = ? AND action = ?",
		in.Source, in.Domain, in.SubjectType, in.SubjectID, in.ResourceType, in.ResourceID, in.Action,
	).First(&existing).Error
	if err == nil {
		if store.PolicySourceWeight(callerMaxSource) < store.PolicySourceWeight(existing.Source) {
			return store.PolicyRule{}, ErrSourcePriorityError
		}
		updates := map[string]any{
			"effect":     in.Effect,
			"conditions": condJSON,
			"expires_at": in.ExpiresAt,
			"extra":      extraJSON,
			"updated_by": actorID,
			"updated_at": e.clk.Now().UTC(),
		}
		if uerr := e.db.WithContext(ctx).Model(&existing).Updates(updates).Error; uerr != nil {
			return store.PolicyRule{}, uerr
		}
		if ferr := e.db.WithContext(ctx).First(&existing, "id = ?", existing.ID).Error; ferr != nil {
			return store.PolicyRule{}, ferr
		}
		e.notifyChange(ctx, "updated", existing)
		return existing, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return store.PolicyRule{}, err
	}

	rule := store.PolicyRule{
		BaseModel: store.BaseModel{
			CreatedBy: &actorID,
			UpdatedBy: &actorID,
			Extra:     extraJSON,
		},
		Source:       in.Source,
		Domain:       in.Domain,
		SubjectType:  in.SubjectType,
		SubjectID:    in.SubjectID,
		ResourceType: in.ResourceType,
		ResourceID:   in.ResourceID,
		Action:       in.Action,
		Effect:       in.Effect,
		Conditions:   condJSON,
		ExpiresAt:    in.ExpiresAt,
	}
	if err := e.db.WithContext(ctx).Create(&rule).Error; err != nil {
		return store.PolicyRule{}, err
	}
	e.notifyChange(ctx, "created", rule)
	return rule, nil
}

// Get fetches one policy rule by UUID.
func (e *Engine) Get(ctx context.Context, id uuid.UUID) (store.PolicyRule, error) {
	var r store.PolicyRule
	if err := e.db.WithContext(ctx).First(&r, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return store.PolicyRule{}, ErrRuleNotFound
		}
		return store.PolicyRule{}, err
	}
	return r, nil
}

// Update modifies an existing policy rule by UUID, enforcing source priority
// (callerMaxSource >= existing.Source and >= next.Source) and rejecting
// 7-column unique key collisions with ErrRuleConflict.
func (e *Engine) Update(ctx context.Context, actorID uuid.UUID, callerMaxSource string, id uuid.UUID, in UpdateInput) (store.PolicyRule, error) {
	existing, err := e.Get(ctx, id)
	if err != nil {
		return store.PolicyRule{}, err
	}
	if store.PolicySourceWeight(callerMaxSource) < store.PolicySourceWeight(existing.Source) {
		return store.PolicyRule{}, ErrSourcePriorityError
	}

	nextSource := existing.Source
	if in.Source != nil {
		nextSource = strings.TrimSpace(*in.Source)
	}
	nextDomain := existing.Domain
	if in.Domain != nil {
		nextDomain = strings.TrimSpace(*in.Domain)
	}
	nextSubjectType := existing.SubjectType
	if in.SubjectType != nil {
		nextSubjectType = strings.TrimSpace(*in.SubjectType)
	}
	nextSubjectID := existing.SubjectID
	if in.SubjectID != nil {
		nextSubjectID = strings.TrimSpace(*in.SubjectID)
	}
	nextResourceType := existing.ResourceType
	if in.ResourceType != nil {
		nextResourceType = strings.TrimSpace(*in.ResourceType)
	}
	nextResourceID := existing.ResourceID
	if in.ResourceID != nil {
		nextResourceID = strings.TrimSpace(*in.ResourceID)
	}
	nextAction := existing.Action
	if in.Action != nil {
		nextAction = strings.TrimSpace(*in.Action)
	}
	nextEffect := existing.Effect
	if in.Effect != nil {
		nextEffect = strings.TrimSpace(*in.Effect)
	}

	if store.PolicySourceWeight(nextSource) == 0 {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid source %q", ErrInvalidRule, nextSource)
	}
	if store.PolicySourceWeight(callerMaxSource) < store.PolicySourceWeight(nextSource) {
		return store.PolicyRule{}, ErrSourcePriorityError
	}
	if nextDomain == "" || nextAction == "" || nextSubjectID == "" || nextResourceID == "" {
		return store.PolicyRule{}, fmt.Errorf("%w: domain, subject_id, resource_id, action are required", ErrInvalidRule)
	}
	if nextSubjectType != store.PolicySubjectUser && nextSubjectType != store.PolicySubjectAny {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid subject_type %q", ErrInvalidRule, nextSubjectType)
	}
	if nextResourceType == "" || len(nextResourceType) > 32 {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid resource_type %q", ErrInvalidRule, nextResourceType)
	}
	if nextEffect != store.PolicyEffectAllow && nextEffect != store.PolicyEffectDeny {
		return store.PolicyRule{}, fmt.Errorf("%w: invalid effect %q", ErrInvalidRule, nextEffect)
	}

	// Reject edits that would collide with another existing rule on the 7-column unique key.
	var conflictCount int64
	if err := e.db.WithContext(ctx).Model(&store.PolicyRule{}).
		Where(
			"id <> ? AND source = ? AND domain = ? AND subject_type = ? AND subject_id = ? AND resource_type = ? AND resource_id = ? AND action = ?",
			existing.ID, nextSource, nextDomain, nextSubjectType, nextSubjectID, nextResourceType, nextResourceID, nextAction,
		).
		Count(&conflictCount).Error; err != nil {
		return store.PolicyRule{}, err
	}
	if conflictCount > 0 {
		return store.PolicyRule{}, ErrRuleConflict
	}

	nextCondJSON := existing.Conditions
	if in.SetConditions {
		nextCondJSON = datatypes.JSON([]byte("{}"))
		if len(in.Conditions) > 0 {
			raw, merr := json.Marshal(in.Conditions)
			if merr != nil {
				return store.PolicyRule{}, fmt.Errorf("%w: conditions json: %v", ErrInvalidRule, merr)
			}
			nextCondJSON = datatypes.JSON(raw)
		}
	}
	nextExpiresAt := existing.ExpiresAt
	if in.SetExpiresAt {
		nextExpiresAt = in.ExpiresAt
	}
	nextExtraJSON := existing.Extra
	if in.SetExtra {
		nextExtraJSON = datatypes.JSON([]byte("{}"))
		if len(in.Extra) > 0 {
			raw, merr := json.Marshal(in.Extra)
			if merr != nil {
				return store.PolicyRule{}, fmt.Errorf("%w: extra json: %v", ErrInvalidRule, merr)
			}
			nextExtraJSON = datatypes.JSON(raw)
		}
	}

	candidate := store.PolicyRule{
		BaseModel: store.BaseModel{
			ID:        existing.ID,
			CreatedAt: existing.CreatedAt,
			UpdatedAt: e.clk.Now().UTC(),
			CreatedBy: existing.CreatedBy,
			UpdatedBy: &actorID,
			Extra:     nextExtraJSON,
		},
		Source:       nextSource,
		Domain:       nextDomain,
		SubjectType:  nextSubjectType,
		SubjectID:    nextSubjectID,
		ResourceType: nextResourceType,
		ResourceID:   nextResourceID,
		Action:       nextAction,
		Effect:       nextEffect,
		Conditions:   nextCondJSON,
		ExpiresAt:    nextExpiresAt,
	}
	if err := e.validateWithDomainHandler(ctx, &candidate); err != nil {
		return store.PolicyRule{}, err
	}

	updates := map[string]any{
		"source":        nextSource,
		"domain":        nextDomain,
		"subject_type":  nextSubjectType,
		"subject_id":    nextSubjectID,
		"resource_type": nextResourceType,
		"resource_id":   nextResourceID,
		"action":        nextAction,
		"effect":        nextEffect,
		"updated_by":    actorID,
		"updated_at":    e.clk.Now().UTC(),
	}

	if in.SetConditions {
		updates["conditions"] = nextCondJSON
	}
	if in.SetExpiresAt {
		updates["expires_at"] = nextExpiresAt
	}
	if in.SetExtra {
		updates["extra"] = nextExtraJSON
	}

	if err := e.db.WithContext(ctx).Model(&existing).Updates(updates).Error; err != nil {
		return store.PolicyRule{}, err
	}
	if err := e.db.WithContext(ctx).First(&existing, "id = ?", existing.ID).Error; err != nil {
		return store.PolicyRule{}, err
	}
	e.notifyChange(ctx, "updated", existing)
	return existing, nil
}

// Delete removes a policy rule, strictly enforcing that callerMaxSource >= rule.Source.
func (e *Engine) Delete(ctx context.Context, id uuid.UUID, callerMaxSource string) error {
	r, err := e.Get(ctx, id)
	if err != nil {
		return err
	}
	if store.PolicySourceWeight(callerMaxSource) < store.PolicySourceWeight(r.Source) {
		return ErrSourcePriorityError
	}
	if err := e.db.WithContext(ctx).Delete(&store.PolicyRule{}, "id = ?", id).Error; err != nil {
		return err
	}
	e.notifyChange(ctx, "deleted", r)
	return nil
}

// List returns policy rules matching filter.
func (e *Engine) List(ctx context.Context, f ListFilter) ([]store.PolicyRule, error) {
	tx := e.db.WithContext(ctx).Model(&store.PolicyRule{})
	if f.Domain != "" {
		tx = tx.Where("domain = ?", f.Domain)
	}
	if f.Source != "" {
		tx = tx.Where("source = ?", f.Source)
	}
	if f.SubjectID != "" {
		tx = tx.Where("subject_id = ?", f.SubjectID)
	}
	if f.ResourceType != "" {
		tx = tx.Where("resource_type = ?", f.ResourceType)
	}
	if f.ResourceID != "" {
		tx = tx.Where("resource_id = ?", f.ResourceID)
	}
	var out []store.PolicyRule
	if err := tx.Order("created_at DESC").Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// Evaluate applies the core priority ACL pipeline and delegates domain-specific
// default access, condition matching, and resource checks to any registered DomainHandler.
// When no Go DomainHandler is registered (e.g., dynamically registered external domains),
// BaseDomainHandler semantics are used automatically.
func (e *Engine) Evaluate(ctx context.Context, req EvalRequest) (EvalDecision, error) {
	handler := e.registry.Handler(req.Domain)
	if handler == nil {
		handler = BaseDomainHandler{}
	}
	return handler.Evaluate(ctx, req, e.evaluateACL)
}

func (e *Engine) validateWithDomainHandler(ctx context.Context, rule *store.PolicyRule) error {
	handler := e.registry.Handler(rule.Domain)
	if handler == nil {
		return nil
	}
	if err := handler.ValidateRule(ctx, rule); err != nil {
		if errors.Is(err, ErrInvalidRule) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrInvalidRule, err)
	}
	return nil
}

// evaluateACL executes the pure domain-agnostic priority ACL decision laws:
//  1. Match non-expired rules matching domain, subject, resource, and action (exact or wildcard).
//  2. Deny ALWAYS overrides; returns extra.reason of the highest-priority-source deny rule
//     (admin=100 > external=50 > owner=10).
//  3. Matched Allow rules compute the strictest intersection of structured conditions
//     (empty intersection fails closed).
//  4. If no rule matched, returns default_deny so the DomainHandler (or BaseDomainHandler)
//     decides domain-specific default ownership behavior.
func (e *Engine) evaluateACL(ctx context.Context, req EvalRequest) (EvalDecision, error) {
	now := e.clk.Now().UTC()
	subID := req.SubjectID.String()

	candidates, err := e.fetchCandidateRules(ctx, req.Domain, subID, req.ResourceType, req.ResourceID, now)
	if err != nil {
		return EvalDecision{}, err
	}

	var denies []store.PolicyRule
	var allows []store.PolicyRule
	for _, r := range candidates {
		if !ActionMatches(r.Action, req.Action) {
			continue
		}
		if r.Effect == store.PolicyEffectDeny {
			denies = append(denies, r)
		} else if r.Effect == store.PolicyEffectAllow {
			allows = append(allows, r)
		}
	}

	isOwner := req.OwnerID != uuid.Nil && req.OwnerID == req.SubjectID

	// Deny ALWAYS overrides (pick highest source weight: admin > external > owner).
	if len(denies) > 0 {
		sort.Slice(denies, func(i, j int) bool {
			wi := store.PolicySourceWeight(denies[i].Source)
			wj := store.PolicySourceWeight(denies[j].Source)
			if wi != wj {
				return wi > wj
			}
			return denies[i].UpdatedAt.After(denies[j].UpdatedAt)
		})
		top := denies[0]
		reason := extractReason(top)
		if reason == "" {
			reason = fmt.Sprintf("denied by %s policy", top.Source)
		}
		return EvalDecision{
			Allowed:       false,
			IsOwner:       isOwner,
			Reason:        reason,
			MatchedSource: top.Source,
			ExplicitDeny:  true,
		}, nil
	}

	// No explicit Deny; if no Allow matched, defer default ownership policy to DomainHandler.
	if len(allows) == 0 {
		return EvalDecision{
			Allowed: false,
			IsOwner: isOwner,
			Reason:  "default_deny",
		}, nil
	}

	merged, ok := e.intersectConditionsForDomain(ctx, req.Domain, allows)
	if !ok {
		return EvalDecision{
			Allowed: false,
			IsOwner: isOwner,
			Reason:  "conditions_intersection_empty",
		}, nil
	}

	sort.Slice(allows, func(i, j int) bool {
		return store.PolicySourceWeight(allows[i].Source) > store.PolicySourceWeight(allows[j].Source)
	})
	return EvalDecision{
		Allowed:       true,
		IsOwner:       isOwner,
		MatchedSource: allows[0].Source,
		Conditions:    merged,
	}, nil
}

// AllowedResourceIDs returns all resource IDs of resourceType for which subjectID has
// at least one non-expired Allow rule in domain (exact or '*'). Used to filter list endpoints.
func (e *Engine) AllowedResourceIDs(ctx context.Context, subjectID uuid.UUID, domain, resourceType, action string) (all bool, ids map[uuid.UUID]struct{}, err error) {
	now := e.clk.Now().UTC()
	var rules []store.PolicyRule
	err = e.db.WithContext(ctx).
		Where("effect = ?", store.PolicyEffectAllow).
		Where("domain IN (?, '*')", domain).
		Where("(subject_type = 'any' AND subject_id = '*') OR (subject_type = 'user' AND subject_id = ?)", subjectID.String()).
		Where("resource_type IN (?, '*')", resourceType).
		Where("expires_at IS NULL OR expires_at > ?", now).
		Find(&rules).Error
	if err != nil {
		return false, nil, err
	}
	ids = make(map[uuid.UUID]struct{})
	for _, r := range rules {
		if !ActionMatches(r.Action, action) {
			continue
		}
		if r.ResourceID == "*" {
			all = true
			continue
		}
		if parsed, perr := uuid.Parse(r.ResourceID); perr == nil {
			ids[parsed] = struct{}{}
		}
	}
	return all, ids, nil
}

func (e *Engine) fetchCandidateRules(ctx context.Context, domain, subjectID, resourceType, resourceID string, now time.Time) ([]store.PolicyRule, error) {
	var rules []store.PolicyRule
	err := e.db.WithContext(ctx).
		Where("domain IN (?, '*')", domain).
		Where("(subject_type = 'any' AND subject_id = '*') OR (subject_type = 'user' AND subject_id = ?)", subjectID).
		Where("(resource_type = '*' AND resource_id = '*') OR (resource_type = ? AND resource_id IN (?, '*'))", resourceType, resourceID).
		Where("expires_at IS NULL OR expires_at > ?", now).
		Find(&rules).Error
	return rules, err
}

func extractReason(r store.PolicyRule) string {
	m := r.ExtraMap()
	if raw, ok := m["reason"]; ok {
		if s, ok := raw.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func parseConditions(raw datatypes.JSON) Conditions {
	var c Conditions
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &c)
	}
	return c
}

func (e *Engine) intersectConditionsForDomain(ctx context.Context, domain string, rules []store.PolicyRule) (Conditions, bool) {
	if len(rules) == 0 {
		return Conditions{}, true
	}
	if handler := e.registry.Handler(domain); handler != nil {
		if ci, ok := handler.(ConditionIntersector); ok {
			acc := parseConditions(rules[0].Conditions)
			// Canonicalize single rule through standard intersection so single-rule CIDRs/ports/paths are normalized.
			var okFirst bool
			acc, okFirst = IntersectConditions(acc, acc)
			if !okFirst {
				return Conditions{}, false
			}
			for _, r := range rules[1:] {
				next := parseConditions(r.Conditions)
				var okStep bool
				acc, okStep = ci.IntersectConditions(ctx, acc, next)
				if !okStep {
					return Conditions{}, false
				}
			}
			return acc, true
		}
	}
	return intersectConditions(rules)
}

// IntersectConditions computes the strictest intersection of two Conditions structs:
//   - readonly: OR (if either enforces readonly=true, result is readonly=true)
//   - paths: path-prefix intersection (empty -> fail closed)
//   - session_id / session_ids: set intersection (empty -> fail closed)
//   - allowed_cidrs: IPv4/IPv6 CIDR overlap intersection (empty or invalid -> fail closed)
//   - allowed_ports: port/range interval intersection (empty or invalid -> fail closed)
//   - max_connections: minimum positive limit (non-positive -> fail closed)
//   - Extra: preserves non-legacy domain keys; disjoint keys are unioned (both constraints apply),
//     overlapping slice keys are set-intersected (empty -> fail closed), and overlapping scalar keys
//     must match (mismatch -> fail closed).
func IntersectConditions(a, b Conditions) (Conditions, bool) {
	var out Conditions

	if (a.ReadOnly != nil && *a.ReadOnly) || (b.ReadOnly != nil && *b.ReadOnly) {
		t := true
		out.ReadOnly = &t
	}

	if len(a.Paths) > 0 && len(b.Paths) > 0 {
		inter := intersectPathPrefixes(normalizePaths(a.Paths), normalizePaths(b.Paths))
		if len(inter) == 0 {
			return Conditions{}, false
		}
		out.Paths = inter
	} else if len(a.Paths) > 0 {
		out.Paths = normalizePaths(a.Paths)
	} else if len(b.Paths) > 0 {
		out.Paths = normalizePaths(b.Paths)
	}

	sessA := collectSessions(a)
	sessB := collectSessions(b)
	if len(sessA) > 0 && len(sessB) > 0 {
		var sids []string
		for sid := range sessA {
			if _, ok := sessB[sid]; ok {
				sids = append(sids, sid)
			}
		}
		if len(sids) == 0 {
			return Conditions{}, false
		}
		sort.Strings(sids)
		out.SessionIDs = sids
		if len(sids) == 1 {
			out.SessionID = sids[0]
		}
	} else if len(sessA) > 0 || len(sessB) > 0 {
		src := sessA
		if len(src) == 0 {
			src = sessB
		}
		sids := make([]string, 0, len(src))
		for sid := range src {
			sids = append(sids, sid)
		}
		sort.Strings(sids)
		out.SessionIDs = sids
		if len(sids) == 1 {
			out.SessionID = sids[0]
		}
	}

	if len(a.AllowedCIDRs) > 0 && len(b.AllowedCIDRs) > 0 {
		pa, okA := normalizeCIDRs(a.AllowedCIDRs)
		pb, okB := normalizeCIDRs(b.AllowedCIDRs)
		if !okA || !okB {
			return Conditions{}, false
		}
		inter := intersectCIDRPrefixes(pa, pb)
		if len(inter) == 0 {
			return Conditions{}, false
		}
		out.AllowedCIDRs = formatPrefixes(inter)
	} else if len(a.AllowedCIDRs) > 0 {
		pa, okA := normalizeCIDRs(a.AllowedCIDRs)
		if !okA {
			return Conditions{}, false
		}
		out.AllowedCIDRs = formatPrefixes(pa)
	} else if len(b.AllowedCIDRs) > 0 {
		pb, okB := normalizeCIDRs(b.AllowedCIDRs)
		if !okB {
			return Conditions{}, false
		}
		out.AllowedCIDRs = formatPrefixes(pb)
	}

	if len(a.AllowedPorts) > 0 && len(b.AllowedPorts) > 0 {
		ra, okA := normalizePortRanges(a.AllowedPorts)
		rb, okB := normalizePortRanges(b.AllowedPorts)
		if !okA || !okB {
			return Conditions{}, false
		}
		inter := intersectPortRanges(ra, rb)
		if len(inter) == 0 {
			return Conditions{}, false
		}
		out.AllowedPorts = formatPortRanges(inter)
	} else if len(a.AllowedPorts) > 0 {
		ra, okA := normalizePortRanges(a.AllowedPorts)
		if !okA {
			return Conditions{}, false
		}
		out.AllowedPorts = formatPortRanges(ra)
	} else if len(b.AllowedPorts) > 0 {
		rb, okB := normalizePortRanges(b.AllowedPorts)
		if !okB {
			return Conditions{}, false
		}
		out.AllowedPorts = formatPortRanges(rb)
	}

	if a.MaxConnections != nil || b.MaxConnections != nil {
		var minConn int
		if a.MaxConnections != nil {
			if *a.MaxConnections <= 0 {
				return Conditions{}, false
			}
			minConn = *a.MaxConnections
		}
		if b.MaxConnections != nil {
			if *b.MaxConnections <= 0 {
				return Conditions{}, false
			}
			if minConn == 0 || *b.MaxConnections < minConn {
				minConn = *b.MaxConnections
			}
		}
		out.MaxConnections = &minConn
	}

	extra, okExtra := intersectExtraMaps(a.Extra, b.Extra)
	if !okExtra {
		return Conditions{}, false
	}
	if len(extra) > 0 {
		out.Extra = extra
	}

	return out, true
}

// intersectConditions computes the strictest intersection across all matched Allow rules.
func intersectConditions(rules []store.PolicyRule) (Conditions, bool) {
	if len(rules) == 0 {
		return Conditions{}, true
	}
	var out Conditions
	var hasPaths bool
	var pathSet []string
	var hasSessions bool
	var sessionSet map[string]struct{}
	var hasCIDRs bool
	var cidrSet []netip.Prefix
	var hasPorts bool
	var portSet []portRange
	var hasMaxConn bool
	var maxConn int
	var extraAcc map[string]any

	for _, r := range rules {
		c := parseConditions(r.Conditions)
		if c.ReadOnly != nil && *c.ReadOnly {
			t := true
			out.ReadOnly = &t
		}
		if len(c.Paths) > 0 {
			cleaned := normalizePaths(c.Paths)
			if !hasPaths {
				hasPaths = true
				pathSet = cleaned
			} else {
				pathSet = intersectPathPrefixes(pathSet, cleaned)
				if len(pathSet) == 0 {
					return Conditions{}, false
				}
			}
		}

		ruleSessions := collectSessions(c)
		if len(ruleSessions) > 0 {
			if !hasSessions {
				hasSessions = true
				sessionSet = ruleSessions
			} else {
				next := make(map[string]struct{})
				for sid := range sessionSet {
					if _, ok := ruleSessions[sid]; ok {
						next[sid] = struct{}{}
					}
				}
				sessionSet = next
				if len(sessionSet) == 0 {
					return Conditions{}, false
				}
			}
		}

		if len(c.AllowedCIDRs) > 0 {
			parsed, ok := normalizeCIDRs(c.AllowedCIDRs)
			if !ok {
				return Conditions{}, false
			}
			if !hasCIDRs {
				hasCIDRs = true
				cidrSet = parsed
			} else {
				cidrSet = intersectCIDRPrefixes(cidrSet, parsed)
				if len(cidrSet) == 0 {
					return Conditions{}, false
				}
			}
		}

		if len(c.AllowedPorts) > 0 {
			parsed, ok := normalizePortRanges(c.AllowedPorts)
			if !ok {
				return Conditions{}, false
			}
			if !hasPorts {
				hasPorts = true
				portSet = parsed
			} else {
				portSet = intersectPortRanges(portSet, parsed)
				if len(portSet) == 0 {
					return Conditions{}, false
				}
			}
		}

		if c.MaxConnections != nil {
			if *c.MaxConnections <= 0 {
				return Conditions{}, false
			}
			if !hasMaxConn || *c.MaxConnections < maxConn {
				hasMaxConn = true
				maxConn = *c.MaxConnections
			}
		}

		if len(c.Extra) > 0 {
			var okExtra bool
			extraAcc, okExtra = intersectExtraMaps(extraAcc, c.Extra)
			if !okExtra {
				return Conditions{}, false
			}
		}
	}

	if hasPaths {
		out.Paths = pathSet
	}
	if hasSessions {
		sids := make([]string, 0, len(sessionSet))
		for sid := range sessionSet {
			sids = append(sids, sid)
		}
		sort.Strings(sids)
		out.SessionIDs = sids
		if len(sids) == 1 {
			out.SessionID = sids[0]
		}
	}
	if hasCIDRs {
		out.AllowedCIDRs = formatPrefixes(cidrSet)
	}
	if hasPorts {
		out.AllowedPorts = formatPortRanges(portSet)
	}
	if hasMaxConn {
		mc := maxConn
		out.MaxConnections = &mc
	}
	if len(extraAcc) > 0 {
		out.Extra = extraAcc
	}
	return out, true
}

func intersectExtraMaps(a, b map[string]any) (map[string]any, bool) {
	if len(a) == 0 && len(b) == 0 {
		return nil, true
	}
	out := make(map[string]any)
	for k, va := range a {
		if knownConditionKeys[k] || va == nil {
			continue
		}
		out[k] = cloneExtraValue(va)
	}
	for k, vb := range b {
		if knownConditionKeys[k] || vb == nil {
			continue
		}
		va, exists := out[k]
		if !exists {
			out[k] = cloneExtraValue(vb)
			continue
		}
		merged, ok := intersectExtraValues(va, vb)
		if !ok {
			return nil, false
		}
		out[k] = merged
	}
	return out, true
}

func intersectExtraValues(a, b any) (any, bool) {
	sa, okA := toAnySlice(a)
	sb, okB := toAnySlice(b)
	if okA && okB {
		var inter []any
		for _, ea := range sa {
			for _, eb := range sb {
				if reflect.DeepEqual(ea, eb) {
					dup := false
					for _, prev := range inter {
						if reflect.DeepEqual(prev, ea) {
							dup = true
							break
						}
					}
					if !dup {
						inter = append(inter, cloneExtraValue(ea))
					}
					break
				}
			}
		}
		if len(inter) == 0 {
			return nil, false
		}
		return inter, true
	}
	ma, isMapA := a.(map[string]any)
	mb, isMapB := b.(map[string]any)
	if isMapA && isMapB {
		return intersectExtraMaps(ma, mb)
	}
	if reflect.DeepEqual(a, b) {
		return cloneExtraValue(a), true
	}
	return nil, false
}

func toAnySlice(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out, true
	default:
		return nil, false
	}
}

func cloneExtraValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(tv))
		for k, val := range tv {
			cp[k] = cloneExtraValue(val)
		}
		return cp
	case []any:
		cp := make([]any, len(tv))
		for i, val := range tv {
			cp[i] = cloneExtraValue(val)
		}
		return cp
	case []string:
		return append([]string(nil), tv...)
	default:
		return tv
	}
}

func normalizePaths(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, p := range in {
		c := path.Clean("/" + strings.TrimSpace(p))
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func pathWithin(child, parent string) bool {
	if parent == "/" || child == parent {
		return true
	}
	return strings.HasPrefix(child, parent+"/")
}

func intersectPathPrefixes(a, b []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, pa := range a {
		for _, pb := range b {
			var narrower string
			if pathWithin(pa, pb) {
				narrower = pa
			} else if pathWithin(pb, pa) {
				narrower = pb
			}
			if narrower != "" {
				if _, ok := seen[narrower]; !ok {
					seen[narrower] = struct{}{}
					out = append(out, narrower)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func collectSessions(c Conditions) map[string]struct{} {
	out := make(map[string]struct{})
	if s := strings.TrimSpace(c.SessionID); s != "" {
		out[s] = struct{}{}
	}
	for _, s := range c.SessionIDs {
		if s = strings.TrimSpace(s); s != "" {
			out[s] = struct{}{}
		}
	}
	return out
}
