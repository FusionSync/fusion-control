package policy_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/FusionSync/fusion-control/internal/control/policy"
	"github.com/FusionSync/fusion-control/internal/control/store"
)

func TestTunnelDomainValidationIntersectionAndTicket(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)

	if err := policy.RegisterTunnelDomain(eng); err != nil {
		t.Fatalf("RegisterTunnelDomain: %v", err)
	}
	dc, ok := eng.Registry().Get(policy.TunnelPolicyDomain)
	if !ok || len(dc.Capabilities) != 3 {
		t.Fatalf("expected 3 tunnel capabilities, got ok=%v caps=%+v", ok, dc.Capabilities)
	}

	adminID := store.NewUUIDv7()
	ownerID := store.NewUUIDv7()
	guestID := store.NewUUIDv7()
	nodeID := store.NewUUIDv7()

	// 1. Reject invalid actions & malformed conditions
	badCases := []struct {
		name   string
		action string
		conds  map[string]any
	}{
		{name: "unknown action", action: "tunnel:udp", conds: nil},
		{name: "malformed cidr", action: "tunnel:tcp", conds: map[string]any{"allowed_cidrs": []string{"not-a-cidr"}}},
		{name: "bad cidr mask", action: "tunnel:tcp", conds: map[string]any{"allowed_cidrs": []string{"127.0.0.1/33"}}},
		{name: "port zero", action: "tunnel:tcp", conds: map[string]any{"allowed_ports": []string{"0"}}},
		{name: "port too high", action: "tunnel:tcp", conds: map[string]any{"allowed_ports": []string{"65536"}}},
		{name: "inverted port range", action: "tunnel:tcp", conds: map[string]any{"allowed_ports": []string{"9000-8000"}}},
		{name: "non-numeric port", action: "tunnel:tcp", conds: map[string]any{"allowed_ports": []string{"ssh"}}},
		{name: "zero max_connections", action: "tunnel:socks5", conds: map[string]any{"max_connections": 0}},
		{name: "negative max_connections", action: "tunnel:socks5", conds: map[string]any{"max_connections": -3}},
		{name: "non-int max_connections", action: "tunnel:socks5", conds: map[string]any{"max_connections": 2.5}},
	}
	for _, tc := range badCases {
		_, err := eng.Upsert(ctx, adminID, store.PolicySourceAdmin, policy.UpsertInput{
			Source:       store.PolicySourceAdmin,
			Domain:       policy.TunnelPolicyDomain,
			SubjectType:  store.PolicySubjectUser,
			SubjectID:    guestID.String(),
			ResourceType: store.PolicyResourceNode,
			ResourceID:   nodeID.String(),
			Action:       tc.action,
			Effect:       store.PolicyEffectAllow,
			Conditions:   tc.conds,
		})
		if !errors.Is(err, policy.ErrInvalidRule) {
			t.Fatalf("%s: expected ErrInvalidRule, got %v", tc.name, err)
		}
	}

	// 2. Two overlapping Allow rules (owner broader + external narrower) intersect cleanly!
	_, err := eng.Upsert(ctx, ownerID, store.PolicySourceOwner, policy.UpsertInput{
		Source:       store.PolicySourceOwner,
		Domain:       policy.TunnelPolicyDomain,
		SubjectType:  store.PolicySubjectUser,
		SubjectID:    guestID.String(),
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		Action:       policy.TunnelActionTCP,
		Effect:       store.PolicyEffectAllow,
		Conditions: map[string]any{
			"allowed_cidrs":   []string{"10.0.0.0/8", "127.0.0.1", "::1/128"},
			"allowed_ports":   []string{"22", "8000-8090"},
			"max_connections": 10,
		},
	})
	if err != nil {
		t.Fatalf("upsert owner tunnel rule: %v", err)
	}

	_, err = eng.Upsert(ctx, adminID, store.PolicySourceAdmin, policy.UpsertInput{
		Source:       store.PolicySourceExternal,
		Domain:       policy.TunnelPolicyDomain,
		SubjectType:  store.PolicySubjectUser,
		SubjectID:    guestID.String(),
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		Action:       policy.TunnelActionTCP,
		Effect:       store.PolicyEffectAllow,
		Conditions: map[string]any{
			"allowed_cidrs":   []string{"10.1.2.0/24", "::ffff:127.0.0.1/128"},
			"allowed_ports":   []string{"8050-8100", "443"},
			"max_connections": 3,
		},
	})
	if err != nil {
		t.Fatalf("upsert external tunnel rule: %v", err)
	}

	dec, err := eng.Evaluate(ctx, policy.EvalRequest{
		SubjectID:    guestID,
		Domain:       policy.TunnelPolicyDomain,
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		OwnerID:      ownerID,
		Action:       policy.TunnelActionTCP,
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allowed tunnel:tcp decision, got %+v err=%v", dec, err)
	}
	wantCIDRs := []string{"10.1.2.0/24", "127.0.0.1/32"}
	if !reflect.DeepEqual(dec.Conditions.AllowedCIDRs, wantCIDRs) {
		t.Fatalf("expected intersected CIDRs %v, got %v", wantCIDRs, dec.Conditions.AllowedCIDRs)
	}
	wantPorts := []string{"8050-8090"}
	if !reflect.DeepEqual(dec.Conditions.AllowedPorts, wantPorts) {
		t.Fatalf("expected intersected ports %v, got %v", wantPorts, dec.Conditions.AllowedPorts)
	}
	if dec.Conditions.MaxConnections == nil || *dec.Conditions.MaxConnections != 3 {
		t.Fatalf("expected min max_connections=3, got %v", dec.Conditions.MaxConnections)
	}

	// 3. IssueTicketWithEpoch emits intersected conditions into signed Ed25519 JWT
	tok, claims, err := eng.IssueTicketWithEpoch(ctx, guestID, nodeID, ownerID, policy.TunnelPolicyDomain, "", 5*time.Minute, 7)
	if err != nil {
		t.Fatalf("IssueTicketWithEpoch: %v", err)
	}
	verified, err := eng.Signer().Verify(tok)
	if err != nil {
		t.Fatalf("Verify ticket: %v", err)
	}
	if verified.RevocationEpoch != 7 || verified.Domain != policy.TunnelPolicyDomain {
		t.Fatalf("unexpected verified claims header: %+v", verified)
	}
	if !reflect.DeepEqual(verified.Conditions.AllowedCIDRs, wantCIDRs) {
		t.Fatalf("ticket top conditions allowed_cidrs mismatch: got %v want %v (issued=%+v)", verified.Conditions.AllowedCIDRs, wantCIDRs, claims.Conditions)
	}
	if !reflect.DeepEqual(verified.Conditions.AllowedPorts, wantPorts) {
		t.Fatalf("ticket top conditions allowed_ports mismatch: got %v want %v", verified.Conditions.AllowedPorts, wantPorts)
	}
	if verified.Conditions.MaxConnections == nil || *verified.Conditions.MaxConnections != 3 {
		t.Fatalf("ticket top conditions max_connections mismatch: got %v", verified.Conditions.MaxConnections)
	}
	if verified.DomainClaims["pep"] != "fusion-tunnel" {
		t.Fatalf("expected domain_claims.pep=fusion-tunnel, got %+v", verified.DomainClaims)
	}

	// 4. Disjoint CIDR intersection fails closed!
	_, err = eng.Upsert(ctx, adminID, store.PolicySourceAdmin, policy.UpsertInput{
		Source:       store.PolicySourceAdmin,
		Domain:       policy.TunnelPolicyDomain,
		SubjectType:  store.PolicySubjectUser,
		SubjectID:    guestID.String(),
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		Action:       policy.TunnelActionTCP,
		Effect:       store.PolicyEffectAllow,
		Conditions: map[string]any{
			"allowed_cidrs": []string{"192.168.99.0/24"},
		},
	})
	if err != nil {
		t.Fatalf("upsert disjoint admin rule: %v", err)
	}
	disjointDec, err := eng.Evaluate(ctx, policy.EvalRequest{
		SubjectID:    guestID,
		Domain:       policy.TunnelPolicyDomain,
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		OwnerID:      ownerID,
		Action:       policy.TunnelActionTCP,
	})
	if err != nil || disjointDec.Allowed || disjointDec.Reason != "conditions_intersection_empty" {
		t.Fatalf("expected fail-closed conditions_intersection_empty, got %+v err=%v", disjointDec, err)
	}
}

type customExtraIntersectorHandler struct {
	policy.BaseDomainHandler
}

func (customExtraIntersectorHandler) IntersectConditions(_ context.Context, current, next policy.Conditions) (policy.Conditions, bool) {
	// Strip rate_limit before delegating to standard intersection so mismatched numbers
	// can be resolved using custom min() semantics instead of default scalar equality.
	cA := current
	cB := next
	var ra, rb float64
	var hasA, hasB bool
	if len(current.Extra) > 0 {
		cp := make(map[string]any, len(current.Extra))
		for k, v := range current.Extra {
			if k == "rate_limit" {
				if f, ok := v.(float64); ok {
					ra, hasA = f, true
				}
				continue
			}
			cp[k] = v
		}
		cA.Extra = cp
	}
	if len(next.Extra) > 0 {
		cp := make(map[string]any, len(next.Extra))
		for k, v := range next.Extra {
			if k == "rate_limit" {
				if f, ok := v.(float64); ok {
					rb, hasB = f, true
				}
				continue
			}
			cp[k] = v
		}
		cB.Extra = cp
	}
	merged, ok := policy.IntersectConditions(cA, cB)
	if !ok {
		return policy.Conditions{}, false
	}
	if hasA || hasB {
		val := ra
		if !hasA || (hasB && rb < val) {
			val = rb
		}
		if merged.Extra == nil {
			merged.Extra = make(map[string]any)
		}
		merged.Extra["rate_limit"] = val
	}
	return merged, true
}

func TestExtensibleConditionsPreservationAndCustomIntersector(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)

	adminID := store.NewUUIDv7()
	ownerID := store.NewUUIDv7()
	guestID := store.NewUUIDv7()
	nodeID := store.NewUUIDv7()

	// 1. Dynamic domain (no custom Go handler) preserves & intersects non-legacy condition keys
	if err := eng.RegisterCapability(policy.DomainCapabilities{
		Domain: "custom_rpc",
		Capabilities: []policy.CapabilityDefinition{
			{Action: "rpc:call", Conditions: []string{"methods", "region", "tier"}},
		},
	}); err != nil {
		t.Fatalf("RegisterCapability: %v", err)
	}

	_, err := eng.Upsert(ctx, ownerID, store.PolicySourceOwner, policy.UpsertInput{
		Source:       store.PolicySourceOwner,
		Domain:       "custom_rpc",
		SubjectType:  store.PolicySubjectUser,
		SubjectID:    guestID.String(),
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		Action:       "rpc:call",
		Effect:       store.PolicyEffectAllow,
		Conditions: map[string]any{
			"paths":   []string{"/api"},
			"methods": []string{"GET", "POST", "DELETE"},
			"region":  "us-west",
		},
	})
	if err != nil {
		t.Fatalf("upsert custom_rpc rule 1: %v", err)
	}
	_, err = eng.Upsert(ctx, adminID, store.PolicySourceAdmin, policy.UpsertInput{
		Source:       store.PolicySourceExternal,
		Domain:       "custom_rpc",
		SubjectType:  store.PolicySubjectUser,
		SubjectID:    guestID.String(),
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		Action:       "rpc:call",
		Effect:       store.PolicyEffectAllow,
		Conditions: map[string]any{
			"paths":   []string{"/api/v1"},
			"methods": []string{"GET", "POST"},
			"tier":    "gold",
		},
	})
	if err != nil {
		t.Fatalf("upsert custom_rpc rule 2: %v", err)
	}

	tok, _, err := eng.IssueTicketWithEpoch(ctx, guestID, nodeID, ownerID, "custom_rpc", "", 5*time.Minute, 2)
	if err != nil {
		t.Fatalf("IssueTicketWithEpoch custom_rpc: %v", err)
	}
	verified, err := eng.Signer().Verify(tok)
	if err != nil {
		t.Fatalf("Verify custom_rpc ticket: %v", err)
	}
	rawConds, err := json.Marshal(verified.Conditions)
	if err != nil {
		t.Fatalf("marshal verified conditions: %v", err)
	}
	var condMap map[string]any
	if err := json.Unmarshal(rawConds, &condMap); err != nil {
		t.Fatalf("unmarshal conditions map: %v", err)
	}
	if condMap["region"] != "us-west" || condMap["tier"] != "gold" {
		t.Fatalf("expected extra keys region=us-west and tier=gold preserved in ticket, got %s", string(rawConds))
	}
	if !reflect.DeepEqual(condMap["methods"], []any{"GET", "POST"}) {
		t.Fatalf("expected intersected methods=[GET POST], got %v", condMap["methods"])
	}
	if !reflect.DeepEqual(verified.Conditions.Paths, []string{"/api/v1"}) {
		t.Fatalf("expected intersected paths=[/api/v1], got %v", verified.Conditions.Paths)
	}

	// 2. DomainHandler implementing ConditionIntersector overrides extra intersection logic
	if err := eng.RegisterModule(policy.DomainCapabilities{
		Domain: "metered",
		Capabilities: []policy.CapabilityDefinition{
			{Action: "meter:use", Conditions: []string{"rate_limit"}},
		},
	}, customExtraIntersectorHandler{}); err != nil {
		t.Fatalf("RegisterModule metered: %v", err)
	}
	// Note: two rules with different rate_limit values (100 vs 25). Standard extra scalar intersection
	// would fail closed on mismatch, whereas customExtraIntersectorHandler takes min(100, 25)=25.
	// To verify custom hook gets called, let's ensure our custom handler computes min cleanly.
	_, _ = eng.Upsert(ctx, ownerID, store.PolicySourceOwner, policy.UpsertInput{
		Source:       store.PolicySourceOwner,
		Domain:       "metered",
		SubjectType:  store.PolicySubjectUser,
		SubjectID:    guestID.String(),
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		Action:       "meter:use",
		Effect:       store.PolicyEffectAllow,
		Conditions:   map[string]any{"rate_limit": 100},
	})
	_, _ = eng.Upsert(ctx, adminID, store.PolicySourceAdmin, policy.UpsertInput{
		Source:       store.PolicySourceExternal,
		Domain:       "metered",
		SubjectType:  store.PolicySubjectUser,
		SubjectID:    guestID.String(),
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		Action:       "meter:use",
		Effect:       store.PolicyEffectAllow,
		Conditions:   map[string]any{"rate_limit": 25},
	})
	mDec, err := eng.Evaluate(ctx, policy.EvalRequest{
		SubjectID:    guestID,
		Domain:       "metered",
		ResourceType: store.PolicyResourceNode,
		ResourceID:   nodeID.String(),
		OwnerID:      ownerID,
		Action:       "meter:use",
	})
	if err != nil || !mDec.Allowed || mDec.Conditions.Extra["rate_limit"] != float64(25) {
		t.Fatalf("expected metered custom intersector allow with rate_limit=25, got %+v err=%v", mDec, err)
	}
}
