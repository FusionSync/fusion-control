package mesh

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
)

const (
	SignalKindPolicyRevoked     = "policy.revoked"
	SignalKindNodeAccessChanged = "node.access_changed"
)

// BumpNodeRevocationEpoch atomically increments a node's monotonic revocation_epoch and returns the new value.
func (s *Service) BumpNodeRevocationEpoch(ctx context.Context, nodeID uuid.UUID) (int64, error) {
	if err := s.db.WithContext(ctx).Model(&store.Node{}).
		Where("id = ?", nodeID).
		Updates(map[string]any{
			"revocation_epoch": gorm.Expr("revocation_epoch + 1"),
			"updated_at":       s.clk.Now().UTC(),
		}).Error; err != nil {
		return 0, err
	}
	var n store.Node
	if err := s.db.WithContext(ctx).Select("revocation_epoch").First(&n, "id = ?", nodeID).Error; err != nil {
		return 0, err
	}
	return n.RevocationEpoch, nil
}

// BroadcastNodeAccessChanged notifies the target node and all active peer nodes (users with
// policy grants on target plus owner's other active nodes) whenever allow_remote_access
// changes or the node is archived.
func (s *Service) BroadcastNodeAccessChanged(ctx context.Context, target store.Node, allowRemote bool, reason string) {
	if s.hub == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"event":               SignalKindNodeAccessChanged,
		"reason":              reason,
		"node_id":             target.ID.String(),
		"device_net_id":       target.DeviceNetID,
		"status":              target.Status,
		"allow_remote_access": allowRemote,
		"revocation_epoch":    target.RevocationEpoch,
	})

	recipients := map[uuid.UUID]struct{}{
		target.ID: {},
	}
	// Notify owner's other active nodes.
	var ownerNodes []store.Node
	if err := s.db.WithContext(ctx).
		Select("id").
		Where("owner_id = ? AND status = ?", target.OwnerID, store.NodeStatusActive).
		Find(&ownerNodes).Error; err == nil {
		for _, on := range ownerNodes {
			recipients[on.ID] = struct{}{}
		}
	}
	// Notify active nodes belonging to any user holding policy rules referencing this node (or wildcard).
	peerNodeIDs, hasAnySubject := s.findPolicySubjectNodeIDs(ctx, target.ID)
	now := s.clk.Now().UTC()
	if hasAnySubject {
		_ = s.hub.BroadcastAll(ctx, signal.Envelope{
			From:      "control-plane",
			To:        "*",
			Kind:      SignalKindNodeAccessChanged,
			Payload:   payload,
			CreatedAt: now,
		})
		return
	}
	for _, peerNodeID := range peerNodeIDs {
		recipients[peerNodeID] = struct{}{}
	}

	for nodeID := range recipients {
		_ = s.hub.Publish(ctx, nodeID, signal.Envelope{
			From:      "control-plane",
			To:        nodeID.String(),
			Kind:      SignalKindNodeAccessChanged,
			Payload:   payload,
			CreatedAt: now,
		})
	}
}

// BroadcastPolicyRevocation increments revocation_epoch on affected target node(s) and pushes
// real-time `policy.revoked` events to both target nodes and affected subject peer nodes.
func (s *Service) BroadcastPolicyRevocation(ctx context.Context, rule store.PolicyRule, reason string) {
	if s.hub == nil {
		return
	}

	// 1. Identify affected target nodes and bump their revocation_epoch.
	var targetNodes []store.Node
	if rule.ResourceType == store.PolicyResourceNode && rule.ResourceID != "*" {
		if nodeUUID, err := uuid.Parse(strings.TrimSpace(rule.ResourceID)); err == nil {
			if _, berr := s.BumpNodeRevocationEpoch(ctx, nodeUUID); berr == nil {
				var n store.Node
				if ferr := s.db.WithContext(ctx).First(&n, "id = ?", nodeUUID).Error; ferr == nil {
					targetNodes = append(targetNodes, n)
				}
			}
		}
	} else if rule.ResourceType == store.PolicyResourceAny || rule.ResourceID == "*" {
		_ = s.db.WithContext(ctx).Model(&store.Node{}).
			Where("status = ?", store.NodeStatusActive).
			Updates(map[string]any{
				"revocation_epoch": gorm.Expr("revocation_epoch + 1"),
				"updated_at":       s.clk.Now().UTC(),
			}).Error
		_ = s.db.WithContext(ctx).Where("status = ?", store.NodeStatusActive).Find(&targetNodes).Error
	}

	// 2. Resolve subject peer nodes.
	subjectNodeIDs := map[uuid.UUID]struct{}{}
	broadcastAll := rule.SubjectType == store.PolicySubjectAny
	if rule.SubjectType == store.PolicySubjectUser {
		if subjUUID, err := uuid.Parse(strings.TrimSpace(rule.SubjectID)); err == nil {
			var subjNodes []store.Node
			if err := s.db.WithContext(ctx).
				Select("id").
				Where("owner_id = ? AND status = ?", subjUUID, store.NodeStatusActive).
				Find(&subjNodes).Error; err == nil {
				for _, sn := range subjNodes {
					subjectNodeIDs[sn.ID] = struct{}{}
				}
			}
		}
	}

	now := s.clk.Now().UTC()

	// Emit per-target-node revocation events (and send to subject peers as well).
	if len(targetNodes) == 0 {
		payload, _ := json.Marshal(map[string]any{
			"event":         SignalKindPolicyRevoked,
			"reason":        reason,
			"policy_id":     rule.ID.String(),
			"domain":        rule.Domain,
			"subject_type":  rule.SubjectType,
			"subject_id":    rule.SubjectID,
			"resource_type": rule.ResourceType,
			"resource_id":   rule.ResourceID,
			"action":        rule.Action,
		})
		if broadcastAll {
			_ = s.hub.BroadcastAll(ctx, signal.Envelope{
				From:      "control-plane",
				To:        "*",
				Kind:      SignalKindPolicyRevoked,
				Payload:   payload,
				CreatedAt: now,
			})
			return
		}
		for sid := range subjectNodeIDs {
			_ = s.hub.Publish(ctx, sid, signal.Envelope{
				From:      "control-plane",
				To:        sid.String(),
				Kind:      SignalKindPolicyRevoked,
				Payload:   payload,
				CreatedAt: now,
			})
		}
		return
	}

	for _, tn := range targetNodes {
		payload, _ := json.Marshal(map[string]any{
			"event":            SignalKindPolicyRevoked,
			"reason":           reason,
			"policy_id":        rule.ID.String(),
			"domain":           rule.Domain,
			"subject_type":     rule.SubjectType,
			"subject_id":       rule.SubjectID,
			"resource_type":    rule.ResourceType,
			"resource_id":      rule.ResourceID,
			"action":           rule.Action,
			"node_id":          tn.ID.String(),
			"device_net_id":    tn.DeviceNetID,
			"revocation_epoch": tn.RevocationEpoch,
		})
		if broadcastAll {
			_ = s.hub.BroadcastAll(ctx, signal.Envelope{
				From:      "control-plane",
				To:        "*",
				Kind:      SignalKindPolicyRevoked,
				Payload:   payload,
				CreatedAt: now,
			})
			continue
		}
		recipients := map[uuid.UUID]struct{}{
			tn.ID: {},
		}
		for sid := range subjectNodeIDs {
			recipients[sid] = struct{}{}
		}
		for rid := range recipients {
			_ = s.hub.Publish(ctx, rid, signal.Envelope{
				From:      "control-plane",
				To:        rid.String(),
				Kind:      SignalKindPolicyRevoked,
				Payload:   payload,
				CreatedAt: now,
			})
		}
	}
}

func (s *Service) findPolicySubjectNodeIDs(ctx context.Context, targetNodeID uuid.UUID) ([]uuid.UUID, bool) {
	now := s.clk.Now().UTC()
	var rules []store.PolicyRule
	if err := s.db.WithContext(ctx).
		Where("(resource_type = '*' AND resource_id = '*') OR (resource_type = ? AND resource_id IN (?, '*'))",
			store.PolicyResourceNode, targetNodeID.String()).
		Where("expires_at IS NULL OR expires_at > ?", now).
		Find(&rules).Error; err != nil {
		return nil, false
	}

	seenUsers := map[uuid.UUID]struct{}{}
	includeAllConnected := false
	for _, r := range rules {
		if r.SubjectType == store.PolicySubjectAny {
			includeAllConnected = true
			continue
		}
		if uid, err := uuid.Parse(strings.TrimSpace(r.SubjectID)); err == nil {
			seenUsers[uid] = struct{}{}
		}
	}

	outSet := map[uuid.UUID]struct{}{}
	if len(seenUsers) > 0 {
		userIDs := make([]uuid.UUID, 0, len(seenUsers))
		for uid := range seenUsers {
			userIDs = append(userIDs, uid)
		}
		var nodes []store.Node
		if err := s.db.WithContext(ctx).
			Select("id").
			Where("owner_id IN ? AND status = ?", userIDs, store.NodeStatusActive).
			Find(&nodes).Error; err == nil {
			for _, n := range nodes {
				outSet[n.ID] = struct{}{}
			}
		}
	}

	out := make([]uuid.UUID, 0, len(outSet))
	for id := range outSet {
		out = append(out, id)
	}
	return out, includeAllConnected
}

func (s *Service) grantedPoliciesForPeer(ctx context.Context, subjectID, nodeID uuid.UUID) []meshv1.GrantedPolicySummary {
	now := s.clk.Now().UTC()
	var rules []store.PolicyRule
	if err := s.db.WithContext(ctx).
		Where("(subject_type = 'any' AND subject_id = '*') OR (subject_type = 'user' AND subject_id = ?)", subjectID.String()).
		Where("(resource_type = '*' AND resource_id = '*') OR (resource_type = ? AND resource_id IN (?, '*'))",
			store.PolicyResourceNode, nodeID.String()).
		Where("expires_at IS NULL OR expires_at > ?", now).
		Order("created_at ASC").
		Find(&rules).Error; err != nil || len(rules) == 0 {
		return nil
	}
	out := make([]meshv1.GrantedPolicySummary, 0, len(rules))
	for _, r := range rules {
		out = append(out, meshv1.GrantedPolicySummary{
			Domain:     r.Domain,
			Action:     r.Action,
			Effect:     r.Effect,
			Source:     r.Source,
			Conditions: json.RawMessage(r.Conditions),
			ExpiresAt:  r.ExpiresAt,
		})
	}
	return out
}

// RevokeUserAccess finds all active target nodes where userID holds cross-user policy
// grants (including wildcard resource/subject rules), atomically bumps each target node's
// revocation_epoch, and broadcasts a real-time `policy.revoked` (`reason: "user_disabled"`)
// signal so active guest tickets on other users' nodes terminate immediately.
func (s *Service) RevokeUserAccess(ctx context.Context, userID uuid.UUID) int {
	if userID == uuid.Nil {
		return 0
	}
	now := s.clk.Now().UTC()

	var rules []store.PolicyRule
	if err := s.db.WithContext(ctx).
		Where("effect = ?", store.PolicyEffectAllow).
		Where("(subject_type = ? AND subject_id = ?) OR (subject_type = ? AND subject_id = '*')",
			store.PolicySubjectUser, userID.String(), store.PolicySubjectAny).
		Where("expires_at IS NULL OR expires_at > ?", now).
		Find(&rules).Error; err != nil || len(rules) == 0 {
		return 0
	}

	allActiveTargets := false
	targetIDSet := make(map[uuid.UUID]struct{})
	for _, r := range rules {
		if r.ResourceType == store.PolicyResourceAny || r.ResourceID == "*" {
			allActiveTargets = true
			break
		}
		if r.ResourceType == store.PolicyResourceNode {
			if nid, err := uuid.Parse(strings.TrimSpace(r.ResourceID)); err == nil {
				targetIDSet[nid] = struct{}{}
			}
		}
	}

	var targets []store.Node
	if allActiveTargets {
		if err := s.db.WithContext(ctx).
			Where("status = ? AND owner_id <> ?", store.NodeStatusActive, userID).
			Find(&targets).Error; err != nil {
			return 0
		}
	} else if len(targetIDSet) > 0 {
		ids := make([]uuid.UUID, 0, len(targetIDSet))
		for id := range targetIDSet {
			ids = append(ids, id)
		}
		if err := s.db.WithContext(ctx).
			Where("id IN ? AND status = ? AND owner_id <> ?", ids, store.NodeStatusActive, userID).
			Find(&targets).Error; err != nil {
			return 0
		}
	}
	if len(targets) == 0 {
		return 0
	}

	revokedNodes := 0
	for _, tn := range targets {
		newEpoch, err := s.BumpNodeRevocationEpoch(ctx, tn.ID)
		if err != nil {
			continue
		}
		revokedNodes++
		if s.hub == nil {
			continue
		}
		payload, _ := json.Marshal(map[string]any{
			"event":            SignalKindPolicyRevoked,
			"reason":           "user_disabled",
			"domain":           "*",
			"subject_type":     store.PolicySubjectUser,
			"subject_id":       userID.String(),
			"resource_type":    store.PolicyResourceNode,
			"resource_id":      tn.ID.String(),
			"node_id":          tn.ID.String(),
			"device_net_id":    tn.DeviceNetID,
			"revocation_epoch": newEpoch,
		})
		_ = s.hub.Publish(ctx, tn.ID, signal.Envelope{
			From:      "control-plane",
			To:        tn.ID.String(),
			Kind:      SignalKindPolicyRevoked,
			Payload:   payload,
			CreatedAt: now,
		})
	}
	return revokedNodes
}
