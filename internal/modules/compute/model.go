package compute

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

const (
	ProviderSupervisorSlot = "supervisor_slot"
	ProviderK8sContainer   = "k8s_container"
	ProviderCloudVM        = "cloud_vm"

	DesiredRunning = "running"
	DesiredStopped = "stopped"

	PhasePending   = "pending"
	PhaseRunning   = "running"
	PhaseSuspended = "suspended"
	PhaseStopped   = "stopped"
	PhaseError     = "error"

	PolicyResourceInstance = "instance"
	PolicyResourceAny      = "*"
)

// NewUUIDv7 generates a time-ordered UUIDv7 (falling back to v4 only on entropy error).
func NewUUIDv7() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.New()
	}
	return id
}

// InstanceLimits holds pure technical resource limits for a compute slot.
type InstanceLimits struct {
	CPUMilli  int `json:"cpu_milli"`
	MemoryMiB int `json:"memory_mib"`
	PIDs      int `json:"pids"`
}

// InstanceMount declares one domain-agnostic mount binding for an instance.
// Name corresponds to southboundv1.MountKind (e.g. "app-home", "workspace", "cache", "shared").
type InstanceMount struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// InstanceSpec is the strongly-typed JSONB specification stored in instances.spec.
type InstanceSpec struct {
	Profile            string          `json:"profile,omitempty"`
	Limits             InstanceLimits  `json:"limits"`
	Mounts             []InstanceMount `json:"mounts"`
	IdleSuspendSeconds int             `json:"idle_suspend_seconds"`
}

// Normalize applies safe defaults to any unset technical fields.
func (s *InstanceSpec) Normalize() {
	s.Profile = strings.TrimSpace(s.Profile)
	if s.Limits.CPUMilli <= 0 {
		s.Limits.CPUMilli = 1000
	}
	if s.Limits.MemoryMiB <= 0 {
		s.Limits.MemoryMiB = 1024
	}
	if s.Limits.PIDs <= 0 {
		s.Limits.PIDs = 256
	}
	if s.Mounts == nil {
		s.Mounts = []InstanceMount{}
	}
	if s.IdleSuspendSeconds <= 0 {
		s.IdleSuspendSeconds = 1800
	}
}

// Instance is persisted in the optional compute module's `instances` table
// (zero foreign keys; nullable node_id for loose Click-to-Wake coupling).
type Instance struct {
	ID           uuid.UUID      `gorm:"type:uuid;primaryKey" json:"id"`
	CreatedAt    time.Time      `gorm:"not null" json:"createdAt"`
	UpdatedAt    time.Time      `gorm:"not null" json:"updatedAt"`
	CreatedBy    *uuid.UUID     `gorm:"type:uuid" json:"createdBy,omitempty"`
	UpdatedBy    *uuid.UUID     `gorm:"type:uuid" json:"updatedBy,omitempty"`
	Extra        datatypes.JSON `gorm:"type:jsonb;not null;default:'{}'" json:"extra"`
	OwnerID      uuid.UUID      `gorm:"column:owner_id;type:uuid;not null" json:"ownerId"`
	NodeID       *uuid.UUID     `gorm:"column:node_id;type:uuid" json:"nodeId,omitempty"`
	Provider     string         `gorm:"column:provider;type:varchar(32);not null;default:'supervisor_slot'" json:"provider"`
	ProviderRef  string         `gorm:"column:provider_ref;type:varchar(128);not null;default:''" json:"providerRef"`
	DesiredState string         `gorm:"column:desired_state;type:varchar(16);not null;default:'running'" json:"desiredState"`
	Phase        string         `gorm:"column:phase;type:varchar(16);not null;default:'pending'" json:"phase"`
	LeaseEpoch   int64          `gorm:"column:lease_epoch;not null;default:1" json:"leaseEpoch"`
	Spec         datatypes.JSON `gorm:"column:spec;type:jsonb;not null;default:'{}'" json:"spec"`
}

func (Instance) TableName() string { return "instances" }

func (i *Instance) BeforeCreate(_ *gorm.DB) error {
	if i.ID == uuid.Nil {
		i.ID = NewUUIDv7()
	}
	now := time.Now().UTC()
	if i.CreatedAt.IsZero() {
		i.CreatedAt = now
	}
	if i.UpdatedAt.IsZero() {
		i.UpdatedAt = now
	}
	if len(i.Extra) == 0 {
		i.Extra = datatypes.JSON([]byte("{}"))
	}
	if i.Provider == "" {
		i.Provider = ProviderSupervisorSlot
	}
	if i.DesiredState == "" {
		i.DesiredState = DesiredRunning
	}
	if i.Phase == "" {
		i.Phase = PhasePending
	}
	if i.LeaseEpoch <= 0 {
		i.LeaseEpoch = 1
	}
	if len(i.Spec) == 0 {
		var sp InstanceSpec
		sp.Normalize()
		raw, _ := json.Marshal(sp)
		i.Spec = datatypes.JSON(raw)
	}
	return nil
}

func (i *Instance) BeforeUpdate(_ *gorm.DB) error {
	i.UpdatedAt = time.Now().UTC()
	if len(i.Extra) == 0 {
		i.Extra = datatypes.JSON([]byte("{}"))
	}
	return nil
}

// ParseSpec decodes and normalizes the JSONB spec.
func (i *Instance) ParseSpec() (InstanceSpec, error) {
	var sp InstanceSpec
	if len(i.Spec) > 0 {
		if err := json.Unmarshal(i.Spec, &sp); err != nil {
			return InstanceSpec{}, fmt.Errorf("decode instance spec: %w", err)
		}
	}
	sp.Normalize()
	return sp, nil
}

// ExtraMap decodes Extra JSON into a map.
func (i *Instance) ExtraMap() map[string]any {
	out := map[string]any{}
	if len(i.Extra) > 0 {
		_ = json.Unmarshal(i.Extra, &out)
	}
	return out
}
