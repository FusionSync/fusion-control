package ice

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
)

// ErrRelayNotFound is returned when a relay endpoint does not exist.
var ErrRelayNotFound = errors.New("ice: relay endpoint not found")

// RelayAuthConfig is the structured secret JSON encrypted into relay_endpoints.auth_config.
type RelayAuthConfig struct {
	SharedSecret string `json:"sharedSecret,omitempty"` // coturn use-auth-secret
	Username     string `json:"username,omitempty"`     // optional static username
	Credential   string `json:"credential,omitempty"`   // optional static credential
}

// CreateInput creates a relay_endpoints record.
type CreateInput struct {
	Name       string
	Kind       string // derp | stun | turn
	Endpoint   string
	Region     string
	AuthConfig *RelayAuthConfig
	Weight     *int
	Enabled    *bool
	Extra      map[string]any
}

// UpdateInput patches a relay_endpoints record.
type UpdateInput struct {
	Name       *string
	Kind       *string
	Endpoint   *string
	Region     *string
	AuthConfig *RelayAuthConfig
	Weight     *int
	Enabled    *bool
	Extra      map[string]any
}

// Service manages relay_endpoints CRUD and dynamically generates DERP/STUN/TURN
// client configurations directly from the relay_endpoints table.
type Service struct {
	db         *gorm.DB
	cipher     *store.AuthConfigCipher
	defaultTTL time.Duration
	clk        clock.Clock
}

// NewService constructs an ice.Service backed by relay_endpoints.
func NewService(db *gorm.DB, cipher *store.AuthConfigCipher, defaultTTL time.Duration, clk clock.Clock) (*Service, error) {
	if db == nil {
		return nil, errors.New("ice: nil DB")
	}
	if cipher == nil {
		var err error
		cipher, err = store.NewAuthConfigCipher(nil)
		if err != nil {
			return nil, err
		}
	}
	if defaultTTL <= 0 {
		defaultTTL = 12 * time.Hour
	}
	if clk == nil {
		clk = clock.Real()
	}
	return &Service{
		db:         db,
		cipher:     cipher,
		defaultTTL: defaultTTL,
		clk:        clk,
	}, nil
}

func isValidRelayKind(kind string) bool {
	switch kind {
	case store.RelayKindDERP, store.RelayKindSTUN, store.RelayKindTURN:
		return true
	default:
		return false
	}
}

// SeedFromEnv idempotently seeds startup DERP, STUN, and TURN URLs into relay_endpoints.
// When a seeded slot (e.g. seed-derp-1) already exists with a previous URL (such as the
// default loopback URL) and the configured URL changes on restart, the seeded record is
// updated in place rather than leaving a stale duplicate behind.
func (s *Service) SeedFromEnv(ctx context.Context, derpURLs, stunURLs, turnURLs []string, turnSecret string) error {
	upsertSeed := func(seedName, kind, ep string, weight int, authCfg *RelayAuthConfig) error {
		var byEndpoint store.RelayEndpoint
		if err := s.db.WithContext(ctx).Where("endpoint = ?", ep).First(&byEndpoint).Error; err == nil {
			return nil
		}
		var byName store.RelayEndpoint
		if err := s.db.WithContext(ctx).Where("name = ? AND kind = ?", seedName, kind).First(&byName).Error; err == nil {
			updates := map[string]any{
				"endpoint":   ep,
				"weight":     weight,
				"updated_at": s.clk.Now().UTC(),
			}
			if authCfg != nil {
				raw, err := json.Marshal(authCfg)
				if err != nil {
					return err
				}
				enc, err := s.cipher.Encrypt(raw)
				if err != nil {
					return err
				}
				updates["auth_config"] = enc
			}
			return s.db.WithContext(ctx).Model(&byName).Updates(updates).Error
		}
		en := true
		_, err := s.Create(ctx, nil, CreateInput{
			Name:       seedName,
			Kind:       kind,
			Endpoint:   ep,
			Region:     "default",
			AuthConfig: authCfg,
			Weight:     &weight,
			Enabled:    &en,
		})
		return err
	}

	for i, raw := range derpURLs {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		w := 200 - i
		if w < 1 {
			w = 1
		}
		if err := upsertSeed(fmt.Sprintf("seed-derp-%d", i+1), store.RelayKindDERP, ep, w, nil); err != nil {
			return err
		}
	}
	for i, raw := range stunURLs {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		w := 100 - i
		if w < 1 {
			w = 1
		}
		if err := upsertSeed(fmt.Sprintf("seed-stun-%d", i+1), store.RelayKindSTUN, ep, w, nil); err != nil {
			return err
		}
	}
	for i, raw := range turnURLs {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		lower := strings.ToLower(ep)
		kind := store.RelayKindSTUN
		var authCfg *RelayAuthConfig
		if strings.HasPrefix(lower, "turn:") || strings.HasPrefix(lower, "turns:") {
			kind = store.RelayKindTURN
			if turnSecret != "" {
				authCfg = &RelayAuthConfig{SharedSecret: turnSecret}
			}
		} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			kind = store.RelayKindDERP
		}
		w := 100 - i
		if w < 1 {
			w = 1
		}
		if err := upsertSeed(fmt.Sprintf("seed-%s-%d", kind, i+1), kind, ep, w, authCfg); err != nil {
			return err
		}
	}
	return nil
}

// Get fetches one relay endpoint by UUID.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (store.RelayEndpoint, error) {
	var rec store.RelayEndpoint
	if err := s.db.WithContext(ctx).First(&rec, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return store.RelayEndpoint{}, ErrRelayNotFound
		}
		return store.RelayEndpoint{}, err
	}
	return rec, nil
}

// Create inserts a new relay_endpoints row with AES-256-GCM encrypted auth_config.
func (s *Service) Create(ctx context.Context, actorID *uuid.UUID, in CreateInput) (store.RelayEndpoint, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	in.Endpoint = strings.TrimSpace(in.Endpoint)
	in.Region = strings.TrimSpace(in.Region)
	if in.Name == "" || in.Endpoint == "" {
		return store.RelayEndpoint{}, errors.New("ice: name and endpoint are required")
	}
	if !isValidRelayKind(in.Kind) {
		return store.RelayEndpoint{}, fmt.Errorf("ice: invalid relay kind %q (allowed: derp, stun, turn)", in.Kind)
	}
	if in.Region == "" {
		in.Region = "default"
	}
	weight := 100
	if in.Weight != nil {
		if *in.Weight < 0 {
			return store.RelayEndpoint{}, errors.New("ice: weight must be >= 0")
		}
		weight = *in.Weight
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var encAuth []byte
	if in.AuthConfig != nil {
		raw, err := json.Marshal(in.AuthConfig)
		if err != nil {
			return store.RelayEndpoint{}, err
		}
		encAuth, err = s.cipher.Encrypt(raw)
		if err != nil {
			return store.RelayEndpoint{}, err
		}
	}

	extraJSON := datatypes.JSON([]byte("{}"))
	if len(in.Extra) > 0 {
		raw, _ := json.Marshal(in.Extra)
		extraJSON = datatypes.JSON(raw)
	}

	rec := store.RelayEndpoint{
		BaseModel: store.BaseModel{
			CreatedBy: actorID,
			UpdatedBy: actorID,
			Extra:     extraJSON,
		},
		Name:       in.Name,
		Kind:       in.Kind,
		Endpoint:   in.Endpoint,
		Region:     in.Region,
		AuthConfig: encAuth,
		Weight:     weight,
		Enabled:    enabled,
	}
	if err := s.db.WithContext(ctx).Create(&rec).Error; err != nil {
		return store.RelayEndpoint{}, err
	}
	return rec, nil
}

// List returns relay_endpoints matching optional filters ordered by weight DESC.
func (s *Service) List(ctx context.Context, kind, region string, enabled *bool) ([]store.RelayEndpoint, error) {
	tx := s.db.WithContext(ctx).Model(&store.RelayEndpoint{})
	if kind != "" {
		tx = tx.Where("kind = ?", kind)
	}
	if region != "" {
		tx = tx.Where("region = ?", region)
	}
	if enabled != nil {
		tx = tx.Where("enabled = ?", *enabled)
	}
	var out []store.RelayEndpoint
	if err := tx.Order("weight DESC, created_at ASC").Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// Update patches a relay_endpoints row.
func (s *Service) Update(ctx context.Context, actorID uuid.UUID, id uuid.UUID, in UpdateInput) (store.RelayEndpoint, error) {
	var rec store.RelayEndpoint
	if err := s.db.WithContext(ctx).First(&rec, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return store.RelayEndpoint{}, ErrRelayNotFound
		}
		return store.RelayEndpoint{}, err
	}
	updates := map[string]any{
		"updated_by": actorID,
		"updated_at": s.clk.Now().UTC(),
	}
	if in.Name != nil {
		updates["name"] = strings.TrimSpace(*in.Name)
	}
	if in.Kind != nil {
		k := strings.ToLower(strings.TrimSpace(*in.Kind))
		if !isValidRelayKind(k) {
			return store.RelayEndpoint{}, fmt.Errorf("ice: invalid kind %q (allowed: derp, stun, turn)", k)
		}
		updates["kind"] = k
	}
	if in.Endpoint != nil {
		updates["endpoint"] = strings.TrimSpace(*in.Endpoint)
	}
	if in.Region != nil {
		updates["region"] = strings.TrimSpace(*in.Region)
	}
	if in.Weight != nil {
		if *in.Weight < 0 {
			return store.RelayEndpoint{}, errors.New("ice: weight must be >= 0")
		}
		updates["weight"] = *in.Weight
	}
	if in.Enabled != nil {
		updates["enabled"] = *in.Enabled
	}
	if in.AuthConfig != nil {
		raw, err := json.Marshal(in.AuthConfig)
		if err != nil {
			return store.RelayEndpoint{}, err
		}
		enc, err := s.cipher.Encrypt(raw)
		if err != nil {
			return store.RelayEndpoint{}, err
		}
		updates["auth_config"] = enc
	}
	if in.Extra != nil {
		raw, _ := json.Marshal(in.Extra)
		updates["extra"] = datatypes.JSON(raw)
	}
	if err := s.db.WithContext(ctx).Model(&rec).Updates(updates).Error; err != nil {
		return store.RelayEndpoint{}, err
	}
	if err := s.db.WithContext(ctx).First(&rec, "id = ?", id).Error; err != nil {
		return store.RelayEndpoint{}, err
	}
	return rec, nil
}

// Delete removes a relay_endpoints row.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	res := s.db.WithContext(ctx).Delete(&store.RelayEndpoint{}, "id = ?", id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrRelayNotFound
	}
	return nil
}

// BuildClientICE dynamically reads enabled entries from `relay_endpoints` and computes
// STUN servers, coturn HMAC-SHA1 ephemeral TURN credentials, and DERP relay URLs/services.
func (s *Service) BuildClientICE(ctx context.Context, nodeLabel string, ttl time.Duration) ([]meshv1.ICEServer, []string, []meshv1.RelayService, error) {
	if ttl <= 0 {
		ttl = s.defaultTTL
	}
	en := true
	rows, err := s.List(ctx, "", "", &en)
	if err != nil {
		return nil, nil, nil, err
	}

	var (
		stunURLs      []string
		iceServers    []meshv1.ICEServer
		relayURLs     []string
		relayServices []meshv1.RelayService
	)
	expUnix := s.clk.Now().UTC().Add(ttl).Unix()

	for _, r := range rows {
		switch r.Kind {
		case store.RelayKindSTUN:
			stunURLs = append(stunURLs, r.Endpoint)
		case store.RelayKindTURN:
			sv := meshv1.ICEServer{URLs: []string{r.Endpoint}}
			if len(r.AuthConfig) > 0 {
				if plain, derr := s.cipher.Decrypt(r.AuthConfig); derr == nil && len(plain) > 0 {
					var ac RelayAuthConfig
					if json.Unmarshal(plain, &ac) == nil {
						if ac.SharedSecret != "" {
							username := fmt.Sprintf("%d:%s", expUnix, nodeLabel)
							mac := hmac.New(sha1.New, []byte(ac.SharedSecret))
							mac.Write([]byte(username))
							sv.Username = username
							sv.Credential = base64.StdEncoding.EncodeToString(mac.Sum(nil))
						} else if ac.Username != "" {
							sv.Username = ac.Username
							sv.Credential = ac.Credential
						}
					}
				}
			}
			iceServers = append(iceServers, sv)
		case store.RelayKindDERP:
			relayURLs = append(relayURLs, r.Endpoint)
			relayServices = append(relayServices, meshv1.RelayService{
				ID:         r.ID.String(),
				Kind:       store.RelayKindDERP,
				URL:        r.Endpoint,
				Region:     r.Region,
				Multiaddrs: []string{r.Endpoint},
			})
		}
	}

	if len(stunURLs) > 0 {
		iceServers = append([]meshv1.ICEServer{{URLs: stunURLs}}, iceServers...)
	}
	return iceServers, relayURLs, relayServices, nil
}

// VerifyTURNCredential verifies a coturn `use-auth-secret` username/credential pair.
func VerifyTURNCredential(sharedSecret []byte, username, credential string, now time.Time) bool {
	parts := strings.SplitN(username, ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Unix() > expUnix {
		return false
	}
	mac := hmac.New(sha1.New, sharedSecret)
	mac.Write([]byte(username))
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(credential))
}
