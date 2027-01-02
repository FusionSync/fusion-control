package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
)

// TicketActionRule summarizes the resolved decision for one action inside a signed policy ticket.
type TicketActionRule struct {
	Action     string     `json:"action"`
	Effect     string     `json:"effect"` // "allow" | "deny"
	Reason     string     `json:"reason,omitempty"`
	Conditions Conditions `json:"conditions,omitempty"`
}

// TicketClaims is the JWT payload signed by the control plane (EdDSA) and verified offline
// by any remote capability-domain Policy Enforcement Point (PEP).
type TicketClaims struct {
	Domain              string             `json:"domain"`
	NodeID              string             `json:"node_id"`
	OwnerID             string             `json:"owner_id"`
	IsOwner             bool               `json:"is_owner"`
	RevocationEpoch     int64              `json:"revocation_epoch"`
	SubjectDeviceNetIDs []string           `json:"subject_device_net_ids,omitempty"`
	SessionID           string             `json:"session_id,omitempty"`
	Allow               []string           `json:"allow,omitempty"`
	Deny                []string           `json:"deny,omitempty"`
	Conditions          Conditions         `json:"conditions,omitempty"`
	Rules               []TicketActionRule `json:"rules,omitempty"`
	DomainClaims        map[string]any     `json:"domain_claims,omitempty"`
	jwt.RegisteredClaims
}

// TicketSigner signs and verifies short-lived Ed25519 policy tickets using golang-jwt/jwt/v5.
type TicketSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	clk  clock.Clock
}

// NewTicketSigner creates an Ed25519 TicketSigner (generates a fresh keypair when priv is nil).
func NewTicketSigner(pub ed25519.PublicKey, priv ed25519.PrivateKey, clk clock.Clock) (*TicketSigner, error) {
	if clk == nil {
		clk = clock.Real()
	}
	if len(priv) == 0 {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("policy: generate ed25519 key: %w", err)
		}
	} else if len(pub) == 0 {
		pub = priv.Public().(ed25519.PublicKey)
	}
	return &TicketSigner{pub: pub, priv: priv, clk: clk}, nil
}

// LoadOrCreateTicketSigner loads an Ed25519 signing key from keyFile (PEM PKCS#8 or raw/base64)
// or auto-generates and persists a new PKCS#8 PEM key with 0600 permissions when the file does
// not exist yet. When keyFile is empty, an ephemeral random keypair is generated in memory.
func LoadOrCreateTicketSigner(keyFile string, clk clock.Clock) (*TicketSigner, error) {
	path := strings.TrimSpace(keyFile)
	if path == "" {
		return NewTicketSigner(nil, nil, clk)
	}
	raw, err := os.ReadFile(path)
	if err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		priv, perr := parseEd25519PrivateKey(raw)
		if perr != nil {
			return nil, fmt.Errorf("policy: parse ticket signing key %s: %w", path, perr)
		}
		return NewTicketSigner(nil, priv, clk)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("policy: read ticket signing key %s: %w", path, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("policy: generate ed25519 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("policy: marshal ed25519 pkcs8: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, fmt.Errorf("policy: create ticket key dir: %w", mkErr)
		}
	}
	if dir == "" {
		dir = "."
	}
	tmp, terr := os.CreateTemp(dir, ".ticket-key-*.tmp")
	if terr != nil {
		return nil, fmt.Errorf("policy: create temp ticket signing key in %s: %w", dir, terr)
	}
	tmpPath := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if cerr := tmp.Chmod(0o600); cerr != nil {
		cleanupTmp()
		return nil, fmt.Errorf("policy: chmod temp ticket signing key: %w", cerr)
	}
	if _, werr := tmp.Write(pemBytes); werr != nil {
		cleanupTmp()
		return nil, fmt.Errorf("policy: write temp ticket signing key: %w", werr)
	}
	if serr := tmp.Sync(); serr != nil {
		cleanupTmp()
		return nil, fmt.Errorf("policy: sync temp ticket signing key: %w", serr)
	}
	if cerr := tmp.Close(); cerr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("policy: close temp ticket signing key: %w", cerr)
	}
	if rerr := os.Rename(tmpPath, path); rerr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("policy: atomically persist ticket signing key %s: %w", path, rerr)
	}
	return NewTicketSigner(pub, priv, clk)
}

func parseEd25519PrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("not an Ed25519 private key")
		}
		return priv, nil
	}
	if len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(append([]byte(nil), raw...)), nil
	}
	if len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(raw), nil
	}
	trimmed := strings.TrimSpace(string(raw))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if dec, err := enc.DecodeString(trimmed); err == nil {
			if len(dec) == ed25519.PrivateKeySize {
				return ed25519.PrivateKey(dec), nil
			}
			if len(dec) == ed25519.SeedSize {
				return ed25519.NewKeyFromSeed(dec), nil
			}
		}
	}
	return nil, errors.New("unrecognized Ed25519 private key format")
}

// PublicKeyBase64 returns the raw 32-byte Ed25519 public key encoded in base64 (for offline PEP verification).
func (s *TicketSigner) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.pub)
}

// KeyID returns a deterministic short fingerprint of the Ed25519 public key.
func (s *TicketSigner) KeyID() string {
	sum := sha256.Sum256(s.pub)
	return hex.EncodeToString(sum[:8])
}

// Sign signs TicketClaims as a compact EdDSA JWT.
func (s *TicketSigner) Sign(claims TicketClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	return tok.SignedString(s.priv)
}

// Verify parses and verifies an EdDSA policy ticket.
func (s *TicketSigner) Verify(tokenStr string) (TicketClaims, error) {
	var claims TicketClaims
	parsed, err := jwt.ParseWithClaims(tokenStr, &claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return s.pub, nil
	}, jwt.WithTimeFunc(func() time.Time { return s.clk.Now().UTC() }))
	if err != nil || !parsed.Valid {
		return TicketClaims{}, errors.New("policy: invalid or expired ticket")
	}
	return claims, nil
}

// IssueTicket evaluates all matched rules for (subjectID, domain, nodeID), invokes any
// registered DomainHandler.EnrichTicket hook, and signs the effective capabilities and
// intersected conditions into a short-lived Ed25519 JWT for offline PEP enforcement.
//
// Callers MUST specify an explicit non-empty capability domain; no domain fallback exists.
func (e *Engine) IssueTicket(
	ctx context.Context,
	subjectID uuid.UUID,
	nodeID uuid.UUID,
	ownerID uuid.UUID,
	domain string,
	sessionID string,
	ttl time.Duration,
) (string, TicketClaims, error) {
	return e.IssueTicketWithEpoch(ctx, subjectID, nodeID, ownerID, domain, sessionID, ttl, 1)
}

// IssueTicketWithEpoch embeds the target node's monotonic revocation_epoch into the signed ticket
// so PEPs can reject revoked tickets immediately upon receiving a real-time revocation push.
func (e *Engine) IssueTicketWithEpoch(
	ctx context.Context,
	subjectID uuid.UUID,
	nodeID uuid.UUID,
	ownerID uuid.UUID,
	domain string,
	sessionID string,
	ttl time.Duration,
	revocationEpoch int64,
) (string, TicketClaims, error) {
	if revocationEpoch <= 0 {
		revocationEpoch = 1
	}
	if e.signer == nil {
		return "", TicketClaims{}, errors.New("policy: ticket signer not configured")
	}
	domain = strings.TrimSpace(domain)
	if domain == "" || domain == "*" {
		return "", TicketClaims{}, ErrDomainRequired
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}

	// Determine the set of actions to evaluate: all capabilities registered in domain + any explicit rule actions.
	actionSet := make(map[string]struct{})
	dc, domainRegistered := e.registry.Get(domain)
	if domainRegistered {
		for _, c := range dc.Capabilities {
			if c.Action != "*" {
				actionSet[c.Action] = struct{}{}
			}
		}
	}
	now := e.clk.Now().UTC()
	candidates, err := e.fetchCandidateRules(ctx, domain, subjectID.String(), store.PolicyResourceNode, nodeID.String(), now)
	if err != nil {
		return "", TicketClaims{}, err
	}
	isOwner := ownerID != uuid.Nil && ownerID == subjectID
	hasWildcardAllow := false
	hasWildcardDeny := false
	for _, r := range candidates {
		if r.Action == "*" && r.Effect == store.PolicyEffectAllow {
			hasWildcardAllow = true
		}
		if r.Action == "*" && r.Effect == store.PolicyEffectDeny {
			hasWildcardDeny = true
		}
		if r.Action != "*" {
			actionSet[r.Action] = struct{}{}
		}
	}
	if (!domainRegistered && (isOwner || hasWildcardAllow)) || len(actionSet) == 0 {
		actionSet["*"] = struct{}{}
	}

	actions := make([]string, 0, len(actionSet))
	for a := range actionSet {
		actions = append(actions, a)
	}
	sort.Strings(actions)

	var (
		allowedActions []string
		deniedActions  []string
		actionRules    []TicketActionRule
		allAllowRules  []store.PolicyRule
	)
	for _, r := range candidates {
		if r.Effect == store.PolicyEffectAllow {
			allAllowRules = append(allAllowRules, r)
		}
	}

	for _, act := range actions {
		dec, err := e.Evaluate(ctx, EvalRequest{
			SubjectID:    subjectID,
			Domain:       domain,
			ResourceType: store.PolicyResourceNode,
			ResourceID:   nodeID.String(),
			OwnerID:      ownerID,
			Action:       act,
		})
		if err != nil {
			return "", TicketClaims{}, err
		}
		if dec.Allowed {
			allowedActions = append(allowedActions, act)
			actionRules = append(actionRules, TicketActionRule{
				Action:     act,
				Effect:     store.PolicyEffectAllow,
				Conditions: dec.Conditions,
			})
		} else {
			deniedActions = append(deniedActions, act)
			actionRules = append(actionRules, TicketActionRule{
				Action: act,
				Effect: store.PolicyEffectDeny,
				Reason: dec.Reason,
			})
		}
	}

	// Never issue a ticket (and never grant an is_owner bypass) when zero actions are allowed
	// or an explicit Deny * rule applies.
	effectiveIsOwner := isOwner && !hasWildcardDeny
	if hasWildcardDeny || len(allowedActions) == 0 {
		return "", TicketClaims{}, ErrTicketDenied
	}

	// Collect allow rules that apply to at least one allowed action (including explicit owner rules).
	var effectiveAllowRules []store.PolicyRule
	for _, r := range allAllowRules {
		for _, act := range allowedActions {
			if ActionMatches(r.Action, act) {
				effectiveAllowRules = append(effectiveAllowRules, r)
				break
			}
		}
	}

	var topCond Conditions
	if len(effectiveAllowRules) > 0 {
		if inter, ok := e.intersectConditionsForDomain(ctx, domain, effectiveAllowRules); ok {
			topCond = inter
		} else {
			// Cross-action condition intersection failed (e.g., distinct actions carry disjoint
			// paths or CIDRs). Preserve exact per-action conditions in claims.Rules and emit a
			// conservative summary that never drops readonly=true or pretends to be unrestricted.
			topCond = buildConservativeSummaryConditions(effectiveAllowRules)
		}
	}

	// Embed the calling user's active nodes' device_net_ids so downstream PEPs can
	// cryptographically bind cross-user tickets to the caller's device identity.
	var subjectDeviceNetIDs []string
	if e.db != nil && subjectID != uuid.Nil {
		var callerNodes []store.Node
		if qerr := e.db.WithContext(ctx).
			Select("device_net_id").
			Where("owner_id = ? AND status = ?", subjectID, store.NodeStatusActive).
			Order("device_net_id ASC").
			Find(&callerNodes).Error; qerr == nil && len(callerNodes) > 0 {
			subjectDeviceNetIDs = make([]string, 0, len(callerNodes))
			for _, cn := range callerNodes {
				if dn := strings.TrimSpace(cn.DeviceNetID); dn != "" {
					subjectDeviceNetIDs = append(subjectDeviceNetIDs, dn)
				}
			}
		}
	}

	summaryDecision := EvalDecision{
		Allowed:    len(allowedActions) > 0,
		IsOwner:    effectiveIsOwner,
		Conditions: topCond,
	}

	var enriched map[string]any
	if handler := e.registry.Handler(domain); handler != nil {
		enriched = make(map[string]any)
		tReq := TicketRequest{
			SubjectID:  subjectID.String(),
			NodeID:     nodeID.String(),
			OwnerID:    ownerID.String(),
			Domain:     domain,
			SessionID:  sessionID,
			Actions:    append([]string(nil), actions...),
			Allow:      append([]string(nil), allowedActions...),
			Deny:       append([]string(nil), deniedActions...),
			Rules:      append([]TicketActionRule(nil), actionRules...),
			Conditions: topCond,
			IsOwner:    effectiveIsOwner,
		}
		if err := handler.EnrichTicket(ctx, tReq, summaryDecision, enriched); err != nil {
			return "", TicketClaims{}, err
		}
		if len(enriched) == 0 {
			enriched = nil
		}
	}

	exp := now.Add(ttl)
	claims := TicketClaims{
		Domain:              domain,
		NodeID:              nodeID.String(),
		OwnerID:             ownerID.String(),
		IsOwner:             effectiveIsOwner,
		RevocationEpoch:     revocationEpoch,
		SubjectDeviceNetIDs: subjectDeviceNetIDs,
		SessionID:           sessionID,
		Allow:               allowedActions,
		Deny:                deniedActions,
		Conditions:          topCond,
		Rules:               actionRules,
		DomainClaims:        enriched,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        store.NewUUIDv7().String(),
			Subject:   subjectID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	signed, err := e.signer.Sign(claims)
	if err != nil {
		return "", TicketClaims{}, err
	}
	return signed, claims, nil
}

// buildConservativeSummaryConditions produces a safe top-level Conditions summary when
// cross-action intersection fails across multiple distinct allowed actions:
//   - readonly=true is ALWAYS preserved if any allow rule enforces it;
//   - max_connections takes the strictest minimum positive bound;
//   - non-conflicting fields (paths, allowed_cidrs, allowed_ports, session_ids) are kept if
//     their per-field intersection succeeds, and omitted when disjoint across actions;
//   - per_action_conditions=true is marked in Extra so PEPs never misread omitted conflicting
//     fields as unrestricted wildcards (authoritative per-action conditions remain in claims.Rules).
func buildConservativeSummaryConditions(rules []store.PolicyRule) Conditions {
	var out Conditions
	out.Extra = map[string]any{"per_action_conditions": true}

	var (
		hasPaths    bool
		pathsOK     = true
		pathSet     []string
		hasSessions bool
		sessionsOK  = true
		sessionSet  map[string]struct{}
		hasCIDRs    bool
		cidrsOK     = true
		cidrRules   []Conditions
		hasPorts    bool
		portsOK     = true
		portRules   []Conditions
		hasMaxConn  bool
		maxConn     int
	)

	for _, r := range rules {
		c := parseConditions(r.Conditions)
		if c.ReadOnly != nil && *c.ReadOnly {
			t := true
			out.ReadOnly = &t
		}
		if c.MaxConnections != nil && *c.MaxConnections > 0 {
			if !hasMaxConn || *c.MaxConnections < maxConn {
				hasMaxConn = true
				maxConn = *c.MaxConnections
			}
		}
		if len(c.Paths) > 0 && pathsOK {
			cleaned := normalizePaths(c.Paths)
			if !hasPaths {
				hasPaths = true
				pathSet = cleaned
			} else {
				pathSet = intersectPathPrefixes(pathSet, cleaned)
				if len(pathSet) == 0 {
					pathsOK = false
				}
			}
		}
		if rs := collectSessions(c); len(rs) > 0 && sessionsOK {
			if !hasSessions {
				hasSessions = true
				sessionSet = rs
			} else {
				next := make(map[string]struct{})
				for sid := range sessionSet {
					if _, ok := rs[sid]; ok {
						next[sid] = struct{}{}
					}
				}
				sessionSet = next
				if len(sessionSet) == 0 {
					sessionsOK = false
				}
			}
		}
		if len(c.AllowedCIDRs) > 0 {
			hasCIDRs = true
			cidrRules = append(cidrRules, Conditions{AllowedCIDRs: c.AllowedCIDRs})
		}
		if len(c.AllowedPorts) > 0 {
			hasPorts = true
			portRules = append(portRules, Conditions{AllowedPorts: c.AllowedPorts})
		}
	}

	if hasPaths && pathsOK {
		out.Paths = pathSet
	}
	if hasSessions && sessionsOK && len(sessionSet) > 0 {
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
		acc := cidrRules[0]
		if norm, ok := IntersectConditions(acc, acc); ok {
			acc = norm
			for _, next := range cidrRules[1:] {
				merged, ok2 := IntersectConditions(acc, next)
				if !ok2 {
					cidrsOK = false
					break
				}
				acc = merged
			}
			if cidrsOK {
				out.AllowedCIDRs = acc.AllowedCIDRs
			}
		}
	}
	if hasPorts {
		acc := portRules[0]
		if norm, ok := IntersectConditions(acc, acc); ok {
			acc = norm
			for _, next := range portRules[1:] {
				merged, ok2 := IntersectConditions(acc, next)
				if !ok2 {
					portsOK = false
					break
				}
				acc = merged
			}
			if portsOK {
				out.AllowedPorts = acc.AllowedPorts
			}
		}
	}
	if hasMaxConn {
		mc := maxConn
		out.MaxConnections = &mc
	}
	return out
}
