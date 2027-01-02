package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/FusionSync/fusion-control/internal/control/store"
)

// TunnelPolicyDomain is the built-in capability domain for non-HTTP peer-to-peer tunnels
// (point-to-point TCP port forwarding and RFC 1928 SOCKS5 CONNECT proxy).
const (
	TunnelPolicyDomain = "tunnel"

	TunnelActionAll    = "*"
	TunnelActionWild   = "tunnel:*"
	TunnelActionTCP    = "tunnel:tcp"
	TunnelActionSOCKS5 = "tunnel:socks5"
)

var validTunnelActions = map[string]bool{
	TunnelActionAll:    true,
	TunnelActionWild:   true,
	TunnelActionTCP:    true,
	TunnelActionSOCKS5: true,
}

// TunnelPolicyCapabilities returns the capability catalog for the "tunnel" domain.
func TunnelPolicyCapabilities() DomainCapabilities {
	conds := []string{"allowed_cidrs", "allowed_ports", "max_connections"}
	return DomainCapabilities{
		Domain:      TunnelPolicyDomain,
		Description: "Peer-to-peer TCP port forwarding and SOCKS5 proxy tunnels",
		Capabilities: []CapabilityDefinition{
			{
				Action:      TunnelActionAll,
				Label:       "All Tunnel Actions",
				Description: "All TCP port forwarding and SOCKS5 tunnel actions",
				Conditions:  conds,
			},
			{
				Action:      TunnelActionTCP,
				Label:       "TCP Port Forward",
				Description: "Establish point-to-point TCP port forwarding tunnels",
				Conditions:  conds,
			},
			{
				Action:      TunnelActionSOCKS5,
				Label:       "SOCKS5 Proxy",
				Description: "Establish RFC 1928 SOCKS5 CONNECT proxy tunnels",
				Conditions:  conds,
			},
		},
	}
}

// RegisterTunnelDomain registers the "tunnel" capability catalog and its DomainHandler
// into the given policy.Engine.
func RegisterTunnelDomain(engine *Engine) error {
	if engine == nil {
		return nil
	}
	return engine.RegisterModule(TunnelPolicyCapabilities(), NewTunnelDomainHandler())
}

type tunnelDomainHandler struct {
	BaseDomainHandler
}

// NewTunnelDomainHandler constructs the DomainHandler for the "tunnel" capability domain.
func NewTunnelDomainHandler() DomainHandler {
	return &tunnelDomainHandler{}
}

// ValidateRule validates actions, resource types, and tunnel-specific conditions
// (allowed_cidrs, allowed_ports, max_connections).
func (h *tunnelDomainHandler) ValidateRule(_ context.Context, rule *store.PolicyRule) error {
	act := strings.TrimSpace(rule.Action)
	if !validTunnelActions[act] {
		return fmt.Errorf("%w: unsupported tunnel action %q (allowed: *, tunnel:*, tunnel:tcp, tunnel:socks5)", ErrInvalidRule, act)
	}
	if rule.ResourceType != store.PolicyResourceNode && rule.ResourceType != store.PolicyResourceAny {
		return fmt.Errorf("%w: tunnel policy rules must target resource_type 'node' or '*'", ErrInvalidRule)
	}
	return ValidateTunnelConditionsRaw(rule.Conditions)
}

// EnrichTicket attaches tunnel-domain PEP claims before Ed25519 ticket signing.
func (h *tunnelDomainHandler) EnrichTicket(_ context.Context, req TicketRequest, _ EvalDecision, claims map[string]any) error {
	claims["pep"] = "fusion-tunnel"
	claims["allowed_actions"] = append([]string(nil), req.Allow...)
	if len(req.Deny) > 0 {
		claims["denied_actions"] = append([]string(nil), req.Deny...)
	}
	if len(req.Conditions.AllowedCIDRs) > 0 {
		claims["allowed_cidrs"] = append([]string(nil), req.Conditions.AllowedCIDRs...)
	}
	if len(req.Conditions.AllowedPorts) > 0 {
		claims["allowed_ports"] = append([]string(nil), req.Conditions.AllowedPorts...)
	}
	if req.Conditions.MaxConnections != nil && *req.Conditions.MaxConnections > 0 {
		claims["max_connections"] = *req.Conditions.MaxConnections
	}
	return nil
}

// ValidateTunnelConditionsRaw strictly validates raw JSON conditions for tunnel rules.
func ValidateTunnelConditionsRaw(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%w: invalid conditions json: %v", ErrInvalidRule, err)
	}
	if len(m) == 0 {
		return nil
	}

	if v, ok := m["allowed_cidrs"]; ok && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%w: allowed_cidrs must be an array of CIDR/IP strings", ErrInvalidRule)
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("%w: allowed_cidrs entries must be strings", ErrInvalidRule)
			}
			if _, err := ParseCIDROrIP(s); err != nil {
				return fmt.Errorf("%w: invalid allowed_cidrs entry %q: %v", ErrInvalidRule, s, err)
			}
		}
	}

	if v, ok := m["allowed_ports"]; ok && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%w: allowed_ports must be an array of port or range strings", ErrInvalidRule)
		}
		for _, item := range arr {
			switch tv := item.(type) {
			case string:
				if _, err := parsePortRange(tv); err != nil {
					return fmt.Errorf("%w: invalid allowed_ports entry %q: %v", ErrInvalidRule, tv, err)
				}
			case float64:
				if tv != float64(int(tv)) || int(tv) < 1 || int(tv) > 65535 {
					return fmt.Errorf("%w: invalid allowed_ports numeric entry %v (must be integer 1-65535)", ErrInvalidRule, tv)
				}
			default:
				return fmt.Errorf("%w: allowed_ports entries must be port strings or integers", ErrInvalidRule)
			}
		}
	}

	if v, ok := m["max_connections"]; ok && v != nil {
		f, ok := v.(float64)
		if !ok || f != float64(int(f)) || int(f) < 1 {
			return fmt.Errorf("%w: max_connections must be a positive integer", ErrInvalidRule)
		}
	}

	return nil
}

// ParseCIDROrIP parses an IPv4/IPv6 CIDR (e.g. "10.0.0.0/8", "::1/128") or bare IP
// (e.g. "127.0.0.1", "::1") into a canonical masked netip.Prefix.
// IPv4-mapped IPv6 addresses (e.g. "::ffff:127.0.0.1/128") are unmapped to canonical IPv4 prefixes.
func ParseCIDROrIP(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty CIDR/IP")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr := p.Addr()
		if addr.Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("zone identifier not allowed in CIDR/IP")
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

type portRange struct {
	start int
	end   int
}

func (r portRange) String() string {
	if r.start == r.end {
		return strconv.Itoa(r.start)
	}
	return fmt.Sprintf("%d-%d", r.start, r.end)
}

func parsePortRange(raw string) (portRange, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return portRange{}, fmt.Errorf("empty port specification")
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return portRange{}, fmt.Errorf("malformed port range")
		}
		start, err := parsePortNumber(parts[0])
		if err != nil {
			return portRange{}, err
		}
		end, err := parsePortNumber(parts[1])
		if err != nil {
			return portRange{}, err
		}
		if start > end {
			return portRange{}, fmt.Errorf("port range start %d > end %d", start, end)
		}
		return portRange{start: start, end: end}, nil
	}
	p, err := parsePortNumber(s)
	if err != nil {
		return portRange{}, err
	}
	return portRange{start: p, end: p}, nil
}

func parsePortNumber(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty port number")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-numeric port %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q out of valid range 1-65535", s)
	}
	return n, nil
}

func normalizeCIDRs(in []string) ([]netip.Prefix, bool) {
	var prefixes []netip.Prefix
	for _, s := range in {
		p, err := ParseCIDROrIP(s)
		if err != nil {
			return nil, false
		}
		prefixes = append(prefixes, p)
	}
	return compactPrefixes(prefixes), true
}

func compactPrefixes(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	// Sort broader (fewer bits) prefixes first, then lexicographically.
	cp := append([]netip.Prefix(nil), in...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Addr().Is4() != cp[j].Addr().Is4() {
			return cp[i].Addr().Is4()
		}
		if cp[i].Bits() != cp[j].Bits() {
			return cp[i].Bits() < cp[j].Bits()
		}
		return cp[i].Addr().Compare(cp[j].Addr()) < 0
	})
	var out []netip.Prefix
	for _, cand := range cp {
		subsumed := false
		for _, kept := range out {
			if kept.Addr().Is4() == cand.Addr().Is4() && kept.Bits() <= cand.Bits() && kept.Contains(cand.Addr()) {
				subsumed = true
				break
			}
		}
		if !subsumed {
			out = append(out, cand)
		}
	}
	return out
}

func intersectCIDRPrefixes(a, b []netip.Prefix) []netip.Prefix {
	var raw []netip.Prefix
	for _, pa := range a {
		for _, pb := range b {
			if pa.Addr().Is4() != pb.Addr().Is4() || !pa.Overlaps(pb) {
				continue
			}
			if pa.Bits() >= pb.Bits() {
				raw = append(raw, pa)
			} else {
				raw = append(raw, pb)
			}
		}
	}
	return compactPrefixes(raw)
}

func formatPrefixes(in []netip.Prefix) []string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = p.String()
	}
	return out
}

func normalizePortRanges(in []string) ([]portRange, bool) {
	var ranges []portRange
	for _, s := range in {
		r, err := parsePortRange(s)
		if err != nil {
			return nil, false
		}
		ranges = append(ranges, r)
	}
	return mergePortRanges(ranges), true
}

func mergePortRanges(in []portRange) []portRange {
	if len(in) == 0 {
		return nil
	}
	cp := append([]portRange(nil), in...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].start != cp[j].start {
			return cp[i].start < cp[j].start
		}
		return cp[i].end < cp[j].end
	})
	out := []portRange{cp[0]}
	for _, r := range cp[1:] {
		last := &out[len(out)-1]
		if r.start <= last.end+1 {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

func intersectPortRanges(a, b []portRange) []portRange {
	var raw []portRange
	for _, ra := range a {
		for _, rb := range b {
			start := ra.start
			if rb.start > start {
				start = rb.start
			}
			end := ra.end
			if rb.end < end {
				end = rb.end
			}
			if start <= end {
				raw = append(raw, portRange{start: start, end: end})
			}
		}
	}
	return mergePortRanges(raw)
}

func formatPortRanges(in []portRange) []string {
	out := make([]string, len(in))
	for i, r := range in {
		out[i] = r.String()
	}
	return out
}
