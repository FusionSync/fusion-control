package webhook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrURLBlocked is returned when a webhook target URL fails SSRF validation.
var ErrURLBlocked = errors.New("webhook: target url blocked by SSRF policy")

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// SSRFValidator enforces default-deny SSRF protection for webhook targets,
// blocking loopback, RFC1918 private, link-local/metadata, CGNAT, and multicast
// addresses unless explicitly matched by AllowPrivateCIDRs.
type SSRFValidator struct {
	allowedPrefixes []netip.Prefix
	allowAllPrivate bool
}

// NewSSRFValidator parses a list of CIDR strings (or single IP addresses) into an SSRFValidator.
func NewSSRFValidator(cidrs []string) (*SSRFValidator, error) {
	v := &SSRFValidator{}
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if s == "*" || strings.EqualFold(s, "all") {
			v.allowAllPrivate = true
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("webhook: invalid CIDR %q: %w", s, err)
			}
			v.allowedPrefixes = append(v.allowedPrefixes, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("webhook: invalid IP/CIDR %q: %w", s, err)
			}
			addr = addr.Unmap()
			v.allowedPrefixes = append(v.allowedPrefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return v, nil
}

// ValidateURL validates scheme, host syntax, and literal IP / localhost SSRF rules
// without requiring live DNS resolution for non-IP hostnames (DNS IPs are also checked at dial time).
func (v *SSRFValidator) ValidateURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || len(trimmed) > 1024 {
		return nil, fmt.Errorf("%w: url must be between 1 and 1024 characters", ErrURLBlocked)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed url: %v", ErrURLBlocked, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: scheme must be http or https", ErrURLBlocked)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: url credentials are not allowed", ErrURLBlocked)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrURLBlocked)
	}

	// Literal IP check.
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := v.CheckAddr(addr); err != nil {
			return nil, err
		}
		return u, nil
	}

	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		// Permit localhost only if loopback (127.0.0.1 or ::1) is explicitly allowed.
		if v.CheckAddr(netip.MustParseAddr("127.0.0.1")) != nil &&
			v.CheckAddr(netip.MustParseAddr("::1")) != nil {
			return nil, fmt.Errorf("%w: loopback host %q is disallowed", ErrURLBlocked, host)
		}
	}

	return u, nil
}

// CheckAddr verifies whether a resolved IP address is permitted by the SSRF policy.
func (v *SSRFValidator) CheckAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid ip address", ErrURLBlocked)
	}
	if !isRestrictedAddr(addr) {
		return nil
	}
	if v != nil {
		if v.allowAllPrivate {
			return nil
		}
		for _, pfx := range v.allowedPrefixes {
			if pfx.Contains(addr) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: address %s is in a restricted network range", ErrURLBlocked, addr.String())
}

func isRestrictedAddr(addr netip.Addr) bool {
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || benchPrefix.Contains(addr) {
			return true
		}
	}
	return false
}

// NewHTTPClient returns an *http.Client that enforces SSRF validation on every DNS-resolved
// dial target and rejects HTTP redirects to prevent redirect-based SSRF bypasses.
func (v *SSRFValidator) NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   minDuration(timeout, 5*time.Second),
		KeepAlive: 30 * time.Second,
	}
	resolver := net.DefaultResolver

	transport := &http.Transport{
		Proxy:               nil, // never bypass SSRF via ambient proxy
		MaxIdleConns:        32,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: minDuration(timeout, 5*time.Second),
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid address %q", ErrURLBlocked, address)
			}
			var addrs []netip.Addr
			if ip, err := netip.ParseAddr(host); err == nil {
				addrs = []netip.Addr{ip}
			} else {
				ipAddrs, err := resolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, err
				}
				addrs = ipAddrs
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("%w: host %q resolved to no addresses", ErrURLBlocked, host)
			}
			var lastErr error
			for _, ip := range addrs {
				if err := v.CheckAddr(ip); err != nil {
					return nil, err
				}
			}
			for _, ip := range addrs {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
