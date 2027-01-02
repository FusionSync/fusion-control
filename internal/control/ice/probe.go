package ice

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/store"
)

const (
	stunMagicCookie        uint32 = 0x2112A442
	stunBindingRequest     uint16 = 0x0001
	stunBindingSuccessResp uint16 = 0x0101
	stunAttrSoftware       uint16 = 0x8022
	stunAttrFingerprint    uint16 = 0x8028
	stunFingerprintXOR     uint32 = 0x5354554e
	defaultProbeTimeout           = 5 * time.Second
)

// ProbeResult summarizes a live connectivity health probe against a DERP, STUN, or TURN relay.
type ProbeResult struct {
	Healthy   bool      `json:"healthy"`
	LatencyMs int64     `json:"latencyMs"`
	CheckedAt time.Time `json:"checkedAt"`
	Error     string    `json:"error,omitempty"`
}

// Probe performs an active health check against relay_endpoints[id].
//   - derp: pinned-IP HTTP 101 Upgrade (`Upgrade: DERP`) or `/derp/probe` 200 OK
//   - stun/turn: RFC 5389 UDP STUN Binding Request with SOFTWARE="tailnode" + CRC32 FINGERPRINT
func (s *Service) Probe(ctx context.Context, id uuid.UUID) (ProbeResult, error) {
	rec, err := s.Get(ctx, id)
	if err != nil {
		return ProbeResult{}, err
	}
	return s.ProbeEndpoint(ctx, rec.Kind, rec.Endpoint), nil
}

// ProbeEndpoint executes an active health probe against an explicit kind and endpoint URL.
func (s *Service) ProbeEndpoint(ctx context.Context, kind, endpoint string) ProbeResult {
	pctx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	defer cancel()

	start := time.Now()
	var probeErr error
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case store.RelayKindDERP:
		probeErr = probeDERP(pctx, endpoint)
	case store.RelayKindSTUN, store.RelayKindTURN:
		probeErr = probeSTUN(pctx, endpoint)
	default:
		probeErr = fmt.Errorf("unsupported relay kind %q", kind)
	}
	latencyMs := time.Since(start).Milliseconds()
	res := ProbeResult{
		Healthy:   probeErr == nil,
		LatencyMs: latencyMs,
		CheckedAt: s.clk.Now().UTC(),
	}
	if probeErr != nil {
		res.Error = probeErr.Error()
	}
	return res
}

func probeDERP(ctx context.Context, endpoint string) error {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("invalid DERP endpoint URL %q", endpoint)
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	pinnedIP, err := resolvePinnedIP(ctx, host)
	if err != nil {
		return fmt.Errorf("resolve DERP host %q: %w", host, err)
	}
	pinnedAddr := net.JoinHostPort(pinnedIP, port)

	dialer := &net.Dialer{Timeout: defaultProbeTimeout}
	transport := &http.Transport{
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, pinnedAddr)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   defaultProbeTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Try HTTP 101 Switching Protocols Upgrade: DERP directly against the endpoint URL.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Upgrade", "DERP")
	req.Header.Set("Connection", "Upgrade")

	upgradeErr := error(nil)
	resp, err := client.Do(req)
	if err == nil {
		if resp.StatusCode == http.StatusSwitchingProtocols {
			// Upgraded DERP stream stays open waiting for client frames; close immediately without draining.
			_ = resp.Body.Close()
			return nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		upgradeErr = fmt.Errorf("DERP upgrade returned HTTP %d", resp.StatusCode)
	} else {
		upgradeErr = err
	}

	// 2. Fallback to GET /derp/probe (200 OK) over the same pinned-IP transport.
	probeURL := *u
	cleanPath := strings.TrimRight(probeURL.Path, "/")
	if strings.HasSuffix(cleanPath, "/probe") {
		probeURL.Path = cleanPath
	} else if cleanPath == "" {
		probeURL.Path = "/derp/probe"
	} else {
		probeURL.Path = cleanPath + "/probe"
	}
	preq, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL.String(), nil)
	if err != nil {
		return upgradeErr
	}
	presp, perr := client.Do(preq)
	if perr != nil {
		return fmt.Errorf("%v; /derp/probe failed: %v", upgradeErr, perr)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(presp.Body, 4096))
	_ = presp.Body.Close()
	if presp.StatusCode == http.StatusOK {
		return nil
	}
	return fmt.Errorf("%v; %s returned HTTP %d", upgradeErr, probeURL.Path, presp.StatusCode)
}

func resolvePinnedIP(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		if err != nil {
			return "", err
		}
		return "", errors.New("no IP addresses resolved")
	}
	// Prefer IPv4 when available for deterministic dual-stack behavior.
	for _, ipa := range ips {
		if v4 := ipa.IP.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return ips[0].IP.String(), nil
}

func probeSTUN(ctx context.Context, endpoint string) error {
	host, port, err := parseSTUNHostPort(endpoint)
	if err != nil {
		return err
	}
	pinnedIP, err := resolvePinnedIP(ctx, host)
	if err != nil {
		return fmt.Errorf("resolve STUN host %q: %w", host, err)
	}

	reqBytes, txID, err := buildSTUNBindingRequest()
	if err != nil {
		return err
	}

	dialer := &net.Dialer{Timeout: defaultProbeTimeout}
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(pinnedIP, port))
	if err != nil {
		return fmt.Errorf("dial UDP STUN %s:%s: %w", pinnedIP, port, err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultProbeTimeout))
	}

	if _, err := conn.Write(reqBytes); err != nil {
		return fmt.Errorf("write STUN binding request: %w", err)
	}

	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("read STUN response: %w", err)
	}
	if n < 20 {
		return fmt.Errorf("truncated STUN response (%d bytes)", n)
	}

	msgType := binary.BigEndian.Uint16(buf[0:2])
	cookie := binary.BigEndian.Uint32(buf[4:8])
	if msgType != stunBindingSuccessResp {
		return fmt.Errorf("unexpected STUN response type 0x%04x", msgType)
	}
	if cookie != stunMagicCookie {
		return fmt.Errorf("invalid STUN magic cookie 0x%08x", cookie)
	}
	if !bytes.Equal(buf[8:20], txID[:]) {
		return errors.New("STUN response transaction ID mismatch")
	}
	return nil
}

func parseSTUNHostPort(endpoint string) (string, string, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return "", "", errors.New("empty STUN/TURN endpoint")
	}
	lower := strings.ToLower(raw)
	defaultPort := "3478"
	trimmed := raw
	switch {
	case strings.HasPrefix(lower, "stuns:"):
		defaultPort = "5349"
		trimmed = raw[6:]
	case strings.HasPrefix(lower, "stun:"):
		trimmed = raw[5:]
	case strings.HasPrefix(lower, "turns:"):
		defaultPort = "5349"
		trimmed = raw[6:]
	case strings.HasPrefix(lower, "turn:"):
		trimmed = raw[5:]
	}
	trimmed = strings.TrimPrefix(trimmed, "//")
	if idx := strings.IndexByte(trimmed, '?'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return "", "", fmt.Errorf("invalid STUN/TURN endpoint %q", endpoint)
	}
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if host == "" {
			return "", "", fmt.Errorf("missing host in STUN/TURN endpoint %q", endpoint)
		}
		if port == "" {
			port = defaultPort
		}
		return host, port, nil
	}
	// Bare host or bracketed IPv6 without port.
	host := strings.Trim(trimmed, "[]")
	return host, defaultPort, nil
}

// buildSTUNBindingRequest constructs an RFC 5389 Binding Request containing
// SOFTWARE="tailnode" (required by Tailscale derper's built-in STUN server and
// accepted by all RFC 5389 servers) plus a CRC32 FINGERPRINT attribute.
func buildSTUNBindingRequest() ([]byte, [12]byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}

	const softwareVal = "tailnode" // 8 bytes (already 4-byte aligned)
	// Attributes: SOFTWARE (4 header + 8 value = 12 bytes) + FINGERPRINT (4 header + 4 value = 8 bytes) = 20 bytes
	const attrsLen = 20
	pkt := make([]byte, 20+attrsLen)

	// Header
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], attrsLen)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])

	// SOFTWARE attribute (0x8022)
	binary.BigEndian.PutUint16(pkt[20:22], stunAttrSoftware)
	binary.BigEndian.PutUint16(pkt[22:24], uint16(len(softwareVal)))
	copy(pkt[24:32], softwareVal)

	// FINGERPRINT attribute (0x8028): CRC32 over everything before FINGERPRINT XOR 0x5354554e
	fp := crc32.ChecksumIEEE(pkt[:32]) ^ stunFingerprintXOR
	binary.BigEndian.PutUint16(pkt[32:34], stunAttrFingerprint)
	binary.BigEndian.PutUint16(pkt[34:36], 4)
	binary.BigEndian.PutUint32(pkt[36:40], fp)

	return pkt, txID, nil
}
