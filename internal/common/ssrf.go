package common

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
)

var (
	prefixLinkLocalV4 = netip.MustParsePrefix("169.254.0.0/16")
	prefixLinkLocalV6 = netip.MustParsePrefix("fe80::/10")
)

// SSRFPolicy controls which destination IP classes are permitted by SafeDialContext.
// Link-local, cloud metadata, unspecified, and multicast addresses are always blocked.
type SSRFPolicy struct {
	AllowLoopback bool
	AllowPrivate  bool
	AllowedCIDRs  []netip.Prefix
}

func isExplicitlyAllowed(ip netip.Addr, allowed []netip.Prefix) bool {
	for _, p := range allowed {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateIP normalizes IPv4-mapped IPv6 addresses and enforces the SSRFPolicy.
func ValidateIP(ip netip.Addr, policy SSRFPolicy) error {
	if !ip.IsValid() {
		return errors.New("invalid IP address")
	}
	ip = ip.Unmap()

	if ip.IsUnspecified() {
		return fmt.Errorf("blocked unspecified IP %s", ip)
	}
	if ip.IsMulticast() {
		return fmt.Errorf("blocked multicast IP %s", ip)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		prefixLinkLocalV4.Contains(ip) || prefixLinkLocalV6.Contains(ip) {
		return fmt.Errorf("blocked link-local/metadata IP %s", ip)
	}
	if ip.IsLoopback() && !policy.AllowLoopback && !isExplicitlyAllowed(ip, policy.AllowedCIDRs) {
		return fmt.Errorf("blocked loopback IP %s", ip)
	}
	if ip.IsPrivate() && !policy.AllowPrivate && !isExplicitlyAllowed(ip, policy.AllowedCIDRs) {
		return fmt.Errorf("blocked private IP %s", ip)
	}
	return nil
}

// SafeDialContext resolves all A/AAAA records, rejects the request if any record violates policy,
// and dials the validated IP directly to defend against DNS rebinding.
func SafeDialContext(policy SSRFPolicy, timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		if port, err := strconv.Atoi(portStr); err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", portStr)
		}

		if literal, err := netip.ParseAddr(host); err == nil {
			if err := ValidateIP(literal, policy); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(literal.Unmap().String(), portStr))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("host %q resolved to no addresses", host)
		}
		for _, ip := range ips {
			if err := ValidateIP(ip, policy); err != nil {
				return nil, fmt.Errorf("host %q rejected: %w", host, err)
			}
		}

		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), portStr))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// NewSafeHTTPClient returns an HTTP client using SafeDialContext with redirects strictly disabled.
func NewSafeHTTPClient(policy SSRFPolicy, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = SafeDialContext(policy, timeout)
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects disabled")
		},
	}
}
