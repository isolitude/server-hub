package agent

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// ValidateHubURL enforces HTTPS/WSS transport for Hub connections in production.
// Plaintext HTTP/WS is allowed ONLY when allowInsecureLoopback is true AND the host is loopback.
func ValidateHubURL(rawURL string, allowInsecureLoopback bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("hub URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid Hub URL %q", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return u, nil
	case "http", "ws":
		if allowInsecureLoopback && isLoopbackHost(u.Hostname()) {
			return u, nil
		}
		if !isLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("refusing insecure %s:// Hub URL to non-loopback host %q (HTTPS/WSS required)", u.Scheme, u.Hostname())
		}
		return nil, fmt.Errorf("refusing insecure %s:// Hub URL %q (use HTTPS/WSS or explicitly enable allow_insecure_http for loopback dev)", u.Scheme, rawURL)
	default:
		return nil, fmt.Errorf("unsupported Hub URL scheme %q", u.Scheme)
	}
}
