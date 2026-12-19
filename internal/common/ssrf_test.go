package common

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestValidateIP(t *testing.T) {
	strict := SSRFPolicy{}

	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"fe80::1",
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.1",
		"fc00::1",
		"0.0.0.0",
		"224.0.0.1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if err := ValidateIP(ip, strict); err == nil {
			t.Fatalf("expected IP %s to be blocked under strict policy", raw)
		}
	}

	if err := ValidateIP(netip.MustParseAddr("1.1.1.1"), strict); err != nil {
		t.Fatalf("expected public IPv4 to be allowed: %v", err)
	}
	if err := ValidateIP(netip.MustParseAddr("2606:4700:4700::1111"), strict); err != nil {
		t.Fatalf("expected public IPv6 to be allowed: %v", err)
	}

	loopbackAllowed := SSRFPolicy{AllowLoopback: true}
	if err := ValidateIP(netip.MustParseAddr("127.0.0.1"), loopbackAllowed); err != nil {
		t.Fatalf("expected loopback allowed when AllowLoopback=true: %v", err)
	}
	if err := ValidateIP(netip.MustParseAddr("::ffff:127.0.0.1"), loopbackAllowed); err != nil {
		t.Fatalf("expected mapped loopback allowed when AllowLoopback=true: %v", err)
	}
	if err := ValidateIP(netip.MustParseAddr("169.254.169.254"), loopbackAllowed); err == nil {
		t.Fatalf("metadata IP must stay blocked even when AllowLoopback=true")
	}

	cidrPolicy := SSRFPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}
	if err := ValidateIP(netip.MustParseAddr("10.20.1.9"), cidrPolicy); err != nil {
		t.Fatalf("expected allowlisted CIDR IP to pass: %v", err)
	}
	if err := ValidateIP(netip.MustParseAddr("10.21.1.9"), cidrPolicy); err == nil {
		t.Fatalf("expected non-allowlisted private IP to fail")
	}
}

func TestSafeHTTPClientBlocksRedirectsAndLoopback(t *testing.T) {
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer dest.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL, http.StatusFound)
	}))
	defer redir.Close()

	strictClient := NewSafeHTTPClient(SSRFPolicy{}, 2*time.Second)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, dest.URL, nil)
	if _, err := strictClient.Do(req); err == nil {
		t.Fatalf("expected strict client to block loopback httptest server")
	}

	loopClient := NewSafeHTTPClient(SSRFPolicy{AllowLoopback: true}, 2*time.Second)
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, redir.URL, nil)
	if _, err := loopClient.Do(req2); err == nil {
		t.Fatalf("expected client to refuse HTTP redirect")
	}
}
