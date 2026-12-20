package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"

	"server-hub/proto"
)

func signMinisignPureGo(t *testing.T, data []byte, version string) (pubLine string, sigText string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	keyID := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

	pubBin := make([]byte, 0, 2+8+ed25519.PublicKeySize)
	pubBin = append(pubBin, 'E', 'd')
	pubBin = append(pubBin, keyID[:]...)
	pubBin = append(pubBin, pub...)
	pubLine = base64.StdEncoding.EncodeToString(pubBin)

	sum := blake2b.Sum512(data)
	sig := ed25519.Sign(priv, sum[:])
	sigBin := make([]byte, 0, 2+8+ed25519.SignatureSize)
	sigBin = append(sigBin, 'E', 'D')
	sigBin = append(sigBin, keyID[:]...)
	sigBin = append(sigBin, sig...)

	trustedComment := "release:" + version
	globalMsg := make([]byte, 0, len(sig)+len(trustedComment))
	globalMsg = append(globalMsg, sig...)
	globalMsg = append(globalMsg, []byte(trustedComment)...)
	globalSig := ed25519.Sign(priv, globalMsg)

	sigText = strings.Join([]string{
		"untrusted comment: test signature",
		base64.StdEncoding.EncodeToString(sigBin),
		"trusted comment: " + trustedComment,
		base64.StdEncoding.EncodeToString(globalSig),
	}, "\n") + "\n"
	return pubLine, sigText
}

func makeEnvGetter(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestResolveProxyConfig(t *testing.T) {
	t.Run("explicit proxy variants and direct", func(t *testing.T) {
		cases := []struct {
			in       string
			wantURL  string
			wantDir  bool
			wantErr  bool
			wantDisp string
		}{
			{in: "http://127.0.0.1:7890", wantURL: "http://127.0.0.1:7890", wantDisp: "http://127.0.0.1:7890"},
			{in: "127.0.0.1:7890", wantURL: "http://127.0.0.1:7890", wantDisp: "http://127.0.0.1:7890"},
			{in: "socks://127.0.0.1:1080", wantURL: "socks5h://127.0.0.1:1080", wantDisp: "socks5h://127.0.0.1:1080"},
			{in: "socks5://127.0.0.1:1080", wantURL: "socks5://127.0.0.1:1080", wantDisp: "socks5://127.0.0.1:1080"},
			{in: "http://alice:s3cr3t@127.0.0.1:7890", wantURL: "http://alice:s3cr3t@127.0.0.1:7890", wantDisp: "http://alice:xxxxx@127.0.0.1:7890"},
			{in: "direct", wantDir: true, wantDisp: "direct"},
			{in: "NONE", wantDir: true, wantDisp: "direct"},
			{in: "off", wantDir: true, wantDisp: "direct"},
			{in: "ftp://127.0.0.1:21", wantErr: true},
			{in: "http://", wantErr: true},
		}
		for _, tc := range cases {
			cfg, err := resolveProxyConfig(tc.in, proxyDetectDeps{getenv: makeEnvGetter(map[string]string{"HTTPS_PROXY": "http://env:8080"})})
			if tc.wantErr {
				if err == nil {
					t.Errorf("resolveProxyConfig(%q): expected error, got %+v", tc.in, cfg)
				}
				continue
			}
			if err != nil {
				t.Errorf("resolveProxyConfig(%q): unexpected error: %v", tc.in, err)
				continue
			}
			if cfg.Direct != tc.wantDir {
				t.Errorf("resolveProxyConfig(%q): Direct=%v, want %v", tc.in, cfg.Direct, tc.wantDir)
			}
			if !tc.wantDir && cfg.primaryURL() != tc.wantURL {
				t.Errorf("resolveProxyConfig(%q): primaryURL=%q, want %q", tc.in, cfg.primaryURL(), tc.wantURL)
			}
			if got := cfg.displayValue(); got != tc.wantDisp {
				t.Errorf("resolveProxyConfig(%q): displayValue=%q, want %q", tc.in, got, tc.wantDisp)
			}
			if strings.Contains(tc.in, "s3cr3t") && (strings.Contains(cfg.summary(), "s3cr3t") || strings.Contains(cfg.displayValue(), "s3cr3t")) {
				t.Errorf("credentials leaked in summary/displayValue: %q / %q", cfg.summary(), cfg.displayValue())
			}
		}
	})

	t.Run("env vars including ALL_PROXY and NO_PROXY rules", func(t *testing.T) {
		cfg, err := resolveProxyConfig("", proxyDetectDeps{
			getenv: makeEnvGetter(map[string]string{
				"all_proxy": "socks5://127.0.0.1:1080",
				"NO_PROXY":  "internal.corp, .example.org, *.wild.net, 10.0.0.0/8, 192.168.1.5, <local>",
			}),
		})
		if err != nil {
			t.Fatalf("resolveProxyConfig: %v", err)
		}
		if cfg.Source != "env (all_proxy)" {
			t.Fatalf("unexpected source: %q", cfg.Source)
		}

		mustProxy := []string{
			"https://github.com/isolitude/server-hub",
			"http://github.com/file",
			"https://192.168.1.6/file",
			"https://my.local.domain/file",
		}
		for _, raw := range mustProxy {
			req, _ := http.NewRequest(http.MethodGet, raw, nil)
			u, err := cfg.proxyForRequest(req)
			if err != nil || u == nil || u.String() != "socks5://127.0.0.1:1080" {
				t.Errorf("expected %s to use proxy, got u=%v err=%v", raw, u, err)
			}
		}

		mustBypass := []string{
			"http://localhost:8080/a",
			"http://127.0.0.1:8080/a",
			"https://[::1]:8443/a",
			"https://internal.corp/a",
			"https://sub.internal.corp/a",
			"https://example.org/a",
			"https://api.example.org/a",
			"https://a.wild.net/a",
			"http://10.2.3.4/a",
			"https://192.168.1.5/a",
			"http://intranet/a",
		}
		for _, raw := range mustBypass {
			req, _ := http.NewRequest(http.MethodGet, raw, nil)
			u, err := cfg.proxyForRequest(req)
			if err != nil || u != nil {
				t.Errorf("expected %s to bypass proxy, got u=%v err=%v", raw, u, err)
			}
		}

		// Wildcard NO_PROXY "*" bypasses everything.
		starCfg := proxyConfig{HTTPProxy: "http://127.0.0.1:7890", NoProxy: "*"}
		req, _ := http.NewRequest(http.MethodGet, "http://github.com/file", nil)
		if u, err := starCfg.proxyForRequest(req); err != nil || u != nil {
			t.Errorf("expected '*' to bypass proxy, got u=%v err=%v", u, err)
		}
	})

	t.Run("etc environment parsing", func(t *testing.T) {
		content := `
# system proxy config
PATH="/usr/bin:/bin"
export https_proxy="http://10.0.0.2:7890"
http_proxy='http://10.0.0.2:7891'
NO_PROXY="localhost,127.0.0.1"
`
		cfg, err := resolveProxyConfig("", proxyDetectDeps{
			getenv: makeEnvGetter(nil),
			readFile: func(path string) ([]byte, error) {
				if path == "/etc/environment" {
					return []byte(content), nil
				}
				return nil, os.ErrNotExist
			},
			goos: "linux",
		})
		if err != nil {
			t.Fatalf("resolveProxyConfig: %v", err)
		}
		if cfg.Source != "/etc/environment" || cfg.HTTPSProxy != "http://10.0.0.2:7890" || cfg.HTTPProxy != "http://10.0.0.2:7891" {
			t.Fatalf("unexpected cfg: %+v", cfg)
		}
	})

	t.Run("GNOME gsettings Ubuntu Clash output with sudo user", func(t *testing.T) {
		gsOut := `
org.gnome.system.proxy autoconfig-url 'http://127.0.0.1:33331/commands/pac'
org.gnome.system.proxy ignore-hosts ['localhost', '127.0.0.1', '192.168.0.0/16', '::1']
org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy use-same-proxy true
org.gnome.system.proxy.http enabled false
org.gnome.system.proxy.http host '127.0.0.1'
org.gnome.system.proxy.http port 7890
org.gnome.system.proxy.http use-authentication true
org.gnome.system.proxy.http authentication-user 'bob'
org.gnome.system.proxy.http authentication-password 'pw!secret'
org.gnome.system.proxy.https host '127.0.0.1'
org.gnome.system.proxy.https port 7890
org.gnome.system.proxy.socks host '127.0.0.1'
org.gnome.system.proxy.socks port 7891
`
		var seenUser string
		cfg, err := resolveProxyConfig("", proxyDetectDeps{
			getenv:   makeEnvGetter(map[string]string{"SUDO_USER": "iso"}),
			readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
			geteuid:  func() int { return 0 },
			lookupUser: func(name string) (*user.User, error) {
				return &user.User{Username: name, Uid: "1000", Gid: "1000", HomeDir: "/home/" + name}, nil
			},
			runGSettings: func(u *user.User) (string, error) {
				if u != nil {
					seenUser = u.Username
				}
				return gsOut, nil
			},
			goos: "linux",
		})
		if err != nil {
			t.Fatalf("resolveProxyConfig: %v", err)
		}
		if seenUser != "iso" {
			t.Fatalf("expected gsettings called for sudo user iso, got %q", seenUser)
		}
		if cfg.Source != "GNOME system proxy (sudo user: iso)" {
			t.Fatalf("unexpected source: %q", cfg.Source)
		}
		// HTTPS proxy in GNOME must use http:// scheme (HTTP CONNECT), NOT https://.
		wantHTTP := "http://bob:pw%21secret@127.0.0.1:7890"
		if cfg.HTTPProxy != wantHTTP || cfg.HTTPSProxy != wantHTTP {
			t.Fatalf("unexpected http/https proxy: %+v", cfg)
		}
		if cfg.AllProxy != "socks5h://127.0.0.1:7891" {
			t.Fatalf("unexpected socks proxy: %q", cfg.AllProxy)
		}
		if cfg.NoProxy != "localhost,127.0.0.1,192.168.0.0/16,::1" {
			t.Fatalf("unexpected no_proxy: %q", cfg.NoProxy)
		}
		if strings.Contains(cfg.summary(), "pw!secret") || strings.Contains(cfg.summary(), "pw%21secret") {
			t.Fatalf("summary leaked password: %q", cfg.summary())
		}

		// mode 'none' and 'auto' must be ignored.
		for _, mode := range []string{"none", "auto"} {
			if _, ok := parseGSettingsProxy("org.gnome.system.proxy mode '" + mode + "'\norg.gnome.system.proxy.http host '127.0.0.1'\norg.gnome.system.proxy.http port 7890\n"); ok {
				t.Errorf("expected mode %q to be ignored", mode)
			}
		}

		// use-same-proxy copies http -> https when https host is empty.
		copied, ok := parseGSettingsProxy(`
org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy use-same-proxy true
org.gnome.system.proxy.http enabled false
org.gnome.system.proxy.http host '127.0.0.1'
org.gnome.system.proxy.http port 7890
org.gnome.system.proxy.https host ''
org.gnome.system.proxy.https port 0
org.gnome.system.proxy ignore-hosts @as []
`)
		if !ok || copied.HTTPSProxy != "http://127.0.0.1:7890" || copied.NoProxy != "" {
			t.Fatalf("expected use-same-proxy fallback, got ok=%v cfg=%+v", ok, copied)
		}
	})

	t.Run("KDE kioslaverc parsing", func(t *testing.T) {
		kio := `
[Proxy Settings]
ProxyType=1
httpProxy=http://127.0.0.1 7890
httpsProxy=127.0.0.1 7891
socksProxy=socks://127.0.0.1 1080
NoProxyFor=localhost,127.0.0.1
`
		cfg, err := resolveProxyConfig("", proxyDetectDeps{
			getenv:      makeEnvGetter(nil),
			userHomeDir: func() (string, error) { return "/home/alice", nil },
			readFile: func(path string) ([]byte, error) {
				if path == "/home/alice/.config/kioslaverc" {
					return []byte(kio), nil
				}
				return nil, os.ErrNotExist
			},
			goos: "linux",
		})
		if err != nil {
			t.Fatalf("resolveProxyConfig: %v", err)
		}
		if cfg.Source != "KDE system proxy" {
			t.Fatalf("unexpected source: %q", cfg.Source)
		}
		if cfg.HTTPProxy != "http://127.0.0.1:7890" || cfg.HTTPSProxy != "http://127.0.0.1:7891" || cfg.AllProxy != "socks5h://127.0.0.1:1080" {
			t.Fatalf("unexpected KDE proxy cfg: %+v", cfg)
		}
		if _, ok := parseKDEKioslaverc("[Proxy Settings]\nProxyType=0\nhttpProxy=http://127.0.0.1 7890\n"); ok {
			t.Fatalf("expected ProxyType=0 to be ignored")
		}
	})

	t.Run("macOS scutil proxy parsing", func(t *testing.T) {
		scutil := `
<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
`
		cfg, err := resolveProxyConfig("", proxyDetectDeps{
			getenv:    makeEnvGetter(nil),
			runScutil: func() (string, error) { return scutil, nil },
			goos:      "darwin",
		})
		if err != nil {
			t.Fatalf("resolveProxyConfig: %v", err)
		}
		if cfg.Source != "macOS system proxy" {
			t.Fatalf("unexpected source: %q", cfg.Source)
		}
		if cfg.HTTPProxy != "http://127.0.0.1:7890" || cfg.HTTPSProxy != "http://127.0.0.1:7890" || cfg.AllProxy != "socks5h://127.0.0.1:7891" {
			t.Fatalf("unexpected macOS proxy cfg: %+v", cfg)
		}
		if cfg.NoProxy != "*.local,169.254/16" {
			t.Fatalf("unexpected exceptions list: %q", cfg.NoProxy)
		}
	})
}

func TestFetchResourceThroughProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if r.URL.String() == "http://release.test.invalid/payload" || r.Host == "127.0.0.1" || strings.HasPrefix(r.RequestURI, "http://127.0.0.1:") {
			_, _ = w.Write([]byte("proxied-ok"))
			return
		}
		http.NotFound(w, r)
	}))
	defer proxySrv.Close()

	// 1. ALL_PROXY routes fetchResource through mock proxy.
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("ALL_PROXY", proxySrv.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	data, err := fetchResource(nil, "http://release.test.invalid", "payload", 1024)
	if err != nil {
		t.Fatalf("fetchResource via ALL_PROXY failed: %v", err)
	}
	if string(data) != "proxied-ok" || proxyHits.Load() != 1 {
		t.Fatalf("expected proxied-ok via proxy (hits=1), got %q hits=%d", data, proxyHits.Load())
	}

	// 2. Explicit --proxy routes even loopback targets through the mock proxy.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer targetSrv.Close()

	proxyHits.Store(0)
	explicitCfg, err := resolveProxyConfig(proxySrv.URL, proxyDetectDeps{getenv: makeEnvGetter(nil)})
	if err != nil {
		t.Fatalf("resolve explicit proxy: %v", err)
	}
	data, err = fetchResource(newInstallerHTTPClient(explicitCfg, 5*time.Second), targetSrv.URL, "payload", 1024)
	if err != nil {
		t.Fatalf("fetchResource via explicit proxy failed: %v", err)
	}
	if string(data) != "proxied-ok" || proxyHits.Load() != 1 {
		t.Fatalf("expected explicit proxy hit on loopback target, got %q hits=%d", data, proxyHits.Load())
	}

	// 3. NO_PROXY bypasses proxy.
	proxyHits.Store(0)
	noProxyCfg, err := resolveProxyConfig("", proxyDetectDeps{
		getenv: makeEnvGetter(map[string]string{
			"HTTP_PROXY": proxySrv.URL,
			"NO_PROXY":   "127.0.0.1",
		}),
	})
	if err != nil {
		t.Fatalf("resolve NO_PROXY cfg: %v", err)
	}
	// Verify proxyForRequest explicitly bypasses release.test.invalid when listed in NO_PROXY.
	targetURL, _ := url.Parse(targetSrv.URL)
	bypassCfg := proxyConfig{HTTPProxy: proxySrv.URL, NoProxy: targetURL.Hostname(), Explicit: true}
	data, err = fetchResource(newInstallerHTTPClient(bypassCfg, 5*time.Second), targetSrv.URL, "payload", 1024)
	if err != nil || string(data) != "direct-ok" || proxyHits.Load() != 0 {
		t.Fatalf("expected NO_PROXY direct-ok with 0 proxy hits, got %q err=%v hits=%d", data, err, proxyHits.Load())
	}
	_ = noProxyCfg

	// 4. "direct" bypasses env proxy.
	proxyHits.Store(0)
	directCfg, err := resolveProxyConfig("direct", proxyDetectDeps{
		getenv: makeEnvGetter(map[string]string{"HTTP_PROXY": proxySrv.URL}),
	})
	if err != nil {
		t.Fatalf("resolve direct cfg: %v", err)
	}
	data, err = fetchResource(newInstallerHTTPClient(directCfg, 5*time.Second), targetSrv.URL, "payload", 1024)
	if err != nil || string(data) != "direct-ok" || proxyHits.Load() != 0 {
		t.Fatalf("expected direct bypass, got %q err=%v hits=%d", data, err, proxyHits.Load())
	}

	// 5. Timeout error includes target URL and actionable proxy hint.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("part"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(400 * time.Millisecond)
	}))
	defer slowSrv.Close()

	_, err = fetchResource(newInstallerHTTPClient(proxyConfig{Direct: true}, 100*time.Millisecond), slowSrv.URL, "slow.bin", 1024)
	if err == nil {
		t.Fatalf("expected timeout error")
	}
	if !strings.Contains(err.Error(), slowSrv.URL+"/slow.bin") || !strings.Contains(err.Error(), "--proxy") || !strings.Contains(err.Error(), "sudo -E") {
		t.Fatalf("expected timeout error to include URL and hint, got: %v", err)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) && !strings.Contains(err.Error(), "Client.Timeout") {
		t.Fatalf("expected timeout semantics in error: %v", err)
	}
}

func TestInteractiveClientInstallerProxyEndToEndPureGo(t *testing.T) {
	agentBin := []byte("#!/bin/sh\necho agent-v0.4.0\n")
	sum := sha256.Sum256(agentBin)
	manifest := proto.ReleaseManifest{
		Version:     "v0.4.0",
		PublishedAt: "2026-12-21T00:00:00Z",
		Artifacts: []proto.ReleaseArtifact{
			{
				Name:   "server-hub-agent",
				OS:     "linux",
				Arch:   "amd64",
				URL:    "http://release.test.invalid/server-hub-agent_linux_amd64",
				SHA256: hex.EncodeToString(sum[:]),
				Size:   int64(len(agentBin)),
			},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	pubLine, sigText := signMinisignPureGo(t, manifestBytes, "v0.4.0")

	files := map[string][]byte{
		"http://release.test.invalid/manifest.json":                  manifestBytes,
		"http://release.test.invalid/manifest.json.sig":              []byte(sigText),
		"http://release.test.invalid/server-hub-agent_linux_amd64":   agentBin,
	}

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		data, ok := files[r.URL.String()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer proxySrv.Close()

	pu, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	gsOut := strings.Join([]string{
		"org.gnome.system.proxy mode 'manual'",
		"org.gnome.system.proxy use-same-proxy true",
		"org.gnome.system.proxy.http enabled false",
		"org.gnome.system.proxy.http host '" + pu.Hostname() + "'",
		"org.gnome.system.proxy.http port " + pu.Port(),
		"org.gnome.system.proxy.http use-authentication true",
		"org.gnome.system.proxy.http authentication-user 'alice'",
		"org.gnome.system.proxy.http authentication-password 'supersecret'",
		"org.gnome.system.proxy ignore-hosts ['localhost', '127.0.0.1']",
	}, "\n")

	// Case 1: Auto-detected GNOME system proxy accepted via Enter ("").
	home1 := t.TempDir()
	var out1 bytes.Buffer
	answers1 := strings.Join([]string{
		"",  // accept auto-detected GNOME proxy
		"2", // mode: user
		"n", // gpu
		"n", // docker
		"n", // enable_ssh_tunnel
		"y", // confirm
		"n", // skip register
	}, "\n") + "\n"
	env1 := interactiveEnv{
		In:       strings.NewReader(answers1),
		Out:      &out1,
		IsRoot:   func() bool { return false },
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
		HomeDir:  home1,
		PubKey:   pubLine,
		OS:       "linux",
		Arch:     "amd64",
		ProxyDetect: &proxyDetectDeps{
			getenv:       makeEnvGetter(nil),
			readFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
			runGSettings: func(*user.User) (string, error) { return gsOut, nil },
			goos:         "linux",
		},
	}
	if err := runInteractiveClientInstall(env1, "http://release.test.invalid"); err != nil {
		t.Fatalf("interactive install via GNOME proxy failed: %v\noutput:\n%s", err, out1.String())
	}
	if proxyHits.Load() != 3 {
		t.Fatalf("expected 3 requests through GNOME proxy, got %d", proxyHits.Load())
	}
	if !strings.Contains(out1.String(), "GNOME system proxy") {
		t.Fatalf("expected GNOME proxy source in output:\n%s", out1.String())
	}
	if strings.Contains(out1.String(), "supersecret") {
		t.Fatalf("output leaked proxy password:\n%s", out1.String())
	}
	if gotBin, err := os.ReadFile(filepath.Join(home1, ".local/bin/server-hub-agent")); err != nil || string(gotBin) != string(agentBin) {
		t.Fatalf("agent binary not installed cleanly: err=%v len=%d", err, len(gotBin))
	}
	if _, err := os.Stat(filepath.Join(home1, ".config/server-hub/agent.yaml")); err != nil {
		t.Fatalf("agent.yaml missing: %v", err)
	}

	// Case 2: No detected proxy; user enters explicit proxy at the interactive prompt.
	proxyHits.Store(0)
	home2 := t.TempDir()
	var out2 bytes.Buffer
	answers2 := strings.Join([]string{
		proxySrv.URL, // explicit proxy entered interactively
		"2",          // mode: user
		"n",          // gpu
		"n",          // docker
		"n",          // enable_ssh_tunnel
		"y",          // confirm
		"n",          // skip register
	}, "\n") + "\n"
	env2 := interactiveEnv{
		In:       strings.NewReader(answers2),
		Out:      &out2,
		IsRoot:   func() bool { return false },
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
		HomeDir:  home2,
		PubKey:   pubLine,
		OS:       "linux",
		Arch:     "amd64",
		ProxyDetect: &proxyDetectDeps{
			getenv:   makeEnvGetter(nil),
			readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
			goos:     "linux",
		},
	}
	if err := runInteractiveClientInstall(env2, "http://release.test.invalid"); err != nil {
		t.Fatalf("interactive install via prompted proxy failed: %v\noutput:\n%s", err, out2.String())
	}
	if proxyHits.Load() != 3 {
		t.Fatalf("expected 3 requests through prompted proxy, got %d", proxyHits.Load())
	}
	if gotBin, err := os.ReadFile(filepath.Join(home2, ".local/bin/server-hub-agent")); err != nil || string(gotBin) != string(agentBin) {
		t.Fatalf("agent binary not installed cleanly in case 2: err=%v len=%d", err, len(gotBin))
	}
}
