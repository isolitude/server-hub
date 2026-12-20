package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const defaultFetchTimeout = 10 * time.Minute

type proxyConfig struct {
	HTTPProxy  string
	HTTPSProxy string
	AllProxy   string
	NoProxy    string
	Source     string
	Direct     bool
	Explicit   bool
}

type proxyDetectDeps struct {
	getenv       func(string) string
	readFile     func(string) ([]byte, error)
	geteuid      func() int
	lookupUser   func(string) (*user.User, error)
	userHomeDir  func() (string, error)
	runGSettings func(targetUser *user.User) (string, error)
	runScutil    func() (string, error)
	goos         string
}

func defaultProxyDetectDeps() proxyDetectDeps {
	return proxyDetectDeps{
		getenv:       os.Getenv,
		readFile:     os.ReadFile,
		geteuid:      os.Geteuid,
		lookupUser:   user.Lookup,
		userHomeDir:  os.UserHomeDir,
		runGSettings: defaultRunGSettings,
		runScutil:    defaultRunScutil,
		goos:         runtime.GOOS,
	}
}

func defaultRunGSettings(targetUser *user.User) (string, error) {
	bin, err := exec.LookPath("gsettings")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "list-recursively", "org.gnome.system.proxy")
	cmd.Stdin = nil
	if targetUser != nil {
		uid, err := strconv.Atoi(targetUser.Uid)
		if err != nil {
			return "", err
		}
		gid, err := strconv.Atoi(targetUser.Gid)
		if err != nil {
			return "", err
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: uint32(uid),
				Gid: uint32(gid),
			},
		}
		runtimeDir := fmt.Sprintf("/run/user/%d", uid)
		env := []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"HOME=" + targetUser.HomeDir,
			"USER=" + targetUser.Username,
			"XDG_RUNTIME_DIR=" + runtimeDir,
		}
		busPath := filepath.Join(runtimeDir, "bus")
		if _, err := os.Stat(busPath); err == nil {
			env = append(env, "DBUS_SESSION_BUS_ADDRESS=unix:path="+busPath)
		}
		cmd.Env = env
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func defaultRunScutil() (string, error) {
	bin, err := exec.LookPath("scutil")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "--proxy")
	cmd.Stdin = nil
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (c proxyConfig) hasAny() bool {
	return c.HTTPProxy != "" || c.HTTPSProxy != "" || c.AllProxy != ""
}

func (c proxyConfig) primaryURL() string {
	return firstNonEmpty(c.HTTPSProxy, c.AllProxy, c.HTTPProxy)
}

func (c proxyConfig) displayValue() string {
	if c.Direct || !c.hasAny() {
		return "direct"
	}
	return redactProxyURL(c.primaryURL())
}

func (c proxyConfig) summary() string {
	if c.Direct {
		return "直连 (已显式禁用代理)"
	}
	if !c.hasAny() {
		return "直连 (未检测到代理)"
	}
	primary := redactProxyURL(c.primaryURL())
	if c.Source != "" {
		return fmt.Sprintf("%s (来源: %s)", primary, c.Source)
	}
	return primary
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func getEnvWithName(getenv func(string) string, names ...string) (val, name string) {
	if getenv == nil {
		return "", ""
	}
	for _, n := range names {
		if v := strings.TrimSpace(getenv(n)); v != "" {
			return v, n
		}
	}
	return "", ""
}

func normalizeProxyURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid proxy URL %q: %w", redactProxyURL(raw), err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "socks" {
		scheme = "socks5h"
	}
	switch scheme {
	case "http", "https", "socks5", "socks5h":
		u.Scheme = scheme
	default:
		return "", fmt.Errorf("unsupported proxy scheme %q (supported: http, https, socks5, socks5h)", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("invalid proxy URL %q: missing host", redactProxyURL(raw))
	}
	return u.String(), nil
}

func redactProxyURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil {
		return u.Redacted()
	}
	if idx := strings.LastIndex(s, "@"); idx != -1 {
		prefix := ""
		if schemeIdx := strings.Index(s, "://"); schemeIdx != -1 && schemeIdx < idx {
			prefix = s[:schemeIdx+3]
		}
		return prefix + "***@" + s[idx+1:]
	}
	return s
}

func isDirectProxyValue(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "direct", "none", "off":
		return true
	default:
		return false
	}
}

func normalizeProxyFields(cfg *proxyConfig) error {
	var err error
	if cfg.HTTPProxy != "" {
		if cfg.HTTPProxy, err = normalizeProxyURL(cfg.HTTPProxy); err != nil {
			return err
		}
	}
	if cfg.HTTPSProxy != "" {
		if cfg.HTTPSProxy, err = normalizeProxyURL(cfg.HTTPSProxy); err != nil {
			return err
		}
	}
	if cfg.AllProxy != "" {
		if cfg.AllProxy, err = normalizeProxyURL(cfg.AllProxy); err != nil {
			return err
		}
	}
	return nil
}

func resolveProxyConfig(explicitProxy string, deps proxyDetectDeps) (proxyConfig, error) {
	// Priority 1: explicit override (--proxy or interactive prompt).
	if trimmed := strings.TrimSpace(explicitProxy); trimmed != "" {
		if isDirectProxyValue(trimmed) {
			return proxyConfig{
				Direct:   true,
				Explicit: true,
				Source:   "explicit direct",
			}, nil
		}
		norm, err := normalizeProxyURL(trimmed)
		if err != nil {
			return proxyConfig{}, err
		}
		noProxy, _ := getEnvWithName(deps.getenv, "NO_PROXY", "no_proxy")
		return proxyConfig{
			HTTPProxy:  norm,
			HTTPSProxy: norm,
			AllProxy:   norm,
			NoProxy:    noProxy,
			Source:     "explicit",
			Explicit:   true,
		}, nil
	}

	// Priority 2: process environment variables (including ALL_PROXY / all_proxy).
	if deps.getenv != nil {
		httpsVal, httpsName := getEnvWithName(deps.getenv, "HTTPS_PROXY", "https_proxy")
		httpVal, httpName := getEnvWithName(deps.getenv, "HTTP_PROXY", "http_proxy")
		allVal, allName := getEnvWithName(deps.getenv, "ALL_PROXY", "all_proxy")
		noProxy, _ := getEnvWithName(deps.getenv, "NO_PROXY", "no_proxy")

		if httpsVal != "" || httpVal != "" || allVal != "" {
			var names []string
			if httpsName != "" {
				names = append(names, httpsName)
			}
			if httpName != "" {
				names = append(names, httpName)
			}
			if allName != "" {
				names = append(names, allName)
			}
			cfg := proxyConfig{
				HTTPProxy:  httpVal,
				HTTPSProxy: httpsVal,
				AllProxy:   allVal,
				NoProxy:    noProxy,
				Source:     fmt.Sprintf("env (%s)", strings.Join(names, ", ")),
			}
			if err := normalizeProxyFields(&cfg); err != nil {
				return proxyConfig{}, err
			}
			return cfg, nil
		}
	}

	// Priority 3: /etc/environment.
	if deps.readFile != nil {
		if raw, err := deps.readFile("/etc/environment"); err == nil {
			if cfg, ok := parseDotEnvProxy(string(raw)); ok {
				if err := normalizeProxyFields(&cfg); err != nil {
					return proxyConfig{}, fmt.Errorf("/etc/environment: %w", err)
				}
				cfg.Source = "/etc/environment"
				return cfg, nil
			}
		}
	}

	// Priority 4: Linux desktop system proxy (GNOME / KDE), including SUDO_USER under sudo.
	if deps.goos == "linux" {
		var targetUser *user.User
		sudoNote := ""
		if deps.geteuid != nil && deps.geteuid() == 0 && deps.getenv != nil && deps.lookupUser != nil {
			if sudoUser := strings.TrimSpace(deps.getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
				if u, err := deps.lookupUser(sudoUser); err == nil {
					targetUser = u
					sudoNote = fmt.Sprintf(" (sudo user: %s)", u.Username)
				}
			}
		}

		// 4a. GNOME gsettings.
		if deps.runGSettings != nil {
			if out, err := deps.runGSettings(targetUser); err == nil {
				if cfg, ok := parseGSettingsProxy(out); ok {
					if err := normalizeProxyFields(&cfg); err == nil {
						cfg.Source = "GNOME system proxy" + sudoNote
						return cfg, nil
					}
				}
			}
		}

		// 4b. KDE Plasma ~/.config/kioslaverc.
		if deps.readFile != nil {
			home := ""
			if targetUser != nil {
				home = targetUser.HomeDir
			} else if deps.userHomeDir != nil {
				if h, err := deps.userHomeDir(); err == nil {
					home = h
				}
			}
			if home != "" {
				if raw, err := deps.readFile(filepath.Join(home, ".config/kioslaverc")); err == nil {
					if cfg, ok := parseKDEKioslaverc(string(raw)); ok {
						if err := normalizeProxyFields(&cfg); err == nil {
							cfg.Source = "KDE system proxy" + sudoNote
							return cfg, nil
						}
					}
				}
			}
		}
	}

	// Priority 5: macOS scutil --proxy.
	if deps.goos == "darwin" && deps.runScutil != nil {
		if out, err := deps.runScutil(); err == nil {
			if cfg, ok := parseScutilProxy(out); ok {
				if err := normalizeProxyFields(&cfg); err == nil {
					cfg.Source = "macOS system proxy"
					return cfg, nil
				}
			}
		}
	}

	return proxyConfig{Source: "direct"}, nil
}

func parseDotEnvProxy(content string) (proxyConfig, bool) {
	values := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		val = strings.TrimSpace(val)
		if val != "" {
			values[key] = val
		}
	}
	lookup := func(keys ...string) string {
		for _, k := range keys {
			if v := values[k]; v != "" {
				return v
			}
		}
		return ""
	}
	cfg := proxyConfig{
		HTTPProxy:  lookup("HTTP_PROXY", "http_proxy"),
		HTTPSProxy: lookup("HTTPS_PROXY", "https_proxy"),
		AllProxy:   lookup("ALL_PROXY", "all_proxy"),
		NoProxy:    lookup("NO_PROXY", "no_proxy"),
	}
	return cfg, cfg.hasAny()
}

func unquoteGVariantString(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		s = s[1 : len(s)-1]
		s = strings.ReplaceAll(s, `\'`, `'`)
		s = strings.ReplaceAll(s, `\\`, `\`)
		return s
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
		s = strings.ReplaceAll(s, `\"`, `"`)
		s = strings.ReplaceAll(s, `\\`, `\`)
		return s
	}
	return s
}

func parseGVariantStringList(raw string) []string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "@as []" || s == "[]" {
		return nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	var items []string
	for _, part := range strings.Split(s, ",") {
		item := strings.TrimSpace(unquoteGVariantString(part))
		if item != "" {
			items = append(items, item)
		}
	}
	return items
}

func buildProxyEndpoint(defaultScheme, host string, port int, authUser, authPass string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil {
			return ""
		}
		if u.Port() == "" && port > 0 {
			u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
		}
		if u.User == nil && authUser != "" {
			u.User = url.UserPassword(authUser, authPass)
		}
		return u.String()
	}
	if port <= 0 {
		return ""
	}
	u := &url.URL{
		Scheme: defaultScheme,
		Host:   net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(port)),
	}
	if authUser != "" {
		u.User = url.UserPassword(authUser, authPass)
	}
	return u.String()
}

func parseGSettingsProxy(output string) (proxyConfig, bool) {
	vals := make(map[string]string)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 3 {
			continue
		}
		vals[parts[0]+" "+parts[1]] = strings.TrimSpace(parts[2])
	}

	if unquoteGVariantString(vals["org.gnome.system.proxy mode"]) != "manual" {
		return proxyConfig{}, false
	}

	parsePort := func(key string) int {
		v := strings.TrimSpace(vals[key])
		// gsettings may prefix integer values with type hints like "uint16 7890"
		fields := strings.Fields(v)
		if len(fields) == 0 {
			return 0
		}
		p, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil || p <= 0 || p > 65535 {
			return 0
		}
		return p
	}

	useSame := strings.EqualFold(vals["org.gnome.system.proxy use-same-proxy"], "true")
	useAuth := strings.EqualFold(vals["org.gnome.system.proxy.http use-authentication"], "true")
	authUser := ""
	authPass := ""
	if useAuth {
		authUser = unquoteGVariantString(vals["org.gnome.system.proxy.http authentication-user"])
		authPass = unquoteGVariantString(vals["org.gnome.system.proxy.http authentication-password"])
	}

	httpHost := unquoteGVariantString(vals["org.gnome.system.proxy.http host"])
	httpPort := parsePort("org.gnome.system.proxy.http port")
	// Note: Do NOT gate on deprecated org.gnome.system.proxy.http enabled == true;
	// modern Ubuntu GNOME / Clash / Mihomo set mode='manual' while leaving http.enabled=false.
	httpProxy := buildProxyEndpoint("http", httpHost, httpPort, authUser, authPass)

	httpsHost := unquoteGVariantString(vals["org.gnome.system.proxy.https host"])
	httpsPort := parsePort("org.gnome.system.proxy.https port")
	httpsAuthUser, httpsAuthPass := "", ""
	if useAuth && httpsHost == httpHost && httpsPort == httpPort {
		httpsAuthUser, httpsAuthPass = authUser, authPass
	}
	// GNOME's HTTPS proxy setting is an HTTP CONNECT proxy, so default scheme is "http".
	httpsProxy := buildProxyEndpoint("http", httpsHost, httpsPort, httpsAuthUser, httpsAuthPass)
	if useSame && httpsProxy == "" && httpProxy != "" {
		httpsProxy = httpProxy
	}

	socksHost := unquoteGVariantString(vals["org.gnome.system.proxy.socks host"])
	socksPort := parsePort("org.gnome.system.proxy.socks port")
	allProxy := buildProxyEndpoint("socks5h", socksHost, socksPort, "", "")

	ignoreHosts := parseGVariantStringList(vals["org.gnome.system.proxy ignore-hosts"])
	cfg := proxyConfig{
		HTTPProxy:  httpProxy,
		HTTPSProxy: httpsProxy,
		AllProxy:   allProxy,
		NoProxy:    strings.Join(ignoreHosts, ","),
	}
	return cfg, cfg.hasAny()
}

func normalizeKDEProxyValue(raw, defaultScheme string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// KDE kioslaverc often writes "<host_or_url> <port>", e.g. "http://127.0.0.1 7890" or "127.0.0.1 7890".
	if idx := strings.LastIndexByte(s, ' '); idx != -1 {
		hostPart := strings.TrimSpace(s[:idx])
		portPart := strings.TrimSpace(s[idx+1:])
		if portNum, err := strconv.Atoi(portPart); err == nil && portNum > 0 && portNum <= 65535 && hostPart != "" {
			if strings.Contains(hostPart, "://") {
				if u, err := url.Parse(hostPart); err == nil {
					u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(portNum))
					s = u.String()
				} else {
					s = hostPart + ":" + strconv.Itoa(portNum)
				}
			} else {
				s = net.JoinHostPort(strings.Trim(hostPart, "[]"), strconv.Itoa(portNum))
			}
		}
	}
	if !strings.Contains(s, "://") {
		s = defaultScheme + "://" + s
	}
	if strings.HasPrefix(strings.ToLower(s), "socks://") {
		s = "socks5h://" + s[len("socks://"):]
	}
	return s
}

func parseKDEKioslaverc(content string) (proxyConfig, bool) {
	inSection := false
	vals := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.TrimSpace(line[1 : len(line)-1])
			inSection = section == "Proxy Settings"
			continue
		}
		if !inSection {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		vals[key] = val
	}

	if vals["ProxyType"] != "1" {
		return proxyConfig{}, false
	}
	cfg := proxyConfig{
		HTTPProxy:  normalizeKDEProxyValue(vals["httpProxy"], "http"),
		HTTPSProxy: normalizeKDEProxyValue(vals["httpsProxy"], "http"),
		AllProxy:   normalizeKDEProxyValue(vals["socksProxy"], "socks5h"),
		NoProxy:    strings.TrimSpace(vals["NoProxyFor"]),
	}
	return cfg, cfg.hasAny()
}

func parseScutilProxy(output string) (proxyConfig, bool) {
	vals := make(map[string]string)
	var exceptions []string
	inExceptions := false

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if inExceptions {
			if line == "}" {
				inExceptions = false
				continue
			}
			if idx := strings.IndexByte(line, ':'); idx != -1 {
				item := strings.TrimSpace(line[idx+1:])
				if item != "" {
					exceptions = append(exceptions, item)
				}
			}
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if key == "ExceptionsList" && strings.Contains(val, "<array>") {
			inExceptions = true
			continue
		}
		vals[key] = val
	}

	parsePort := func(key string) int {
		p, err := strconv.Atoi(vals[key])
		if err != nil || p <= 0 || p > 65535 {
			return 0
		}
		return p
	}

	var httpProxy, httpsProxy, allProxy string
	if vals["HTTPEnable"] == "1" {
		httpProxy = buildProxyEndpoint("http", vals["HTTPProxy"], parsePort("HTTPPort"), "", "")
	}
	if vals["HTTPSEnable"] == "1" {
		// macOS HTTPS proxy is an HTTP CONNECT proxy, so default scheme is "http".
		httpsProxy = buildProxyEndpoint("http", vals["HTTPSProxy"], parsePort("HTTPSPort"), "", "")
	}
	if vals["SOCKSEnable"] == "1" {
		allProxy = buildProxyEndpoint("socks5h", vals["SOCKSProxy"], parsePort("SOCKSPort"), "", "")
	}

	cfg := proxyConfig{
		HTTPProxy:  httpProxy,
		HTTPSProxy: httpsProxy,
		AllProxy:   allProxy,
		NoProxy:    strings.Join(exceptions, ","),
	}
	return cfg, cfg.hasAny()
}

func matchesNoProxy(host, port, noProxy string) bool {
	if strings.TrimSpace(noProxy) == "" {
		return false
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	hostIP, hostIPErr := netip.ParseAddr(h)

	for _, rawEntry := range strings.Split(noProxy, ",") {
		entry := strings.ToLower(strings.TrimSpace(rawEntry))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if entry == "<local>" {
			if hostIPErr != nil && !strings.Contains(h, ".") {
				return true
			}
			continue
		}
		if pfx, err := netip.ParsePrefix(entry); err == nil {
			if hostIPErr == nil && pfx.Contains(hostIP) {
				return true
			}
			continue
		}
		if ip, err := netip.ParseAddr(entry); err == nil {
			if hostIPErr == nil && hostIP == ip {
				return true
			}
			continue
		}

		entryHost := entry
		entryPort := ""
		if sh, sp, err := net.SplitHostPort(entry); err == nil {
			entryHost = strings.Trim(sh, "[]")
			entryPort = sp
		}
		if entryPort != "" && entryPort != port {
			continue
		}
		if ip, err := netip.ParseAddr(entryHost); err == nil {
			if hostIPErr == nil && hostIP == ip {
				return true
			}
			continue
		}
		pattern := strings.TrimPrefix(entryHost, "*.")
		pattern = strings.TrimPrefix(pattern, ".")
		if pattern == "" {
			continue
		}
		if h == pattern || strings.HasSuffix(h, "."+pattern) {
			return true
		}
	}
	return false
}

func (c proxyConfig) proxyForRequest(req *http.Request) (*url.URL, error) {
	if c.Direct || !c.hasAny() || req == nil || req.URL == nil {
		return nil, nil
	}
	scheme := strings.ToLower(req.URL.Scheme)
	host := strings.ToLower(strings.TrimSpace(req.URL.Hostname()))
	port := req.URL.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}

	if !c.Explicit {
		if host == "localhost" {
			return nil, nil
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			return nil, nil
		}
	}

	if matchesNoProxy(host, port, c.NoProxy) {
		return nil, nil
	}

	var chosen string
	switch scheme {
	case "https":
		chosen = firstNonEmpty(c.HTTPSProxy, c.AllProxy)
	case "http":
		chosen = firstNonEmpty(c.HTTPProxy, c.AllProxy)
	default:
		return nil, nil
	}
	if chosen == "" {
		return nil, nil
	}
	return url.Parse(chosen)
}

func newInstallerHTTPClient(cfg proxyConfig, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = cfg.proxyForRequest
	tr.DialContext = (&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second
	tr.IdleConnTimeout = 90 * time.Second
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}
