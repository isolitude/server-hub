package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"server-hub/internal/common"
	"server-hub/internal/hub"
)

type hubFileConfig struct {
	ListenAddr             string   `yaml:"listen_addr"`
	DataDir                string   `yaml:"data_dir"`
	TerminalURL            string   `yaml:"terminal_url"`
	NotifydURL             string   `yaml:"notifyd_url"`
	NotifydToken           string   `yaml:"notifyd_token"`
	AllowedOrigins         []string `yaml:"allowed_origins"`
	AllowedTerminalOrigins []string `yaml:"allowed_terminal_origins"`
	OfflineThresholdSec    int      `yaml:"offline_threshold_sec"`
	DevInsecureCookies     *bool    `yaml:"dev_insecure_cookies"`
	AllowLoopbackNotify    *bool    `yaml:"allow_loopback_notify"`
	AllowDirectTCPLoopback *bool    `yaml:"allow_direct_tcp_loopback"`
	AllowDirectTCPPrivate  *bool    `yaml:"allow_direct_tcp_private"`
	DevStaticDir           string   `yaml:"dev_static_dir"`
}

func checkConfigFilePermissions(path string, allowInsecure bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat config %q: %w", path, err)
	}
	if info.Mode().Perm()&0007 != 0 {
		if allowInsecure {
			log.Printf("WARNING: hub config %q has world-accessible permissions %o (allowed by --allow-insecure-config-perms)", path, info.Mode().Perm())
			return nil
		}
		return fmt.Errorf("hub config %q has overly permissive mode %o (must not be world-readable/writable; use 0640 or 0600)", path, info.Mode().Perm())
	}
	return nil
}

func loadHubFileConfig(path string, allowInsecure bool) (*hubFileConfig, error) {
	if err := checkConfigFilePermissions(path, allowInsecure); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var fc hubFileConfig
	if err := yaml.Unmarshal(raw, &fc); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	return &fc, nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func main() {
	cfgPath := flag.String("config", "", "Path to hub YAML configuration file (e.g. /etc/server-hub-hub/config.yaml)")
	allowInsecurePerms := flag.Bool("allow-insecure-config-perms", false, "Allow world-accessible permissions on hub config file (local dev only)")
	listenAddr := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	dataDir := flag.String("data-dir", "/var/lib/server-hub-hub", "Directory for SQLite DB and bootstrap secret")
	notifydURL := flag.String("notifyd-url", os.Getenv("NOTIFYD_URL"), "Cloud Server B notifyd endpoint (POST /api/v1/notify)")
	notifydToken := flag.String("notifyd-token", os.Getenv("NOTIFYD_TOKEN"), "Bearer token for notifyd")
	terminalURL := flag.String("terminal-url", "", "Standalone trusted web-terminal origin URL (e.g. https://ssh.example.com)")
	allowedOriginsRaw := flag.String("allowed-origins", "", "Comma-separated extra allowed Dashboard WebSocket Origin headers")
	allowedTermOriginsRaw := flag.String("allowed-terminal-origins", "", "Comma-separated extra allowed trusted web-terminal Origins for /api/relay/*")
	devInsecureCookies := flag.Bool("dev-insecure-cookies", false, "Allow HTTP session cookies (local dev only)")
	allowLoopbackNotify := flag.Bool("allow-loopback-notify", false, "Allow notifyd URL on loopback (local dev only)")
	allowDirectLoopback := flag.Bool("allow-direct-tcp-loopback", false, "Allow direct_tcp relay to loopback IPs (local dev/testing only)")
	allowDirectPrivate := flag.Bool("allow-direct-tcp-private", false, "Allow direct_tcp relay to RFC1918 private IPs (Tailscale/LAN only)")
	offlineThreshold := flag.Duration("offline-threshold", 30*time.Second, "Duration before disconnected node triggers offline alert")
	devStaticDir := flag.String("dev-static-dir", "", "Optional override directory for web-dashboard static files")
	flag.Parse()

	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	resolvedListen := *listenAddr
	resolvedDataDir := *dataDir
	resolvedTerminalURL := *terminalURL
	resolvedNotifydURL := *notifydURL
	resolvedNotifydToken := *notifydToken
	resolvedOrigins := splitCSV(*allowedOriginsRaw)
	resolvedTermOrigins := splitCSV(*allowedTermOriginsRaw)
	resolvedOffline := *offlineThreshold
	resolvedDevCookies := *devInsecureCookies
	resolvedAllowLoopbackNotify := *allowLoopbackNotify
	resolvedAllowDirectLoopback := *allowDirectLoopback
	resolvedAllowDirectPrivate := *allowDirectPrivate
	resolvedDevStaticDir := *devStaticDir

	if *cfgPath != "" {
		fc, err := loadHubFileConfig(*cfgPath, *allowInsecurePerms)
		if err != nil {
			log.Fatalf("%v", err)
		}
		if !explicit["listen"] && fc.ListenAddr != "" {
			resolvedListen = fc.ListenAddr
		}
		if !explicit["data-dir"] && fc.DataDir != "" {
			resolvedDataDir = fc.DataDir
		}
		if !explicit["terminal-url"] && fc.TerminalURL != "" {
			resolvedTerminalURL = fc.TerminalURL
		}
		if !explicit["notifyd-url"] && fc.NotifydURL != "" {
			resolvedNotifydURL = fc.NotifydURL
		}
		if !explicit["notifyd-token"] && fc.NotifydToken != "" {
			resolvedNotifydToken = fc.NotifydToken
		}
		if !explicit["allowed-origins"] && len(fc.AllowedOrigins) > 0 {
			resolvedOrigins = fc.AllowedOrigins
		}
		if !explicit["allowed-terminal-origins"] && len(fc.AllowedTerminalOrigins) > 0 {
			resolvedTermOrigins = fc.AllowedTerminalOrigins
		}
		if !explicit["offline-threshold"] && fc.OfflineThresholdSec > 0 {
			resolvedOffline = time.Duration(fc.OfflineThresholdSec) * time.Second
		}
		if !explicit["dev-insecure-cookies"] && fc.DevInsecureCookies != nil {
			resolvedDevCookies = *fc.DevInsecureCookies
		}
		if !explicit["allow-loopback-notify"] && fc.AllowLoopbackNotify != nil {
			resolvedAllowLoopbackNotify = *fc.AllowLoopbackNotify
		}
		if !explicit["allow-direct-tcp-loopback"] && fc.AllowDirectTCPLoopback != nil {
			resolvedAllowDirectLoopback = *fc.AllowDirectTCPLoopback
		}
		if !explicit["allow-direct-tcp-private"] && fc.AllowDirectTCPPrivate != nil {
			resolvedAllowDirectPrivate = *fc.AllowDirectTCPPrivate
		}
		if !explicit["dev-static-dir"] && fc.DevStaticDir != "" {
			resolvedDevStaticDir = fc.DevStaticDir
		}
	}

	srv, err := hub.NewServer(hub.ServerConfig{
		DataDir:                resolvedDataDir,
		TerminalURL:            resolvedTerminalURL,
		AllowedOrigins:         resolvedOrigins,
		AllowedTerminalOrigins: resolvedTermOrigins,
		DevInsecureCookies:     resolvedDevCookies,
		DevStaticDir:           resolvedDevStaticDir,
		NotifydURL:             resolvedNotifydURL,
		NotifydToken:           resolvedNotifydToken,
		AllowLoopbackNotify:    resolvedAllowLoopbackNotify,
		DirectTCPSSRFPolicy: common.SSRFPolicy{
			AllowLoopback: resolvedAllowDirectLoopback,
			AllowPrivate:  resolvedAllowDirectPrivate,
		},
		OfflineAfter: resolvedOffline,
	})
	if err != nil {
		log.Fatalf("init hub server: %v", err)
	}
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.AlertEngine().Run(ctx)
	go srv.History().Run(ctx)
	go srv.Traffic().Run(ctx)

	httpSrv := &http.Server{
		Addr:              resolvedListen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("server-hub listening on %s (data_dir=%s)", resolvedListen, resolvedDataDir)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		log.Fatalf("hub HTTP error: %v", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		_ = srv.Traffic().Flush(shutdownCtx)
		_ = srv.History().FlushAll(shutdownCtx)
	}
}
