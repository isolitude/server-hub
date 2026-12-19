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
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"server-hub/internal/notifyd"
	"server-hub/internal/notifyd/channels"
)

type channelYAML struct {
	Type    string            `yaml:"type"` // webhook / feishu / dingtalk / telegram / wecom
	Name    string            `yaml:"name"`
	URL     string            `yaml:"url"`
	Bearer  string            `yaml:"bearer"`
	Headers map[string]string `yaml:"headers"`
	Token   string            `yaml:"bot_token"`
	ChatID  string            `yaml:"chat_id"`
}

type fileConfig struct {
	ListenAddr      string                  `yaml:"listen_addr"`
	Tokens          map[string]string       `yaml:"tokens"`
	RateLimitPerMin int                     `yaml:"rate_limit_per_min"`
	DedupWindowSec  int                     `yaml:"dedup_window_sec"`
	MaxBodyBytes    int64                   `yaml:"max_body_bytes"`
	SilenceWindows  []notifyd.SilenceWindow `yaml:"silence_windows"`
	RetryAttempts   int                     `yaml:"retry_attempts"`
	Watchdog        struct {
		Enabled           bool   `yaml:"enabled"`
		HubHealthURL      string `yaml:"hub_health_url"`
		IntervalSec       int    `yaml:"interval_sec"`
		FailureThreshold  int    `yaml:"failure_threshold"`
		RecoveryThreshold int    `yaml:"recovery_threshold"`
		TimeoutSec        int    `yaml:"timeout_sec"`
	} `yaml:"watchdog"`
	Channels []channelYAML `yaml:"channels"`
}

func checkConfigFilePermissions(path string, allowInsecure bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat config %q: %w", path, err)
	}
	if info.Mode().Perm()&0077 != 0 {
		if allowInsecure {
			log.Printf("WARNING: notifyd config %q has loose permissions %o (allowed by --allow-insecure-config-perms)", path, info.Mode().Perm())
			return nil
		}
		return fmt.Errorf("notifyd config %q has overly permissive mode %o (must be 0600 or 0400; pass --allow-insecure-config-perms for dev only)", path, info.Mode().Perm())
	}
	return nil
}

func main() {
	cfgPath := flag.String("config", "/etc/server-hub-notify/config.yaml", "Path to notifyd YAML configuration")
	allowInsecurePerms := flag.Bool("allow-insecure-config-perms", false, "Allow group/other permissions on notifyd config file (local dev only)")
	flag.Parse()

	if err := checkConfigFilePermissions(*cfgPath, *allowInsecurePerms); err != nil {
		log.Fatalf("%v", err)
	}

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config %q: %v", *cfgPath, err)
	}
	var fc fileConfig
	if err := yaml.Unmarshal(raw, &fc); err != nil {
		log.Fatalf("parse config %q: %v", *cfgPath, err)
	}
	if fc.ListenAddr == "" {
		fc.ListenAddr = "127.0.0.1:8090"
	}

	httpClient := channels.NewHTTPClient(10 * time.Second)
	var chs []channels.Channel
	for _, cc := range fc.Channels {
		switch cc.Type {
		case "webhook":
			chs = append(chs, channels.NewWebhook(cc.Name, cc.URL, cc.Bearer, cc.Headers, httpClient))
		case "feishu":
			chs = append(chs, channels.NewFeishu(cc.URL, httpClient))
		case "dingtalk":
			chs = append(chs, channels.NewDingTalk(cc.URL, httpClient))
		case "telegram":
			chs = append(chs, channels.NewTelegram(cc.Token, cc.ChatID, httpClient))
		case "wecom":
			chs = append(chs, channels.NewWeCom(cc.URL, httpClient))
		default:
			log.Fatalf("unsupported channel type %q", cc.Type)
		}
	}

	cfg := notifyd.Config{
		ListenAddr:      fc.ListenAddr,
		Tokens:          fc.Tokens,
		RateLimitPerMin: fc.RateLimitPerMin,
		DedupWindow:     time.Duration(fc.DedupWindowSec) * time.Second,
		MaxBodyBytes:    fc.MaxBodyBytes,
		SilenceWindows:  fc.SilenceWindows,
		RetryAttempts:   fc.RetryAttempts,
		Watchdog: notifyd.WatchdogConfig{
			Enabled:           fc.Watchdog.Enabled,
			HubHealthURL:      fc.Watchdog.HubHealthURL,
			Interval:          time.Duration(fc.Watchdog.IntervalSec) * time.Second,
			FailureThreshold:  fc.Watchdog.FailureThreshold,
			RecoveryThreshold: fc.Watchdog.RecoveryThreshold,
			Timeout:           time.Duration(fc.Watchdog.TimeoutSec) * time.Second,
		},
	}

	srv := notifyd.NewServer(cfg, chs)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	wd := notifyd.NewWatchdog(cfg.Watchdog, srv.DispatchDirect)
	go wd.Run(ctx)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("notifyd listening on %s (channels=%d watchdog=%t)", cfg.ListenAddr, len(chs), cfg.Watchdog.Enabled)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		log.Fatalf("notifyd HTTP error: %v", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}
}
