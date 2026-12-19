package notifyd

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"server-hub/internal/notifyd/channels"
	"server-hub/proto"
)

// WatchdogConfig controls the built-in Hub /healthz dead-man's-switch probe.
type WatchdogConfig struct {
	Enabled           bool          `yaml:"enabled"`
	HubHealthURL      string        `yaml:"hub_health_url"`
	Interval          time.Duration `yaml:"interval"`
	FailureThreshold  int           `yaml:"failure_threshold"`
	RecoveryThreshold int           `yaml:"recovery_threshold"`
	Timeout           time.Duration `yaml:"timeout"`
}

// Watchdog probes Cloud Server A's /healthz endpoint and alerts directly via notifyd's own channels.
type Watchdog struct {
	cfg      WatchdogConfig
	dispatch func(context.Context, proto.NotifyPayload) error
	client   *http.Client

	failures    int
	successes   int
	alertedDown bool
}

// NewWatchdog creates a Watchdog with sane defaults.
func NewWatchdog(cfg WatchdogConfig, dispatch func(context.Context, proto.NotifyPayload) error) *Watchdog {
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 3
	}
	if cfg.RecoveryThreshold <= 0 {
		cfg.RecoveryThreshold = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	return &Watchdog{
		cfg:      cfg,
		dispatch: dispatch,
		client:   channels.NewHTTPClient(cfg.Timeout),
	}
}

func (w *Watchdog) probe(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.cfg.HubHealthURL, nil)
	if err != nil {
		return channels.SanitizeHTTPError("hub-watchdog", err)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return channels.SanitizeHTTPError("hub-watchdog", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return err
	}
	if body.Status != "ok" {
		return fmt.Errorf("unexpected health status %q", body.Status)
	}
	return nil
}

// Step performs a single health check and emits firing/resolved transitions with hysteresis.
// Delivery state (alertedDown) only transitions after dispatch succeeds so failed alerts retry cleanly.
func (w *Watchdog) Step(ctx context.Context) {
	if err := w.probe(ctx); err != nil {
		w.successes = 0
		w.failures++
		if !w.alertedDown && w.failures >= w.cfg.FailureThreshold {
			payload := proto.NotifyPayload{
				Source:    "notifyd-watchdog",
				Severity:  "critical",
				DedupKey:  "hub-watchdog",
				Title:     "Hub 失联告警",
				Message:   fmt.Sprintf("连续 %d 次探测 %s 失败: %v", w.failures, w.cfg.HubHealthURL, err),
				Status:    "firing",
				Timestamp: time.Now().Unix(),
			}
			if dErr := w.dispatch(ctx, payload); dErr != nil {
				log.Printf("watchdog down alert dispatch failed (will retry): %v", dErr)
				return
			}
			w.alertedDown = true
		}
		return
	}

	w.failures = 0
	w.successes++
	if w.alertedDown && w.successes >= w.cfg.RecoveryThreshold {
		payload := proto.NotifyPayload{
			Source:    "notifyd-watchdog",
			Severity:  "info",
			DedupKey:  "hub-watchdog",
			Title:     "Hub 已恢复",
			Message:   fmt.Sprintf("Hub 健康探测 %s 已连续 %d 次恢复正常", w.cfg.HubHealthURL, w.successes),
			Status:    "resolved",
			Timestamp: time.Now().Unix(),
		}
		if dErr := w.dispatch(ctx, payload); dErr != nil {
			log.Printf("watchdog recovery alert dispatch failed (will retry): %v", dErr)
			return
		}
		w.alertedDown = false
	}
}

// Run starts the watchdog loop until ctx is canceled.
func (w *Watchdog) Run(ctx context.Context) {
	if !w.cfg.Enabled || w.cfg.HubHealthURL == "" {
		return
	}
	ticker := time.NewTicker(w.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.Step(ctx)
		}
	}
}
