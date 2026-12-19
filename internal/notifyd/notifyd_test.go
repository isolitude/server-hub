package notifyd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"server-hub/internal/notifyd/channels"
	"server-hub/proto"
)

func TestNotifydAuthSizeRateLimitAndDedup(t *testing.T) {
	var (
		mu       sync.Mutex
		received []proto.NotifyPayload
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p proto.NotifyPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		received = append(received, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	srv := NewServer(Config{
		Tokens:          map[string]string{"hub-alert": "secret-token-123"},
		RateLimitPerMin: 3,
		DedupWindow:     5 * time.Minute,
		MaxBodyBytes:    16 * 1024,
		RetryAttempts:   2,
		RetryBaseDelay:  10 * time.Millisecond,
	}, []channels.Channel{channels.NewWebhook("test", upstream.URL, "", nil, nil)})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	post := func(token string, body []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify", bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post failed: %v", err)
		}
		return resp
	}

	validFiring, _ := json.Marshal(proto.NotifyPayload{
		Source:   "hub",
		Severity: "critical",
		DedupKey: "node-1-offline",
		Title:    "Node offline",
		Message:  "node-1 stopped heartbeating",
		Status:   "firing",
	})
	validResolved, _ := json.Marshal(proto.NotifyPayload{
		Source:   "hub",
		Severity: "info",
		DedupKey: "node-1-offline",
		Title:    "Node recovered",
		Message:  "node-1 back online",
		Status:   "resolved",
	})

	// 1. Unauthorized token -> 401.
	r1 := post("wrong-token", validFiring)
	r1.Body.Close()
	if r1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r1.StatusCode)
	}

	// 2. Oversized body (> 16KB) -> 413.
	big := []byte(`{"message":"` + strings.Repeat("A", 17*1024) + `"}`)
	r2 := post("secret-token-123", big)
	r2.Body.Close()
	if r2.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", r2.StatusCode)
	}

	// 3. First firing -> 200 sent; duplicate firing -> 202 deduplicated; resolved -> 200 sent.
	r3 := post("secret-token-123", validFiring)
	r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for first firing, got %d", r3.StatusCode)
	}
	r4 := post("secret-token-123", validFiring)
	r4.Body.Close()
	if r4.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 deduplicated for repeat firing, got %d", r4.StatusCode)
	}
	r5 := post("secret-token-123", validResolved)
	r5.Body.Close()
	if r5.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for resolved transition, got %d", r5.StatusCode)
	}

	// 4. Fourth accepted request within 1 min (limit=3) -> 429.
	otherAlert, _ := json.Marshal(proto.NotifyPayload{
		Source: "hub", Severity: "warn", DedupKey: "k4", Title: "T4", Message: "M4", Status: "firing",
	})
	r6 := post("secret-token-123", otherAlert)
	r6.Body.Close()
	if r6.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limited, got %d", r6.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 upstream deliveries (firing + resolved), got %d", len(received))
	}
	if received[0].Status != "firing" || received[1].Status != "resolved" {
		t.Fatalf("unexpected delivery sequence: %+v", received)
	}
}

func TestWatchdogDownAndRecoveryHysteresis(t *testing.T) {
	var hubHealthy atomic.Bool
	hubHealthy.Store(true)

	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !hubHealthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer hub.Close()

	var (
		mu     sync.Mutex
		alerts []proto.NotifyPayload
	)
	wd := NewWatchdog(WatchdogConfig{
		Enabled:           true,
		HubHealthURL:      hub.URL,
		Interval:          50 * time.Millisecond,
		FailureThreshold:  3,
		RecoveryThreshold: 2,
		Timeout:           time.Second,
	}, func(_ context.Context, p proto.NotifyPayload) error {
		mu.Lock()
		alerts = append(alerts, p)
		mu.Unlock()
		return nil
	})

	ctx := context.Background()
	wd.Step(ctx) // ok
	hubHealthy.Store(false)
	wd.Step(ctx) // fail 1
	wd.Step(ctx) // fail 2
	mu.Lock()
	if len(alerts) != 0 {
		t.Fatalf("should not fire before threshold")
	}
	mu.Unlock()

	wd.Step(ctx) // fail 3 -> fires
	wd.Step(ctx) // fail 4 -> must NOT duplicate
	wd.Step(ctx) // fail 5 -> must NOT duplicate

	hubHealthy.Store(true)
	wd.Step(ctx) // ok 1 (recovery threshold=2)
	mu.Lock()
	if len(alerts) != 1 {
		t.Fatalf("expected still 1 alert before recovery threshold, got %d", len(alerts))
	}
	mu.Unlock()

	wd.Step(ctx) // ok 2 -> resolves
	wd.Step(ctx) // ok 3 -> must NOT duplicate

	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 2 {
		t.Fatalf("expected exactly 2 alerts (firing + resolved), got %d: %+v", len(alerts), alerts)
	}
	if alerts[0].Status != "firing" || alerts[0].DedupKey != "hub-watchdog" {
		t.Fatalf("unexpected firing alert: %+v", alerts[0])
	}
	if alerts[1].Status != "resolved" || alerts[1].DedupKey != "hub-watchdog" {
		t.Fatalf("unexpected resolved alert: %+v", alerts[1])
	}
}

func TestNotifydDedupOnlyOnSuccessAndWatchdogRetryAndSanitizedErrors(t *testing.T) {
	// P1-4: failed upstream delivery must NOT populate dedup cache.
	var failUpstream atomic.Bool
	failUpstream.Store(true)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failUpstream.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	srv := NewServer(Config{
		Tokens:          map[string]string{"hub": "tok"},
		RateLimitPerMin: 20,
		DedupWindow:     5 * time.Minute,
		RetryAttempts:   1,
		RetryBaseDelay:  5 * time.Millisecond,
	}, []channels.Channel{channels.NewWebhook("up", upstream.URL, "", nil, nil)})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	body, _ := json.Marshal(proto.NotifyPayload{
		Source: "hub", Severity: "critical", DedupKey: "retry-k1", Title: "Down", Message: "Msg", Status: "firing",
	})
	send := func() int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(); code != http.StatusBadGateway {
		t.Fatalf("expected 502 on failed upstream, got %d", code)
	}
	failUpstream.Store(false)
	if code := send(); code != http.StatusOK {
		t.Fatalf("P1-4: expected 200 retry after failure (not deduplicated), got %d", code)
	}
	if code := send(); code != http.StatusAccepted {
		t.Fatalf("expected 202 deduplicated after successful delivery, got %d", code)
	}

	// P1-4: Watchdog retries firing if dispatch returns error.
	deadHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer deadHub.Close()
	attempts := 0
	wd := NewWatchdog(WatchdogConfig{
		Enabled: true, HubHealthURL: deadHub.URL, FailureThreshold: 1, RecoveryThreshold: 1, Timeout: time.Second,
	}, func(_ context.Context, _ proto.NotifyPayload) error {
		attempts++
		if attempts == 1 {
			return http.ErrHandlerTimeout
		}
		return nil
	})
	wd.Step(context.Background())
	if wd.alertedDown {
		t.Fatalf("watchdog marked alertedDown=true before dispatch succeeded")
	}
	wd.Step(context.Background())
	if !wd.alertedDown || attempts != 2 {
		t.Fatalf("expected watchdog retry to succeed on attempt 2, got attempts=%d alerted=%v", attempts, wd.alertedDown)
	}

	// P1-6: Upstream transport errors must never leak bot tokens or webhook secrets.
	deadClient := channels.NewHTTPClient(200 * time.Millisecond)
	tgErr := channels.NewTelegram("123456:SUPER_SECRET_TG_TOKEN", "chat", deadClient).Send(context.Background(), proto.NotifyPayload{Title: "t", Message: "m", Severity: "warn", Status: "firing"})
	if tgErr == nil || strings.Contains(tgErr.Error(), "SUPER_SECRET_TG_TOKEN") {
		t.Fatalf("P1-6: Telegram error leaked secret token: %v", tgErr)
	}
	// Trigger actual URL error against closed loopback port.
	secretURL := "http://127.0.0.1:1/hook?token=SECRET_HOOK_XYZ"
	for _, ch := range []channels.Channel{
		channels.NewWebhook("wh", secretURL, "", nil, deadClient),
		channels.NewFeishu(secretURL, deadClient),
		channels.NewDingTalk(secretURL, deadClient),
		channels.NewWeCom(secretURL, deadClient),
	} {
		err := ch.Send(context.Background(), proto.NotifyPayload{Title: "t", Message: "m", Severity: "warn", Status: "firing"})
		if err == nil || strings.Contains(err.Error(), "SECRET_HOOK_XYZ") {
			t.Fatalf("P1-6: channel %s leaked secret URL: %v", ch.Name(), err)
		}
	}
}
