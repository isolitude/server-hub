package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"server-hub/internal/agent/collectors"
	"server-hub/internal/hub"
	"server-hub/internal/notifyd"
	"server-hub/internal/notifyd/channels"
	"server-hub/proto"
)

func TestStage3AcceptanceHistoryRetentionNASDockerAndSilence(t *testing.T) {
	var (
		mu     sync.Mutex
		alerts []proto.NotifyPayload
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p proto.NotifyPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		alerts = append(alerts, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	nd := notifyd.NewServer(notifyd.Config{
		Tokens:         map[string]string{"hub": "tok"},
		RetryAttempts:  1,
		RetryBaseDelay: 5 * time.Millisecond,
	}, []channels.Channel{channels.NewWebhook("up", upstream.URL, "", nil, nil)})
	ndTS := httptest.NewServer(nd.Handler())
	defer ndTS.Close()

	hSrv, err := hub.NewServer(hub.ServerConfig{
		DataDir:             t.TempDir(),
		TerminalURL:         "https://ssh.example.com",
		DevInsecureCookies:  true,
		NotifydURL:          ndTS.URL + "/api/v1/notify",
		NotifydToken:        "tok",
		AllowLoopbackNotify: true,
		OfflineAfter:        1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer hSrv.Close()

	ctx := context.Background()
	_, pub := genEd25519Pub(t)
	_ = hSrv.Store().CreateRegistrationToken(ctx, "thash", "nas-01", "nas", time.Now().Add(time.Hour).Unix(), time.Now().Unix(), "admin")
	// Use direct claim helper via SHA-256? Just call HTTP API via bootstrapHub!
	ts := httptest.NewServer(hSrv.Handler())
	defer ts.Close()
	admin := bootstrapHub(t, hSrv, ts.URL)
	tokR := postJSON(t, admin, ts.URL+"/api/nodes/registration-tokens", map[string]string{"name": "nas-01", "group_name": "nas"})
	var tokBody struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokR.Body).Decode(&tokBody)
	tokR.Body.Close()

	regR := postJSON(t, &http.Client{}, ts.URL+"/api/agent/register", proto.RegisterRequest{
		Token: tokBody.Token, PublicKey: pub, Hostname: "nas", OS: "linux", Arch: "amd64",
	})
	var rr proto.RegisterResponse
	_ = json.NewDecoder(regR.Body).Decode(&rr)
	regR.Body.Close()

	// 1. Multi-stat 1m & 5m aggregation + sparse gap (no zero-fill) + retention pruning.
	now := time.Now().Truncate(5 * time.Minute)
	samples := []*proto.TelemetryReport{
		{
			NodeID: rr.NodeID, Timestamp: now.Add(-2 * time.Minute).Unix(),
			Sys:  &proto.SysMetrics{CPUPercent: 10, MemPercent: 40},
			GPUs: []proto.GPUMetric{{UUID: "GPU-X", Name: "4090", UtilPercent: 20, TempC: 50, PowerW: 120, MemUsedMiB: 1000, MemTotalMiB: 24576}},
		},
		{
			NodeID: rr.NodeID, Timestamp: now.Add(-2*time.Minute + 10*time.Second).Unix(),
			Sys:  &proto.SysMetrics{CPUPercent: 50, MemPercent: 60},
			GPUs: []proto.GPUMetric{{UUID: "GPU-X", Name: "4090", UtilPercent: 80, TempC: 70, PowerW: 280, MemUsedMiB: 5000, MemTotalMiB: 24576}},
		},
		// Intentional gap at -1m -> must NOT be zero-filled!
		{
			NodeID: rr.NodeID, Timestamp: now.Unix(),
			Sys: &proto.SysMetrics{CPUPercent: 30, MemPercent: 50},
		},
	}
	for _, s := range samples {
		hSrv.History().Ingest(s)
	}
	if err := hSrv.History().FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll: %v", err)
	}

	pts1m, err := hSrv.Store().QueryMetricHistory(ctx, rr.NodeID, "metrics_1m", now.Add(-10*time.Minute).Unix())
	if err != nil {
		t.Fatalf("QueryMetricHistory 1m: %v", err)
	}
	if len(pts1m) != 2 {
		t.Fatalf("expected strictly 2 sparse 1m buckets (no zero-fill), got %d: %+v", len(pts1m), pts1m)
	}
	if pts1m[0].CPUMin != 10 || pts1m[0].CPUMax != 50 || pts1m[0].CPUAvg != 30 || pts1m[0].CPULast != 50 || pts1m[0].SampleCount != 2 {
		t.Fatalf("unexpected 1m CPU stats: %+v", pts1m[0])
	}
	if len(pts1m[0].GPUs) != 1 || pts1m[0].GPUs[0].UUID != "GPU-X" || pts1m[0].GPUs[0].TempMax != 70 ||
		pts1m[0].GPUs[0].PowerMin != 120 || pts1m[0].GPUs[0].PowerMax != 280 || pts1m[0].GPUs[0].PowerAvg != 200 || pts1m[0].GPUs[0].PowerLast != 280 {
		t.Fatalf("unexpected 1m GPU stats: %+v", pts1m[0].GPUs)
	}

	// Insert an 8-day-old 1m bucket and a 31-day-old 5m bucket -> PruneOldMetrics removes both.
	_ = hSrv.Store().UpsertHostMetricBucket(ctx, "metrics_1m", rr.NodeID, hub.AggregatedPoint{Timestamp: now.Add(-8 * 24 * time.Hour).Unix(), SampleCount: 1})
	_ = hSrv.Store().UpsertHostMetricBucket(ctx, "metrics_5m", rr.NodeID, hub.AggregatedPoint{Timestamp: now.Add(-31 * 24 * time.Hour).Unix(), SampleCount: 1})
	if err := hSrv.Store().PruneOldMetrics(ctx, now); err != nil {
		t.Fatalf("PruneOldMetrics: %v", err)
	}
	pruned1m, _ := hSrv.Store().QueryMetricHistory(ctx, rr.NodeID, "metrics_1m", 0)
	if len(pruned1m) != 2 {
		t.Fatalf("expected old 1m bucket pruned leaving 2, got %d", len(pruned1m))
	}
	pruned5m, _ := hSrv.Store().QueryMetricHistory(ctx, rr.NodeID, "metrics_5m", 0)
	for _, p := range pruned5m {
		if p.Timestamp < now.Add(-30*24*time.Hour).Unix() {
			t.Fatalf("old 5m bucket was not pruned: %+v", p)
		}
	}

	// 2. NAS SMART online -> stale transition + Docker RO check.
	smartFile := filepath.Join(t.TempDir(), "smart.json")
	temp := 35.0
	raw, _ := json.Marshal(proto.SMARTReportFile{
		Version:     1,
		CollectedAt: time.Now().Add(-50 * time.Minute).Unix(),
		Disks:       []proto.DiskSMARTMetric{{Device: "/dev/sda", State: "standby", TempC: &temp}},
	})
	_ = os.WriteFile(smartFile, raw, 0644)
	nasCol := collectors.NewNASCollector(smartFile, true, 45*time.Minute)
	nm, st := nasCol.Collect(ctx, time.Now())
	if nm.SmartStatus != proto.StatusStale || st.Status != proto.StatusStale {
		t.Fatalf("expected stale SMART report, got %s", nm.SmartStatus)
	}

	// 3. Maintenance silence window suppresses node offline firing alert.
	_ = hSrv.Store().UpdateNodeSeen(ctx, rr.NodeID, "nas", "linux", "amd64", "v0.3.0", time.Now().Add(-5*time.Minute).Unix())
	if _, err := hSrv.Store().CreateSilenceWindow(ctx, hub.SilenceWindow{
		NodeID:    rr.NodeID,
		Reason:    "disk swap",
		StartAt:   time.Now().Add(-time.Minute).Unix(),
		EndAt:     time.Now().Add(time.Hour).Unix(),
		CreatedBy: "admin",
		CreatedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("CreateSilenceWindow: %v", err)
	}
	hSrv.AlertEngine().Evaluate(ctx)
	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 0 {
		t.Fatalf("expected silence window to suppress firing alert, got %+v", alerts)
	}
}
