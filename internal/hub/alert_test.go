package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"server-hub/proto"
)

func registerTestNode(t *testing.T, srv *Server, name string) string {
	t.Helper()
	ctx := context.Background()
	_, pub := genAgentKey(t)
	if err := srv.Store().CreateRegistrationToken(ctx, sha256Hex("tok-"+name), name, "gpu", time.Now().Add(time.Hour).Unix(), time.Now().Unix(), "admin"); err != nil {
		t.Fatalf("create reg token: %v", err)
	}
	resp, err := srv.Store().ClaimRegistrationToken(ctx, sha256Hex("tok-"+name), pub, proto.RegisterRequest{
		PublicKey: pub, Hostname: name, OS: "linux", Arch: "amd64",
	}, time.Now().Unix())
	if err != nil {
		t.Fatalf("claim reg token: %v", err)
	}
	return resp.NodeID
}

func TestAlertDeliveryRetrySilenceReevalAndGPUVRAM(t *testing.T) {
	var (
		failNotify atomic.Bool
		mu         sync.Mutex
		alerts     []proto.NotifyPayload
	)
	notifySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failNotify.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var p proto.NotifyPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		alerts = append(alerts, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer notifySrv.Close()

	srv, err := NewServer(ServerConfig{
		DataDir:             t.TempDir(),
		TerminalURL:         testTermOrigin,
		DevInsecureCookies:  true,
		NotifydURL:          notifySrv.URL,
		AllowLoopbackNotify: true,
		OfflineAfter:        30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	eng := srv.AlertEngine()
	eng.cfg.GPUVRAMSustainedFor = 60 * time.Second
	now := time.Unix(1800000000, 0)
	eng.nowFn = func() time.Time { return now }
	ctx := context.Background()

	nodeID := registerTestNode(t, srv, "gpu-alert-1")
	_ = srv.Store().UpdateNodeSeen(ctx, nodeID, "gpu-alert-1", "linux", "amd64", "v0.2.0", now.Add(-60*time.Second).Unix())

	// P1-4: notifyd returning 502 must NOT mark offline alert as notified; next Evaluate retries!
	failNotify.Store(true)
	eng.Evaluate(ctx)
	if eng.offlineAlert[nodeID] {
		t.Fatalf("expected offlineAlert=false after 502 delivery failure")
	}
	failNotify.Store(false)
	eng.Evaluate(ctx)
	if !eng.offlineAlert[nodeID] {
		t.Fatalf("expected offlineAlert=true after retry delivery succeeded")
	}
	mu.Lock()
	if len(alerts) != 1 || alerts[0].DedupKey != "node-offline:"+nodeID || alerts[0].Status != "firing" {
		mu.Unlock()
		t.Fatalf("unexpected alerts after retry: %+v", alerts)
	}
	alerts = nil
	mu.Unlock()

	// P1-5: offline during silence window is suppressed, then fires once silence expires while still offline.
	node2 := registerTestNode(t, srv, "gpu-silence-2")
	_ = srv.Store().UpdateNodeSeen(ctx, node2, "gpu-silence-2", "linux", "amd64", "v0.2.0", now.Add(-60*time.Second).Unix())
	if _, err := srv.Store().CreateSilenceWindow(ctx, SilenceWindow{
		NodeID: node2, Reason: "maint", StartAt: now.Add(-10 * time.Second).Unix(), EndAt: now.Add(60 * time.Second).Unix(), CreatedBy: "admin", CreatedAt: now.Unix(),
	}); err != nil {
		t.Fatalf("CreateSilenceWindow: %v", err)
	}
	eng.Evaluate(ctx)
	mu.Lock()
	if len(alerts) != 0 {
		mu.Unlock()
		t.Fatalf("expected silenced firing alert suppressed, got %+v", alerts)
	}
	mu.Unlock()
	if eng.offlineAlert[node2] {
		t.Fatalf("expected silenced alert NOT marked notifiedFiring")
	}

	// Advance past silence end while node2 is still offline -> must fire!
	now = now.Add(120 * time.Second)
	eng.Evaluate(ctx)
	mu.Lock()
	if len(alerts) != 1 || alerts[0].DedupKey != "node-offline:"+node2 || alerts[0].Status != "firing" {
		mu.Unlock()
		t.Fatalf("expected node2 alert after silence ended, got %+v", alerts)
	}
	alerts = nil
	mu.Unlock()

	// P2-5: GPU VRAM >= 95% sustained fires gpu-vram:<node>:<uuid> (no cmdlines) and recovers < 85%.
	srv.Registry().mu.Lock()
	srv.Registry().agents[nodeID] = &liveAgent{nodeID: nodeID}
	srv.Registry().nodes[nodeID] = &nodeState{
		latest: &proto.TelemetryReport{
			NodeID: nodeID, Timestamp: now.Unix(),
			GPUs: []proto.GPUMetric{{
				UUID: "GPU-VRAM-1", Name: "RTX 4090", MemTotalMiB: 1000, MemUsedMiB: 960, TempC: 60,
				Processes: []proto.GPUProcessSummary{{PID: 123, Comm: "train", CmdlineArgs: []string{"--secret=SHOULD_NOT_LEAK"}}},
			}},
		},
	}
	srv.Registry().mu.Unlock()

	eng.Evaluate(ctx) // resolves nodeID offline + starts VRAM timer
	now = now.Add(65 * time.Second)
	srv.Registry().mu.Lock()
	srv.Registry().nodes[nodeID].latest.Timestamp = now.Unix()
	srv.Registry().mu.Unlock()
	eng.Evaluate(ctx)

	mu.Lock()
	var sawVRAMFiring bool
	for _, a := range alerts {
		if strings.Contains(a.Message, "SHOULD_NOT_LEAK") {
			mu.Unlock()
			t.Fatalf("leaked cmdline in alert: %+v", a)
		}
		if a.DedupKey == "gpu-vram:"+nodeID+":GPU-VRAM-1" && a.Status == "firing" {
			sawVRAMFiring = true
		}
	}
	alerts = nil
	mu.Unlock()
	if !sawVRAMFiring {
		t.Fatalf("expected gpu-vram firing alert")
	}

	// Recover VRAM below 85%.
	srv.Registry().mu.Lock()
	srv.Registry().nodes[nodeID].latest.GPUs[0].MemUsedMiB = 800
	srv.Registry().mu.Unlock()
	eng.Evaluate(ctx)

	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 1 || alerts[0].DedupKey != "gpu-vram:"+nodeID+":GPU-VRAM-1" || alerts[0].Status != "resolved" {
		t.Fatalf("expected gpu-vram resolved alert, got %+v", alerts)
	}
}
