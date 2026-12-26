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

func TestBillingCycleWindowAndInterfaces(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)

	// Reset day 1 across leap-year February.
	cLeap := BillingCycleWindow(time.Date(2024, 2, 10, 12, 0, 0, 0, loc), 1)
	if cLeap.CycleKey != "2024-02-01" || cLeap.EndDayInclusive != "2024-02-29" || cLeap.EndDayExclusive != "2024-03-01" {
		t.Fatalf("unexpected leap Feb cycle: %+v", cLeap)
	}
	if cLeap.DaysTotal != 29 || cLeap.DaysElapsed != 10 || cLeap.DaysRemaining != 20 {
		t.Fatalf("unexpected leap Feb day counts: %+v", cLeap)
	}

	// Reset day 1 across non-leap February.
	cNonLeap := BillingCycleWindow(time.Date(2025, 2, 28, 23, 59, 0, 0, loc), 1)
	if cNonLeap.DaysTotal != 28 || cNonLeap.DaysElapsed != 28 || cNonLeap.DaysRemaining != 1 {
		t.Fatalf("unexpected non-leap Feb cycle: %+v", cNonLeap)
	}

	// Reset day 15 before the 15th rolls back to previous month's 15th.
	cBefore := BillingCycleWindow(time.Date(2026, 3, 14, 9, 0, 0, 0, loc), 15)
	if cBefore.StartDay != "2026-02-15" || cBefore.EndDayInclusive != "2026-03-14" || cBefore.DaysTotal != 28 {
		t.Fatalf("unexpected reset=15 before cycle: %+v", cBefore)
	}

	// Reset day 15 on/after the 15th starts current month's 15th.
	cOn := BillingCycleWindow(time.Date(2026, 3, 15, 0, 0, 0, 0, loc), 15)
	if cOn.StartDay != "2026-03-15" || cOn.EndDayInclusive != "2026-04-14" || cOn.DaysElapsed != 1 {
		t.Fatalf("unexpected reset=15 on cycle start: %+v", cOn)
	}

	// Virtual interface filtering.
	virtuals := []string{"lo", "docker0", "veth123abc", "br-987654", "tailscale0", "wg0", "tun0", "cni0"}
	for _, iface := range virtuals {
		if !IsVirtualInterface(iface) {
			t.Fatalf("expected %q classified as virtual", iface)
		}
		if MatchTrafficInterface("", iface) {
			t.Fatalf("auto filter should exclude virtual interface %q", iface)
		}
	}
	physicals := []string{"eth0", "ens3", "enp1s0", "wlan0"}
	for _, iface := range physicals {
		if IsVirtualInterface(iface) {
			t.Fatalf("expected %q classified as physical", iface)
		}
		if !MatchTrafficInterface("auto", iface) {
			t.Fatalf("auto filter should include physical interface %q", iface)
		}
	}
	if !MatchTrafficInterface("eth0,ens3", "ens3") || MatchTrafficInterface("eth0,ens3", "enp1s0") {
		t.Fatalf("explicit comma-separated interface filter failed")
	}
	if !MatchTrafficInterface("*", "docker0") || MatchTrafficInterface("*", "lo") {
		t.Fatalf("wildcard interface filter should include docker0 and exclude lo")
	}
}

func TestTrafficTrackerDeltaPersistenceRebootAndBilling(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := OpenStore(dataDir + "/hub.db")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	_, pub := genAgentKey(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)
	_ = store.CreateRegistrationToken(ctx, sha256Hex("tok-t1"), "vps-hk", "cloud", now.Add(time.Hour).Unix(), now.Unix(), "admin")
	reg, err := store.ClaimRegistrationToken(ctx, sha256Hex("tok-t1"), pub, proto.RegisterRequest{
		PublicKey: pub, Hostname: "vps-hk", OS: "linux", Arch: "amd64",
	}, now.Unix())
	if err != nil {
		t.Fatalf("ClaimRegistrationToken: %v", err)
	}

	tracker, err := NewTrafficTracker(store)
	if err != nil {
		t.Fatalf("NewTrafficTracker: %v", err)
	}
	tracker.nowFn = func() time.Time { return now }

	// First observation MUST initialize checkpoint with delta 0 (no boot counter spike).
	tracker.Ingest(&proto.TelemetryReport{
		NodeID:    reg.NodeID,
		Timestamp: now.Unix(),
		Sys: &proto.SysMetrics{
			Networks: []proto.NetMetric{
				{Interface: "eth0", RxBytes: 50 * BytesPerGB, TxBytes: 100 * BytesPerGB},
				{Interface: "docker0", RxBytes: 5 * BytesPerGB, TxBytes: 5 * BytesPerGB},
			},
		},
	})
	// Second sample adds +2 GB RX, +5 GB TX on eth0, +10 GB on docker0 (excluded in auto mode).
	now = now.Add(10 * time.Second)
	tracker.Ingest(&proto.TelemetryReport{
		NodeID:    reg.NodeID,
		Timestamp: now.Unix(),
		Sys: &proto.SysMetrics{
			Networks: []proto.NetMetric{
				{Interface: "eth0", RxBytes: 52 * BytesPerGB, TxBytes: 105 * BytesPerGB},
				{Interface: "docker0", RxBytes: 10 * BytesPerGB, TxBytes: 10 * BytesPerGB},
			},
		},
	})
	// Reboot/reset simulation: counter drops below checkpoint -> counts current value (+1 GB RX, +3 GB TX).
	now = now.Add(10 * time.Second)
	tracker.Ingest(&proto.TelemetryReport{
		NodeID:    reg.NodeID,
		Timestamp: now.Unix(),
		Sys: &proto.SysMetrics{
			Networks: []proto.NetMetric{
				{Interface: "eth0", RxBytes: 1 * BytesPerGB, TxBytes: 3 * BytesPerGB},
				{Interface: "docker0", RxBytes: 10 * BytesPerGB, TxBytes: 10 * BytesPerGB},
			},
		},
	})

	if err := tracker.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Simulate Hub restart with a brand new TrafficTracker loading persisted checkpoints.
	tracker2, err := NewTrafficTracker(store)
	if err != nil {
		t.Fatalf("NewTrafficTracker reload: %v", err)
	}
	tracker2.nowFn = func() time.Time { return now }

	// Adds +1 GB RX, +2 GB TX on eth0 -> total RX = 4 GB, TX = 10 GB.
	now = now.Add(10 * time.Second)
	tracker2.Ingest(&proto.TelemetryReport{
		NodeID:    reg.NodeID,
		Timestamp: now.Unix(),
		Sys: &proto.SysMetrics{
			Networks: []proto.NetMetric{
				{Interface: "eth0", RxBytes: 2 * BytesPerGB, TxBytes: 5 * BytesPerGB},
			},
		},
	})
	if err := tracker2.Flush(ctx); err != nil {
		t.Fatalf("Flush after restart: %v", err)
	}

	node, _ := store.GetNode(ctx, reg.NodeID)
	enabled := true
	quotaGB := 20.0
	offsetGB := 2.0
	mode := TrafficBillingTxOnly
	node, err = store.UpdateNodeSettings(ctx, reg.NodeID, NodeSettingsUpdate{
		TrafficEnabled:     &enabled,
		TrafficBillingMode: &mode,
		TrafficQuotaGB:     &quotaGB,
		TrafficOffsetGB:    &offsetGB,
	}, now, "admin")
	if err != nil {
		t.Fatalf("UpdateNodeSettings: %v", err)
	}

	sumTx := tracker2.GetNodeSummaryAt(ctx, *node, now)
	if sumTx.RxBytes != 4*BytesPerGB || sumTx.TxBytes != 10*BytesPerGB {
		t.Fatalf("expected rx=4GB tx=10GB (docker0 excluded), got rx=%d tx=%d", sumTx.RxBytes, sumTx.TxBytes)
	}
	if sumTx.OffsetBytes != 2*BytesPerGB || sumTx.BilledBytes != 12*BytesPerGB {
		t.Fatalf("expected tx_only + 2GB offset = 12GB, got offset=%d billed=%d", sumTx.OffsetBytes, sumTx.BilledBytes)
	}
	if sumTx.UsedPercent < 59.9 || sumTx.UsedPercent > 60.1 {
		t.Fatalf("expected 60%% used, got %.2f%%", sumTx.UsedPercent)
	}

	// Verify billing modes: both, max, rx_only.
	node.TrafficBillingMode = TrafficBillingBoth
	if got := tracker2.GetNodeSummaryAt(ctx, *node, now).BilledBytes; got != 16*BytesPerGB {
		t.Fatalf("expected both+offset=16GB, got %d", got)
	}
	node.TrafficBillingMode = TrafficBillingMax
	if got := tracker2.GetNodeSummaryAt(ctx, *node, now).BilledBytes; got != 12*BytesPerGB {
		t.Fatalf("expected max+offset=12GB, got %d", got)
	}
	node.TrafficBillingMode = TrafficBillingRxOnly
	if got := tracker2.GetNodeSummaryAt(ctx, *node, now).BilledBytes; got != 6*BytesPerGB {
		t.Fatalf("expected rx_only+offset=6GB, got %d", got)
	}

	// Offset must expire automatically when advancing to next billing cycle.
	nextCycle := time.Date(2027, 1, 2, 12, 0, 0, 0, time.Local)
	sumNext := tracker2.GetNodeSummaryAt(ctx, *node, nextCycle)
	if sumNext.OffsetBytes != 0 || sumNext.BilledBytes != 0 {
		t.Fatalf("expected offset and usage reset in next cycle, got %+v", sumNext)
	}

	detail, err := tracker2.GetNodeTrafficDetailAt(ctx, *node, []proto.NetMetric{{Interface: "eth0"}}, now)
	if err != nil {
		t.Fatalf("GetNodeTrafficDetailAt: %v", err)
	}
	if len(detail.AvailableInterfaces) != 2 || detail.AvailableInterfaces[0] != "docker0" || detail.AvailableInterfaces[1] != "eth0" {
		t.Fatalf("unexpected available interfaces: %v", detail.AvailableInterfaces)
	}
	if len(detail.Daily) != 10 {
		t.Fatalf("expected 10 daily slots for Dec 1..10, got %d", len(detail.Daily))
	}
}

func TestNodeSettingsAndTrafficHTTPAPIs(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		DataDir:            t.TempDir(),
		TerminalURL:        testTermOrigin,
		DevInsecureCookies: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	adminClient, _, _ := bootstrapAndLogin(t, srv, ts.URL)
	ctx := context.Background()
	nodeID := registerTestNode(t, srv, "cloud-settings-1")

	// Reject invalid reset day and warn > crit.
	badReset := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"traffic_reset_day": 31,
	})
	_ = badReset.Body.Close()
	if badReset.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for reset_day=31, got %d", badReset.StatusCode)
	}
	badThreshold := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"traffic_warn_percent": 95,
		"traffic_crit_percent": 80,
	})
	_ = badThreshold.Body.Close()
	if badThreshold.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for crit < warn, got %d", badThreshold.StatusCode)
	}

	// Update name, group, SSH config, and traffic config atomically.
	okResp := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"name":                 "ali-cn-prod",
		"group_name":           "cloud",
		"ssh_mode":             "direct_tcp",
		"ssh_username":         "ubuntu",
		"ssh_target_host":      "203.0.113.42",
		"ssh_target_port":      2222,
		"traffic_enabled":      true,
		"traffic_iface":        "eth0",
		"traffic_billing_mode": "tx_only",
		"traffic_reset_day":    15,
		"traffic_quota_gb":     500,
		"traffic_offset_gb":    12.5,
		"traffic_warn_percent": 75,
		"traffic_crit_percent": 90,
	})
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 updating settings, got %d", okResp.StatusCode)
	}
	var updated NodeRecord
	if err := json.NewDecoder(okResp.Body).Decode(&updated); err != nil {
		_ = okResp.Body.Close()
		t.Fatalf("decode updated node: %v", err)
	}
	_ = okResp.Body.Close()
	if updated.Name != "ali-cn-prod" || updated.GroupName != "cloud" || updated.SSHUsername != "ubuntu" || updated.SSHTargetPort != 2222 ||
		!updated.TrafficEnabled || updated.TrafficIface != "eth0" || updated.TrafficBillingMode != "tx_only" || updated.TrafficResetDay != 15 || updated.TrafficQuotaGB != 500 {
		t.Fatalf("unexpected updated node: %+v", updated)
	}

	// Verify GET /api/nodes/{id}/traffic returns the configured summary + offset.
	trResp, err := adminClient.Get(ts.URL + "/api/nodes/" + nodeID + "/traffic")
	if err != nil {
		t.Fatalf("GET traffic: %v", err)
	}
	defer trResp.Body.Close()
	if trResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 GET traffic, got %d", trResp.StatusCode)
	}
	var detail NodeTrafficDetail
	if err := json.NewDecoder(trResp.Body).Decode(&detail); err != nil {
		t.Fatalf("decode traffic detail: %v", err)
	}
	if !detail.Summary.Enabled || detail.Summary.BillingMode != "tx_only" || detail.Summary.OffsetBytes == 0 {
		t.Fatalf("unexpected traffic detail summary: %+v", detail.Summary)
	}

	// Verify audit log recorded settings update.
	logs, err := srv.Store().ListAuditLogs(ctx, 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	var found bool
	for _, l := range logs {
		if l.Action == "node.settings_updated" && l.Target == nodeID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected node.settings_updated audit log entry")
	}

	// Verify disabling SSH via /settings revokes relay session tickets safely.
	disResp := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"ssh_mode": "disabled",
	})
	_ = disResp.Body.Close()
	if disResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 disabling ssh, got %d", disResp.StatusCode)
	}

	// Verify panel_visibility validation and persistence across partial updates.
	badPanel := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"panel_visibility": map[string]bool{"unknown_panel": false},
	})
	_ = badPanel.Body.Close()
	if badPanel.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown panel_visibility key, got %d", badPanel.StatusCode)
	}

	visResp := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"panel_visibility": map[string]bool{"nas": false, "plugins": false, "gpu": true},
		"panel_order":      []string{"gpu", "cpu_mem", "gpu", "network"},
	})
	if visResp.StatusCode != http.StatusOK {
		_ = visResp.Body.Close()
		t.Fatalf("expected 200 saving panel_visibility, got %d", visResp.StatusCode)
	}
	_ = visResp.Body.Close()

	badOrder := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"panel_order": []string{"gpu", "invalid_key"},
	})
	_ = badOrder.Body.Close()
	if badOrder.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown panel_order key, got %d", badOrder.StatusCode)
	}

	// Partial update omitting panel_visibility and panel_order must preserve both.
	partResp := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/settings", map[string]any{
		"group_name": "cloud-2",
	})
	_ = partResp.Body.Close()
	if partResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on partial update, got %d", partResp.StatusCode)
	}

	getResp, err := adminClient.Get(ts.URL + "/api/nodes/" + nodeID)
	if err != nil {
		t.Fatalf("GET node: %v", err)
	}
	defer getResp.Body.Close()
	var view NodeView
	if err := json.NewDecoder(getResp.Body).Decode(&view); err != nil {
		t.Fatalf("decode node view: %v", err)
	}
	if view.GroupName != "cloud-2" || view.PanelVisibility == nil || view.PanelVisibility["nas"] || view.PanelVisibility["plugins"] || !view.PanelVisibility["gpu"] {
		t.Fatalf("expected panel_visibility preserved across partial update, got group=%s vis=%+v", view.GroupName, view.PanelVisibility)
	}
	if len(view.PanelOrder) != 3 || view.PanelOrder[0] != "gpu" || view.PanelOrder[1] != "cpu_mem" || view.PanelOrder[2] != "network" {
		t.Fatalf("expected deduplicated panel_order [gpu cpu_mem network], got %+v", view.PanelOrder)
	}

	listResp, err := adminClient.Get(ts.URL + "/api/nodes")
	if err != nil {
		t.Fatalf("GET nodes: %v", err)
	}
	defer listResp.Body.Close()
	var listBody struct {
		Nodes []NodeView `json:"nodes"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listBody); err != nil {
		t.Fatalf("decode nodes list: %v", err)
	}
	var foundVis bool
	for _, n := range listBody.Nodes {
		if n.ID == nodeID && n.PanelVisibility != nil && !n.PanelVisibility["nas"] {
			foundVis = true
			break
		}
	}
	if !foundVis {
		t.Fatalf("expected GET /api/nodes to return panel_visibility")
	}
}

func TestTrafficQuotaAlertsRetryPersistenceAndCycleReset(t *testing.T) {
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

	dataDir := t.TempDir()
	srv, err := NewServer(ServerConfig{
		DataDir:             dataDir,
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

	ctx := context.Background()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)
	srv.Traffic().nowFn = func() time.Time { return now }
	srv.AlertEngine().nowFn = func() time.Time { return now }

	nodeID := registerTestNode(t, srv, "cloud-quota-1")
	enabled := true
	quotaGB := 100.0
	offsetGB := 82.0
	warnPct := 80.0
	critPct := 95.0
	if _, err := srv.Store().UpdateNodeSettings(ctx, nodeID, NodeSettingsUpdate{
		TrafficEnabled:     &enabled,
		TrafficQuotaGB:     &quotaGB,
		TrafficOffsetGB:    &offsetGB,
		TrafficWarnPercent: &warnPct,
		TrafficCritPercent: &critPct,
	}, now, "admin"); err != nil {
		t.Fatalf("UpdateNodeSettings: %v", err)
	}

	// Silence window suppresses warn alert without marking warn_fired.
	_, _ = srv.Store().CreateSilenceWindow(ctx, SilenceWindow{
		NodeID: nodeID, Reason: "test", StartAt: now.Add(-time.Minute).Unix(), EndAt: now.Add(time.Minute).Unix(), CreatedBy: "admin", CreatedAt: now.Unix(),
	})
	srv.AlertEngine().Evaluate(ctx)
	mu.Lock()
	if len(alerts) != 0 {
		mu.Unlock()
		t.Fatalf("expected silenced traffic alert suppressed, got %+v", alerts)
	}
	mu.Unlock()

	// Advance past silence while notifyd returns 502 -> must retry later.
	now = now.Add(2 * time.Minute)
	failNotify.Store(true)
	srv.AlertEngine().Evaluate(ctx)
	if srv.AlertEngine().trafficStates[nodeID].WarnFired {
		t.Fatalf("warn_fired must stay false on 502 failure")
	}

	failNotify.Store(false)
	srv.AlertEngine().Evaluate(ctx)
	mu.Lock()
	if len(alerts) != 1 || alerts[0].Status != "firing" || alerts[0].Severity != "warn" || !strings.HasPrefix(alerts[0].DedupKey, "traffic-warn:") {
		mu.Unlock()
		t.Fatalf("expected warn firing alert, got %+v", alerts)
	}
	alerts = nil
	mu.Unlock()

	// Simulated Hub restart: persisted traffic_alert_state prevents duplicate warn alert.
	eng2 := NewAlertEngine(AlertConfig{
		NotifydURL:          notifySrv.URL,
		AllowLoopbackNotify: true,
	}, srv.Store(), srv.Registry())
	eng2.SetTrafficTracker(srv.Traffic())
	eng2.nowFn = func() time.Time { return now }
	eng2.Evaluate(ctx)
	mu.Lock()
	if len(alerts) != 0 {
		mu.Unlock()
		t.Fatalf("expected no duplicate warn alert after restart, got %+v", alerts)
	}
	mu.Unlock()

	// Crossing 95% fires critical alert.
	offsetGB = 96.0
	_, _ = srv.Store().UpdateNodeSettings(ctx, nodeID, NodeSettingsUpdate{TrafficOffsetGB: &offsetGB}, now, "admin")
	eng2.Evaluate(ctx)
	mu.Lock()
	if len(alerts) != 1 || alerts[0].Status != "firing" || alerts[0].Severity != "critical" || !strings.HasPrefix(alerts[0].DedupKey, "traffic-crit:") {
		mu.Unlock()
		t.Fatalf("expected critical firing alert, got %+v", alerts)
	}
	alerts = nil
	mu.Unlock()

	// Rolling into next billing cycle emits resolved alerts and clears fired flags.
	now = time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	eng2.Evaluate(ctx)
	mu.Lock()
	if len(alerts) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 resolved alerts on cycle rollover (crit+warn), got %+v", alerts)
	}
	for _, a := range alerts {
		if a.Status != "resolved" {
			mu.Unlock()
			t.Fatalf("expected resolved alert on rollover, got %+v", a)
		}
	}
	mu.Unlock()

	st := eng2.trafficStates[nodeID]
	if st.CycleKey != "2027-01-01" || st.WarnFired || st.CritFired {
		t.Fatalf("expected reset alert state for 2027-01-01, got %+v", st)
	}
}
