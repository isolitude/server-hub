package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"server-hub/internal/agent/collectors"
	"server-hub/proto"
)

func TestComputeNetRateRebootAndWraparound(t *testing.T) {
	if got := collectors.ComputeNetRate(1000, 1500, 2.0); got != 250.0 {
		t.Fatalf("expected 250 B/s, got %f", got)
	}
	// Reboot / counter reset (cur < prev) must return 0, never negative or uint64 wrap.
	if got := collectors.ComputeNetRate(50000, 100, 2.0); got != 0 {
		t.Fatalf("expected 0 on counter reset, got %f", got)
	}
	if got := collectors.ComputeNetRate(100, 200, 0); got != 0 {
		t.Fatalf("expected 0 on zero dt, got %f", got)
	}
}

func TestGPUCollectorPrivacyRedactionDefault(t *testing.T) {
	// Spawn a REAL child process containing secret tokens in BOTH its argv/cmdline and environment.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30", "ignored-arg0", "--secret-token=TOP_SECRET_LEAK_999")
	cmd.Env = append(os.Environ(), "SECRET_ENV=TOP_SECRET_ENV_888")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dummy process: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	pid := cmd.Process.Pid
	mockRunner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "--query-gpu=") {
			return []byte("GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, NVIDIA RTX 4090, 77, 24576, 12288, 68, 310.5, 450.0\n"), nil
		}
		if strings.Contains(joined, "--query-compute-apps=") {
			// Include both our real PID and a nonexistent PID to simulate unreadable process -> hidden.
			return []byte(fmt.Sprintf(
				"GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, %d, 4096\nGPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, 99999999, 512\n",
				pid,
			)), nil
		}
		return nil, fmt.Errorf("unexpected args: %v", args)
	}

	col := collectors.NewGPUCollector(false, nil)
	col.Runner = mockRunner
	gpus, st := col.Collect(ctx, true, time.Now())
	if st.Status != proto.StatusOnline {
		t.Fatalf("expected online GPU state, got %+v", st)
	}
	if len(gpus) != 1 || gpus[0].UUID != "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Fatalf("unexpected GPUs: %+v", gpus)
	}
	if len(gpus[0].Processes) != 2 {
		t.Fatalf("expected 2 processes, got %d", len(gpus[0].Processes))
	}

	p0 := gpus[0].Processes[0]
	if p0.PID != int32(pid) || p0.Visibility != "visible" || p0.Comm == "" || p0.UsedMemMiB != 4096 {
		t.Fatalf("unexpected visible process summary: %+v", p0)
	}
	if len(p0.CmdlineArgs) != 0 {
		t.Fatalf("CmdlineArgs must be empty by default, got %+v", p0.CmdlineArgs)
	}

	p1 := gpus[0].Processes[1]
	if p1.Visibility != "hidden" || p1.Comm != "" {
		t.Fatalf("expected unreadable process marked hidden, got %+v", p1)
	}

	serialized, _ := json.Marshal(gpus)
	payloadStr := string(serialized)
	if strings.Contains(payloadStr, "TOP_SECRET_LEAK_999") {
		t.Fatalf("PRIVACY FAILURE: leaked cmdline token in GPU telemetry: %s", payloadStr)
	}
	if strings.Contains(payloadStr, "TOP_SECRET_ENV_888") {
		t.Fatalf("PRIVACY FAILURE: leaked environment token in GPU telemetry: %s", payloadStr)
	}
}

func TestGPUCollectorUnavailableWithoutNvidiaSMI(t *testing.T) {
	col := collectors.NewGPUCollector(false, nil)
	col.Runner = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, exec.ErrNotFound
	}
	gpus, st := col.Collect(context.Background(), true, time.Now())
	if gpus != nil || st.Status != proto.StatusUnavailable {
		t.Fatalf("expected unavailable status when nvidia-smi missing, got gpus=%v state=%+v", gpus, st)
	}
}

func TestAgentURLPolicyStateSplitAndKeyRotation(t *testing.T) {
	// P1-7: URL policy.
	if _, err := ValidateHubURL("http://monitor.example.com", true); err == nil {
		t.Fatalf("expected non-loopback http:// rejected even with allowInsecureLoopback")
	}
	if _, err := ValidateHubURL("http://127.0.0.1:18080", false); err == nil {
		t.Fatalf("expected loopback http:// rejected when allowInsecureLoopback=false")
	}
	if _, err := ValidateHubURL("http://127.0.0.1:18080", true); err != nil {
		t.Fatalf("expected loopback http:// allowed when allowInsecureLoopback=true: %v", err)
	}
	if _, err := ValidateHubURL("https://monitor.example.com", false); err != nil {
		t.Fatalf("expected https:// always allowed: %v", err)
	}
	if _, err := BuildWebSocketURL("http://monitor.example.com", true); err == nil {
		t.Fatalf("expected BuildWebSocketURL to reject non-loopback http://")
	}
	if _, err := BuildTunnelWSURL("http://127.0.0.1:18080", "tun1", false); err == nil {
		t.Fatalf("expected BuildTunnelWSURL to reject loopback http:// without flag")
	}

	// P0-4: Register writes registration.json without modifying existing read-only agent.yaml.
	var rejectRotate atomic.Bool
	var rotatedPub string
	mockHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/register":
			_ = json.NewEncoder(w).Encode(proto.RegisterResponse{NodeID: "n-split-1", NodeName: "box", GroupName: "default"})
		case "/api/agent/rotate-key":
			if rejectRotate.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var req proto.RotateKeyRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			rotatedPub = req.NewPublicKey
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "rotated"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockHub.Close()

	cfgDir := filepath.Join(t.TempDir(), "etc-server-hub")
	stateDir := filepath.Join(t.TempDir(), "var-lib-server-hub")
	_ = os.MkdirAll(cfgDir, 0755)
	_ = os.MkdirAll(stateDir, 0750)
	cfgPath := filepath.Join(cfgDir, "agent.yaml")
	statePath := filepath.Join(stateDir, "registration.json")
	keyPath := filepath.Join(stateDir, "identity.key")
	origPolicy := "state_path: " + statePath + "\nidentity_key_path: " + keyPath + "\nenable_ssh_tunnel: false\nallow_gpu_cmdline: false\n"
	if err := os.WriteFile(cfgPath, []byte(origPolicy), 0444); err != nil {
		t.Fatalf("write ro policy: %v", err)
	}
	if err := os.Chmod(cfgDir, 0555); err != nil {
		t.Fatalf("chmod ro dir: %v", err)
	}
	defer func() { _ = os.Chmod(cfgDir, 0755) }()

	regResp, err := Register(context.Background(), RegisterOptions{
		HubURL:            mockHub.URL,
		ConfigPath:        cfgPath,
		Token:             "reg_test_tok",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("P0-4: Register failed with read-only agent.yaml dir: %v", err)
	}
	if regResp.NodeID != "n-split-1" {
		t.Fatalf("unexpected node_id: %s", regResp.NodeID)
	}
	afterPolicy, _ := os.ReadFile(cfgPath)
	if string(afterPolicy) != origPolicy {
		t.Fatalf("P0-4: Register modified read-only agent.yaml!")
	}
	loadedCfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loadedCfg.NodeID != "n-split-1" || loadedCfg.HubURL != mockHub.URL || loadedCfg.EnableSSHTunnel {
		t.Fatalf("unexpected merged config: %+v", loadedCfg)
	}

	// P2-2: RotateKey rollback on failure, atomic swap on success.
	origKeyBytes, _ := os.ReadFile(keyPath)
	rejectRotate.Store(true)
	if _, err := RotateKey(context.Background(), RotateKeyOptions{ConfigPath: cfgPath, AllowInsecureHTTP: true}); err == nil {
		t.Fatalf("expected RotateKey to fail when Hub returns 500")
	}
	afterFailBytes, _ := os.ReadFile(keyPath)
	if string(afterFailBytes) != string(origKeyBytes) {
		t.Fatalf("P2-2: RotateKey modified existing key on Hub failure")
	}
	rejectRotate.Store(false)
	res, err := RotateKey(context.Background(), RotateKeyOptions{ConfigPath: cfgPath, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("P2-2: RotateKey happy path failed: %v", err)
	}
	if res.OldFingerprint == res.NewFingerprint || rotatedPub == "" {
		t.Fatalf("expected distinct rotated key fingerprint, got %+v", res)
	}
	if _, err := os.Stat(keyPath + ".new"); !os.IsNotExist(err) {
		t.Fatalf("expected .new cleaned up after swap")
	}
	if _, err := os.Stat(keyPath + ".old"); !os.IsNotExist(err) {
		t.Fatalf("expected .old cleaned up after swap")
	}
}

func TestCollectReportOmitsUnconfiguredNASDisk(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	// Without nas_disk plugin configured, nas_disk must NOT appear even when SmartAvailable=false.
	cfgNoNAS := &Config{
		NodeID:         "n-no-nas",
		Plugins:        []string{"sys"},
		SmartAvailable: false,
	}
	monNoNAS := NewMonitor(cfgNoNAS, nil)
	var lastGPUProc, lastSlow time.Time
	repNoNAS := monNoNAS.collectReport(ctx, now, &lastGPUProc, &lastSlow)
	if _, exists := repNoNAS.Plugins["nas_disk"]; exists {
		t.Fatalf("expected nas_disk omitted when plugin not enabled, got %+v", repNoNAS.Plugins["nas_disk"])
	}

	// With nas_disk plugin enabled and SmartAvailable=false, nas_disk reports unavailable.
	cfgWithNAS := &Config{
		NodeID:         "n-with-nas",
		Plugins:        []string{"sys", "nas_disk"},
		SmartAvailable: false,
	}
	monWithNAS := NewMonitor(cfgWithNAS, nil)
	lastGPUProc, lastSlow = time.Time{}, time.Time{}
	repWithNAS := monWithNAS.collectReport(ctx, now, &lastGPUProc, &lastSlow)
	st, exists := repWithNAS.Plugins["nas_disk"]
	if !exists || st.Status != proto.StatusUnavailable {
		t.Fatalf("expected nas_disk unavailable when plugin enabled without SMART, got exists=%t state=%+v", exists, st)
	}
}

func TestRegisterSurfacesConfigLoadError(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(cfgPath, []byte(":\n  - [invalid yaml"), 0600); err != nil {
		t.Fatalf("write invalid yaml: %v", err)
	}
	_, err := Register(context.Background(), RegisterOptions{
		HubURL:            "http://127.0.0.1:19999",
		ConfigPath:        cfgPath,
		Token:             "reg_test_tok",
		AllowInsecureHTTP: true,
	})
	if err == nil || !strings.Contains(err.Error(), "load config") {
		t.Fatalf("expected Register to surface load config error, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "identity.key")); !os.IsNotExist(statErr) {
		t.Fatalf("Register must not fall back to creating identity.key when LoadConfig fails")
	}
}
