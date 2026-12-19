package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"server-hub/internal/agent"
	"server-hub/internal/agent/collectors"
	"server-hub/internal/hub"
	"server-hub/internal/hub/webauthntest"
	"server-hub/internal/notifyd"
	"server-hub/internal/notifyd/channels"
	"server-hub/proto"
)

func postJSON(t *testing.T, client *http.Client, url string, body any) *http.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}

func bootstrapHub(t *testing.T, hSrv *hub.Server, baseURL string) *http.Client {
	t.Helper()
	const termOrigin = "https://ssh.example.com"
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	resp := postJSON(t, client, baseURL+"/api/auth/bootstrap/begin", map[string]string{
		"bootstrap_secret": hSrv.Auth().BootstrapSecret(),
		"username":         "admin",
		"password":         "VeryStrongPassword123!",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap begin HTTP %d", resp.StatusCode)
	}
	var b struct {
		PendingID string `json:"pending_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&b)

	pk := webauthntest.NewES256()
	idPayload, wrapPayload := webauthntest.MakeDummyIdentityPayload("id-int-1", pk.CredID)
	compBytes, _ := json.Marshal(map[string]any{
		"pending_id":  b.PendingID,
		"attestation": pk.Attestation(b.Challenge, termOrigin, "ssh.example.com", true),
		"identity":    idPayload,
		"wrapper":     wrapPayload,
	})
	compReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/auth/bootstrap/complete-passkey", bytes.NewReader(compBytes))
	compReq.Header.Set("Content-Type", "application/json")
	compReq.Header.Set("Origin", termOrigin)
	comp, err := (&http.Client{}).Do(compReq)
	if err != nil {
		t.Fatalf("bootstrap complete-passkey: %v", err)
	}
	defer comp.Body.Close()
	if comp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap complete-passkey HTTP %d", comp.StatusCode)
	}
	var compBody struct {
		ExchangeCode string `json:"exchange_code"`
	}
	_ = json.NewDecoder(comp.Body).Decode(&compBody)
	ex := postJSON(t, client, baseURL+"/api/auth/session/exchange", map[string]string{
		"exchange_code": compBody.ExchangeCode,
	})
	ex.Body.Close()
	if ex.StatusCode != http.StatusOK {
		t.Fatalf("session exchange HTTP %d", ex.StatusCode)
	}
	return client
}

func genEd25519Pub(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	pub, _ := ssh.NewPublicKey(priv.Public())
	return priv, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// TestStage2EndToEndAcceptance validates all 3 mandatory §8 Stage 2 acceptance gates:
// 1. GPU sensitive cmdline/env token never appears in telemetry, Hub logs, SQLite DB, or alerts.
// 2. Concurrent registration race allows strictly one identity + same-key retry succeeds idempotently.
// 3. Node offline/recovery alerts flow Hub -> notifyd -> upstream webhook AND notifyd Watchdog detects Hub down/recovery.
func TestStage2EndToEndAcceptance(t *testing.T) {
	// Capture Hub logs for redaction inspection.
	var logBuf bytes.Buffer
	origLogOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origLogOut)

	// Mock upstream alert channel (simulating Feishu/TG webhook owned strictly by Cloud Server B).
	var (
		alertMu sync.Mutex
		alerts  []proto.NotifyPayload
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p proto.NotifyPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		alertMu.Lock()
		alerts = append(alerts, p)
		alertMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	// Pick a fixed free port for Hub so we can stop and restart Hub on the EXACT same port for Watchdog recovery!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve hub port: %v", err)
	}
	hubAddr := ln.Addr().String()
	_ = ln.Close()
	hubURL := "http://" + hubAddr

	// Start Cloud Server B notifyd with watchdog probing Hub /healthz.
	const notifyToken = "hub-to-notifyd-bearer-secret"
	ndSrv := notifyd.NewServer(notifyd.Config{
		Tokens:          map[string]string{"hub-alert": notifyToken},
		RateLimitPerMin: 60,
		DedupWindow:     5 * time.Minute,
		RetryAttempts:   2,
		RetryBaseDelay:  10 * time.Millisecond,
	}, []channels.Channel{channels.NewWebhook("mock-upstream", upstream.URL, "", nil, nil)})
	ndTS := httptest.NewServer(ndSrv.Handler())
	defer ndTS.Close()

	wdCtx, wdCancel := context.WithCancel(context.Background())
	defer wdCancel()
	wd := notifyd.NewWatchdog(notifyd.WatchdogConfig{
		Enabled:           true,
		HubHealthURL:      hubURL + "/healthz",
		Interval:          80 * time.Millisecond,
		FailureThreshold:  3,
		RecoveryThreshold: 2,
		Timeout:           250 * time.Millisecond,
	}, ndSrv.DispatchDirect)

	// Start Cloud Server A Hub.
	dataDir := t.TempDir()
	hSrv, err := hub.NewServer(hub.ServerConfig{
		DataDir:             dataDir,
		TerminalURL:         "https://ssh.example.com",
		DevInsecureCookies:  true,
		NotifydURL:          ndTS.URL + "/api/v1/notify",
		NotifydToken:        notifyToken,
		AllowLoopbackNotify: true,
		OfflineAfter:        300 * time.Millisecond,
		AlertEvalInterval:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	startHub := func() *http.Server {
		l, err := net.Listen("tcp", hubAddr)
		if err != nil {
			t.Fatalf("listen hub %s: %v", hubAddr, err)
		}
		hs := &http.Server{Handler: hSrv.Handler()}
		go func() { _ = hs.Serve(l) }()
		return hs
	}

	httpHub := startHub()
	go wd.Run(wdCtx)

	alertLoopCtx, alertLoopCancel := context.WithCancel(context.Background())
	go hSrv.AlertEngine().Run(alertLoopCtx)

	// Wait for /healthz.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(hubURL + "/healthz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	adminClient := bootstrapHub(t, hSrv, hubURL)

	// --- Acceptance 2: Atomic concurrent registration race + idempotent same-key retry ---
	tokResp := postJSON(t, adminClient, hubURL+"/api/nodes/registration-tokens", map[string]string{
		"name":       "acceptance-gpu",
		"group_name": "gpu",
	})
	var tokBody struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokBody)
	tokResp.Body.Close()

	var (
		wg        sync.WaitGroup
		wins      atomic.Int32
		conflicts atomic.Int32
		winMu     sync.Mutex
		winPub    string
		winNodeID string
	)
	start := make(chan struct{})
	for i := 0; i < 5; i++ {
		wg.Add(1)
		_, pub := genEd25519Pub(t)
		go func(p string) {
			defer wg.Done()
			<-start
			r := postJSON(t, &http.Client{}, hubURL+"/api/agent/register", proto.RegisterRequest{
				Token:        tokBody.Token,
				PublicKey:    p,
				Hostname:     "gpu-box",
				OS:           "linux",
				Arch:         "amd64",
				AgentVersion: agent.AgentVersion,
			})
			defer r.Body.Close()
			switch r.StatusCode {
			case http.StatusOK:
				wins.Add(1)
				var rr proto.RegisterResponse
				_ = json.NewDecoder(r.Body).Decode(&rr)
				winMu.Lock()
				winPub = p
				winNodeID = rr.NodeID
				winMu.Unlock()
			case http.StatusConflict:
				conflicts.Add(1)
			default:
				t.Errorf("unexpected register status %d", r.StatusCode)
			}
		}(pub)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 4 {
		t.Fatalf("expected 1 win / 4 conflicts, got %d / %d", wins.Load(), conflicts.Load())
	}
	retry := postJSON(t, &http.Client{}, hubURL+"/api/agent/register", proto.RegisterRequest{
		Token: tokBody.Token, PublicKey: winPub, Hostname: "gpu-box", OS: "linux", Arch: "amd64", AgentVersion: agent.AgentVersion,
	})
	var retryResp proto.RegisterResponse
	_ = json.NewDecoder(retry.Body).Decode(&retryResp)
	retry.Body.Close()
	if retry.StatusCode != http.StatusOK || retryResp.NodeID != winNodeID {
		t.Fatalf("idempotent retry failed: status=%d nodeID=%s want=%s", retry.StatusCode, retryResp.NodeID, winNodeID)
	}

	// --- Acceptance 1: Real Agent + sensitive GPU process token redaction end-to-end ---
	const secretToken = "ACCEPTANCE_SENSITIVE_TOKEN_42"
	procCtx, procCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer procCancel()
	child := exec.CommandContext(procCtx, "sh", "-c", "sleep 30", "ignored", "--secret-token="+secretToken)
	child.Env = append(os.Environ(), "API_KEY="+secretToken)
	if err := child.Start(); err != nil {
		t.Fatalf("start child process: %v", err)
	}
	defer func() {
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
	}()

	agentDir := t.TempDir()
	agentCfgPath := filepath.Join(agentDir, "agent.yaml")
	tok2Resp := postJSON(t, adminClient, hubURL+"/api/nodes/registration-tokens", map[string]string{
		"name":       "gpu-live",
		"group_name": "gpu",
	})
	var tok2 struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tok2Resp.Body).Decode(&tok2)
	tok2Resp.Body.Close()

	regRes, err := agent.Register(context.Background(), agent.RegisterOptions{
		HubURL:            hubURL,
		ConfigPath:        agentCfgPath,
		Plugins:           []string{"sys", "gpu"},
		Token:             tok2.Token,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("agent.Register failed: %v", err)
	}
	agCfg, err := agent.LoadConfig(agentCfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	agCfg.AllowInsecureHTTP = true
	agCfg.SampleIntervalSec = 1
	agCfg.GPUProcIntervalSec = 1
	privKey, _, err := agent.EnsureIdentityKey(agCfg.IdentityKeyPath)
	if err != nil {
		t.Fatalf("EnsureIdentityKey failed: %v", err)
	}

	mon := agent.NewMonitor(agCfg, privKey)
	gpuCol := collectors.NewGPUCollector(false, nil)
	gpuCol.Runner = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		if strings.Contains(j, "--query-gpu=") {
			return []byte("GPU-00001111, RTX 4090, 65, 24576, 8192, 62, 220, 450\n"), nil
		}
		if strings.Contains(j, "--query-compute-apps=") {
			return []byte(fmt.Sprintf("GPU-00001111, %d, 2048\n", child.Process.Pid)), nil
		}
		return nil, nil
	}
	mon.SetGPUCollector(gpuCol)

	agCtx, agCancel := context.WithCancel(context.Background())
	go func() { _ = mon.Run(agCtx) }()

	// Wait until Hub has ingested the GPU process telemetry.
	var nodeJSON []byte
	waitTel := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitTel) {
		r, err := adminClient.Get(hubURL + "/api/nodes/" + regRes.NodeID)
		if err == nil {
			var nv hub.NodeView
			_ = json.NewDecoder(r.Body).Decode(&nv)
			r.Body.Close()
			if nv.Latest != nil && len(nv.Latest.GPUs) == 1 && len(nv.Latest.GPUs[0].Processes) == 1 {
				nodeJSON, _ = json.Marshal(nv)
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(nodeJSON) == 0 {
		t.Fatalf("timed out waiting for Hub to ingest Agent GPU telemetry")
	}

	// Verify secret NEVER appears in telemetry JSON, Hub logs, or SQLite DB!
	if strings.Contains(string(nodeJSON), secretToken) {
		t.Fatalf("PRIVACY FAILURE: secret leaked in telemetry JSON: %s", nodeJSON)
	}
	if strings.Contains(logBuf.String(), secretToken) {
		t.Fatalf("PRIVACY FAILURE: secret leaked in Hub logs")
	}
	dbBytes, _ := os.ReadFile(filepath.Join(dataDir, "hub.db"))
	if strings.Contains(string(dbBytes), secretToken) {
		t.Fatalf("PRIVACY FAILURE: secret leaked in SQLite DB")
	}

	// --- Acceptance 3a: Agent disconnect triggers Hub offline alert -> notifyd -> upstream webhook ---
	agCancel()
	waitAlert := func(pred func(p proto.NotifyPayload) bool, desc string) {
		t.Helper()
		dl := time.Now().Add(3 * time.Second)
		for time.Now().Before(dl) {
			alertMu.Lock()
			for _, a := range alerts {
				if pred(a) {
					alertMu.Unlock()
					return
				}
			}
			alertMu.Unlock()
			time.Sleep(40 * time.Millisecond)
		}
		alertMu.Lock()
		defer alertMu.Unlock()
		t.Fatalf("timed out waiting for alert %s; got alerts=%+v", desc, alerts)
	}

	waitAlert(func(p proto.NotifyPayload) bool {
		return p.DedupKey == "node-offline:"+regRes.NodeID && p.Status == "firing"
	}, "node offline firing")

	// Reconnect Agent -> resolved alert.
	agCtx2, agCancel2 := context.WithCancel(context.Background())
	go func() { _ = mon.Run(agCtx2) }()
	waitAlert(func(p proto.NotifyPayload) bool {
		return p.DedupKey == "node-offline:"+regRes.NodeID && p.Status == "resolved"
	}, "node offline resolved")
	agCancel2()

	// --- Acceptance 3b: Stop Hub -> notifyd Watchdog fires Hub down alert; restart Hub -> recovery alert ---
	alertLoopCancel()
	shutdownCtx, sCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = httpHub.Shutdown(shutdownCtx)
	sCancel()

	waitAlert(func(p proto.NotifyPayload) bool {
		return p.DedupKey == "hub-watchdog" && p.Status == "firing" && p.Severity == "critical"
	}, "hub watchdog down firing")

	httpHub2 := startHub()
	defer func() {
		sc, c := context.WithTimeout(context.Background(), 2*time.Second)
		_ = httpHub2.Shutdown(sc)
		c()
		_ = hSrv.Close()
	}()

	waitAlert(func(p proto.NotifyPayload) bool {
		return p.DedupKey == "hub-watchdog" && p.Status == "resolved"
	}, "hub watchdog recovery resolved")

	// Confirm alerts never leaked GPU secret token either.
	alertMu.Lock()
	alertJSON, _ := json.Marshal(alerts)
	alertMu.Unlock()
	if strings.Contains(string(alertJSON), secretToken) {
		t.Fatalf("PRIVACY FAILURE: secret leaked in alerts: %s", alertJSON)
	}
}
