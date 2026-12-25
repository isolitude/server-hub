package hub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"server-hub/internal/hub/webauthntest"
	"server-hub/proto"
)

const testTermOrigin = "https://ssh.example.com"

func genAgentKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("ssh pubkey: %v", err)
	}
	return priv, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func doJSON(t *testing.T, client *http.Client, method, url string, body any) *http.Response {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	return resp
}

func bootstrapAndLogin(t *testing.T, srv *Server, tsURL string) (*http.Client, *webauthntest.SyntheticPasskey, []string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// Wrong bootstrap secret rejected.
	bad := doJSON(t, client, http.MethodPost, tsURL+"/api/auth/bootstrap/begin", map[string]string{
		"bootstrap_secret": "WRONG",
		"username":         "admin",
		"password":         "CorrectHorseBatteryStaple!",
	})
	bad.Body.Close()
	if bad.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong bootstrap secret, got %d", bad.StatusCode)
	}

	beginResp := doJSON(t, client, http.MethodPost, tsURL+"/api/auth/bootstrap/begin", map[string]string{
		"bootstrap_secret": srv.Auth().BootstrapSecret(),
		"username":         "admin",
		"password":         "CorrectHorseBatteryStaple!",
	})
	defer beginResp.Body.Close()
	if beginResp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap begin expected 200, got %d", beginResp.StatusCode)
	}
	var beginBody struct {
		PendingID string `json:"pending_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(beginResp.Body).Decode(&beginBody)

	pk := webauthntest.NewES256()
	idPayload, wrapPayload := webauthntest.MakeDummyIdentityPayload("id-init-1", pk.CredID)
	compReq, _ := json.Marshal(map[string]any{
		"pending_id":  beginBody.PendingID,
		"attestation": pk.Attestation(beginBody.Challenge, testTermOrigin, "ssh.example.com", true),
		"identity":    idPayload,
		"wrapper":     wrapPayload,
	})
	httpReq, _ := http.NewRequest(http.MethodPost, tsURL+"/api/auth/bootstrap/complete-passkey", bytes.NewReader(compReq))
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Origin", testTermOrigin)
	compResp, err := (&http.Client{}).Do(httpReq)
	if err != nil {
		t.Fatalf("bootstrap complete-passkey: %v", err)
	}
	defer compResp.Body.Close()
	if compResp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap complete-passkey expected 200, got %d", compResp.StatusCode)
	}
	var compBody struct {
		RecoveryCodes []string `json:"recovery_codes"`
		ExchangeCode  string   `json:"exchange_code"`
	}
	_ = json.NewDecoder(compResp.Body).Decode(&compBody)
	if len(compBody.RecoveryCodes) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(compBody.RecoveryCodes))
	}
	exResp := doJSON(t, client, http.MethodPost, tsURL+"/api/auth/session/exchange", map[string]string{
		"exchange_code": compBody.ExchangeCode,
	})
	exResp.Body.Close()
	if exResp.StatusCode != http.StatusOK {
		t.Fatalf("session exchange expected 200, got %d", exResp.StatusCode)
	}
	return client, pk, compBody.RecoveryCodes
}

func doTerminalJSON(t *testing.T, method, url, bearer string, body any) *http.Response {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Origin", testTermOrigin)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

func TestAuthBootstrapRecoveryAndSessionKick(t *testing.T) {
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

	// Unauthenticated APIs leak zero data.
	anon := &http.Client{}
	for _, path := range []string{"/api/nodes", "/api/audit"} {
		resp := doJSON(t, anon, http.MethodGet, ts.URL+path, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauth %s, got %d", path, resp.StatusCode)
		}
	}

	client, pk, recoveryCodes := bootstrapAndLogin(t, srv, ts.URL)

	// Dashboard WS rejects unauthorized Origin.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/dashboard/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, badOriginResp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: client,
		HTTPHeader: http.Header{"Origin": []string{"https://evil.example.com"}},
	})
	if err == nil || badOriginResp == nil || badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected dashboard WS 403 for evil Origin, got err=%v resp=%v", err, badOriginResp)
	}

	// Authorized Dashboard WS connects, then gets kicked immediately on logout!
	dashWS, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: client,
		HTTPHeader: http.Header{"Origin": []string{ts.URL}},
	})
	if err != nil {
		t.Fatalf("dashboard WS dial failed: %v", err)
	}
	if _, _, err := dashWS.Read(ctx); err != nil {
		t.Fatalf("read initial dashboard snapshot: %v", err)
	}

	kickErrCh := make(chan error, 1)
	go func() {
		_, _, rErr := dashWS.Read(ctx)
		kickErrCh <- rErr
	}()

	logoutResp := doJSON(t, client, http.MethodPost, ts.URL+"/api/auth/logout", nil)
	logoutResp.Body.Close()
	select {
	case rErr := <-kickErrCh:
		if rErr == nil {
			t.Fatalf("expected dashboard WS to close upon logout")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for dashboard WS kick on logout")
	}

	// Passkey login flow (password -> login/begin -> login/complete-passkey -> session/exchange).
	lbResp := doJSON(t, client, http.MethodPost, ts.URL+"/api/auth/login/begin", map[string]string{
		"username": "admin",
		"password": "CorrectHorseBatteryStaple!",
	})
	var lb struct {
		LoginID   string `json:"login_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(lbResp.Body).Decode(&lb)
	lbResp.Body.Close()
	lcResp := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/auth/login/complete-passkey", "", map[string]any{
		"login_id":  lb.LoginID,
		"assertion": pk.Assertion(lb.Challenge, testTermOrigin, "ssh.example.com"),
	})
	var lc struct {
		ExchangeCode string `json:"exchange_code"`
	}
	_ = json.NewDecoder(lcResp.Body).Decode(&lc)
	lcResp.Body.Close()
	if lcResp.StatusCode != http.StatusOK || lc.ExchangeCode == "" {
		t.Fatalf("expected Passkey login complete 200, got %d", lcResp.StatusCode)
	}
	exResp := doJSON(t, client, http.MethodPost, ts.URL+"/api/auth/session/exchange", map[string]string{
		"exchange_code": lc.ExchangeCode,
	})
	exResp.Body.Close()
	if exResp.StatusCode != http.StatusOK {
		t.Fatalf("expected session exchange 200, got %d", exResp.StatusCode)
	}
	// Replay exchange code must fail.
	exReplay := doJSON(t, client, http.MethodPost, ts.URL+"/api/auth/session/exchange", map[string]string{
		"exchange_code": lc.ExchangeCode,
	})
	exReplay.Body.Close()
	if exReplay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected replayed exchange code 401, got %d", exReplay.StatusCode)
	}

	// Recovery code login works once and fails on reuse.
	recClient := &http.Client{Jar: client.Jar}
	r1 := doJSON(t, recClient, http.MethodPost, ts.URL+"/api/auth/login/recovery", map[string]string{
		"username":      "admin",
		"password":      "CorrectHorseBatteryStaple!",
		"recovery_code": recoveryCodes[0],
	})
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("expected recovery code login 200, got %d", r1.StatusCode)
	}
	r2 := doJSON(t, recClient, http.MethodPost, ts.URL+"/api/auth/login/recovery", map[string]string{
		"username":      "admin",
		"password":      "CorrectHorseBatteryStaple!",
		"recovery_code": recoveryCodes[0],
	})
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected reused recovery code to fail with 401, got %d", r2.StatusCode)
	}
}

func TestPasskeyIdentityLifecycleAndScopes(t *testing.T) {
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

	adminClient, pk1, _ := bootstrapAndLogin(t, srv, ts.URL)

	// Evil Origin rejected on identity endpoints.
	evilReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/identity/bundle", nil)
	evilReq.Header.Set("Origin", "https://evil.example.com")
	evilResp, _ := (&http.Client{}).Do(evilReq)
	evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Origin, got %d", evilResp.StatusCode)
	}

	// Read-only identity_token from Dashboard can GET bundle but CANNOT add Passkey or issue relay tickets.
	admin, err := srv.Store().GetAdminByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	readTok, _, _ := srv.Auth().IssueIdentityReadToken(admin.ID, "", admin.Username)
	bundleResp := doTerminalJSON(t, http.MethodGet, ts.URL+"/api/identity/bundle", readTok, nil)
	bundleResp.Body.Close()
	if bundleResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 GET bundle with read_identity token, got %d", bundleResp.StatusCode)
	}
	forbiddenAdd := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/identity/passkeys/begin", readTok, nil)
	forbiddenAdd.Body.Close()
	if forbiddenAdd.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 mutating with read_identity token, got %d", forbiddenAdd.StatusCode)
	}
	forbiddenTicket := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/relay/tickets", readTok, map[string]string{"node_id": "x"})
	forbiddenTicket.Body.Close()
	if forbiddenTicket.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 issuing ticket with read_identity token, got %d", forbiddenTicket.StatusCode)
	}

	// Full terminal Bearer token via Passkey assertion.
	taBegin := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/terminal/auth/begin", "", nil)
	var tab struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.NewDecoder(taBegin.Body).Decode(&tab)
	taBegin.Body.Close()
	taComp := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/terminal/auth/complete", "", map[string]any{
		"challenge_id": tab.ChallengeID,
		"assertion":    pk1.Assertion(tab.Challenge, testTermOrigin, "ssh.example.com"),
	})
	var tac struct {
		TerminalToken string `json:"terminal_token"`
	}
	_ = json.NewDecoder(taComp.Body).Decode(&tac)
	taComp.Body.Close()
	if taComp.StatusCode != http.StatusOK || tac.TerminalToken == "" {
		t.Fatalf("terminal auth complete failed: %d", taComp.StatusCode)
	}
	fullTok := tac.TerminalToken

	// Cannot delete the last Passkey!
	delLast := doTerminalJSON(t, http.MethodDelete, ts.URL+"/api/identity/passkeys/"+pk1.CredID, fullTok, nil)
	delLast.Body.Close()
	if delLast.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 removing last Passkey, got %d", delLast.StatusCode)
	}

	// Add backup Passkey pk2, then remove pk1.
	addBegin := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/identity/passkeys/begin", fullTok, nil)
	var ab struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.NewDecoder(addBegin.Body).Decode(&ab)
	addBegin.Body.Close()
	pk2 := webauthntest.NewEd25519()
	_, wrap2 := webauthntest.MakeDummyIdentityPayload("id-init-1", pk2.CredID)
	addComp := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/identity/passkeys/complete", fullTok, map[string]any{
		"challenge_id": ab.ChallengeID,
		"attestation":  pk2.Attestation(ab.Challenge, testTermOrigin, "ssh.example.com", true),
		"wrapper":      wrap2,
	})
	addComp.Body.Close()
	if addComp.StatusCode != http.StatusOK {
		t.Fatalf("expected add backup Passkey 200, got %d", addComp.StatusCode)
	}
	delOne := doTerminalJSON(t, http.MethodDelete, ts.URL+"/api/identity/passkeys/"+pk1.CredID, fullTok, nil)
	delOne.Body.Close()
	if delOne.StatusCode != http.StatusOK {
		t.Fatalf("expected removing pk1 with pk2 present 200, got %d", delOne.StatusCode)
	}

	// Rotate SSH identity with fresh assertion from pk2.
	rotBegin := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/identity/rotate/begin", fullTok, nil)
	var rb struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.NewDecoder(rotBegin.Body).Decode(&rb)
	rotBegin.Body.Close()
	newID, newWrap := webauthntest.MakeDummyIdentityPayload("id-rot-2", pk2.CredID)
	rotComp := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/identity/rotate", fullTok, map[string]any{
		"challenge_id": rb.ChallengeID,
		"assertion":    pk2.Assertion(rb.Challenge, testTermOrigin, "ssh.example.com"),
		"identity":     newID,
		"wrapper":      newWrap,
	})
	rotComp.Body.Close()
	if rotComp.StatusCode != http.StatusOK {
		t.Fatalf("expected rotate identity 200, got %d", rotComp.StatusCode)
	}

	// Recovery reset replaces all Passkeys & revokes old terminal token!
	rrBegin := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/auth/recovery-reset/begin", map[string]string{
		"password": "CorrectHorseBatteryStaple!",
	})
	var rrb struct {
		ResetID   string `json:"reset_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(rrBegin.Body).Decode(&rrb)
	rrBegin.Body.Close()
	pk3 := webauthntest.NewES256()
	rstID, rstWrap := webauthntest.MakeDummyIdentityPayload("id-rst-3", pk3.CredID)
	rrComp := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/auth/recovery-reset/complete", "", map[string]any{
		"reset_id":    rrb.ResetID,
		"attestation": pk3.Attestation(rrb.Challenge, testTermOrigin, "ssh.example.com", false),
		"identity":    rstID,
		"wrapper":     rstWrap,
	})
	rrComp.Body.Close()
	if rrComp.StatusCode != http.StatusOK {
		t.Fatalf("expected recovery reset 200, got %d", rrComp.StatusCode)
	}
	oldTokResp := doTerminalJSON(t, http.MethodGet, ts.URL+"/api/identity/bundle", fullTok, nil)
	oldTokResp.Body.Close()
	if oldTokResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old terminal token revoked after recovery reset, got %d", oldTokResp.StatusCode)
	}
}

func TestAtomicRegistrationRaceRevokeAndKeyRotation(t *testing.T) {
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
	tokResp := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/nodes/registration-tokens", map[string]string{
		"name":       "gpu-01",
		"group_name": "gpu",
	})
	defer tokResp.Body.Close()
	var tokBody struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokBody)

	// Ordinary GET must NOT consume token.
	getResp := doJSON(t, &http.Client{}, http.MethodGet, ts.URL+"/api/agent/register?token="+tokBody.Token, nil)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /api/agent/register, got %d", getResp.StatusCode)
	}

	// Race 5 distinct Ed25519 keys against the same token: strictly 1 wins, 4 get 409!
	const racers = 5
	keys := make([]struct {
		priv ed25519.PrivateKey
		pub  string
	}, racers)
	for i := range keys {
		keys[i].priv, keys[i].pub = genAgentKey(t)
	}

	var (
		wg        sync.WaitGroup
		wins      atomic.Int32
		conflicts atomic.Int32
		winnerIdx atomic.Int32
		nodeIDMu  sync.Mutex
		nodeID    string
	)
	winnerIdx.Store(-1)
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			resp := doJSON(t, &http.Client{}, http.MethodPost, ts.URL+"/api/agent/register", proto.RegisterRequest{
				Token:        tokBody.Token,
				PublicKey:    keys[idx].pub,
				Hostname:     "gpu-host",
				OS:           "linux",
				Arch:         "amd64",
				AgentVersion: "v0.2.0",
			})
			defer resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				wins.Add(1)
				winnerIdx.Store(int32(idx))
				var rr proto.RegisterResponse
				_ = json.NewDecoder(resp.Body).Decode(&rr)
				nodeIDMu.Lock()
				nodeID = rr.NodeID
				nodeIDMu.Unlock()
			case http.StatusConflict:
				conflicts.Add(1)
			default:
				t.Errorf("unexpected status %d", resp.StatusCode)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || conflicts.Load() != racers-1 {
		t.Fatalf("expected 1 win and %d conflicts, got wins=%d conflicts=%d", racers-1, wins.Load(), conflicts.Load())
	}

	wIdx := int(winnerIdx.Load())
	// Idempotent retry by the SAME winning pubkey must succeed and return the same node_id.
	retryResp := doJSON(t, &http.Client{}, http.MethodPost, ts.URL+"/api/agent/register", proto.RegisterRequest{
		Token:        tokBody.Token,
		PublicKey:    keys[wIdx].pub,
		Hostname:     "gpu-host",
		OS:           "linux",
		Arch:         "amd64",
		AgentVersion: "v0.2.0",
	})
	defer retryResp.Body.Close()
	if retryResp.StatusCode != http.StatusOK {
		t.Fatalf("expected idempotent retry 200, got %d", retryResp.StatusCode)
	}
	var rrRetry proto.RegisterResponse
	_ = json.NewDecoder(retryResp.Body).Decode(&rrRetry)
	if rrRetry.NodeID != nodeID {
		t.Fatalf("retry returned different node_id: %s vs %s", rrRetry.NodeID, nodeID)
	}

	// Key rotation signed by BOTH old and new keys succeeds and invalidates old key.
	newPriv, newPub := genAgentKey(t)
	now := time.Now().Unix()
	rotPayload, _ := proto.CanonicalKeyRotatePayload(nodeID, newPub, now)
	rotResp := doJSON(t, &http.Client{}, http.MethodPost, ts.URL+"/api/agent/rotate-key", proto.RotateKeyRequest{
		NodeID:          nodeID,
		NewPublicKey:    newPub,
		Timestamp:       now,
		OldKeySignature: base64.StdEncoding.EncodeToString(ed25519.Sign(keys[wIdx].priv, rotPayload)),
		NewKeySignature: base64.StdEncoding.EncodeToString(ed25519.Sign(newPriv, rotPayload)),
	})
	rotResp.Body.Close()
	if rotResp.StatusCode != http.StatusOK {
		t.Fatalf("expected key rotation 200, got %d", rotResp.StatusCode)
	}

	// Connect Agent WS with new key, verify telemetry + cmdline stripping + immediate kick on revoke!
	agentWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/agent/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, agentWSURL, nil)
	if err != nil {
		t.Fatalf("agent ws dial failed: %v", err)
	}
	_, chRaw, err := ws.Read(ctx)
	if err != nil {
		t.Fatalf("read challenge failed: %v", err)
	}
	var ch proto.AgentAuthChallenge
	_ = json.Unmarshal(chRaw, &ch)
	authPayload, _ := proto.CanonicalAgentAuthPayload(nodeID, ch.Nonce)
	proofRaw, _ := json.Marshal(proto.AgentAuthProof{
		ProtocolVersion: proto.ProtocolVersion,
		NodeID:          nodeID,
		Signature:       base64.StdEncoding.EncodeToString(ed25519.Sign(newPriv, authPayload)),
		AgentVersion:    "v0.2.0",
		OS:              "linux",
		Arch:            "amd64",
	})
	if err := ws.Write(ctx, websocket.MessageText, proofRaw); err != nil {
		t.Fatalf("write proof failed: %v", err)
	}

	// Send telemetry containing a simulated cmdline arg and verify Hub strips it.
	telRaw, _ := json.Marshal(proto.TelemetryReport{
		ProtocolVersion: proto.ProtocolVersion,
		NodeID:          nodeID,
		Timestamp:       time.Now().Unix(),
		Sys:             &proto.SysMetrics{CPUPercent: 42.5, MemPercent: 60.0},
		GPUs: []proto.GPUMetric{{
			UUID: "GPU-1234", Name: "RTX 4090", TempC: 55,
			Processes: []proto.GPUProcessSummary{{
				PID: 999, Comm: "python3", UsedMemMiB: 1024, Visibility: "visible",
				CmdlineArgs: []string{"--token=SHOULD_BE_STRIPPED"},
			}},
		}},
		Plugins: map[string]proto.PluginState{"sys": {Status: proto.StatusOnline}},
	})
	if err := ws.Write(ctx, websocket.MessageText, telRaw); err != nil {
		t.Fatalf("write telemetry failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)

	nodeResp := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/nodes/"+nodeID, nil)
	defer nodeResp.Body.Close()
	var nv NodeView
	_ = json.NewDecoder(nodeResp.Body).Decode(&nv)
	rawNodeJSON, _ := json.Marshal(nv)
	if strings.Contains(string(rawNodeJSON), "SHOULD_BE_STRIPPED") {
		t.Fatalf("SECURITY FAILURE: Hub did not strip GPU CmdlineArgs: %s", rawNodeJSON)
	}

	// Revoke node -> live Agent WS must be closed immediately.
	agentClosed := make(chan error, 1)
	go func() {
		_, _, rErr := ws.Read(ctx)
		agentClosed <- rErr
	}()
	revResp := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/nodes/"+nodeID+"/revoke", nil)
	revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("expected revoke 200, got %d", revResp.StatusCode)
	}
	select {
	case rErr := <-agentClosed:
		if rErr == nil {
			t.Fatalf("expected agent WS to close after revoke")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for revoked agent WS kick")
	}
}

func TestUpdateNodeSSHConfigUsernamePersistenceAndValidation(t *testing.T) {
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
	tokResp := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/nodes/registration-tokens", map[string]string{
		"name":       "ssh-user-node",
		"group_name": "default",
	})
	defer tokResp.Body.Close()
	var tokBody struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokBody)

	_, pub := genAgentKey(t)
	regResp := doJSON(t, &http.Client{}, http.MethodPost, ts.URL+"/api/agent/register", proto.RegisterRequest{
		Token:        tokBody.Token,
		PublicKey:    pub,
		Hostname:     "host-1",
		OS:           "linux",
		Arch:         "amd64",
		AgentVersion: "v0.2.0",
	})
	defer regResp.Body.Close()
	var rr proto.RegisterResponse
	_ = json.NewDecoder(regResp.Body).Decode(&rr)

	// Invalid usernames must be rejected with 400.
	for _, badUser := range []string{"bad user", "root;id", "user\nname", strings.Repeat("a", 65)} {
		badResp := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+rr.NodeID+"/ssh-config", map[string]any{
			"ssh_mode":        "direct_tcp",
			"ssh_username":    badUser,
			"ssh_target_host": "127.0.0.1",
			"ssh_target_port": 2222,
		})
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid ssh_username %q, got %d", badUser, badResp.StatusCode)
		}
	}

	// Valid username persists and is returned in node APIs.
	okResp := doJSON(t, adminClient, http.MethodPut, ts.URL+"/api/nodes/"+rr.NodeID+"/ssh-config", map[string]any{
		"ssh_mode":        "direct_tcp",
		"ssh_username":    " iso_user.1 ",
		"ssh_target_host": "127.0.0.1",
		"ssh_target_port": 2222,
	})
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid ssh_username, got %d", okResp.StatusCode)
	}

	getResp := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/nodes/"+rr.NodeID, nil)
	defer getResp.Body.Close()
	var nv NodeView
	_ = json.NewDecoder(getResp.Body).Decode(&nv)
	if nv.SSHUsername != "iso_user.1" {
		t.Fatalf("expected persisted ssh_username iso_user.1, got %q", nv.SSHUsername)
	}

	listResp := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/nodes", nil)
	defer listResp.Body.Close()
	var listBody struct {
		Nodes []NodeView `json:"nodes"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listBody)
	if len(listBody.Nodes) != 1 || listBody.Nodes[0].SSHUsername != "iso_user.1" {
		t.Fatalf("expected ssh_username in list response, got %+v", listBody.Nodes)
	}
}

func TestDashboardWSIncrementalNodeUpdateCompressionAndSeriesSince(t *testing.T) {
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

	registerNode := func(name string) (string, ed25519.PrivateKey) {
		tokResp := doJSON(t, adminClient, http.MethodPost, ts.URL+"/api/nodes/registration-tokens", map[string]string{
			"name":       name,
			"group_name": "default",
		})
		defer tokResp.Body.Close()
		var tokBody struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(tokResp.Body).Decode(&tokBody)
		priv, pub := genAgentKey(t)
		regResp := doJSON(t, &http.Client{}, http.MethodPost, ts.URL+"/api/agent/register", proto.RegisterRequest{
			Token:        tokBody.Token,
			PublicKey:    pub,
			Hostname:     name,
			OS:           "linux",
			Arch:         "amd64",
			AgentVersion: "v0.2.5",
		})
		defer regResp.Body.Close()
		var rr proto.RegisterResponse
		_ = json.NewDecoder(regResp.Body).Decode(&rr)
		return rr.NodeID, priv
	}

	node1ID, node1Priv := registerNode("node-alpha")
	node2ID, _ := registerNode("node-beta")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Connect Dashboard WS requesting permessage-deflate compression.
	dashWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/dashboard/ws"
	dashWS, dashResp, err := websocket.Dial(ctx, dashWSURL, &websocket.DialOptions{
		HTTPClient:      adminClient,
		HTTPHeader:      http.Header{"Origin": []string{ts.URL}},
		CompressionMode: websocket.CompressionContextTakeover,
	})
	if err != nil {
		t.Fatalf("dashboard WS dial failed: %v", err)
	}
	defer dashWS.CloseNow()

	if ext := dashResp.Header.Get("Sec-WebSocket-Extensions"); !strings.Contains(ext, "permessage-deflate") {
		t.Fatalf("expected permessage-deflate negotiation, got Sec-WebSocket-Extensions=%q", ext)
	}

	// First frame must be full cluster_snapshot with both nodes.
	_, initRaw, err := dashWS.Read(ctx)
	if err != nil {
		t.Fatalf("read initial dashboard snapshot: %v", err)
	}
	var initMsg struct {
		Type  string     `json:"type"`
		Nodes []NodeView `json:"nodes"`
	}
	if err := json.Unmarshal(initRaw, &initMsg); err != nil {
		t.Fatalf("unmarshal initial snapshot: %v", err)
	}
	if initMsg.Type != "cluster_snapshot" || len(initMsg.Nodes) != 2 {
		t.Fatalf("expected cluster_snapshot with 2 nodes, got type=%q len=%d", initMsg.Type, len(initMsg.Nodes))
	}

	// Connect Agent 1 WS and authenticate.
	agentWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/agent/ws"
	agentWS, _, err := websocket.Dial(ctx, agentWSURL, nil)
	if err != nil {
		t.Fatalf("agent ws dial failed: %v", err)
	}
	defer agentWS.CloseNow()
	_, chRaw, err := agentWS.Read(ctx)
	if err != nil {
		t.Fatalf("read agent challenge: %v", err)
	}
	var ch proto.AgentAuthChallenge
	_ = json.Unmarshal(chRaw, &ch)
	authPayload, _ := proto.CanonicalAgentAuthPayload(node1ID, ch.Nonce)
	proofRaw, _ := json.Marshal(proto.AgentAuthProof{
		ProtocolVersion: proto.ProtocolVersion,
		NodeID:          node1ID,
		Signature:       base64.StdEncoding.EncodeToString(ed25519.Sign(node1Priv, authPayload)),
		AgentVersion:    "v0.2.5",
		OS:              "linux",
		Arch:            "amd64",
	})
	if err := agentWS.Write(ctx, websocket.MessageText, proofRaw); err != nil {
		t.Fatalf("write agent proof: %v", err)
	}

	// Drain agent-connect node_update frame.
	_, connFrame, err := dashWS.Read(ctx)
	if err != nil {
		t.Fatalf("read connect node_update: %v", err)
	}
	var connMsg struct {
		Type string    `json:"type"`
		Node *NodeView `json:"node"`
	}
	if err := json.Unmarshal(connFrame, &connMsg); err != nil {
		t.Fatalf("unmarshal connect node_update: %v", err)
	}
	if connMsg.Type != "node_update" || connMsg.Node == nil || connMsg.Node.ID != node1ID {
		t.Fatalf("expected node_update for %s on connect, got %s", node1ID, string(connFrame))
	}

	// Send two telemetry samples from Node 1.
	t1 := time.Now().Unix() - 4
	t2 := t1 + 2
	for _, sample := range []struct {
		ts  int64
		cpu float64
	}{{t1, 12.5}, {t2, 34.5}} {
		telRaw, _ := json.Marshal(proto.TelemetryReport{
			ProtocolVersion: proto.ProtocolVersion,
			NodeID:          node1ID,
			Timestamp:       sample.ts,
			Sys: &proto.SysMetrics{
				CPUPercent: sample.cpu,
				MemPercent: 50.0,
				Networks: []proto.NetMetric{
					{Interface: "eth0", RxBytesPerS: 100, TxBytesPerS: 200},
				},
			},
			Plugins: map[string]proto.PluginState{"sys": {Status: proto.StatusOnline}},
		})
		if err := agentWS.Write(ctx, websocket.MessageText, telRaw); err != nil {
			t.Fatalf("write telemetry: %v", err)
		}
		_, frame, err := dashWS.Read(ctx)
		if err != nil {
			t.Fatalf("read telemetry node_update: %v", err)
		}
		var upd struct {
			Type string    `json:"type"`
			Node *NodeView `json:"node"`
		}
		if err := json.Unmarshal(frame, &upd); err != nil {
			t.Fatalf("unmarshal telemetry node_update: %v", err)
		}
		if upd.Type != "node_update" || upd.Node == nil || upd.Node.ID != node1ID {
			t.Fatalf("expected incremental node_update for %s, got %s", node1ID, string(frame))
		}
		if strings.Contains(string(frame), node2ID) {
			t.Fatalf("incremental node_update must not include unrelated node %s", node2ID)
		}
		if upd.Node.Latest == nil || upd.Node.Latest.Sys == nil || upd.Node.Latest.Sys.CPUPercent != sample.cpu {
			t.Fatalf("unexpected telemetry payload in node_update: %+v", upd.Node.Latest)
		}
	}

	// Verify /api/nodes/{id}/series?range=15m&since=<t1> returns only the newer point t2.
	fullResp := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/nodes/"+node1ID+"/series?range=15m", nil)
	defer fullResp.Body.Close()
	var fullBody struct {
		Points []SeriesPoint `json:"points"`
	}
	_ = json.NewDecoder(fullResp.Body).Decode(&fullBody)
	if len(fullBody.Points) != 2 {
		t.Fatalf("expected 2 points in full 15m series, got %d", len(fullBody.Points))
	}

	incResp := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/nodes/"+node1ID+"/series?range=15m&since="+strconv.FormatInt(t1, 10), nil)
	defer incResp.Body.Close()
	if incResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for incremental series, got %d", incResp.StatusCode)
	}
	var incBody struct {
		Points []SeriesPoint `json:"points"`
	}
	_ = json.NewDecoder(incResp.Body).Decode(&incBody)
	if len(incBody.Points) != 1 || incBody.Points[0].Timestamp != t2 {
		t.Fatalf("expected 1 point at ts=%d for since=%d, got %+v", t2, t1, incBody.Points)
	}

	// Invalid since rejected with 400.
	badSince := doJSON(t, adminClient, http.MethodGet, ts.URL+"/api/nodes/"+node1ID+"/series?range=15m&since=abc", nil)
	badSince.Body.Close()
	if badSince.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid since param, got %d", badSince.StatusCode)
	}
}
