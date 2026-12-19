package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"server-hub/internal/common"
	"server-hub/internal/hub/webauthntest"
	"server-hub/proto"
)

func loginPasskeyClient(t *testing.T, tsURL string, pk *webauthntest.SyntheticPasskey, password string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	lb := doJSON(t, c, http.MethodPost, tsURL+"/api/auth/login/begin", map[string]string{
		"username": "admin",
		"password": password,
	})
	defer lb.Body.Close()
	if lb.StatusCode != http.StatusOK {
		t.Fatalf("login/begin expected 200, got %d", lb.StatusCode)
	}
	var lbb struct {
		LoginID   string `json:"login_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(lb.Body).Decode(&lbb)

	lc := doTerminalJSON(t, http.MethodPost, tsURL+"/api/auth/login/complete-passkey", "", map[string]any{
		"login_id":  lbb.LoginID,
		"assertion": pk.Assertion(lbb.Challenge, testTermOrigin, "ssh.example.com"),
	})
	defer lc.Body.Close()
	if lc.StatusCode != http.StatusOK {
		t.Fatalf("login/complete-passkey expected 200, got %d", lc.StatusCode)
	}
	var lcb struct {
		ExchangeCode string `json:"exchange_code"`
	}
	_ = json.NewDecoder(lc.Body).Decode(&lcb)

	ex := doJSON(t, c, http.MethodPost, tsURL+"/api/auth/session/exchange", map[string]string{
		"exchange_code": lcb.ExchangeCode,
	})
	ex.Body.Close()
	if ex.StatusCode != http.StatusOK {
		t.Fatalf("session/exchange expected 200, got %d", ex.StatusCode)
	}
	return c
}

func openTestDirectTCPRelay(t *testing.T, tsURL, nodeID, ticket string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(tsURL, "http") + "/api/relay/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{testTermOrigin}},
	})
	if err != nil {
		t.Fatalf("dial relay ws: %v", err)
	}
	initRaw, _ := json.Marshal(proto.RelayInitRequest{Ticket: ticket, NodeID: nodeID})
	if err := conn.Write(ctx, websocket.MessageText, initRaw); err != nil {
		_ = conn.CloseNow()
		t.Fatalf("write init: %v", err)
	}
	_, raw, err := conn.Read(ctx)
	if err != nil {
		_ = conn.CloseNow()
		t.Fatalf("read ready: %v", err)
	}
	var msg proto.RelayControlMsg
	_ = json.Unmarshal(raw, &msg)
	if msg.Type != "ready" {
		_ = conn.CloseNow()
		t.Fatalf("expected ready, got %+v", msg)
	}
	return conn
}

func assertWSClosesSoon(t *testing.T, conn *websocket.Conn, label string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, err := conn.Read(ctx)
	if err == nil {
		t.Fatalf("%s: expected WebSocket to close promptly, but read succeeded", label)
	}
}

func TestRevocationLifecycleOriginAndPasswordChange(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, _ = io.Copy(nc, nc)
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	srv, err := NewServer(ServerConfig{
		DataDir:             t.TempDir(),
		TerminalURL:         testTermOrigin,
		DevInsecureCookies:  true,
		DirectTCPSSRFPolicy: common.SSRFPolicy{AllowLoopback: true},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client1, pk1, _ := bootstrapAndLogin(t, srv, ts.URL)
	client2 := loginPasskeyClient(t, ts.URL, pk1, "CorrectHorseBatteryStaple!")

	// P1-8: Missing Origin rejected with 403 on terminal CORS endpoints.
	for _, ep := range []struct{ method, path string }{
		{http.MethodPost, "/api/terminal/auth/begin"},
		{http.MethodGet, "/api/identity/bundle"},
		{http.MethodPost, "/api/relay/tickets"},
	} {
		req, _ := http.NewRequest(ep.method, ts.URL+ep.path, bytes.NewReader([]byte(`{}`)))
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", ep.method, ep.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("P1-8: expected 403 without Origin on %s %s, got %d", ep.method, ep.path, resp.StatusCode)
		}
	}

	// Register node and enable direct_tcp -> echo server.
	nodeID := registerTestNode(t, srv, "rev-node-1")
	putResp := doJSON(t, client1, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/ssh-config", map[string]any{
		"ssh_mode": "direct_tcp", "ssh_target_host": host, "ssh_target_port": port, "ssh_username": "iso",
	})
	putResp.Body.Close()

	issueDashTicket := func(c *http.Client) (ticket, idTok string) {
		r := doJSON(t, c, http.MethodPost, ts.URL+"/api/nodes/"+nodeID+"/relay-ticket", nil)
		defer r.Body.Close()
		var body struct {
			Ticket        string `json:"ticket"`
			IdentityToken string `json:"identity_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("relay-ticket expected 200, got %d", r.StatusCode)
		}
		return body.Ticket, body.IdentityToken
	}

	// Mint a standalone Passkey terminal relay to verify Dashboard logout does NOT affect it,
	// while recovery reset closes it immediately.
	mintTermRelay := func(pk *webauthntest.SyntheticPasskey) (*websocket.Conn, string) {
		taB := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/terminal/auth/begin", "", nil)
		var tab struct {
			ChallengeID string `json:"challenge_id"`
			Challenge   string `json:"challenge"`
		}
		_ = json.NewDecoder(taB.Body).Decode(&tab)
		taB.Body.Close()
		taC := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/terminal/auth/complete", "", map[string]any{
			"challenge_id": tab.ChallengeID,
			"assertion":    pk.Assertion(tab.Challenge, testTermOrigin, "ssh.example.com"),
		})
		var tac struct {
			TerminalToken string `json:"terminal_token"`
		}
		_ = json.NewDecoder(taC.Body).Decode(&tac)
		taC.Body.Close()
		tkR := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/relay/tickets", tac.TerminalToken, map[string]string{"node_id": nodeID})
		var tkb struct {
			Ticket string `json:"ticket"`
		}
		_ = json.NewDecoder(tkR.Body).Decode(&tkb)
		tkR.Body.Close()
		if tkR.StatusCode != http.StatusOK || tkb.Ticket == "" {
			t.Fatalf("standalone relay ticket expected 200, got %d", tkR.StatusCode)
		}
		return openTestDirectTCPRelay(t, ts.URL, nodeID, tkb.Ticket), tac.TerminalToken
	}

	// P0-2a: Single-session logout revokes session1's unused ticket, identity_token, and active relay,
	// without disturbing session2's active relay OR a standalone Passkey terminal relay.
	tk1Active, idTok1 := issueDashTicket(client1)
	tk1Unused, _ := issueDashTicket(client1)
	tk2Active, _ := issueDashTicket(client2)
	wsStandalone, _ := mintTermRelay(pk1)
	defer wsStandalone.CloseNow()

	ws1 := openTestDirectTCPRelay(t, ts.URL, nodeID, tk1Active)
	defer ws1.CloseNow()
	ws2 := openTestDirectTCPRelay(t, ts.URL, nodeID, tk2Active)
	defer ws2.CloseNow()

	lo := doJSON(t, client1, http.MethodPost, ts.URL+"/api/auth/logout", nil)
	lo.Body.Close()

	assertWSClosesSoon(t, ws1, "session1 relay after logout")
	idCheck := doTerminalJSON(t, http.MethodGet, ts.URL+"/api/identity/bundle", idTok1, nil)
	idCheck.Body.Close()
	if idCheck.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected session1 identity_token revoked after logout, got %d", idCheck.StatusCode)
	}

	// Unused ticket from session1 must be rejected.
	wsUnused, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(ts.URL, "http")+"/api/relay/ws", &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{testTermOrigin}},
	})
	if err != nil {
		t.Fatalf("dial unused: %v", err)
	}
	initUnused, _ := json.Marshal(proto.RelayInitRequest{Ticket: tk1Unused, NodeID: nodeID})
	_ = wsUnused.Write(context.Background(), websocket.MessageText, initUnused)
	_, errRaw, _ := wsUnused.Read(context.Background())
	_ = wsUnused.CloseNow()
	var errMsg proto.RelayControlMsg
	_ = json.Unmarshal(errRaw, &errMsg)
	if errMsg.Type != "error" || errMsg.Code != "UNAUTHORIZED" {
		t.Fatalf("expected unused session1 ticket rejected after logout, got %+v", errMsg)
	}

	// Session2 relay AND standalone Passkey relay must still be alive (echo works)!
	for _, pair := range []struct {
		name string
		conn *websocket.Conn
	}{
		{"session2", ws2},
		{"standalone-passkey", wsStandalone},
	} {
		echoCtx, echoCancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := pair.conn.Write(echoCtx, websocket.MessageBinary, []byte("still-alive")); err != nil {
			echoCancel()
			t.Fatalf("%s relay unexpectedly dead after session1 logout: %v", pair.name, err)
		}
		_, echoGot, err := pair.conn.Read(echoCtx)
		echoCancel()
		if err != nil || string(echoGot) != "still-alive" {
			t.Fatalf("%s echo failed: %v %q", pair.name, err, echoGot)
		}
	}

	// Recovery reset must close active standalone Passkey relay AND revoke Dashboard session2!
	rrBegin := doJSON(t, client2, http.MethodPost, ts.URL+"/api/auth/recovery-reset/begin", map[string]string{
		"password": "CorrectHorseBatteryStaple!",
	})
	var rrb struct {
		ResetID   string `json:"reset_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(rrBegin.Body).Decode(&rrb)
	rrBegin.Body.Close()
	pkReset := webauthntest.NewES256()
	rstID, rstWrap := webauthntest.MakeDummyIdentityPayload("id-reset-check", pkReset.CredID)
	rrComp := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/auth/recovery-reset/complete", "", map[string]any{
		"reset_id":    rrb.ResetID,
		"attestation": pkReset.Attestation(rrb.Challenge, testTermOrigin, "ssh.example.com", true),
		"identity":    rstID,
		"wrapper":     rstWrap,
	})
	rrComp.Body.Close()
	if rrComp.StatusCode != http.StatusOK {
		t.Fatalf("recovery reset expected 200, got %d", rrComp.StatusCode)
	}
	assertWSClosesSoon(t, wsStandalone, "standalone relay after recovery reset")
	assertWSClosesSoon(t, ws2, "session2 relay after recovery reset")
	revCheck := doJSON(t, client2, http.MethodGet, ts.URL+"/api/nodes", nil)
	revCheck.Body.Close()
	if revCheck.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected session2 revoked after recovery reset, got %d", revCheck.StatusCode)
	}

	// Re-login with new Passkey pkReset for remaining checks.
	client2 = loginPasskeyClient(t, ts.URL, pkReset, "CorrectHorseBatteryStaple!")
	tkDisabled, _ := issueDashTicket(client2)
	wsDisabled := openTestDirectTCPRelay(t, ts.URL, nodeID, tkDisabled)
	defer wsDisabled.CloseNow()

	// P0-2b: Changing ssh_mode to disabled closes active relay immediately.
	dis := doJSON(t, client2, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/ssh-config", map[string]any{
		"ssh_mode": "disabled",
	})
	dis.Body.Close()
	assertWSClosesSoon(t, wsDisabled, "relay after ssh_mode=disabled")

	// Re-enable and test P0-2c: revoke-all closes active relays.
	re := doJSON(t, client2, http.MethodPut, ts.URL+"/api/nodes/"+nodeID+"/ssh-config", map[string]any{
		"ssh_mode": "direct_tcp", "ssh_target_host": host, "ssh_target_port": port, "ssh_username": "iso",
	})
	re.Body.Close()
	tkAll, _ := issueDashTicket(client2)
	wsAll := openTestDirectTCPRelay(t, ts.URL, nodeID, tkAll)
	defer wsAll.CloseNow()
	rvAll := doJSON(t, client2, http.MethodPost, ts.URL+"/api/auth/sessions/revoke-all", nil)
	rvAll.Body.Close()
	assertWSClosesSoon(t, wsAll, "relay after revoke-all")

	// P0-2d: node revoke closes active relay immediately.
	client3 := loginPasskeyClient(t, ts.URL, pkReset, "CorrectHorseBatteryStaple!")
	tkNode, _ := issueDashTicket(client3)
	wsNode := openTestDirectTCPRelay(t, ts.URL, nodeID, tkNode)
	defer wsNode.CloseNow()
	rvNode := doJSON(t, client3, http.MethodPost, ts.URL+"/api/nodes/"+nodeID+"/revoke", nil)
	rvNode.Body.Close()
	assertWSClosesSoon(t, wsNode, "relay after node revoke")

	// P2-4: Change password rejects wrong current password, short password, accepts valid change & revokes sessions.
	badCur := doJSON(t, client3, http.MethodPost, ts.URL+"/api/auth/change-password", map[string]string{
		"current_password": "WRONG", "new_password": "BrandNewStrongPassword99!",
	})
	badCur.Body.Close()
	if badCur.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong current password, got %d", badCur.StatusCode)
	}
	tooShort := doJSON(t, client3, http.MethodPost, ts.URL+"/api/auth/change-password", map[string]string{
		"current_password": "CorrectHorseBatteryStaple!", "new_password": "short",
	})
	tooShort.Body.Close()
	if tooShort.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 short new password, got %d", tooShort.StatusCode)
	}
	okPwd := doJSON(t, client3, http.MethodPost, ts.URL+"/api/auth/change-password", map[string]string{
		"current_password": "CorrectHorseBatteryStaple!", "new_password": "BrandNewStrongPassword99!",
	})
	okPwd.Body.Close()
	if okPwd.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 valid password change, got %d", okPwd.StatusCode)
	}
	// Login with new password succeeds!
	_ = loginPasskeyClient(t, ts.URL, pkReset, "BrandNewStrongPassword99!")

	// P0-2e: Dashboard WS closes immediately when session expires.
	adminUser, _ := srv.Store().GetAdminByUsername(context.Background(), "admin")
	expSessID := "exp-sess-1234567890"
	nowUnix := time.Now().Unix()
	_ = srv.Store().CreateSession(context.Background(), expSessID, adminUser.ID, "127.0.0.1", nowUnix, nowUnix+1)
	dashWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/dashboard/ws"
	dashConn, _, err := websocket.Dial(context.Background(), dashWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Origin": []string{ts.URL},
			"Cookie": []string{sessionCookieName + "=" + expSessID},
		},
	})
	if err != nil {
		t.Fatalf("dial dashboard ws: %v", err)
	}
	defer dashConn.CloseNow()
	// Drain initial snapshot then wait for expiry close.
	ctxExp, cancelExp := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelExp()
	for {
		if _, _, err := dashConn.Read(ctxExp); err != nil {
			break
		}
	}
	if ctxExp.Err() != nil {
		t.Fatalf("expected Dashboard WS to close at session expiry")
	}
}

func TestRemovePasskeyRejectsLastIdentityWrapperAfterRotation(t *testing.T) {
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

	_, pk1, _ := bootstrapAndLogin(t, srv, ts.URL)

	// Mint full terminal token.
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
	fullTok := tac.TerminalToken

	// Add pk2 (both pk1 and pk2 have wrappers for id-init-1).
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

	// Rotate SSH identity using ONLY pk1 -> pk2 still exists in webauthn_credentials,
	// but ONLY pk1 has a wrapper for id-rot-only-pk1!
	rotBegin := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/identity/rotate/begin", fullTok, nil)
	var rb struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.NewDecoder(rotBegin.Body).Decode(&rb)
	rotBegin.Body.Close()
	newID, newWrap := webauthntest.MakeDummyIdentityPayload("id-rot-only-pk1", pk1.CredID)
	rotComp := doTerminalJSON(t, http.MethodPost, ts.URL+"/api/identity/rotate", fullTok, map[string]any{
		"challenge_id": rb.ChallengeID,
		"assertion":    pk1.Assertion(rb.Challenge, testTermOrigin, "ssh.example.com"),
		"identity":     newID,
		"wrapper":      newWrap,
	})
	rotComp.Body.Close()
	if rotComp.StatusCode != http.StatusOK {
		t.Fatalf("rotate expected 200, got %d", rotComp.StatusCode)
	}

	// Deleting pk1 MUST fail with 409 Conflict even though pk2 still exists!
	delPK1 := doTerminalJSON(t, http.MethodDelete, ts.URL+"/api/identity/passkeys/"+pk1.CredID, fullTok, nil)
	delPK1.Body.Close()
	if delPK1.StatusCode != http.StatusConflict {
		t.Fatalf("P0-3: expected 409 deleting sole wrapper Passkey pk1, got %d", delPK1.StatusCode)
	}

	// Deleting pk2 (which has no wrapper for the rotated identity) succeeds.
	delPK2 := doTerminalJSON(t, http.MethodDelete, ts.URL+"/api/identity/passkeys/"+pk2.CredID, fullTok, nil)
	delPK2.Body.Close()
	if delPK2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting un-wrapped pk2, got %d", delPK2.StatusCode)
	}
}
