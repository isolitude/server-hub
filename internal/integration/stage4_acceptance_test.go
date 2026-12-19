package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"server-hub/internal/agent"
	"server-hub/internal/common"
	"server-hub/internal/hub"
	"server-hub/internal/wasmssh"
	"server-hub/proto"
)

func startEchoSSHD(t *testing.T, authUserPub ssh.PublicKey) (addr string, hostPub ssh.PublicKey, hostFP string) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	hostPub = hostSigner.PublicKey()
	hostFP = ssh.FingerprintSHA256(hostPub)

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), authUserPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sshd: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				sc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for r := range rqs {
							if r.Type == "pty-req" || r.Type == "shell" {
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								if r.Type == "shell" {
									go func() {
										_, _ = io.Copy(ch, ch)
										_ = ch.CloseWrite()
									}()
								}
							} else if r.WantReply {
								_ = r.Reply(false, nil)
							}
						}
					}()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), hostPub, hostFP
}

func genPEMAndPub(t *testing.T) ([]byte, ssh.PublicKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	blk, _ := ssh.MarshalPrivateKey(priv, "test")
	pub, _ := ssh.NewPublicKey(priv.Public())
	return pem.EncodeToMemory(blk), pub, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func TestStage4AcceptanceRelayCORSAndDirectTCPAndAgentTunnel(t *testing.T) {
	const termOrigin = "https://ssh.example.com"

	// SSH login key and separate device authorization key (route B separation).
	userPEM, userPub, _ := genPEMAndPub(t)
	devPEM, _, devPubLine := genPEMAndPub(t)
	sshAddr, _, sshFP := startEchoSSHD(t, userPub)
	host, portStr, _ := net.SplitHostPort(sshAddr)
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	// --- Part A: Strict SSRF policy blocks loopback direct_tcp targets ---
	hStrict, err := hub.NewServer(hub.ServerConfig{
		DataDir:             t.TempDir(),
		TerminalURL:         termOrigin,
		DevInsecureCookies:  true,
		DirectTCPSSRFPolicy: common.SSRFPolicy{}, // strictly blocks loopback/metadata/private
	})
	if err != nil {
		t.Fatalf("NewServer strict: %v", err)
	}
	defer hStrict.Close()
	tsStrict := httptest.NewServer(hStrict.Handler())
	defer tsStrict.Close()
	adminStrict := bootstrapHub(t, hStrict, tsStrict.URL)

	// Register node and configure direct_tcp -> 127.0.0.1:<port>.
	_, pub1 := genEd25519Pub(t)
	tr := postJSON(t, adminStrict, tsStrict.URL+"/api/nodes/registration-tokens", map[string]string{"name": "strict-box", "group_name": "cloud"})
	var tb struct{ Token string `json:"token"` }
	_ = json.NewDecoder(tr.Body).Decode(&tb)
	tr.Body.Close()
	rr := postJSON(t, &http.Client{}, tsStrict.URL+"/api/agent/register", proto.RegisterRequest{Token: tb.Token, PublicKey: pub1})
	var nStrict proto.RegisterResponse
	_ = json.NewDecoder(rr.Body).Decode(&nStrict)
	rr.Body.Close()

	putReq, _ := http.NewRequest(http.MethodPut, tsStrict.URL+"/api/nodes/"+nStrict.NodeID+"/ssh-config", bytes.NewReader([]byte(`{"ssh_mode":"direct_tcp","ssh_target_host":"127.0.0.1","ssh_target_port":`+portStr+`}`)))
	putReq.Header.Set("Content-Type", "application/json")
	putResp, _ := adminStrict.Do(putReq)
	putResp.Body.Close()

	// CORS rejects evil Origin on /api/relay/tickets.
	evilReq, _ := http.NewRequest(http.MethodPost, tsStrict.URL+"/api/relay/tickets", bytes.NewReader([]byte(`{}`)))
	evilReq.Header.Set("Origin", "https://evil.example.com")
	evilResp, _ := http.DefaultClient.Do(evilReq)
	evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Origin on /api/relay/tickets, got %d", evilResp.StatusCode)
	}

	tkResp := postJSON(t, adminStrict, tsStrict.URL+"/api/nodes/"+nStrict.NodeID+"/relay-ticket", nil)
	var tkBody struct{ Ticket string `json:"ticket"` }
	_ = json.NewDecoder(tkResp.Body).Decode(&tkBody)
	tkResp.Body.Close()

	relayWSURL := "ws" + strings.TrimPrefix(tsStrict.URL, "http") + "/api/relay/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsBlocked, _, err := websocket.Dial(ctx, relayWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{termOrigin}},
	})
	if err != nil {
		t.Fatalf("dial relay ws: %v", err)
	}
	initRaw, _ := json.Marshal(proto.RelayInitRequest{Ticket: tkBody.Ticket, NodeID: nStrict.NodeID})
	_ = wsBlocked.Write(ctx, websocket.MessageText, initRaw)
	_, errRaw, _ := wsBlocked.Read(ctx)
	var errMsg proto.RelayControlMsg
	_ = json.Unmarshal(errRaw, &errMsg)
	_ = wsBlocked.Close(websocket.StatusNormalClosure, "done")
	if errMsg.Type != "error" || errMsg.Code != "DIRECT_DIAL_FAILED" {
		t.Fatalf("SECURITY FAILURE: strict SSRF policy did not block loopback direct_tcp: %+v", errMsg)
	}

	// Single-use ticket replay must fail!
	wsReplay, _, _ := websocket.Dial(ctx, relayWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{termOrigin}},
	})
	_ = wsReplay.Write(ctx, websocket.MessageText, initRaw)
	_, repRaw, _ := wsReplay.Read(ctx)
	var repMsg proto.RelayControlMsg
	_ = json.Unmarshal(repRaw, &repMsg)
	_ = wsReplay.Close(websocket.StatusNormalClosure, "done")
	if repMsg.Type != "error" || repMsg.Code != "UNAUTHORIZED" {
		t.Fatalf("expected replayed relay ticket rejected with UNAUTHORIZED, got %+v", repMsg)
	}

	// --- Part B: Allowlisted direct_tcp AND full agent_tunnel end-to-end ---
	hAllow, err := hub.NewServer(hub.ServerConfig{
		DataDir:             t.TempDir(),
		TerminalURL:         termOrigin,
		DevInsecureCookies:  true,
		DirectTCPSSRFPolicy: common.SSRFPolicy{AllowLoopback: true},
	})
	if err != nil {
		t.Fatalf("NewServer allow: %v", err)
	}
	defer hAllow.Close()
	tsAllow := httptest.NewServer(hAllow.Handler())
	defer tsAllow.Close()
	adminAllow := bootstrapHub(t, hAllow, tsAllow.URL)

	// Register node & configure direct_tcp -> echo sshd.
	tokA := postJSON(t, adminAllow, tsAllow.URL+"/api/nodes/registration-tokens", map[string]string{"name": "mux-node", "group_name": "nas"})
	var tbA struct{ Token string `json:"token"` }
	_ = json.NewDecoder(tokA.Body).Decode(&tbA)
	tokA.Body.Close()

	agentCfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	regA, err := agent.Register(ctx, agent.RegisterOptions{
		HubURL:            tsAllow.URL,
		ConfigPath:        agentCfgPath,
		Plugins:           []string{"sys"},
		Token:             tbA.Token,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("agent.Register: %v", err)
	}

	// First test direct_tcp happy path.
	putDirect, _ := http.NewRequest(http.MethodPut, tsAllow.URL+"/api/nodes/"+regA.NodeID+"/ssh-config",
		bytes.NewReader([]byte(`{"ssh_mode":"direct_tcp","ssh_target_host":"`+host+`","ssh_target_port":`+portStr+`}`)))
	putDirect.Header.Set("Content-Type", "application/json")
	pdR, _ := adminAllow.Do(putDirect)
	pdR.Body.Close()

	tkDirectR := postJSON(t, adminAllow, tsAllow.URL+"/api/nodes/"+regA.NodeID+"/relay-ticket", nil)
	var tkDirect struct{ Ticket string `json:"ticket"` }
	_ = json.NewDecoder(tkDirectR.Body).Decode(&tkDirect)
	tkDirectR.Body.Close()

	wsAllowURL := "ws" + strings.TrimPrefix(tsAllow.URL, "http") + "/api/relay/ws"
	wsDir, _, err := websocket.Dial(ctx, wsAllowURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{termOrigin}},
	})
	if err != nil {
		t.Fatalf("dial direct_tcp relay: %v", err)
	}
	initDir, _ := json.Marshal(proto.RelayInitRequest{Ticket: tkDirect.Ticket, NodeID: regA.NodeID})
	_ = wsDir.Write(ctx, websocket.MessageText, initDir)
	_, readyDirRaw, _ := wsDir.Read(ctx)
	var readyDir proto.RelayControlMsg
	_ = json.Unmarshal(readyDirRaw, &readyDir)
	if readyDir.Type != "ready" || readyDir.Mode != "direct_tcp" {
		t.Fatalf("expected direct_tcp ready, got %+v", readyDir)
	}

	// Perform full SSHv2 handshake + host key verification + UTF-8 echo over the blind relay!
	gotCh := make(chan string, 4)
	dirSess, err := wasmssh.DialConn(ctx, websocket.NetConn(ctx, wsDir, websocket.MessageBinary), wasmssh.ConnectConfig{
		NodeID:        regA.NodeID,
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), userPEM...),
		PromptHostKey: func(_ context.Context, info wasmssh.HostKeyInfo) (bool, error) {
			return info.Fingerprint == sshFP, nil
		},
		OnStdout: func(b []byte) { gotCh <- string(b) },
	})
	if err != nil {
		t.Fatalf("direct_tcp SSH DialConn failed: %v", err)
	}
	_ = dirSess.Write([]byte("你好-direct\n"))
	got := <-gotCh
	if !strings.Contains(got, "你好-direct") {
		t.Fatalf("unexpected direct_tcp echo: %q", got)
	}
	_ = dirSess.Close()

	// Now switch node to agent_tunnel, configure Agent local policy + authorized_devices.pub, and test full tunnel!
	authDevPath := filepath.Join(t.TempDir(), "authorized_devices.pub")
	_ = os.WriteFile(authDevPath, []byte(devPubLine+"\n"), 0600)
	agCfg, _ := agent.LoadConfig(agentCfgPath)
	agCfg.AllowInsecureHTTP = true
	agCfg.EnableSSHTunnel = true
	agCfg.AuthorizedDevicesPath = authDevPath
	agCfg.SSHLocalAddr = sshAddr
	agCfg.SampleIntervalSec = 1
	privKey, _, _ := agent.EnsureIdentityKey(agCfg.IdentityKeyPath)

	mon := agent.NewMonitor(agCfg, privKey)
	agCtx, agCancel := context.WithCancel(context.Background())
	defer agCancel()
	go func() { _ = mon.Run(agCtx) }()

	// Wait for agent online on Hub.
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) {
		if _, connected := hAllow.Registry().GetNodeLatest(regA.NodeID); connected {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	putTun, _ := http.NewRequest(http.MethodPut, tsAllow.URL+"/api/nodes/"+regA.NodeID+"/ssh-config",
		bytes.NewReader([]byte(`{"ssh_mode":"agent_tunnel"}`)))
	putTun.Header.Set("Content-Type", "application/json")
	ptR, _ := adminAllow.Do(putTun)
	ptR.Body.Close()

	tkTunR := postJSON(t, adminAllow, tsAllow.URL+"/api/nodes/"+regA.NodeID+"/relay-ticket", nil)
	var tkTun struct{ Ticket string `json:"ticket"` }
	_ = json.NewDecoder(tkTunR.Body).Decode(&tkTun)
	tkTunR.Body.Close()

	wsTun, _, err := websocket.Dial(ctx, wsAllowURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{termOrigin}},
	})
	if err != nil {
		t.Fatalf("dial agent_tunnel relay: %v", err)
	}
	initTun, _ := json.Marshal(proto.RelayInitRequest{Ticket: tkTun.Ticket, NodeID: regA.NodeID})
	_ = wsTun.Write(ctx, websocket.MessageText, initTun)

	// Receive tunnel_challenge from Agent via blind Hub relay.
	_, chRaw, err := wsTun.Read(ctx)
	if err != nil {
		t.Fatalf("read tunnel_challenge: %v", err)
	}
	var chMsg proto.RelayControlMsg
	_ = json.Unmarshal(chRaw, &chMsg)
	if chMsg.Type != "tunnel_challenge" || chMsg.Challenge == nil {
		t.Fatalf("expected tunnel_challenge, got %+v", chMsg)
	}
	sig, err := wasmssh.SignTunnelChallenge(devPEM, nil, *chMsg.Challenge)
	if err != nil {
		t.Fatalf("sign device challenge: %v", err)
	}
	authMsg, _ := json.Marshal(proto.RelayControlMsg{
		Type: "tunnel_auth",
		Proof: &proto.TunnelAuthProof{
			NodeID: chMsg.Challenge.NodeID, Purpose: chMsg.Challenge.Purpose,
			SessionID: chMsg.Challenge.SessionID, Challenge: chMsg.Challenge.Challenge,
			ExpiresAt: chMsg.Challenge.ExpiresAt, Signature: sig,
		},
	})
	_ = wsTun.Write(ctx, websocket.MessageText, authMsg)

	_, readyTunRaw, err := wsTun.Read(ctx)
	if err != nil {
		t.Fatalf("read ready: %v", err)
	}
	var readyTun proto.RelayControlMsg
	_ = json.Unmarshal(readyTunRaw, &readyTun)
	if readyTun.Type != "ready" || readyTun.Mode != "agent_tunnel" {
		t.Fatalf("expected agent_tunnel ready, got %+v", readyTun)
	}

	gotTunCh := make(chan string, 4)
	tunSess, err := wasmssh.DialConn(ctx, websocket.NetConn(ctx, wsTun, websocket.MessageBinary), wasmssh.ConnectConfig{
		NodeID:        regA.NodeID,
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), userPEM...),
		PromptHostKey: func(_ context.Context, info wasmssh.HostKeyInfo) (bool, error) {
			return info.Fingerprint == sshFP, nil
		},
		OnStdout: func(b []byte) { gotTunCh <- string(b) },
	})
	if err != nil {
		t.Fatalf("agent_tunnel SSH DialConn failed: %v", err)
	}
	_ = tunSess.Write([]byte("你好-tunnel\n"))
	gotTun := <-gotTunCh
	if !strings.Contains(gotTun, "你好-tunnel") {
		t.Fatalf("unexpected agent_tunnel echo: %q", gotTun)
	}
	_ = tunSess.Close()
	_ = port
}
