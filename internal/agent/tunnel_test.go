package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"server-hub/internal/wasmssh"
	"server-hub/proto"
)

func genEd25519Key(t *testing.T) (ed25519.PrivateKey, []byte, ssh.PublicKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test-device")
	if err != nil {
		t.Fatalf("marshal priv: %v", err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("ssh pub: %v", err)
	}
	return priv, pem.EncodeToMemory(block), pub, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func TestAgentTunnelGateRejectionsAndHappyPath(t *testing.T) {
	// Local counting TCP echo server pretending to be 127.0.0.1:22.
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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	agentPriv, _, _, _ := genEd25519Key(t)
	_, devPEM, devPub, devAuthLine := genEd25519Key(t)
	_, roguePEM, _, _ := genEd25519Key(t)

	authFile := filepath.Join(t.TempDir(), "authorized_devices.pub")
	if err := os.WriteFile(authFile, []byte(devAuthLine+"\n"), 0600); err != nil {
		t.Fatalf("write auth devices: %v", err)
	}

	var dialCount atomic.Int32
	baseCfg := &Config{
		NodeID:                "nas-01",
		EnableSSHTunnel:       false,
		AuthorizedDevicesPath: authFile,
		SSHLocalAddr:          ln.Addr().String(),
		MaxSSHTunnels:         2,
	}

	// 1. Default disabled -> HandleOffer fails before dialing.
	tmDisabled := NewTunnelManager(baseCfg, agentPriv)
	tmDisabled.onDialAttempt = func(string) { dialCount.Add(1) }
	if err := tmDisabled.HandleOffer(context.Background(), proto.TunnelOffer{Type: "tunnel_offer", SessionID: "s1"}); err == nil {
		t.Fatalf("expected disabled tunnel offer to fail")
	}
	if dialCount.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: dialed local sshd while disabled")
	}

	// 2. Unit-test VerifyProof: cross-node, expired, replay, untrusted device key.
	cfgEnabled := *baseCfg
	cfgEnabled.EnableSSHTunnel = true
	now := time.Unix(1797650000, 0)
	tm := NewTunnelManager(&cfgEnabled, agentPriv)
	tm.nowFn = func() time.Time { return now }
	tm.onDialAttempt = func(string) { dialCount.Add(1) }

	ch := proto.TunnelAuthChallenge{
		NodeID:    "nas-01",
		Purpose:   proto.TunnelAuthPurpose,
		SessionID: "sess-1",
		Challenge: "nonce-abc",
		ExpiresAt: now.Add(15 * time.Second).Unix(),
	}
	validSig, err := wasmssh.SignTunnelChallenge(devPEM, nil, ch)
	if err != nil {
		t.Fatalf("sign valid challenge: %v", err)
	}
	rogueSig, _ := wasmssh.SignTunnelChallenge(roguePEM, nil, ch)

	// Untrusted device key rejected.
	if err := tm.VerifyProof(ch, &proto.TunnelAuthProof{
		NodeID: ch.NodeID, Purpose: ch.Purpose, SessionID: ch.SessionID, Challenge: ch.Challenge, ExpiresAt: ch.ExpiresAt, Signature: rogueSig,
	}, []ssh.PublicKey{devPub}); err == nil {
		t.Fatalf("expected untrusted device key to fail")
	}

	// Cross-node proof rejected.
	if err := tm.VerifyProof(ch, &proto.TunnelAuthProof{
		NodeID: "nas-OTHER", Purpose: ch.Purpose, SessionID: ch.SessionID, Challenge: ch.Challenge, ExpiresAt: ch.ExpiresAt, Signature: validSig,
	}, []ssh.PublicKey{devPub}); err == nil {
		t.Fatalf("expected cross-node proof to fail")
	}

	// Valid proof succeeds once, then REPLAY fails!
	validProof := &proto.TunnelAuthProof{
		NodeID: ch.NodeID, Purpose: ch.Purpose, SessionID: ch.SessionID, Challenge: ch.Challenge, ExpiresAt: ch.ExpiresAt, Signature: validSig,
	}
	if err := tm.VerifyProof(ch, validProof, []ssh.PublicKey{devPub}); err != nil {
		t.Fatalf("expected valid proof to succeed: %v", err)
	}
	if err := tm.VerifyProof(ch, validProof, []ssh.PublicKey{devPub}); err == nil {
		t.Fatalf("expected replayed challenge to fail")
	}

	// Expired challenge rejected.
	expiredCh := ch
	expiredCh.Challenge = "nonce-expired"
	expiredCh.ExpiresAt = now.Add(-1 * time.Second).Unix()
	expSig, _ := wasmssh.SignTunnelChallenge(devPEM, nil, expiredCh)
	if err := tm.VerifyProof(expiredCh, &proto.TunnelAuthProof{
		NodeID: expiredCh.NodeID, Purpose: expiredCh.Purpose, SessionID: expiredCh.SessionID, Challenge: expiredCh.Challenge, ExpiresAt: expiredCh.ExpiresAt, Signature: expSig,
	}, []ssh.PublicKey{devPub}); err == nil {
		t.Fatalf("expected expired challenge to fail")
	}

	// 3. End-to-end HandleOffer with mock hub relay WS: valid device key connects & proxies binary bytes.
	echoResult := make(chan []byte, 1)
	mockHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")
		ctx := r.Context()

		chRaw, _ := json.Marshal(proto.AgentAuthChallenge{ProtocolVersion: 1, Nonce: "hub-nonce-1"})
		_ = conn.Write(ctx, websocket.MessageText, chRaw)
		_, _, _ = conn.Read(ctx) // proof

		_, ctrlRaw, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var ctrl proto.RelayControlMsg
		_ = json.Unmarshal(ctrlRaw, &ctrl)
		if ctrl.Type != "tunnel_challenge" || ctrl.Challenge == nil {
			t.Errorf("expected tunnel_challenge, got %+v", ctrl)
			return
		}
		sig, _ := wasmssh.SignTunnelChallenge(devPEM, nil, *ctrl.Challenge)
		authMsg, _ := json.Marshal(proto.RelayControlMsg{
			Type: "tunnel_auth",
			Proof: &proto.TunnelAuthProof{
				NodeID: ctrl.Challenge.NodeID, Purpose: ctrl.Challenge.Purpose,
				SessionID: ctrl.Challenge.SessionID, Challenge: ctrl.Challenge.Challenge,
				ExpiresAt: ctrl.Challenge.ExpiresAt, Signature: sig,
			},
		})
		_ = conn.Write(ctx, websocket.MessageText, authMsg)

		_, readyRaw, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var readyMsg proto.RelayControlMsg
		_ = json.Unmarshal(readyRaw, &readyMsg)
		if readyMsg.Type != "ready" {
			t.Errorf("expected ready, got %+v", readyMsg)
			return
		}
		payload := []byte("SSH-2.0-tunnel-ok-\xff")
		_ = conn.Write(ctx, websocket.MessageBinary, payload)
		_, got, _ := conn.Read(ctx)
		echoResult <- got
	}))
	defer mockHub.Close()

	cfgEnabled.HubURL = mockHub.URL
	cfgEnabled.AllowInsecureHTTP = true
	tm2 := NewTunnelManager(&cfgEnabled, agentPriv)
	tm2.onDialAttempt = func(string) { dialCount.Add(1) }
	if err := tm2.HandleOffer(context.Background(), proto.TunnelOffer{Type: "tunnel_offer", SessionID: "sess-live"}); err != nil {
		t.Fatalf("HandleOffer happy path failed: %v", err)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected exactly 1 local dial after valid authorization, got %d", dialCount.Load())
	}
	got := <-echoResult
	if !bytes.Equal(got, []byte("SSH-2.0-tunnel-ok-\xff")) {
		t.Fatalf("binary echo mismatch: %q", got)
	}

	// Revoking the device key from authorized_devices.pub prevents any further dial without restart!
	_ = os.WriteFile(authFile, []byte("# revoked all devices\n"), 0600)
	if err := tm2.HandleOffer(context.Background(), proto.TunnelOffer{Type: "tunnel_offer", SessionID: "sess-revoked"}); err == nil {
		t.Fatalf("expected revoked device file to block tunnel")
	}
	if dialCount.Load() != 1 {
		t.Fatalf("SECURITY FAILURE: dialed after device key revocation")
	}

	// Non-loopback ssh_local_addr must be refused.
	if _, err := ValidateLoopbackAddr("10.0.0.5:22"); err == nil {
		t.Fatalf("expected non-loopback ssh_local_addr rejected")
	}
	_ = base64.StdEncoding // keep import clean if needed
}

func TestAgentTunnelAcceptsRSAAuthorizedDeviceKey(t *testing.T) {
	agentPriv, _, _, _ := genEd25519Key(t)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa key: %v", err)
	}
	rsaBlock, err := ssh.MarshalPrivateKey(rsaPriv, "rsa-device")
	if err != nil {
		t.Fatalf("marshal rsa priv: %v", err)
	}
	rsaPEM := pem.EncodeToMemory(rsaBlock)
	rsaPub, err := ssh.NewPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatalf("rsa pub: %v", err)
	}
	rsaAuthLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaPub)))

	authFile := filepath.Join(t.TempDir(), "authorized_devices.pub")
	if err := os.WriteFile(authFile, []byte(rsaAuthLine+"\n"), 0600); err != nil {
		t.Fatalf("write auth devices: %v", err)
	}
	keys, err := loadAuthorizedDeviceKeys(authFile)
	if err != nil {
		t.Fatalf("loadAuthorizedDeviceKeys failed for RSA key: %v", err)
	}
	if len(keys) != 1 || keys[0].Type() != ssh.KeyAlgoRSA {
		t.Fatalf("expected 1 ssh-rsa key loaded, got %+v", keys)
	}

	now := time.Unix(1797650000, 0)
	tm := NewTunnelManager(&Config{NodeID: "nas-rsa"}, agentPriv)
	tm.nowFn = func() time.Time { return now }
	ch := proto.TunnelAuthChallenge{
		NodeID:    "nas-rsa",
		Purpose:   proto.TunnelAuthPurpose,
		SessionID: "sess-rsa",
		Challenge: "rsa-nonce-123",
		ExpiresAt: now.Add(15 * time.Second).Unix(),
	}
	sig, err := wasmssh.SignTunnelChallenge(rsaPEM, nil, ch)
	if err != nil {
		t.Fatalf("SignTunnelChallenge RSA failed: %v", err)
	}
	if err := tm.VerifyProof(ch, &proto.TunnelAuthProof{
		NodeID: ch.NodeID, Purpose: ch.Purpose, SessionID: ch.SessionID, Challenge: ch.Challenge, ExpiresAt: ch.ExpiresAt, Signature: sig,
	}, keys); err != nil {
		t.Fatalf("VerifyProof RSA failed: %v", err)
	}
}
