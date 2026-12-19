package wasmssh

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"server-hub/proto"
)

type testKeypair struct {
	priv          ed25519.PrivateKey
	pub           ssh.PublicKey
	signer        ssh.Signer
	plainPEM      []byte
	encryptedPEM  []byte
	passphraseStr string
}

func generateTestKeypair(t *testing.T, passphrase string) testKeypair {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer from key: %v", err)
	}
	plainBlock, err := ssh.MarshalPrivateKey(priv, "test-plain")
	if err != nil {
		t.Fatalf("marshal plain key: %v", err)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test-enc", []byte(passphrase))
	if err != nil {
		t.Fatalf("marshal encrypted key: %v", err)
	}
	return testKeypair{
		priv:          priv,
		pub:           signer.PublicKey(),
		signer:        signer,
		plainPEM:      pem.EncodeToMemory(plainBlock),
		encryptedPEM:  pem.EncodeToMemory(encBlock),
		passphraseStr: passphrase,
	}
}

type testSSHServer struct {
	hostKey       ssh.PublicKey
	authAttempted atomic.Bool
	authCount     atomic.Int32
	resizeMu      sync.Mutex
	lastCols      uint32
	lastRows      uint32
	resizeCh      chan [2]uint32
	wg            sync.WaitGroup
	stop          chan struct{}
}

func startTestSSHServer(t *testing.T, hostSigner ssh.Signer, authorized ssh.PublicKey) (*testSSHServer, net.Conn) {
	t.Helper()
	srv := &testSSHServer{
		hostKey:  hostSigner.PublicKey(),
		resizeCh: make(chan [2]uint32, 8),
		stop:     make(chan struct{}),
	}

	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			srv.authAttempted.Store(true)
			srv.authCount.Add(1)
			if authorized != nil && bytes.Equal(key.Marshal(), authorized.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	serverCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test ssh server: %v", err)
	}
	acceptErrCh := make(chan error, 1)
	acceptedCh := make(chan net.Conn, 1)
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			acceptErrCh <- err
			return
		}
		acceptedCh <- sc
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("dial test ssh server: %v", err)
	}
	var serverConn net.Conn
	select {
	case serverConn = <-acceptedCh:
	case err := <-acceptErrCh:
		_ = clientConn.Close()
		_ = ln.Close()
		t.Fatalf("accept test ssh server: %v", err)
	}
	_ = ln.Close()

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		defer serverConn.Close()
		sConn, chans, reqs, err := ssh.NewServerConn(serverConn, serverCfg)
		if err != nil {
			return
		}
		defer sConn.Close()
		go ssh.DiscardRequests(reqs)

		for newChan := range chans {
			if newChan.ChannelType() != "session" {
				_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel")
				continue
			}
			ch, requests, err := newChan.Accept()
			if err != nil {
				continue
			}
			go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
				defer ch.Close()
				for req := range reqs {
					switch req.Type {
					case "pty-req":
						if cols, rows, ok := parsePTYReq(req.Payload); ok {
							srv.recordResize(cols, rows)
						}
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					case "window-change":
						if len(req.Payload) >= 8 {
							cols := binary.BigEndian.Uint32(req.Payload[0:4])
							rows := binary.BigEndian.Uint32(req.Payload[4:8])
							srv.recordResize(cols, rows)
						}
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					case "shell":
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
						go func() {
							_, _ = io.Copy(ch, ch)
							_ = ch.CloseWrite()
						}()
					default:
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
					}
				}
			}(ch, requests)
		}
	}()

	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		srv.wg.Wait()
	})
	return srv, clientConn
}

func (s *testSSHServer) recordResize(cols, rows uint32) {
	s.resizeMu.Lock()
	s.lastCols = cols
	s.lastRows = rows
	s.resizeMu.Unlock()
	select {
	case s.resizeCh <- [2]uint32{cols, rows}:
	default:
	}
}

func parsePTYReq(payload []byte) (cols, rows uint32, ok bool) {
	if len(payload) < 4 {
		return 0, 0, false
	}
	termLen := binary.BigEndian.Uint32(payload[0:4])
	offset := 4 + int(termLen)
	if len(payload) < offset+8 {
		return 0, 0, false
	}
	cols = binary.BigEndian.Uint32(payload[offset : offset+4])
	rows = binary.BigEndian.Uint32(payload[offset+4 : offset+8])
	return cols, rows, true
}

func TestFirstConnectRejectBeforeAuth(t *testing.T) {
	host := generateTestKeypair(t, "host")
	user := generateTestKeypair(t, "user-pass")
	srv, conn := startTestSSHServer(t, host.signer, user.pub)

	promptCalled := false
	_, err := DialConn(context.Background(), conn, ConnectConfig{
		NodeID:        "node-a",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), user.encryptedPEM...),
		Passphrase:    []byte(user.passphraseStr),
		PromptHostKey: func(_ context.Context, info HostKeyInfo) (bool, error) {
			promptCalled = true
			if info.Fingerprint != ssh.FingerprintSHA256(host.pub) {
				t.Fatalf("unexpected fingerprint: %s", info.Fingerprint)
			}
			return false, nil
		},
	})

	if !errors.Is(err, ErrHostKeyRejected) {
		t.Fatalf("expected ErrHostKeyRejected, got %v", err)
	}
	if !promptCalled {
		t.Fatalf("expected PromptHostKey to be called")
	}
	if srv.authAttempted.Load() {
		t.Fatalf("SECURITY FAILURE: auth was attempted after host key rejection")
	}
}

func TestFirstConnectAcceptAndSessionIO(t *testing.T) {
	host := generateTestKeypair(t, "host")
	user := generateTestKeypair(t, "user-pass")
	srv, conn := startTestSSHServer(t, host.signer, user.pub)

	var (
		outMu     sync.Mutex
		outBuf    bytes.Buffer
		gotCh     = make(chan string, 16)
		closeCnt  atomic.Int32
		closeDone = make(chan struct{}, 1)
	)

	sess, err := DialConn(context.Background(), conn, ConnectConfig{
		NodeID:        "node-io",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), user.encryptedPEM...),
		Passphrase:    []byte(user.passphraseStr),
		Cols:          80,
		Rows:          24,
		PromptHostKey: func(_ context.Context, info HostKeyInfo) (bool, error) {
			return info.NodeID == "node-io", nil
		},
		OnStdout: func(b []byte) {
			outMu.Lock()
			outBuf.Write(b)
			s := outBuf.String()
			outMu.Unlock()
			select {
			case gotCh <- s:
			default:
			}
		},
		OnClose: func(_ error) {
			closeCnt.Add(1)
			select {
			case closeDone <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("DialConn failed: %v", err)
	}

	msg := "你好世界 🚀\n"
	if err := sess.Write([]byte(msg)); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	deadline := time.After(3 * time.Second)
	for {
		outMu.Lock()
		got := outBuf.String()
		outMu.Unlock()
		if strings.Contains(got, msg) {
			break
		}
		select {
		case <-gotCh:
		case <-deadline:
			t.Fatalf("timed out waiting for UTF-8 echo; got %q", got)
		}
	}

	if err := sess.Resize(132, 42); err != nil {
		t.Fatalf("Resize failed: %v", err)
	}
	resizeDeadline := time.After(3 * time.Second)
	for {
		select {
		case sz := <-srv.resizeCh:
			if sz[0] == 132 && sz[1] == 42 {
				goto resized
			}
		case <-resizeDeadline:
			t.Fatalf("timed out waiting for resize 132x42")
		}
	}

resized:
	if err := sess.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for OnClose")
	}
	time.Sleep(50 * time.Millisecond)
	if closeCnt.Load() != 1 {
		t.Fatalf("expected OnClose to fire exactly once, got %d", closeCnt.Load())
	}
}

func TestPinnedHostKeyMatchNoPrompt(t *testing.T) {
	host := generateTestKeypair(t, "host")
	user := generateTestKeypair(t, "user-pass")
	_, conn := startTestSSHServer(t, host.signer, user.pub)

	info := FormatHostKeyInfo("node-pinned", "", host.pub)
	pinned := &PinnedHostKey{
		NodeID:          info.NodeID,
		KeyType:         info.KeyType,
		Fingerprint:     info.Fingerprint,
		PublicKeyBase64: info.PublicKeyBase64,
	}

	sess, err := DialConn(context.Background(), conn, ConnectConfig{
		NodeID:        "node-pinned",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), user.plainPEM...),
		PinnedHostKey: pinned,
		PromptHostKey: func(_ context.Context, _ HostKeyInfo) (bool, error) {
			t.Fatalf("PromptHostKey must not be invoked when pinned host key matches")
			return false, nil
		},
	})
	if err != nil {
		t.Fatalf("DialConn failed: %v", err)
	}
	defer sess.Close()
	if sess.VerifiedHostKey().Fingerprint != pinned.Fingerprint {
		t.Fatalf("verified host key mismatch")
	}
}

func TestHostKeyTamperRejectedBeforeAuth(t *testing.T) {
	expectedHost := generateTestKeypair(t, "host1")
	tamperedHost := generateTestKeypair(t, "host2")
	user := generateTestKeypair(t, "user-pass")
	srv, conn := startTestSSHServer(t, tamperedHost.signer, user.pub)

	expectedInfo := FormatHostKeyInfo("node-prod", "", expectedHost.pub)
	tamperedInfo := FormatHostKeyInfo("node-prod", "", tamperedHost.pub)

	pinned := &PinnedHostKey{
		NodeID:          expectedInfo.NodeID,
		KeyType:         expectedInfo.KeyType,
		Fingerprint:     expectedInfo.Fingerprint,
		PublicKeyBase64: expectedInfo.PublicKeyBase64,
	}

	_, err := DialConn(context.Background(), conn, ConnectConfig{
		NodeID:        "node-prod",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), user.encryptedPEM...),
		Passphrase:    []byte(user.passphraseStr),
		PinnedHostKey: pinned,
		PromptHostKey: func(_ context.Context, _ HostKeyInfo) (bool, error) {
			t.Fatalf("PromptHostKey must NOT be called on host key mismatch")
			return true, nil
		},
	})

	var mismatch *HostKeyMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected *HostKeyMismatchError, got %v", err)
	}
	if mismatch.ExpectedFingerprint != expectedInfo.Fingerprint {
		t.Fatalf("unexpected expected fp: %s", mismatch.ExpectedFingerprint)
	}
	if mismatch.ActualFingerprint != tamperedInfo.Fingerprint {
		t.Fatalf("unexpected actual fp: %s", mismatch.ActualFingerprint)
	}
	if srv.authAttempted.Load() {
		t.Fatalf("SECURITY FAILURE: auth attempted despite host key mismatch")
	}
}

func TestEncryptedKeyWrongPassphrase(t *testing.T) {
	host := generateTestKeypair(t, "host")
	user := generateTestKeypair(t, "secret-pass")

	_, conn1 := startTestSSHServer(t, host.signer, user.pub)
	_, err := DialConn(context.Background(), conn1, ConnectConfig{
		NodeID:        "node-key",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), user.encryptedPEM...),
		Passphrase:    nil,
	})
	if !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired, got %v", err)
	}

	srv2, conn2 := startTestSSHServer(t, host.signer, user.pub)
	_, err = DialConn(context.Background(), conn2, ConnectConfig{
		NodeID:        "node-key",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), user.encryptedPEM...),
		Passphrase:    []byte("wrong-pass"),
	})
	if err == nil {
		t.Fatalf("expected error for wrong passphrase")
	}
	if srv2.authAttempted.Load() {
		t.Fatalf("auth should not be attempted when private key fails to decrypt")
	}
}

func TestSignAndVerifyTunnelChallenge(t *testing.T) {
	dev := generateTestKeypair(t, "dev-pass")
	other := generateTestKeypair(t, "other-pass")
	now := time.Unix(1797645000, 0)

	ch := proto.TunnelAuthChallenge{
		NodeID:    "nas-home-01",
		Purpose:   proto.TunnelAuthPurpose,
		SessionID: "sess-123",
		Challenge: "cmFuZG9tLTMyLWJ5dGVz",
		ExpiresAt: now.Add(15 * time.Second).Unix(),
	}

	sigPlain, err := SignTunnelChallenge(dev.plainPEM, nil, ch)
	if err != nil {
		t.Fatalf("SignTunnelChallenge plain failed: %v", err)
	}
	if err := VerifyTunnelChallenge(dev.pub, ch, sigPlain, now); err != nil {
		t.Fatalf("VerifyTunnelChallenge plain failed: %v", err)
	}

	sigEnc, err := SignTunnelChallenge(dev.encryptedPEM, []byte(dev.passphraseStr), ch)
	if err != nil {
		t.Fatalf("SignTunnelChallenge encrypted failed: %v", err)
	}
	if err := VerifyTunnelChallenge(dev.pub, ch, sigEnc, now); err != nil {
		t.Fatalf("VerifyTunnelChallenge encrypted failed: %v", err)
	}

	// Tampered fields must fail verification.
	tamperedCases := []struct {
		name   string
		mutate func(*proto.TunnelAuthChallenge)
	}{
		{"node_id", func(c *proto.TunnelAuthChallenge) { c.NodeID = "nas-other" }},
		{"purpose", func(c *proto.TunnelAuthChallenge) { c.Purpose = "direct_tcp" }},
		{"session_id", func(c *proto.TunnelAuthChallenge) { c.SessionID = "sess-other" }},
		{"challenge", func(c *proto.TunnelAuthChallenge) { c.Challenge = "other-nonce" }},
		{"exp", func(c *proto.TunnelAuthChallenge) { c.ExpiresAt += 10 }},
	}
	for _, tc := range tamperedCases {
		bad := ch
		tc.mutate(&bad)
		if err := VerifyTunnelChallenge(dev.pub, bad, sigEnc, now); err == nil {
			t.Fatalf("expected failure for tampered %s", tc.name)
		}
	}

	// Expired challenge must fail.
	if err := VerifyTunnelChallenge(dev.pub, ch, sigEnc, now.Add(16*time.Second)); err == nil {
		t.Fatalf("expected failure for expired challenge")
	}
	// Wrong public key must fail.
	if err := VerifyTunnelChallenge(other.pub, ch, sigEnc, now); err == nil {
		t.Fatalf("expected failure for wrong device pubkey")
	}
}

func TestSignAndVerifyTunnelChallengeMultiAlgorithm(t *testing.T) {
	now := time.Unix(1797645000, 0)
	ch := proto.TunnelAuthChallenge{
		NodeID:    "nas-home-01",
		Purpose:   proto.TunnelAuthPurpose,
		SessionID: "sess-multi",
		Challenge: "cmFuZG9tLTMyLWJ5dGVz",
		ExpiresAt: now.Add(15 * time.Second).Unix(),
	}

	// RSA 2048-bit (plain & encrypted) uses rsa-sha2-256 and rejects legacy SHA-1 ssh-rsa.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatalf("rsa signer: %v", err)
	}
	rsaPlainBlock, err := ssh.MarshalPrivateKey(rsaPriv, "rsa-plain")
	if err != nil {
		t.Fatalf("marshal rsa plain: %v", err)
	}
	rsaEncBlock, err := ssh.MarshalPrivateKeyWithPassphrase(rsaPriv, "rsa-enc", []byte("rsa-pass"))
	if err != nil {
		t.Fatalf("marshal rsa enc: %v", err)
	}
	rsaPlainSig, err := SignTunnelChallenge(pem.EncodeToMemory(rsaPlainBlock), nil, ch)
	if err != nil {
		t.Fatalf("SignTunnelChallenge rsa plain failed: %v", err)
	}
	if err := VerifyTunnelChallenge(rsaSigner.PublicKey(), ch, rsaPlainSig, now); err != nil {
		t.Fatalf("VerifyTunnelChallenge rsa plain failed: %v", err)
	}
	rsaEncSig, err := SignTunnelChallenge(pem.EncodeToMemory(rsaEncBlock), []byte("rsa-pass"), ch)
	if err != nil {
		t.Fatalf("SignTunnelChallenge rsa encrypted failed: %v", err)
	}
	if err := VerifyTunnelChallenge(rsaSigner.PublicKey(), ch, rsaEncSig, now); err != nil {
		t.Fatalf("VerifyTunnelChallenge rsa encrypted failed: %v", err)
	}
	// Legacy SHA-1 ssh-rsa signature format must be rejected.
	payload, _ := ch.CanonicalPayload()
	algSigner := rsaSigner.(ssh.AlgorithmSigner)
	legacySig, err := algSigner.SignWithAlgorithm(rand.Reader, payload, ssh.KeyAlgoRSA)
	if err != nil {
		t.Fatalf("sign legacy rsa: %v", err)
	}
	legacyB64 := base64.StdEncoding.EncodeToString(ssh.Marshal(legacySig))
	if err := VerifyTunnelChallenge(rsaSigner.PublicKey(), ch, legacyB64, now); err == nil {
		t.Fatalf("expected legacy SHA-1 ssh-rsa signature to be rejected")
	}

	// ECDSA P-256
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatalf("ecdsa signer: %v", err)
	}
	ecBlock, err := ssh.MarshalPrivateKey(ecPriv, "ec-plain")
	if err != nil {
		t.Fatalf("marshal ecdsa: %v", err)
	}
	ecSig, err := SignTunnelChallenge(pem.EncodeToMemory(ecBlock), nil, ch)
	if err != nil {
		t.Fatalf("SignTunnelChallenge ecdsa failed: %v", err)
	}
	if err := VerifyTunnelChallenge(ecSigner.PublicKey(), ch, ecSig, now); err != nil {
		t.Fatalf("VerifyTunnelChallenge ecdsa failed: %v", err)
	}
}

func startKeepaliveTestServer(t *testing.T, hostSigner ssh.Signer, userPub ssh.PublicKey, replyKeepalive bool) (net.Conn, <-chan struct{}, chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen keepalive server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	keepaliveSeen := make(chan struct{}, 1)
	releaseBlocked := make(chan struct{})
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), userPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		sc, chans, reqs, err := ssh.NewServerConn(raw, srvCfg)
		if err != nil {
			return
		}
		defer sc.Close()
		go func() {
			for r := range reqs {
				if r.Type == "keepalive@openssh.com" {
					select {
					case keepaliveSeen <- struct{}{}:
					default:
					}
					if replyKeepalive {
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					} else {
						<-releaseBlocked
						return
					}
				} else if r.WantReply {
					_ = r.Reply(false, nil)
				}
			}
		}()
		for nc := range chans {
			ch, chReqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer ch.Close()
				for r := range chReqs {
					if r.WantReply {
						_ = r.Reply(r.Type == "pty-req" || r.Type == "shell", nil)
					}
				}
				_, _ = io.Copy(io.Discard, ch)
			}()
		}
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial keepalive server: %v", err)
	}
	return clientConn, keepaliveSeen, releaseBlocked
}

func TestSSHKeepaliveHealthyAndTimeout(t *testing.T) {
	host := generateTestKeypair(t, "host")
	user := generateTestKeypair(t, "user")

	// 1. Healthy server receives keepalive@openssh.com and session stays open.
	c1, seen1, release1 := startKeepaliveTestServer(t, host.signer, user.pub, true)
	defer close(release1)
	closed1 := make(chan struct{}, 1)
	sess1, err := DialConn(context.Background(), c1, ConnectConfig{
		NodeID:              "ka-healthy",
		Username:            "ubuntu",
		PrivateKeyPEM:       append([]byte(nil), user.plainPEM...),
		ServerAliveInterval: 40 * time.Millisecond,
		ServerAliveCountMax: 2,
		PromptHostKey:       func(context.Context, HostKeyInfo) (bool, error) { return true, nil },
		OnClose:             func(error) { closed1 <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("DialConn healthy failed: %v", err)
	}
	select {
	case <-seen1:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected server to receive keepalive@openssh.com")
	}
	select {
	case <-closed1:
		t.Fatalf("healthy session closed unexpectedly")
	case <-time.After(150 * time.Millisecond):
	}
	_ = sess1.Close()

	// 2. Blackholed keepalive closes session automatically after interval * countMax.
	c2, seen2, release2 := startKeepaliveTestServer(t, host.signer, user.pub, false)
	defer close(release2)
	closed2 := make(chan struct{}, 1)
	_, err = DialConn(context.Background(), c2, ConnectConfig{
		NodeID:              "ka-timeout",
		Username:            "ubuntu",
		PrivateKeyPEM:       append([]byte(nil), user.plainPEM...),
		ServerAliveInterval: 40 * time.Millisecond,
		ServerAliveCountMax: 2,
		PromptHostKey:       func(context.Context, HostKeyInfo) (bool, error) { return true, nil },
		OnClose:             func(error) { closed2 <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("DialConn blackhole failed: %v", err)
	}
	select {
	case <-seen2:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected blackholed server to receive keepalive@openssh.com")
	}
	select {
	case <-closed2:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected session to close after missed keepalive timeout")
	}
}

func TestGenerateIdentityKeyAndDerivePublicKey(t *testing.T) {
	pemBytes, keyType, pubLine, fp, err := GenerateIdentityKey()
	if err != nil {
		t.Fatalf("GenerateIdentityKey failed: %v", err)
	}
	if keyType != ssh.KeyAlgoED25519 {
		t.Fatalf("expected ssh-ed25519, got %q", keyType)
	}
	if !strings.HasPrefix(pubLine, "ssh-ed25519 ") || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("unexpected pub/fp: pub=%q fp=%q", pubLine, fp)
	}

	gotType, gotPub, gotFP, err := DerivePublicKey(pemBytes, nil)
	if err != nil {
		t.Fatalf("DerivePublicKey failed: %v", err)
	}
	if gotType != keyType || gotPub != pubLine || gotFP != fp {
		t.Fatalf("derived mismatch: got (%q, %q, %q), want (%q, %q, %q)", gotType, gotPub, gotFP, keyType, pubLine, fp)
	}

	// Verify it works for both SSH authentication and agent_tunnel challenge signing.
	parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubLine))
	if err != nil {
		t.Fatalf("parse authorized key: %v", err)
	}
	now := time.Unix(1797645000, 0)
	ch := proto.TunnelAuthChallenge{
		NodeID:    "node-id-gen",
		Purpose:   proto.TunnelAuthPurpose,
		SessionID: "sess-gen",
		Challenge: "nonce-gen",
		ExpiresAt: now.Add(15 * time.Second).Unix(),
	}
	sig, err := SignTunnelChallenge(pemBytes, nil, ch)
	if err != nil {
		t.Fatalf("SignTunnelChallenge with generated key failed: %v", err)
	}
	if err := VerifyTunnelChallenge(parsedPub, ch, sig, now); err != nil {
		t.Fatalf("VerifyTunnelChallenge with generated key failed: %v", err)
	}

	host := generateTestKeypair(t, "host")
	_, conn := startTestSSHServer(t, host.signer, parsedPub)
	sess, err := DialConn(context.Background(), conn, ConnectConfig{
		NodeID:        "node-id-gen",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), pemBytes...),
		PromptHostKey: func(context.Context, HostKeyInfo) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatalf("SSH login with generated identity key failed: %v", err)
	}
	_ = sess.Close()
}

func TestOpenSiblingShellSessions(t *testing.T) {
	host := generateTestKeypair(t, "host")
	user := generateTestKeypair(t, "user-pass")
	srv, conn := startTestSSHServer(t, host.signer, user.pub)

	var (
		mu1, mu2     sync.Mutex
		buf1, buf2   bytes.Buffer
		ch1          = make(chan struct{}, 16)
		ch2          = make(chan struct{}, 16)
		closed1      = make(chan struct{}, 1)
		closed2      = make(chan struct{}, 1)
		waitForToken = func(name string, mu *sync.Mutex, buf *bytes.Buffer, sig <-chan struct{}, token string) {
			t.Helper()
			deadline := time.After(3 * time.Second)
			for {
				mu.Lock()
				s := buf.String()
				mu.Unlock()
				if strings.Contains(s, token) {
					return
				}
				select {
				case <-sig:
				case <-deadline:
					t.Fatalf("%s timed out waiting for %q; got %q", name, token, s)
				}
			}
		}
	)

	sess1, err := DialConn(context.Background(), conn, ConnectConfig{
		NodeID:        "node-mux",
		Username:      "ubuntu",
		PrivateKeyPEM: append([]byte(nil), user.encryptedPEM...),
		Passphrase:    []byte(user.passphraseStr),
		PromptHostKey: func(_ context.Context, _ HostKeyInfo) (bool, error) { return true, nil },
		OnStdout: func(b []byte) {
			mu1.Lock()
			buf1.Write(b)
			mu1.Unlock()
			select {
			case ch1 <- struct{}{}:
			default:
			}
		},
		OnClose: func(_ error) {
			select {
			case closed1 <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("DialConn failed: %v", err)
	}
	if got := srv.authCount.Load(); got != 1 {
		t.Fatalf("expected authCount=1 after first connect, got %d", got)
	}

	sess2, err := sess1.OpenSibling(ShellConfig{
		Cols: 90,
		Rows: 30,
		OnStdout: func(b []byte) {
			mu2.Lock()
			buf2.Write(b)
			mu2.Unlock()
			select {
			case ch2 <- struct{}{}:
			default:
			}
		},
		OnClose: func(_ error) {
			select {
			case closed2 <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("OpenSibling failed: %v", err)
	}
	if got := srv.authCount.Load(); got != 1 {
		t.Fatalf("OpenSibling must reuse SSH client without re-auth; got authCount=%d", got)
	}

	if err := sess1.Write([]byte("tab-1 你好\n")); err != nil {
		t.Fatalf("sess1 write failed: %v", err)
	}
	if err := sess2.Write([]byte("tab-2 世界\n")); err != nil {
		t.Fatalf("sess2 write failed: %v", err)
	}
	waitForToken("sess1", &mu1, &buf1, ch1, "tab-1 你好")
	waitForToken("sess2", &mu2, &buf2, ch2, "tab-2 世界")

	mu1.Lock()
	if strings.Contains(buf1.String(), "tab-2 世界") {
		mu1.Unlock()
		t.Fatalf("sess1 received sess2 output")
	}
	mu1.Unlock()
	mu2.Lock()
	if strings.Contains(buf2.String(), "tab-1 你好") {
		mu2.Unlock()
		t.Fatalf("sess2 received sess1 output")
	}
	mu2.Unlock()

	if err := sess1.Close(); err != nil {
		t.Fatalf("sess1 close failed: %v", err)
	}
	select {
	case <-closed1:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for sess1 close")
	}

	// Sibling session must remain alive after closing sess1.
	if err := sess2.Write([]byte("tab-2-alive\n")); err != nil {
		t.Fatalf("sess2 write after sess1 close failed: %v", err)
	}
	waitForToken("sess2-alive", &mu2, &buf2, ch2, "tab-2-alive")

	if err := sess2.Close(); err != nil {
		t.Fatalf("sess2 close failed: %v", err)
	}
	select {
	case <-closed2:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for sess2 close")
	}
}
