package wasmssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"server-hub/proto"
)

type fakeRelayTextConn struct {
	incoming []string
	sent     []string
}

func (f *fakeRelayTextConn) ReadText(_ context.Context) (string, error) {
	if len(f.incoming) == 0 {
		return "", errors.New("eof")
	}
	next := f.incoming[0]
	f.incoming = f.incoming[1:]
	return next, nil
}

func (f *fakeRelayTextConn) WriteText(text string) error {
	f.sent = append(f.sent, text)
	return nil
}

func testEd25519PEM(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "dev")
	if err != nil {
		t.Fatalf("marshal priv: %v", err)
	}
	return pem.EncodeToMemory(blk)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestRunRelayHandshakeEnforcesModeSingleChallengeAndKeyWipe(t *testing.T) {
	ch := proto.TunnelAuthChallenge{
		NodeID:    "node-1",
		Purpose:   proto.TunnelAuthPurpose,
		SessionID: "tun-1",
		Challenge: "nonce-123",
		ExpiresAt: time.Now().Add(30 * time.Second).Unix(),
	}
	chFrame := mustJSON(t, proto.RelayControlMsg{Type: "tunnel_challenge", Challenge: &ch})
	readyDirect := mustJSON(t, proto.RelayControlMsg{Type: "ready", Mode: proto.SSHModeDirectTCP})
	readyTunnel := mustJSON(t, proto.RelayControlMsg{Type: "ready", Mode: proto.SSHModeAgentTunnel})

	// 1. direct_tcp rejects unexpected tunnel_challenge.
	c1 := &fakeRelayTextConn{incoming: []string{chFrame, readyTunnel}}
	err := RunRelayHandshake(context.Background(), c1, RelayHandshakeOptions{
		NodeID:       "node-1",
		RelayTicket:  "rly_12345678",
		ExpectedMode: proto.SSHModeDirectTCP,
		DeviceKeyPEM: testEd25519PEM(t),
	})
	if !errors.Is(err, ErrTunnelAuthDenied) {
		t.Fatalf("expected ErrTunnelAuthDenied for challenge in direct_tcp mode, got %v", err)
	}

	// 2. agent_tunnel rejects duplicate tunnel_challenge in a single handshake.
	c2 := &fakeRelayTextConn{incoming: []string{chFrame, chFrame, readyTunnel}}
	err = RunRelayHandshake(context.Background(), c2, RelayHandshakeOptions{
		NodeID:       "node-1",
		RelayTicket:  "rly_12345678",
		ExpectedMode: proto.SSHModeAgentTunnel,
		DeviceKeyPEM: testEd25519PEM(t),
	})
	if !errors.Is(err, ErrTunnelAuthDenied) {
		t.Fatalf("expected ErrTunnelAuthDenied for duplicate challenge, got %v", err)
	}

	// 3. agent_tunnel rejects ready without prior challenge.
	c3 := &fakeRelayTextConn{incoming: []string{readyTunnel}}
	err = RunRelayHandshake(context.Background(), c3, RelayHandshakeOptions{
		NodeID:       "node-1",
		RelayTicket:  "rly_12345678",
		ExpectedMode: proto.SSHModeAgentTunnel,
		DeviceKeyPEM: testEd25519PEM(t),
	})
	if !errors.Is(err, ErrTunnelAuthDenied) {
		t.Fatalf("expected ErrTunnelAuthDenied for agent_tunnel ready without challenge, got %v", err)
	}

	// 4. ready with mismatched mode rejected.
	c4 := &fakeRelayTextConn{incoming: []string{readyDirect}}
	err = RunRelayHandshake(context.Background(), c4, RelayHandshakeOptions{
		NodeID:       "node-1",
		RelayTicket:  "rly_12345678",
		ExpectedMode: proto.SSHModeAgentTunnel,
	})
	if !errors.Is(err, ErrTunnelAuthDenied) {
		t.Fatalf("expected ErrTunnelAuthDenied for mode mismatch, got %v", err)
	}

	// 5. Happy path wipes DeviceKeyPEM immediately after signing.
	keyBuf := testEd25519PEM(t)
	c5 := &fakeRelayTextConn{incoming: []string{chFrame, readyTunnel}}
	err = RunRelayHandshake(context.Background(), c5, RelayHandshakeOptions{
		NodeID:       "node-1",
		RelayTicket:  "rly_12345678",
		ExpectedMode: proto.SSHModeAgentTunnel,
		DeviceKeyPEM: keyBuf,
	})
	if err != nil {
		t.Fatalf("expected happy path success, got %v", err)
	}
	for i, b := range keyBuf {
		if b != 0 {
			t.Fatalf("DeviceKeyPEM byte %d not zeroed after handshake", i)
		}
	}
	if len(c5.sent) != 2 {
		t.Fatalf("expected init + tunnel_auth frames sent, got %d", len(c5.sent))
	}
}
