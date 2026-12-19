package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"server-hub/internal/wasmssh"
	"server-hub/proto"
)

const tunnelChallengeTTL = 15 * time.Second

// ValidateLoopbackAddr ensures agent_tunnel ONLY ever dials a numeric loopback address (default 127.0.0.1:22).
func ValidateLoopbackAddr(addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid ssh_local_addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid ssh_local_addr port %q", portStr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("ssh_local_addr host %q must be a numeric loopback IP", host)
	}
	ip = ip.Unmap()
	if !ip.IsLoopback() {
		return "", fmt.Errorf("refusing non-loopback ssh_local_addr %s", ip)
	}
	return net.JoinHostPort(ip.String(), portStr), nil
}

// BuildTunnelWSURL builds the dedicated per-session outbound tunnel WebSocket URL.
// Plaintext ws:// / http:// is rejected unless allowInsecureLoopback is true AND the host is loopback.
func BuildTunnelWSURL(hubURL, sessionID string, allowInsecureLoopback bool) (string, error) {
	if sessionID == "" || strings.ContainsAny(sessionID, "/?#") {
		return "", fmt.Errorf("invalid tunnel session_id %q", sessionID)
	}
	u, err := ValidateHubURL(hubURL, allowInsecureLoopback)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/api/agent/tunnel/" + sessionID
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func loadAuthorizedDeviceKeys(path string) ([]ssh.PublicKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("authorized_devices_path not configured")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rest := bytes.TrimSpace(raw)
	var keys []ssh.PublicKey
	for len(rest) > 0 {
		if rest[0] == '#' {
			if idx := bytes.IndexByte(rest, '\n'); idx != -1 {
				rest = bytes.TrimSpace(rest[idx+1:])
				continue
			}
			break
		}
		pub, _, _, next, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			// Skip malformed line after newline.
			if idx := bytes.IndexByte(rest, '\n'); idx != -1 {
				rest = bytes.TrimSpace(rest[idx+1:])
				continue
			}
			break
		}
		switch pub.Type() {
		case ssh.KeyAlgoED25519, ssh.KeyAlgoRSA, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
			keys = append(keys, pub)
		}
		rest = bytes.TrimSpace(next)
	}
	if len(keys) == 0 {
		return nil, errors.New("no valid SSH public keys in authorized_devices.pub")
	}
	return keys, nil
}

// TunnelManager enforces local-authoritative agent_tunnel gating (P0-3).
// Hub cannot trigger a local sshd dial without local enable_ssh_tunnel: true
// and a fresh, single-use Ed25519 device challenge signature.
type TunnelManager struct {
	cfg           *Config
	privKey       ed25519.PrivateKey
	dialTimeout   time.Duration
	nowFn         func() time.Time
	onDialAttempt func(addr string)

	mu          sync.Mutex
	activeCount int
	usedNonces  map[string]int64
}

func NewTunnelManager(cfg *Config, privKey ed25519.PrivateKey) *TunnelManager {
	cfg.ApplyDefaults()
	return &TunnelManager{
		cfg:         cfg,
		privKey:     privKey,
		dialTimeout: 5 * time.Second,
		nowFn:       time.Now,
		usedNonces:  make(map[string]int64),
	}
}

func (tm *TunnelManager) SetPrivateKey(privKey ed25519.PrivateKey) {
	tm.mu.Lock()
	tm.privKey = privKey
	tm.mu.Unlock()
}

func (tm *TunnelManager) getPrivateKey() ed25519.PrivateKey {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.privKey
}

func (tm *TunnelManager) markNonceUsed(key string, expUnix, nowUnix int64) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for k, exp := range tm.usedNonces {
		if nowUnix > exp {
			delete(tm.usedNonces, k)
		}
	}
	if _, exists := tm.usedNonces[key]; exists {
		return false
	}
	tm.usedNonces[key] = expUnix
	return true
}

func (tm *TunnelManager) acquireSlot() bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.activeCount >= tm.cfg.MaxSSHTunnels {
		return false
	}
	tm.activeCount++
	return true
}

func (tm *TunnelManager) releaseSlot() {
	tm.mu.Lock()
	tm.activeCount--
	tm.mu.Unlock()
}

// VerifyProof validates a device authorization proof against fresh local authorized_devices.pub
// and marks the (sessionID, challenge) nonce consumed atomically.
func (tm *TunnelManager) VerifyProof(
	expectedChallenge proto.TunnelAuthChallenge,
	proof *proto.TunnelAuthProof,
	deviceKeys []ssh.PublicKey,
) error {
	if proof == nil {
		return errors.New("missing tunnel authorization proof")
	}
	if proof.NodeID != tm.cfg.NodeID {
		return fmt.Errorf("cross-node proof rejected (got %q, want %q)", proof.NodeID, tm.cfg.NodeID)
	}
	if proof.Purpose != proto.TunnelAuthPurpose {
		return fmt.Errorf("invalid proof purpose %q", proof.Purpose)
	}
	if proof.SessionID != expectedChallenge.SessionID {
		return errors.New("proof session_id mismatch")
	}
	if subtle.ConstantTimeCompare([]byte(proof.Challenge), []byte(expectedChallenge.Challenge)) != 1 {
		return errors.New("proof challenge mismatch")
	}
	if proof.ExpiresAt != expectedChallenge.ExpiresAt {
		return errors.New("proof expiry mismatch")
	}

	now := tm.nowFn()
	if now.Unix() > expectedChallenge.ExpiresAt {
		return errors.New("tunnel challenge expired")
	}

	for _, pub := range deviceKeys {
		if err := wasmssh.VerifyTunnelChallenge(pub, expectedChallenge, proof.Signature, now); err == nil {
			// Consume nonce only after signature verifies so untrusted proofs cannot burn a live nonce,
			// while still atomically preventing replay of any valid signed proof before dialing sshd.
			nonceKey := expectedChallenge.SessionID + ":" + expectedChallenge.Challenge
			if !tm.markNonceUsed(nonceKey, expectedChallenge.ExpiresAt, now.Unix()) {
				return errors.New("tunnel challenge replay rejected")
			}
			return nil
		}
	}
	return errors.New("device authorization signature not trusted")
}

func writeControlMsg(ctx context.Context, conn *websocket.Conn, msg proto.RelayControlMsg) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, raw)
}

// HandleOffer handles a Hub tunnel_offer notification by opening a separate outbound WSS,
// verifying device authorization BEFORE dialing local loopback sshd, and blindly copying bytes.
func (tm *TunnelManager) HandleOffer(ctx context.Context, offer proto.TunnelOffer) error {
	if !tm.cfg.EnableSSHTunnel {
		log.Printf("agent_tunnel offer %s rejected: enable_ssh_tunnel is false locally", offer.SessionID)
		return errors.New("agent_tunnel disabled locally")
	}
	localAddr, err := ValidateLoopbackAddr(tm.cfg.SSHLocalAddr)
	if err != nil {
		return err
	}
	if !tm.acquireSlot() {
		return errors.New("max concurrent SSH tunnels reached")
	}
	defer tm.releaseSlot()

	// Load device keys fresh from disk so deleting a lost device's key revokes it immediately.
	deviceKeys, err := loadAuthorizedDeviceKeys(tm.cfg.AuthorizedDevicesPath)
	if err != nil {
		log.Printf("agent_tunnel offer %s rejected: %v", offer.SessionID, err)
		return err
	}

	wsURL, err := BuildTunnelWSURL(tm.cfg.HubURL, offer.SessionID, tm.cfg.AllowInsecureHTTP)
	if err != nil {
		return err
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	wsConn, _, err := websocket.Dial(dialCtx, wsURL, nil)
	dialCancel()
	if err != nil {
		return fmt.Errorf("dial tunnel WSS: %w", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "tunnel closed")

	// Authenticate Agent identity to Hub on this dedicated tunnel WSS.
	authCtx, authCancel := context.WithTimeout(ctx, 10*time.Second)
	_, chBytes, err := wsConn.Read(authCtx)
	if err != nil {
		authCancel()
		return err
	}
	var hubCh proto.AgentAuthChallenge
	if err := json.Unmarshal(chBytes, &hubCh); err != nil {
		authCancel()
		return err
	}
	authPayload, err := proto.CanonicalAgentAuthPayload(tm.cfg.NodeID, hubCh.Nonce)
	if err != nil {
		authCancel()
		return err
	}
	proofBytes, _ := json.Marshal(proto.AgentAuthProof{
		ProtocolVersion: proto.ProtocolVersion,
		NodeID:          tm.cfg.NodeID,
		Signature:       base64.StdEncoding.EncodeToString(ed25519.Sign(tm.getPrivateKey(), authPayload)),
		AgentVersion:    AgentVersion,
	})
	if err := wsConn.Write(authCtx, websocket.MessageText, proofBytes); err != nil {
		authCancel()
		return err
	}
	authCancel()

	// Send one-time 32B device authorization challenge with 15s expiry.
	nonceRaw := make([]byte, 32)
	if _, err := rand.Read(nonceRaw); err != nil {
		return err
	}
	challenge := proto.TunnelAuthChallenge{
		NodeID:    tm.cfg.NodeID,
		Purpose:   proto.TunnelAuthPurpose,
		SessionID: offer.SessionID,
		Challenge: base64.RawURLEncoding.EncodeToString(nonceRaw),
		ExpiresAt: tm.nowFn().Add(tunnelChallengeTTL).Unix(),
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, tunnelChallengeTTL)
	defer hsCancel()
	if err := writeControlMsg(hsCtx, wsConn, proto.RelayControlMsg{
		Type:      "tunnel_challenge",
		Challenge: &challenge,
	}); err != nil {
		return err
	}

	// Wait for device authorization signature BEFORE touching local sshd.
	msgType, rawResp, err := wsConn.Read(hsCtx)
	if err != nil || msgType != websocket.MessageText {
		_ = writeControlMsg(context.Background(), wsConn, proto.RelayControlMsg{
			Type:    "error",
			Code:    "TUNNEL_AUTH_DENIED",
			Message: "missing or timed-out device authorization",
		})
		return errors.New("missing or timed-out device authorization")
	}
	var ctrl proto.RelayControlMsg
	if err := json.Unmarshal(rawResp, &ctrl); err != nil || ctrl.Type != "tunnel_auth" {
		_ = writeControlMsg(context.Background(), wsConn, proto.RelayControlMsg{
			Type:    "error",
			Code:    "TUNNEL_AUTH_DENIED",
			Message: "invalid tunnel_auth message",
		})
		return errors.New("invalid tunnel_auth message")
	}
	if err := tm.VerifyProof(challenge, ctrl.Proof, deviceKeys); err != nil {
		_ = writeControlMsg(context.Background(), wsConn, proto.RelayControlMsg{
			Type:    "error",
			Code:    "TUNNEL_AUTH_DENIED",
			Message: err.Error(),
		})
		return err
	}

	// Device authorized! Only NOW dial local loopback sshd.
	if tm.onDialAttempt != nil {
		tm.onDialAttempt(localAddr)
	}
	sshConn, err := net.DialTimeout("tcp", localAddr, tm.dialTimeout)
	if err != nil {
		_ = writeControlMsg(context.Background(), wsConn, proto.RelayControlMsg{
			Type:    "error",
			Code:    "SSH_DIAL_FAILED",
			Message: fmt.Sprintf("dial local sshd failed: %v", err),
		})
		return err
	}
	defer sshConn.Close()

	if err := writeControlMsg(hsCtx, wsConn, proto.RelayControlMsg{
		Type: "ready",
		Mode: proto.SSHModeAgentTunnel,
	}); err != nil {
		return err
	}

	wsNetConn := websocket.NetConn(ctx, wsConn, websocket.MessageBinary)
	defer wsNetConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(sshConn, wsNetConn)
		if tc, ok := sshConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(wsNetConn, sshConn)
		_ = wsNetConn.Close()
		_ = sshConn.Close()
	}()
	wg.Wait()
	return nil
}
