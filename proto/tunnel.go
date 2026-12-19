package proto

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// TunnelAuthDomain separates agent tunnel authorization signatures from all other signatures.
	TunnelAuthDomain = "server-hub-agent-tunnel-v1"
	// TunnelAuthPurpose is the required purpose string for agent_tunnel authorization challenges.
	TunnelAuthPurpose = "agent_tunnel"
)

// TunnelAuthChallenge represents a one-time challenge issued by an Agent before dialing 127.0.0.1:22.
type TunnelAuthChallenge struct {
	NodeID    string `json:"node_id"`
	Purpose   string `json:"purpose"`
	SessionID string `json:"session_id"`
	Challenge string `json:"challenge"`
	ExpiresAt int64  `json:"exp"`
}

// TunnelAuthProof carries the device authorization signature for a TunnelAuthChallenge.
type TunnelAuthProof struct {
	NodeID    string `json:"node_id"`
	Purpose   string `json:"purpose"`
	SessionID string `json:"session_id"`
	Challenge string `json:"challenge"`
	ExpiresAt int64  `json:"exp"`
	Signature string `json:"signature"`
	PublicKey string `json:"public_key,omitempty"`
}

func validateChallengeField(name, val string) error {
	if val == "" {
		return fmt.Errorf("tunnel challenge field %q must not be empty", name)
	}
	if strings.ContainsAny(val, "\r\n") {
		return fmt.Errorf("tunnel challenge field %q must not contain newline characters", name)
	}
	return nil
}

// CanonicalPayload returns the deterministic, domain-separated bytes signed by the device authorization key.
func (c TunnelAuthChallenge) CanonicalPayload() ([]byte, error) {
	if err := validateChallengeField("node_id", c.NodeID); err != nil {
		return nil, err
	}
	if err := validateChallengeField("purpose", c.Purpose); err != nil {
		return nil, err
	}
	if err := validateChallengeField("session_id", c.SessionID); err != nil {
		return nil, err
	}
	if err := validateChallengeField("challenge", c.Challenge); err != nil {
		return nil, err
	}
	if c.ExpiresAt <= 0 {
		return nil, errors.New("tunnel challenge field \"exp\" must be positive")
	}

	var b strings.Builder
	b.WriteString(TunnelAuthDomain)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "node_id=%s\n", c.NodeID)
	fmt.Fprintf(&b, "purpose=%s\n", c.Purpose)
	fmt.Fprintf(&b, "session_id=%s\n", c.SessionID)
	fmt.Fprintf(&b, "challenge=%s\n", c.Challenge)
	fmt.Fprintf(&b, "exp=%d", c.ExpiresAt)
	return []byte(b.String()), nil
}

// TunnelOffer is sent by Hub over the persistent monitor WSS to request a dedicated outbound agent_tunnel WSS.
type TunnelOffer struct {
	Type      string `json:"type"` // "tunnel_offer"
	SessionID string `json:"session_id"`
}

// RelayInitRequest is the first text frame sent by the trusted terminal on /api/relay/ws.
// Tickets are sent strictly in-frame (never in query strings or URL logs).
type RelayInitRequest struct {
	Ticket string `json:"ticket"`
	NodeID string `json:"node_id"`
}

// RelayControlMsg carries JSON control frames prior to raw SSHv2 binary byte forwarding.
type RelayControlMsg struct {
	Type      string               `json:"type"` // "ready" / "error" / "tunnel_challenge" / "tunnel_auth"
	Mode      string               `json:"mode,omitempty"`
	Code      string               `json:"code,omitempty"`
	Message   string               `json:"message,omitempty"`
	Challenge *TunnelAuthChallenge `json:"challenge,omitempty"`
	Proof     *TunnelAuthProof     `json:"proof,omitempty"`
}
