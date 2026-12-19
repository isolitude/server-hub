package wasmssh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"server-hub/proto"
)

var (
	// ErrDeviceKeyRequired is returned when agent_tunnel requests device authorization without a device key.
	ErrDeviceKeyRequired = errors.New("device authorization key required for agent_tunnel")
	// ErrTunnelAuthDenied is returned when Hub or Agent denies the tunnel handshake.
	ErrTunnelAuthDenied = errors.New("tunnel authorization denied")
)

type RelayError struct {
	Code    string
	Message string
}

func (e *RelayError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("relay error (%s): %s", e.Code, e.Message)
	}
	return fmt.Sprintf("relay error: %s", e.Message)
}

type relayTextConn interface {
	ReadText(ctx context.Context) (string, error)
	WriteText(text string) error
}

// RelayHandshakeOptions configures the pre-SSHv2 Hub blind relay handshake.
type RelayHandshakeOptions struct {
	NodeID           string
	RelayTicket      string
	ExpectedMode     string // optional: "direct_tcp" or "agent_tunnel"
	DeviceKeyPEM     []byte
	DevicePassphrase []byte
}

// RunRelayHandshake performs the Hub relay ticket init and optional agent_tunnel device
// challenge signature handshake before standard SSHv2 begins over binary frames.
// It strictly enforces at most one tunnel_challenge per handshake, rejects unexpected
// challenges in direct_tcp mode, requires a challenge before ready in agent_tunnel mode,
// and zeroes device private key material immediately after signing.
func RunRelayHandshake(ctx context.Context, c relayTextConn, opts RelayHandshakeOptions) error {
	defer func() {
		clear(opts.DeviceKeyPEM)
		clear(opts.DevicePassphrase)
	}()

	switch opts.ExpectedMode {
	case "", proto.SSHModeDirectTCP, proto.SSHModeAgentTunnel:
	default:
		return fmt.Errorf("%w: invalid expected mode %q", ErrTunnelAuthDenied, opts.ExpectedMode)
	}

	initRaw, err := json.Marshal(proto.RelayInitRequest{
		Ticket: opts.RelayTicket,
		NodeID: opts.NodeID,
	})
	if err != nil {
		return err
	}
	if err := c.WriteText(string(initRaw)); err != nil {
		return err
	}

	hsCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	challenged := false
	for {
		raw, err := c.ReadText(hsCtx)
		if err != nil {
			return fmt.Errorf("relay handshake read failed: %w", err)
		}
		var msg proto.RelayControlMsg
		if err := json.Unmarshal([]byte(raw), &msg); err != nil {
			return fmt.Errorf("invalid relay control message: %w", err)
		}
		switch msg.Type {
		case "ready":
			if opts.ExpectedMode != "" && msg.Mode != "" && msg.Mode != opts.ExpectedMode {
				return fmt.Errorf("%w: relay mode mismatch (expected %s, got %s)", ErrTunnelAuthDenied, opts.ExpectedMode, msg.Mode)
			}
			if opts.ExpectedMode == proto.SSHModeAgentTunnel && !challenged {
				return fmt.Errorf("%w: agent_tunnel ready received without prior device challenge", ErrTunnelAuthDenied)
			}
			return nil
		case "error":
			if msg.Code == "TUNNEL_AUTH_DENIED" {
				return fmt.Errorf("%w: %s", ErrTunnelAuthDenied, msg.Message)
			}
			return &RelayError{Code: msg.Code, Message: msg.Message}
		case "tunnel_challenge":
			if opts.ExpectedMode == proto.SSHModeDirectTCP {
				return fmt.Errorf("%w: unexpected tunnel_challenge in direct_tcp mode", ErrTunnelAuthDenied)
			}
			if challenged {
				return fmt.Errorf("%w: duplicate tunnel_challenge in single handshake", ErrTunnelAuthDenied)
			}
			challenged = true

			if msg.Challenge == nil {
				return &RelayError{Code: "BAD_CHALLENGE", Message: "empty challenge payload"}
			}
			ch := *msg.Challenge
			if ch.NodeID != opts.NodeID || ch.Purpose != proto.TunnelAuthPurpose ||
				ch.SessionID == "" || ch.Challenge == "" || ch.ExpiresAt <= 0 {
				return fmt.Errorf("%w: challenge node_id/purpose/fields invalid", ErrTunnelAuthDenied)
			}
			if len(opts.DeviceKeyPEM) == 0 {
				return ErrDeviceKeyRequired
			}
			sig, err := SignTunnelChallenge(opts.DeviceKeyPEM, opts.DevicePassphrase, ch)
			// Immediately wipe device private key material after signing the single challenge.
			clear(opts.DeviceKeyPEM)
			clear(opts.DevicePassphrase)
			opts.DeviceKeyPEM = nil
			opts.DevicePassphrase = nil
			if err != nil {
				return fmt.Errorf("sign tunnel challenge: %w", err)
			}
			authRaw, err := json.Marshal(proto.RelayControlMsg{
				Type: "tunnel_auth",
				Proof: &proto.TunnelAuthProof{
					NodeID:    ch.NodeID,
					Purpose:   ch.Purpose,
					SessionID: ch.SessionID,
					Challenge: ch.Challenge,
					ExpiresAt: ch.ExpiresAt,
					Signature: sig,
				},
			})
			if err != nil {
				return err
			}
			if err := c.WriteText(string(authRaw)); err != nil {
				return err
			}
		default:
			return &RelayError{Code: "BAD_CONTROL", Message: fmt.Sprintf("unexpected control frame type %q", msg.Type)}
		}
	}
}
