package proto

import (
	"testing"
)

func TestCanonicalPayloadDeterministic(t *testing.T) {
	ch := TunnelAuthChallenge{
		NodeID:    "nas-home-01",
		Purpose:   TunnelAuthPurpose,
		SessionID: "sess-abc-123",
		Challenge: "dGVzdC1jaGFsbGVuZ2UtMzItYnl0ZXM",
		ExpiresAt: 1797645000,
	}

	got1, err := ch.CanonicalPayload()
	if err != nil {
		t.Fatalf("CanonicalPayload failed: %v", err)
	}
	got2, err := ch.CanonicalPayload()
	if err != nil {
		t.Fatalf("second CanonicalPayload failed: %v", err)
	}

	want := "server-hub-agent-tunnel-v1\n" +
		"node_id=nas-home-01\n" +
		"purpose=agent_tunnel\n" +
		"session_id=sess-abc-123\n" +
		"challenge=dGVzdC1jaGFsbGVuZ2UtMzItYnl0ZXM\n" +
		"exp=1797645000"

	if string(got1) != want {
		t.Fatalf("unexpected canonical payload:\ngot:  %q\nwant: %q", string(got1), want)
	}
	if string(got1) != string(got2) {
		t.Fatalf("canonical payload not deterministic")
	}
}

func TestCanonicalPayloadValidation(t *testing.T) {
	base := TunnelAuthChallenge{
		NodeID:    "nas-01",
		Purpose:   TunnelAuthPurpose,
		SessionID: "sess-1",
		Challenge: "abc123",
		ExpiresAt: 1000,
	}

	cases := []struct {
		name   string
		mutate func(*TunnelAuthChallenge)
	}{
		{"empty node_id", func(c *TunnelAuthChallenge) { c.NodeID = "" }},
		{"empty purpose", func(c *TunnelAuthChallenge) { c.Purpose = "" }},
		{"empty session_id", func(c *TunnelAuthChallenge) { c.SessionID = "" }},
		{"empty challenge", func(c *TunnelAuthChallenge) { c.Challenge = "" }},
		{"zero exp", func(c *TunnelAuthChallenge) { c.ExpiresAt = 0 }},
		{"negative exp", func(c *TunnelAuthChallenge) { c.ExpiresAt = -5 }},
		{"newline in node_id", func(c *TunnelAuthChallenge) { c.NodeID = "nas\nexp=99999" }},
		{"cr in purpose", func(c *TunnelAuthChallenge) { c.Purpose = "agent_tunnel\r" }},
		{"newline in session_id", func(c *TunnelAuthChallenge) { c.SessionID = "s\n1" }},
		{"cr in challenge", func(c *TunnelAuthChallenge) { c.Challenge = "c\r1" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch := base
			tc.mutate(&ch)
			if _, err := ch.CanonicalPayload(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
