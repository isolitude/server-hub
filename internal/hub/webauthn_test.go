package hub

import (
	"encoding/json"
	"testing"

	"server-hub/internal/hub/webauthntest"
)

func toAttestation(t *testing.T, m map[string]any) WebAuthnAttestationPayload {
	t.Helper()
	b, _ := json.Marshal(m)
	var out WebAuthnAttestationPayload
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal attestation: %v", err)
	}
	return out
}

func toAssertion(t *testing.T, m map[string]any) WebAuthnAssertionPayload {
	t.Helper()
	b, _ := json.Marshal(m)
	var out WebAuthnAssertionPayload
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal assertion: %v", err)
	}
	return out
}

func TestParseOriginAndRPID(t *testing.T) {
	origin, rpID, err := ParseOriginAndRPID("https://SSH.Example.com/")
	if err != nil || origin != "https://ssh.example.com" || rpID != "ssh.example.com" {
		t.Fatalf("unexpected result: origin=%q rpID=%q err=%v", origin, rpID, err)
	}
	origin, rpID, err = ParseOriginAndRPID("http://localhost:5173")
	if err != nil || origin != "http://localhost:5173" || rpID != "localhost" {
		t.Fatalf("localhost should be allowed: origin=%q rpID=%q err=%v", origin, rpID, err)
	}
	for _, bad := range []string{"", "http://127.0.0.1:5173", "https://[::1]:5173", "ftp://ssh.example.com"} {
		if _, _, err := ParseOriginAndRPID(bad); err == nil {
			t.Fatalf("expected error for origin %q", bad)
		}
	}
}

func TestWebAuthnAlgorithmsAndTrailingEDExtensions(t *testing.T) {
	const origin = "https://ssh.example.com"
	const rpID = "ssh.example.com"
	const ch = "challenge-abc-123"

	cases := []struct {
		name string
		key  *webauthntest.SyntheticPasskey
		alg  int64
	}{
		{"ES256", webauthntest.NewES256(), coseAlgES256},
		{"Ed25519", webauthntest.NewEd25519(), coseAlgEdDSA},
		{"RS256", webauthntest.NewRS256(), coseAlgRS256},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			att := toAttestation(t, tc.key.Attestation(ch, origin, rpID, true))
			vc, err := VerifyWebAuthnAttestation(att, ch, origin, rpID)
			if err != nil {
				t.Fatalf("VerifyWebAuthnAttestation failed: %v", err)
			}
			if vc.Alg != tc.alg {
				t.Fatalf("expected alg %d, got %d", tc.alg, vc.Alg)
			}

			rec := WebAuthnCredentialRecord{
				ID:            vc.CredentialID,
				PublicKeyCOSE: vc.PublicKeyCOSE,
				Alg:           vc.Alg,
				SignCount:     vc.SignCount,
			}

			asrt1 := toAssertion(t, tc.key.Assertion("ch-login-1", origin, rpID))
			newCount, err := VerifyWebAuthnAssertion(asrt1, rec, "ch-login-1", origin, rpID)
			if err != nil {
				t.Fatalf("VerifyWebAuthnAssertion failed: %v", err)
			}
			if newCount != 1 {
				t.Fatalf("expected signCount 1, got %d", newCount)
			}
			rec.SignCount = newCount

			// SignCount rollback must fail.
			rollback := toAssertion(t, tc.key.AssertionWith("ch-login-2", origin, rpID, 0x01|0x04, 1))
			if _, err := VerifyWebAuthnAssertion(rollback, rec, "ch-login-2", origin, rpID); err == nil {
				t.Fatalf("expected signCount rollback rejection")
			}

			// Bad origin / bad rpID / bad challenge / missing UV must fail.
			badOrigin := toAssertion(t, tc.key.Assertion("ch-3", "https://evil.example.com", rpID))
			if _, err := VerifyWebAuthnAssertion(badOrigin, rec, "ch-3", origin, rpID); err == nil {
				t.Fatalf("expected bad origin rejection")
			}
			badRP := toAssertion(t, tc.key.Assertion("ch-4", origin, "evil.example.com"))
			if _, err := VerifyWebAuthnAssertion(badRP, rec, "ch-4", origin, rpID); err == nil {
				t.Fatalf("expected bad rpId rejection")
			}
			badCh := toAssertion(t, tc.key.Assertion("other", origin, rpID))
			if _, err := VerifyWebAuthnAssertion(badCh, rec, "ch-5", origin, rpID); err == nil {
				t.Fatalf("expected bad challenge rejection")
			}
			noUV := toAssertion(t, tc.key.AssertionWith("ch-6", origin, rpID, 0x01, 99))
			if _, err := VerifyWebAuthnAssertion(noUV, rec, "ch-6", origin, rpID); err == nil {
				t.Fatalf("expected missing UV rejection")
			}
		})
	}

	// Attestation missing UV flag must fail.
	p := webauthntest.NewES256()
	noUVAtt := toAttestation(t, p.AttestationWithFlags(ch, origin, rpID, 0x01|0x40, false))
	if _, err := VerifyWebAuthnAttestation(noUVAtt, ch, origin, rpID); err == nil {
		t.Fatalf("expected attestation without UV rejected")
	}
}
