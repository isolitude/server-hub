package hub

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

const (
	webAuthnFlagUP = 0x01
	webAuthnFlagUV = 0x04
	webAuthnFlagAT = 0x40

	coseAlgES256 int64 = -7
	coseAlgEdDSA int64 = -8
	coseAlgRS256 int64 = -257
)

// WebAuthnAttestationPayload carries only public WebAuthn registration fields (never PRF outputs).
type WebAuthnAttestationPayload struct {
	CredentialID      string   `json:"credential_id"`
	ClientDataJSON    string   `json:"client_data_json"`
	AttestationObject string   `json:"attestation_object"`
	Transports        []string `json:"transports,omitempty"`
	Label             string   `json:"label,omitempty"`
}

// WebAuthnAssertionPayload carries only public WebAuthn assertion fields (never PRF outputs).
type WebAuthnAssertionPayload struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

type VerifiedCredential struct {
	CredentialID  string
	PublicKeyCOSE []byte
	Alg           int64
	SignCount     uint32
}

type collectedClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// ParseOriginAndRPID normalizes the expected WebAuthn origin and hostname rpId.
// WebAuthn forbids IP literals as rpId (localhost is valid for local development).
func ParseOriginAndRPID(rawOrigin string) (origin, rpID string, err error) {
	trimmed := strings.TrimSpace(rawOrigin)
	if trimmed == "" {
		return "", "", errors.New("terminal origin is required for WebAuthn")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid terminal origin %q: %w", trimmed, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", fmt.Errorf("terminal origin must be http(s) with host: %q", trimmed)
	}
	rpID = strings.ToLower(u.Hostname())
	if rpID == "" {
		return "", "", errors.New("terminal origin missing hostname")
	}
	if net.ParseIP(rpID) != nil {
		return "", "", fmt.Errorf("WebAuthn rpId cannot be an IP literal (%s); use a domain or localhost", rpID)
	}
	origin = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	return origin, rpID, nil
}

func decodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64url value")
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func verifyClientData(rawB64, wantType, expectedChallenge, expectedOrigin string) ([]byte, error) {
	raw, err := decodeBase64URL(rawB64)
	if err != nil {
		return nil, fmt.Errorf("decode clientDataJSON: %w", err)
	}
	var cd collectedClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return nil, fmt.Errorf("parse clientDataJSON: %w", err)
	}
	if cd.Type != wantType {
		return nil, fmt.Errorf("clientData type mismatch: got %q, want %q", cd.Type, wantType)
	}
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(expectedChallenge)) != 1 {
		return nil, errors.New("clientData challenge mismatch")
	}
	gotOrigin := normalizeOrigin(cd.Origin)
	wantOrigin := normalizeOrigin(expectedOrigin)
	if gotOrigin == "" || !strings.EqualFold(gotOrigin, wantOrigin) {
		return nil, fmt.Errorf("clientData origin mismatch: got %q, want %q", cd.Origin, expectedOrigin)
	}
	return raw, nil
}

func coseInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		if n > (1<<63 - 1) {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func coseBytes(v any) ([]byte, bool) {
	b, ok := v.([]byte)
	return b, ok
}

func parseCOSEPublicKey(coseMap map[int64]any) (pub crypto.PublicKey, alg int64, err error) {
	kty, ok := coseInt(coseMap[1])
	if !ok {
		return nil, 0, errors.New("COSE key missing kty")
	}
	alg, ok = coseInt(coseMap[3])
	if !ok {
		return nil, 0, errors.New("COSE key missing alg")
	}

	switch alg {
	case coseAlgES256:
		if kty != 2 {
			return nil, 0, fmt.Errorf("ES256 requires kty=2, got %d", kty)
		}
		crv, ok := coseInt(coseMap[-1])
		if !ok || crv != 1 {
			return nil, 0, fmt.Errorf("ES256 requires crv=1 (P-256), got %v", coseMap[-1])
		}
		x, okX := coseBytes(coseMap[-2])
		y, okY := coseBytes(coseMap[-3])
		if !okX || !okY || len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("ES256 requires 32-byte x and y coordinates")
		}
		uncompressed := make([]byte, 1+32+32)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], x)
		copy(uncompressed[33:65], y)
		if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
			return nil, 0, fmt.Errorf("invalid P-256 public key point: %w", err)
		}
		return &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}, alg, nil

	case coseAlgEdDSA:
		if kty != 1 {
			return nil, 0, fmt.Errorf("EdDSA requires kty=1, got %d", kty)
		}
		crv, ok := coseInt(coseMap[-1])
		if !ok || crv != 6 {
			return nil, 0, fmt.Errorf("EdDSA requires crv=6 (Ed25519), got %v", coseMap[-1])
		}
		x, okX := coseBytes(coseMap[-2])
		if !okX || len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("EdDSA requires 32-byte Ed25519 public key")
		}
		return ed25519.PublicKey(append([]byte(nil), x...)), alg, nil

	case coseAlgRS256:
		if kty != 3 {
			return nil, 0, fmt.Errorf("RS256 requires kty=3, got %d", kty)
		}
		nBytes, okN := coseBytes(coseMap[-1])
		eBytes, okE := coseBytes(coseMap[-2])
		if !okN || !okE || len(nBytes) == 0 || len(eBytes) == 0 || len(eBytes) > 4 {
			return nil, 0, errors.New("RS256 requires valid n and e")
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 {
			return nil, 0, fmt.Errorf("RS256 modulus too small: %d bits", n.BitLen())
		}
		eVal := 0
		for _, b := range eBytes {
			eVal = (eVal << 8) | int(b)
		}
		if eVal < 3 || eVal%2 == 0 {
			return nil, 0, fmt.Errorf("invalid RS256 exponent: %d", eVal)
		}
		return &rsa.PublicKey{N: n, E: eVal}, alg, nil

	default:
		return nil, 0, fmt.Errorf("unsupported COSE algorithm: %d", alg)
	}
}

func VerifyWebAuthnAttestation(payload WebAuthnAttestationPayload, expectedChallenge, expectedOrigin, expectedRPID string) (*VerifiedCredential, error) {
	if _, err := verifyClientData(payload.ClientDataJSON, "webauthn.create", expectedChallenge, expectedOrigin); err != nil {
		return nil, err
	}

	attObjRaw, err := decodeBase64URL(payload.AttestationObject)
	if err != nil {
		return nil, fmt.Errorf("decode attestationObject: %w", err)
	}
	var attObj struct {
		Fmt      string         `cbor:"fmt"`
		AuthData []byte         `cbor:"authData"`
		AttStmt  map[string]any `cbor:"attStmt"`
	}
	if err := cbor.Unmarshal(attObjRaw, &attObj); err != nil {
		return nil, fmt.Errorf("parse attestationObject CBOR: %w", err)
	}

	authData := attObj.AuthData
	if len(authData) < 55 {
		return nil, fmt.Errorf("attestation authData too short: %d", len(authData))
	}
	wantRPHash := sha256.Sum256([]byte(strings.ToLower(expectedRPID)))
	if subtle.ConstantTimeCompare(authData[:32], wantRPHash[:]) != 1 {
		return nil, errors.New("attestation rpIdHash mismatch")
	}

	flags := authData[32]
	if flags&webAuthnFlagUP == 0 {
		return nil, errors.New("user presence (UP) flag missing")
	}
	if flags&webAuthnFlagUV == 0 {
		return nil, errors.New("user verification (UV) flag missing")
	}
	if flags&webAuthnFlagAT == 0 {
		return nil, errors.New("attested credential data (AT) flag missing")
	}

	signCount := binary.BigEndian.Uint32(authData[33:37])
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen <= 0 || len(authData) < 55+credIDLen {
		return nil, errors.New("invalid attested credential ID length")
	}
	credID := authData[55 : 55+credIDLen]
	encodedCredID := base64.RawURLEncoding.EncodeToString(credID)
	if encodedCredID != strings.TrimSpace(payload.CredentialID) {
		return nil, errors.New("credential_id does not match attested credential data")
	}

	// Decode strictly the FIRST CBOR item (the COSE public key map) so trailing ED extension data
	// emitted by PRF-capable authenticators is cleanly ignored and never persisted.
	dec := cbor.NewDecoder(bytes.NewReader(authData[55+credIDLen:]))
	var coseMap map[int64]any
	if err := dec.Decode(&coseMap); err != nil {
		return nil, fmt.Errorf("decode COSE public key: %w", err)
	}
	_, alg, err := parseCOSEPublicKey(coseMap)
	if err != nil {
		return nil, err
	}
	canonicalCOSE, err := cbor.Marshal(coseMap)
	if err != nil {
		return nil, fmt.Errorf("re-encode canonical COSE public key: %w", err)
	}

	return &VerifiedCredential{
		CredentialID:  encodedCredID,
		PublicKeyCOSE: canonicalCOSE,
		Alg:           alg,
		SignCount:     signCount,
	}, nil
}

func VerifyWebAuthnAssertion(payload WebAuthnAssertionPayload, cred WebAuthnCredentialRecord, expectedChallenge, expectedOrigin, expectedRPID string) (uint32, error) {
	if strings.TrimSpace(payload.CredentialID) != cred.ID {
		return 0, errors.New("assertion credential_id mismatch")
	}
	clientDataRaw, err := verifyClientData(payload.ClientDataJSON, "webauthn.get", expectedChallenge, expectedOrigin)
	if err != nil {
		return 0, err
	}

	authData, err := decodeBase64URL(payload.AuthenticatorData)
	if err != nil {
		return 0, fmt.Errorf("decode authenticatorData: %w", err)
	}
	if len(authData) < 37 {
		return 0, fmt.Errorf("assertion authenticatorData too short: %d", len(authData))
	}
	wantRPHash := sha256.Sum256([]byte(strings.ToLower(expectedRPID)))
	if subtle.ConstantTimeCompare(authData[:32], wantRPHash[:]) != 1 {
		return 0, errors.New("assertion rpIdHash mismatch")
	}

	flags := authData[32]
	if flags&webAuthnFlagUP == 0 {
		return 0, errors.New("assertion user presence (UP) flag missing")
	}
	if flags&webAuthnFlagUV == 0 {
		return 0, errors.New("assertion user verification (UV) flag missing")
	}

	signCount := binary.BigEndian.Uint32(authData[33:37])
	if cred.SignCount > 0 || signCount > 0 {
		if signCount <= cred.SignCount {
			return 0, fmt.Errorf("assertion signCount rollback detected (got %d, stored %d)", signCount, cred.SignCount)
		}
	}

	sig, err := decodeBase64URL(payload.Signature)
	if err != nil {
		return 0, fmt.Errorf("decode assertion signature: %w", err)
	}

	var coseMap map[int64]any
	if err := cbor.Unmarshal(cred.PublicKeyCOSE, &coseMap); err != nil {
		return 0, fmt.Errorf("decode stored COSE key: %w", err)
	}
	pub, alg, err := parseCOSEPublicKey(coseMap)
	if err != nil {
		return 0, err
	}

	cdHash := sha256.Sum256(clientDataRaw)
	signedData := make([]byte, len(authData)+len(cdHash))
	copy(signedData, authData)
	copy(signedData[len(authData):], cdHash[:])

	switch alg {
	case coseAlgES256:
		digest := sha256.Sum256(signedData)
		if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
			return 0, errors.New("ES256 assertion signature invalid")
		}
	case coseAlgEdDSA:
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub.(ed25519.PublicKey), signedData, sig) {
			return 0, errors.New("EdDSA assertion signature invalid")
		}
	case coseAlgRS256:
		digest := sha256.Sum256(signedData)
		if err := rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, digest[:], sig); err != nil {
			return 0, errors.New("RS256 assertion signature invalid")
		}
	default:
		return 0, fmt.Errorf("unsupported stored COSE algorithm: %d", alg)
	}

	return signCount, nil
}
