package common

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

const (
	minisignPubKeyLen  = 2 + 8 + ed25519.PublicKeySize
	minisignSigLen     = 2 + 8 + ed25519.SignatureSize
	trustedCommentPref = "trusted comment: "
)

// ParseMinisignPublicKey parses a base64 Ed25519 minisign public key line (starting with "RW").
func ParseMinisignPublicKey(pubKeyBase64 string) (keyID [8]byte, pub ed25519.PublicKey, err error) {
	trimmed := strings.TrimSpace(pubKeyBase64)
	if trimmed == "" {
		return keyID, nil, errors.New("minisign public key is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return keyID, nil, fmt.Errorf("decode minisign public key: %w", err)
	}
	if len(raw) != minisignPubKeyLen {
		return keyID, nil, fmt.Errorf("unexpected minisign public key length: %d", len(raw))
	}
	if raw[0] != 'E' || raw[1] != 'd' {
		return keyID, nil, fmt.Errorf("unsupported minisign public key algorithm: %q", string(raw[:2]))
	}
	copy(keyID[:], raw[2:10])
	pub = append(ed25519.PublicKey(nil), raw[10:]...)
	return keyID, pub, nil
}

// ExtractMinisignPublicKeyLine extracts the base64 public key line from a minisign .pub file body.
func ExtractMinisignPublicKeyLine(content string) (string, error) {
	for _, line := range strings.Split(content, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "untrusted comment:") {
			continue
		}
		return l, nil
	}
	return "", errors.New("no public key line found")
}

// VerifyMinisign verifies an Ed25519 minisign signature (both legacy "Ed" and BLAKE2b-512 prehashed "ED")
// including the key ID match and global signature over the trusted comment.
func VerifyMinisign(pubKeyBase64 string, data []byte, sigText string) error {
	expectedKeyID, pub, err := ParseMinisignPublicKey(pubKeyBase64)
	if err != nil {
		return err
	}

	normalized := strings.ReplaceAll(sigText, "\r\n", "\n")
	lines := strings.Split(strings.TrimSpace(normalized), "\n")
	if len(lines) < 4 {
		return fmt.Errorf("invalid minisign signature: expected 4 lines, got %d", len(lines))
	}

	sigBin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil {
		return fmt.Errorf("decode minisign signature block: %w", err)
	}
	if len(sigBin) != minisignSigLen {
		return fmt.Errorf("unexpected minisign signature length: %d", len(sigBin))
	}

	alg := string(sigBin[0:2])
	if alg != "Ed" && alg != "ED" {
		return fmt.Errorf("unsupported minisign signature algorithm: %q", alg)
	}
	if !bytes.Equal(sigBin[2:10], expectedKeyID[:]) {
		return errors.New("minisign key ID mismatch")
	}
	sigBytes := sigBin[10:]

	if !strings.HasPrefix(lines[2], trustedCommentPref) {
		return errors.New("minisign signature missing trusted comment line")
	}
	trustedComment := strings.TrimPrefix(lines[2], trustedCommentPref)

	globalSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil {
		return fmt.Errorf("decode minisign global signature: %w", err)
	}
	if len(globalSig) != ed25519.SignatureSize {
		return fmt.Errorf("unexpected minisign global signature length: %d", len(globalSig))
	}

	var signedMsg []byte
	if alg == "ED" {
		sum := blake2b.Sum512(data)
		signedMsg = sum[:]
	} else {
		signedMsg = data
	}

	if !ed25519.Verify(pub, signedMsg, sigBytes) {
		return errors.New("minisign data signature verification failed")
	}

	globalMsg := make([]byte, 0, len(sigBytes)+len(trustedComment))
	globalMsg = append(globalMsg, sigBytes...)
	globalMsg = append(globalMsg, []byte(trustedComment)...)
	if !ed25519.Verify(pub, globalMsg, globalSig) {
		return errors.New("minisign trusted comment global signature verification failed")
	}

	return nil
}
