package wasmssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"server-hub/proto"
)

// ErrPassphraseRequired is returned when an encrypted private key is supplied without a passphrase.
var ErrPassphraseRequired = errors.New("private key passphrase required")

// ParseSSHSigner parses a PEM-encoded SSH private key using in-memory copies cleared on return.
func ParseSSHSigner(pemBytes, passphrase []byte) (ssh.Signer, error) {
	pemCopy := append([]byte(nil), pemBytes...)
	passCopy := append([]byte(nil), passphrase...)
	defer clear(pemCopy)
	defer clear(passCopy)

	if len(passCopy) == 0 {
		signer, err := ssh.ParsePrivateKey(pemCopy)
		if err != nil {
			var missing *ssh.PassphraseMissingError
			if errors.As(err, &missing) {
				return nil, fmt.Errorf("%w: %v", ErrPassphraseRequired, err)
			}
			return nil, err
		}
		return signer, nil
	}

	return ssh.ParsePrivateKeyWithPassphrase(pemCopy, passCopy)
}

// SignTunnelChallenge signs a canonical TunnelAuthChallenge using any modern SSH private key
// (RSA via rsa-sha2-256, Ed25519, or ECDSA). Legacy ssh-dss is rejected.
func SignTunnelChallenge(deviceKeyPEM, passphrase []byte, ch proto.TunnelAuthChallenge) (string, error) {
	payload, err := ch.CanonicalPayload()
	if err != nil {
		return "", err
	}

	signer, err := ParseSSHSigner(deviceKeyPEM, passphrase)
	if err != nil {
		return "", err
	}

	keyType := signer.PublicKey().Type()
	if keyType == ssh.KeyAlgoDSA {
		return "", fmt.Errorf("unsupported legacy device authorization key algorithm %q", keyType)
	}

	var sig *ssh.Signature
	if keyType == ssh.KeyAlgoRSA {
		algSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return "", errors.New("RSA signer does not support AlgorithmSigner for rsa-sha2-256")
		}
		sig, err = algSigner.SignWithAlgorithm(rand.Reader, payload, ssh.KeyAlgoRSASHA256)
	} else {
		sig, err = signer.Sign(rand.Reader, payload)
	}
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), nil
}

// VerifyTunnelChallenge verifies a device authorization signature over a TunnelAuthChallenge.
// Supports SSH wire-formatted signatures (RSA-SHA256/512, Ed25519, ECDSA; rejecting legacy ssh-dss
// and SHA-1 ssh-rsa) as well as legacy raw 64-byte Ed25519 signatures for backward compatibility.
func VerifyTunnelChallenge(pubKey ssh.PublicKey, ch proto.TunnelAuthChallenge, sigBase64 string, now time.Time) error {
	if pubKey == nil {
		return errors.New("device public key is nil")
	}
	if pubKey.Type() == ssh.KeyAlgoDSA {
		return fmt.Errorf("unsupported legacy device authorization key algorithm %q", pubKey.Type())
	}
	if ch.Purpose != proto.TunnelAuthPurpose {
		return fmt.Errorf("invalid tunnel challenge purpose: %q", ch.Purpose)
	}
	if now.Unix() > ch.ExpiresAt {
		return errors.New("tunnel challenge expired")
	}

	payload, err := ch.CanonicalPayload()
	if err != nil {
		return err
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sigBase64)
	if err != nil {
		return fmt.Errorf("invalid signature base64: %w", err)
	}

	var sshSig ssh.Signature
	if err := ssh.Unmarshal(sigBytes, &sshSig); err == nil {
		if sshSig.Format == ssh.KeyAlgoRSA {
			return errors.New("legacy SHA-1 ssh-rsa signature format is rejected")
		}
		if err := pubKey.Verify(payload, &sshSig); err != nil {
			return fmt.Errorf("tunnel challenge signature verification failed: %w", err)
		}
		return nil
	}

	// Backward compatibility: legacy raw 64-byte Ed25519 signature.
	if len(sigBytes) == ed25519.SignatureSize && pubKey.Type() == ssh.KeyAlgoED25519 {
		cryptoPubKey, ok := pubKey.(ssh.CryptoPublicKey)
		if !ok {
			return errors.New("public key does not expose crypto key")
		}
		edPub, ok := cryptoPubKey.CryptoPublicKey().(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("expected ed25519.PublicKey, got %T", cryptoPubKey.CryptoPublicKey())
		}
		if !ed25519.Verify(edPub, payload, sigBytes) {
			return errors.New("tunnel challenge signature verification failed")
		}
		return nil
	}

	return errors.New("invalid tunnel challenge signature encoding")
}
