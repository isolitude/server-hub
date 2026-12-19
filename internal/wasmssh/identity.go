package wasmssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"

	"golang.org/x/crypto/ssh"
)

// GenerateIdentityKey creates a fresh Ed25519 SSH identity keypair strictly in memory.
// Callers must clear the returned pemBytes slice as soon as it has been encrypted or handed off.
func GenerateIdentityKey() (pemBytes []byte, keyType, pubLine, fingerprint string, err error) {
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", "", "", err
	}
	defer clear(priv)

	block, err := ssh.MarshalPrivateKey(priv, "server-hub-identity")
	if err != nil {
		return nil, "", "", "", err
	}
	pemBytes = pem.EncodeToMemory(block)

	sshPub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		clear(pemBytes)
		return nil, "", "", "", err
	}
	return pemBytes, sshPub.Type(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), ssh.FingerprintSHA256(sshPub), nil
}

// DerivePublicKey derives the canonical SSH public key and SHA-256 fingerprint from an in-memory private key.
// Input slices are copied and wiped inside ParseSSHSigner.
func DerivePublicKey(pemBytes, passphrase []byte) (keyType, pubLine, fingerprint string, err error) {
	signer, err := ParseSSHSigner(pemBytes, passphrase)
	if err != nil {
		return "", "", "", err
	}
	pub := signer.PublicKey()
	return pub.Type(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub), nil
}
