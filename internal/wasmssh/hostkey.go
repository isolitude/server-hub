package wasmssh

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"

	"golang.org/x/crypto/ssh"
)

// ErrHostKeyRejected is returned when the user declines a first-connect host key prompt.
var ErrHostKeyRejected = errors.New("host key rejected by user")

// PinnedHostKey is the previously verified host key bound to an immutable node_id.
type PinnedHostKey struct {
	NodeID          string `json:"nodeId"`
	KeyType         string `json:"keyType"`
	Fingerprint     string `json:"fingerprint"`
	PublicKeyBase64 string `json:"publicKeyBase64"`
}

// HostKeyInfo describes the remote server's presented SSH host key.
type HostKeyInfo struct {
	NodeID          string `json:"nodeId"`
	KeyType         string `json:"keyType"`
	Fingerprint     string `json:"fingerprint"`
	PublicKeyBase64 string `json:"publicKeyBase64"`
	RemoteAddr      string `json:"remoteAddr,omitempty"`
}

// HostKeyMismatchError indicates the remote host key does not match the pinned key for node_id.
type HostKeyMismatchError struct {
	NodeID              string `json:"nodeId"`
	ExpectedKeyType     string `json:"expectedKeyType"`
	ExpectedFingerprint string `json:"expectedFingerprint"`
	ActualKeyType       string `json:"actualKeyType"`
	ActualFingerprint   string `json:"actualFingerprint"`
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf(
		"host key mismatch for node %q: expected %s %s, got %s %s",
		e.NodeID,
		e.ExpectedKeyType,
		e.ExpectedFingerprint,
		e.ActualKeyType,
		e.ActualFingerprint,
	)
}

// FormatHostKeyInfo formats an SSH public key into the canonical HostKeyInfo structure.
func FormatHostKeyInfo(nodeID, remoteAddr string, key ssh.PublicKey) HostKeyInfo {
	return HostKeyInfo{
		NodeID:          nodeID,
		KeyType:         key.Type(),
		Fingerprint:     ssh.FingerprintSHA256(key),
		PublicKeyBase64: base64.StdEncoding.EncodeToString(key.Marshal()),
		RemoteAddr:      remoteAddr,
	}
}

func constantTimeStringEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// NewHostKeyCallback builds an ssh.HostKeyCallback bound to an immutable node_id.
// When pinned is non-nil, mismatches fail immediately with *HostKeyMismatchError before auth
// and never invoke prompt.
func NewHostKeyCallback(
	ctx context.Context,
	nodeID string,
	pinned *PinnedHostKey,
	prompt func(context.Context, HostKeyInfo) (bool, error),
) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		remoteAddr := ""
		if remote != nil {
			remoteAddr = remote.String()
		}
		info := FormatHostKeyInfo(nodeID, remoteAddr, key)

		if pinned != nil {
			keyTypeMatch := constantTimeStringEqual(info.KeyType, pinned.KeyType)
			pubKeyMatch := constantTimeStringEqual(info.PublicKeyBase64, pinned.PublicKeyBase64)
			fpMatch := constantTimeStringEqual(info.Fingerprint, pinned.Fingerprint)
			if keyTypeMatch && pubKeyMatch && fpMatch {
				return nil
			}
			return &HostKeyMismatchError{
				NodeID:              nodeID,
				ExpectedKeyType:     pinned.KeyType,
				ExpectedFingerprint: pinned.Fingerprint,
				ActualKeyType:       info.KeyType,
				ActualFingerprint:   info.Fingerprint,
			}
		}

		if prompt == nil {
			return ErrHostKeyRejected
		}
		approved, err := prompt(ctx, info)
		if err != nil {
			return err
		}
		if !approved {
			return ErrHostKeyRejected
		}
		return nil
	}
}

// HostKeyAlgorithmsFor returns preferred SSH host key algorithms, promoting the pinned key's
// algorithms to the front when available so key negotiation stays stable.
func HostKeyAlgorithmsFor(pinned *PinnedHostKey) []string {
	defaults := []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256,
	}
	if pinned == nil || pinned.KeyType == "" {
		return defaults
	}

	var preferred []string
	switch pinned.KeyType {
	case ssh.KeyAlgoRSA:
		preferred = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	default:
		preferred = []string{pinned.KeyType}
	}

	out := make([]string, 0, len(defaults)+len(preferred))
	seen := make(map[string]struct{}, len(defaults)+len(preferred))
	for _, alg := range preferred {
		if alg == "" {
			continue
		}
		if _, ok := seen[alg]; !ok {
			seen[alg] = struct{}{}
			out = append(out, alg)
		}
	}
	for _, alg := range defaults {
		if _, ok := seen[alg]; !ok {
			seen[alg] = struct{}{}
			out = append(out, alg)
		}
	}
	return out
}
