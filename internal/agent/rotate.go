package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"server-hub/proto"
)

// RotateKeyOptions configures online dual-signed Ed25519 node identity key rotation.
type RotateKeyOptions struct {
	ConfigPath        string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client
	NowFn             func() time.Time
}

// RotateKeyResult summarizes a completed key rotation.
type RotateKeyResult struct {
	NodeID         string
	OldFingerprint string
	NewFingerprint string
}

func loadExistingIdentityKey(path string) (ed25519.PrivateKey, ssh.PublicKey, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read existing identity key %q: %w", path, err)
	}
	key, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		clear(raw)
		return nil, nil, nil, fmt.Errorf("parse existing identity key %q: %w", path, err)
	}
	var edPriv ed25519.PrivateKey
	switch k := key.(type) {
	case ed25519.PrivateKey:
		edPriv = k
	case *ed25519.PrivateKey:
		if k == nil {
			clear(raw)
			return nil, nil, nil, errors.New("parsed Ed25519 key is nil")
		}
		edPriv = *k
	default:
		clear(raw)
		return nil, nil, nil, fmt.Errorf("identity key must be Ed25519, got %T", key)
	}
	pub, err := ssh.NewPublicKey(edPriv.Public())
	if err != nil {
		clear(raw)
		return nil, nil, nil, err
	}
	return edPriv, pub, raw, nil
}

func writePrivateKeyFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// RotateKey performs an online dual-signed Ed25519 key rotation against POST /api/agent/rotate-key.
// It stages <key>.new and <key>.old prior to contacting Hub, leaves the existing key untouched if
// Hub rejects or fails, and atomically swaps <key>.new into place only after Hub returns HTTP 200.
func RotateKey(ctx context.Context, opts RotateKeyOptions) (*RotateKeyResult, error) {
	if opts.ConfigPath == "" {
		return nil, errors.New("config path is required")
	}
	cfg, err := LoadConfig(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	if cfg.NodeID == "" || cfg.HubURL == "" || cfg.IdentityKeyPath == "" {
		return nil, errors.New("agent is not registered (node_id, hub_url, or identity_key_path missing)")
	}
	allowInsecure := opts.AllowInsecureHTTP || cfg.AllowInsecureHTTP
	if _, err := ValidateHubURL(cfg.HubURL, allowInsecure); err != nil {
		return nil, err
	}

	oldPriv, oldPub, oldRaw, err := loadExistingIdentityKey(cfg.IdentityKeyPath)
	if err != nil {
		return nil, err
	}
	defer clear(oldRaw)

	_, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate new identity key: %w", err)
	}
	newPub, err := ssh.NewPublicKey(newPriv.Public())
	if err != nil {
		return nil, err
	}
	newBlock, err := ssh.MarshalPrivateKey(newPriv, "server-hub-agent")
	if err != nil {
		return nil, err
	}
	newPEM := pem.EncodeToMemory(newBlock)
	defer clear(newPEM)

	newPath := cfg.IdentityKeyPath + ".new"
	oldPath := cfg.IdentityKeyPath + ".old"
	if err := writePrivateKeyFile(newPath, newPEM); err != nil {
		return nil, fmt.Errorf("stage new key %q: %w", newPath, err)
	}
	if err := writePrivateKeyFile(oldPath, oldRaw); err != nil {
		_ = os.Remove(newPath)
		return nil, fmt.Errorf("stage old key backup %q: %w", oldPath, err)
	}

	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	ts := nowFn().Unix()
	newCanonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newPub)))
	payload, err := proto.CanonicalKeyRotatePayload(cfg.NodeID, newCanonical, ts)
	if err != nil {
		_ = os.Remove(newPath)
		_ = os.Remove(oldPath)
		return nil, err
	}
	reqBody, err := json.Marshal(proto.RotateKeyRequest{
		NodeID:          cfg.NodeID,
		NewPublicKey:    newCanonical,
		Timestamp:       ts,
		OldKeySignature: base64.StdEncoding.EncodeToString(ed25519.Sign(oldPriv, payload)),
		NewKeySignature: base64.StdEncoding.EncodeToString(ed25519.Sign(newPriv, payload)),
	})
	if err != nil {
		_ = os.Remove(newPath)
		_ = os.Remove(oldPath)
		return nil, err
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	endpoint := strings.TrimSuffix(cfg.HubURL, "/") + "/api/agent/rotate-key"

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
		if err != nil {
			lastErr = err
			break
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
			continue
		}
		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("hub returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("key rotation rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
			break
		}
		lastErr = nil
		break
	}
	if lastErr != nil {
		_ = os.Remove(newPath)
		_ = os.Remove(oldPath)
		return nil, lastErr
	}

	if err := os.Rename(newPath, cfg.IdentityKeyPath); err != nil {
		return nil, fmt.Errorf("CRITICAL: Hub accepted new key but atomic rename %q -> %q failed (%w); recover manually from %q (backup old key: %q)", newPath, cfg.IdentityKeyPath, err, newPath, oldPath)
	}
	if _, _, checkRaw, err := loadExistingIdentityKey(cfg.IdentityKeyPath); err != nil {
		return nil, fmt.Errorf("CRITICAL: rotated key read-back failed (%w); old key backup retained at %q", err, oldPath)
	} else {
		clear(checkRaw)
	}
	_ = os.Remove(oldPath)

	return &RotateKeyResult{
		NodeID:         cfg.NodeID,
		OldFingerprint: ssh.FingerprintSHA256(oldPub),
		NewFingerprint: ssh.FingerprintSHA256(newPub),
	}, nil
}
