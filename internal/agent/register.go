package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"server-hub/proto"
)

// EnsureIdentityKey loads an existing Ed25519 identity key (0600) or generates a new one.
func EnsureIdentityKey(path string) (ed25519.PrivateKey, ssh.PublicKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		key, err := ssh.ParseRawPrivateKey(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("parse existing identity key %q: %w", path, err)
		}
		var edPriv ed25519.PrivateKey
		switch k := key.(type) {
		case ed25519.PrivateKey:
			edPriv = k
		case *ed25519.PrivateKey:
			if k == nil {
				return nil, nil, errors.New("parsed Ed25519 key is nil")
			}
			edPriv = *k
		default:
			return nil, nil, fmt.Errorf("identity key must be Ed25519, got %T", key)
		}
		pub, err := ssh.NewPublicKey(edPriv.Public())
		if err != nil {
			return nil, nil, err
		}
		return edPriv, pub, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "server-hub-agent")
	if err != nil {
		return nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(block)
	defer clear(pemBytes)

	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		return nil, nil, err
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// ReadTokenFromStdin reads the one-time registration token from stdin (never CLI flags).
func ReadTokenFromStdin(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return "", err
	}
	defer clear(raw)
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("registration token from stdin is empty")
	}
	return tok, nil
}

// ReadTokenFromFile reads the one-time registration token from a strictly 0600 file.
func ReadTokenFromFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("token file %q must not be readable by group/others (mode %o)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("registration token file is empty")
	}
	return tok, nil
}

type RegisterOptions struct {
	HubURL            string
	ConfigPath        string
	StatePath         string
	KeyPath           string
	Plugins           []string
	Token             string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client
}

// Register binds the local Ed25519 identity key to a Hub registration token using POST (never GET/query).
// Mutable registration state is written atomically to registration.json so a root-owned read-only
// agent.yaml is never modified when it already exists.
func Register(ctx context.Context, opts RegisterOptions) (*proto.RegisterResponse, error) {
	if opts.HubURL == "" {
		return nil, errors.New("hub URL is required")
	}
	if opts.Token == "" {
		return nil, errors.New("registration token is required")
	}

	existingCfg, cfgErr := LoadConfig(opts.ConfigPath)
	if cfgErr != nil && !errors.Is(cfgErr, os.ErrNotExist) {
		return nil, fmt.Errorf("load config %q: %w", opts.ConfigPath, cfgErr)
	}
	allowInsecure := opts.AllowInsecureHTTP || (cfgErr == nil && existingCfg.AllowInsecureHTTP)
	if _, err := ValidateHubURL(opts.HubURL, allowInsecure); err != nil {
		return nil, err
	}

	keyPath := opts.KeyPath
	if keyPath == "" {
		if cfgErr == nil && existingCfg.IdentityKeyPath != "" {
			keyPath = existingCfg.IdentityKeyPath
		} else {
			keyPath = filepath.Join(filepath.Dir(opts.ConfigPath), "identity.key")
		}
	}
	statePath := opts.StatePath
	if statePath == "" {
		if cfgErr == nil {
			statePath = ResolveStatePath(opts.ConfigPath, existingCfg)
		} else {
			statePath = ResolveStatePath(opts.ConfigPath, &Config{IdentityKeyPath: keyPath})
		}
	}

	_, pub, err := EnsureIdentityKey(keyPath)
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	reqPayload := proto.RegisterRequest{
		Token:        opts.Token,
		PublicKey:    strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Hostname:     hostname,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		AgentVersion: AgentVersion,
		Capabilities: opts.Plugins,
	}
	body, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	endpoint := strings.TrimSuffix(opts.HubURL, "/") + "/api/agent/register"

	var lastErr error
	var regResp proto.RegisterResponse
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
			continue
		}
		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()

		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("hub returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("registration rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
		}
		if err := json.Unmarshal(rawResp, &regResp); err != nil {
			return nil, fmt.Errorf("decode register response: %w", err)
		}
		lastErr = nil
		break
	}
	if lastErr != nil {
		return nil, lastErr
	}

	regState := RegistrationState{
		HubURL:          strings.TrimSuffix(opts.HubURL, "/"),
		NodeID:          regResp.NodeID,
		IdentityKeyPath: keyPath,
	}
	if err := SaveRegistrationState(statePath, regState); err != nil {
		return nil, fmt.Errorf("save registration state: %w", err)
	}

	// Never overwrite an existing agent.yaml (in system mode it is owned root:sysmon 0640 read-only).
	if errors.Is(cfgErr, os.ErrNotExist) {
		cfg := &Config{
			StatePath:         statePath,
			IdentityKeyPath:   keyPath,
			AllowInsecureHTTP: opts.AllowInsecureHTTP,
			Plugins:           opts.Plugins,
			EnableSSHTunnel:   false,
			AllowGPUCmdline:   false,
		}
		cfg.ApplyDefaults()
		if err := SaveConfig(opts.ConfigPath, cfg); err != nil {
			return nil, fmt.Errorf("save default config: %w", err)
		}
	}
	return &regResp, nil
}
