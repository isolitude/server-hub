package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const AgentVersion = "v0.2.5"

// Config holds local-authoritative agent configuration.
// Hub cannot remotely override enable_ssh_tunnel, allow_gpu_cmdline, or authorized devices.
// Registration state (hub_url, node_id, identity_key_path) may live in a separate writable
// registration.json file referenced by state_path so agent.yaml remains root-managed and read-only.
type Config struct {
	HubURL                string   `yaml:"hub_url,omitempty"`
	NodeID                string   `yaml:"node_id,omitempty"`
	StatePath             string   `yaml:"state_path,omitempty"`
	IdentityKeyPath       string   `yaml:"identity_key_path"`
	AllowInsecureHTTP     bool     `yaml:"allow_insecure_http,omitempty"`
	Plugins               []string `yaml:"plugins"`
	SampleIntervalSec     int      `yaml:"sample_interval_sec"`
	GPUProcIntervalSec    int      `yaml:"gpu_proc_interval_sec"`
	EnableSSHTunnel       bool     `yaml:"enable_ssh_tunnel"`
	AllowGPUCmdline       bool     `yaml:"allow_gpu_cmdline"`
	GPUCmdlineAllowlist   []string `yaml:"gpu_cmdline_allowlist,omitempty"`
	SmartAvailable        bool     `yaml:"smart_available"`
	SlowIntervalSec       int      `yaml:"slow_interval_sec"`
	SmartFilePath         string   `yaml:"smart_file_path"`
	SmartStaleSec         int      `yaml:"smart_stale_sec"`
	DockerProxyURL        string   `yaml:"docker_proxy_url,omitempty"`
	AuthorizedDevicesPath string   `yaml:"authorized_devices_path,omitempty"`
	MaxSSHTunnels         int      `yaml:"max_ssh_tunnels,omitempty"`
	SSHLocalAddr          string   `yaml:"ssh_local_addr,omitempty"`
}

// RegistrationState stores mutable Agent registration identity separately from root-owned security policy.
type RegistrationState struct {
	HubURL          string `json:"hub_url"`
	NodeID          string `json:"node_id"`
	IdentityKeyPath string `json:"identity_key_path"`
}

func (c *Config) ApplyDefaults() {
	if c.SampleIntervalSec <= 0 {
		c.SampleIntervalSec = 2
	}
	if c.GPUProcIntervalSec <= 0 {
		c.GPUProcIntervalSec = 5
	}
	if c.SlowIntervalSec <= 0 {
		c.SlowIntervalSec = 30
	}
	if c.SmartFilePath == "" {
		c.SmartFilePath = "/run/server-hub/smart.json"
	}
	if c.SmartStaleSec <= 0 {
		c.SmartStaleSec = 45 * 60
	}
	if c.MaxSSHTunnels <= 0 {
		c.MaxSSHTunnels = 4
	}
	if c.SSHLocalAddr == "" {
		c.SSHLocalAddr = "127.0.0.1:22"
	}
	if len(c.Plugins) == 0 {
		c.Plugins = []string{"sys"}
	}
}

func (c *Config) HasPlugin(name string) bool {
	for _, p := range c.Plugins {
		if p == name {
			return true
		}
	}
	return false
}

// ResolveStatePath locates the writable registration state JSON file for a given config path.
func ResolveStatePath(cfgPath string, cfg *Config) string {
	if cfg != nil && cfg.StatePath != "" {
		return cfg.StatePath
	}
	if filepath.Clean(cfgPath) == "/etc/server-hub/agent.yaml" {
		return "/var/lib/server-hub/registration.json"
	}
	if cfg != nil && cfg.IdentityKeyPath != "" {
		return filepath.Join(filepath.Dir(cfg.IdentityKeyPath), "registration.json")
	}
	return filepath.Join(filepath.Dir(cfgPath), "registration.json")
}

func LoadRegistrationState(path string) (*RegistrationState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st RegistrationState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse registration state %q: %w", path, err)
	}
	return &st, nil
}

func SaveRegistrationState(path string, st RegistrationState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".reg-state-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	statePath := ResolveStatePath(path, &cfg)
	if st, sErr := LoadRegistrationState(statePath); sErr == nil {
		// Strictly overlay ONLY mutable registration identity fields; never security policy.
		if st.HubURL != "" {
			cfg.HubURL = st.HubURL
		}
		if st.NodeID != "" {
			cfg.NodeID = st.NodeID
		}
		if st.IdentityKeyPath != "" {
			cfg.IdentityKeyPath = st.IdentityKeyPath
		}
	} else if !errors.Is(sErr, os.ErrNotExist) {
		return nil, sErr
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}

func SaveConfig(path string, cfg *Config) error {
	cfg.ApplyDefaults()
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-cfg-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
