package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadHubFileConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
listen_addr: "127.0.0.1:9090"
data_dir: "/tmp/hub-data"
terminal_url: "https://ssh.example.com"
notifyd_url: "https://notify.example.com/api/v1/notify"
notifyd_token: "secret-token"
allowed_origins:
  - "https://monitor.example.com"
offline_threshold_sec: 45
allow_direct_tcp_private: true
`
	if err := os.WriteFile(cfgPath, []byte(content), 0640); err != nil {
		t.Fatalf("write config: %v", err)
	}
	fc, err := loadHubFileConfig(cfgPath, false)
	if err != nil {
		t.Fatalf("loadHubFileConfig: %v", err)
	}
	if fc.ListenAddr != "127.0.0.1:9090" || fc.OfflineThresholdSec != 45 || fc.NotifydToken != "secret-token" {
		t.Fatalf("unexpected parsed config: %+v", fc)
	}
	if fc.AllowDirectTCPPrivate == nil || !*fc.AllowDirectTCPPrivate {
		t.Fatalf("expected allow_direct_tcp_private=true, got %+v", fc.AllowDirectTCPPrivate)
	}
}

func TestHubConfigFilePermissions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen_addr: 127.0.0.1:8080\n"), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := checkConfigFilePermissions(cfgPath, false); err == nil {
		t.Fatalf("expected world-readable 0644 config to be rejected")
	}
	if err := checkConfigFilePermissions(cfgPath, true); err != nil {
		t.Fatalf("expected allowInsecure=true to permit 0644, got %v", err)
	}
	if err := os.Chmod(cfgPath, 0640); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := checkConfigFilePermissions(cfgPath, false); err != nil {
		t.Fatalf("expected 0640 to be permitted, got %v", err)
	}
}
