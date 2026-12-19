package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckConfigFilePermissions(t *testing.T) {
	dir := t.TempDir()
	loosePath := filepath.Join(dir, "loose.yaml")
	if err := os.WriteFile(loosePath, []byte("listen_addr: 127.0.0.1:8090\n"), 0644); err != nil {
		t.Fatalf("write loose config: %v", err)
	}
	if err := checkConfigFilePermissions(loosePath, false); err == nil {
		t.Fatalf("expected 0644 config rejected when allowInsecure=false")
	}
	if err := checkConfigFilePermissions(loosePath, true); err != nil {
		t.Fatalf("expected 0644 config allowed when allowInsecure=true, got %v", err)
	}

	strictPath := filepath.Join(dir, "strict.yaml")
	if err := os.WriteFile(strictPath, []byte("listen_addr: 127.0.0.1:8090\n"), 0600); err != nil {
		t.Fatalf("write strict config: %v", err)
	}
	if err := checkConfigFilePermissions(strictPath, false); err != nil {
		t.Fatalf("expected 0600 config accepted when allowInsecure=false, got %v", err)
	}
}
