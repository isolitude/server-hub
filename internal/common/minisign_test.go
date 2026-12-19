package common

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyMinisignInteropWithCLI(t *testing.T) {
	minisignBin, err := exec.LookPath("minisign")
	if err != nil {
		t.Skip("minisign CLI not installed in PATH")
	}

	tmp := t.TempDir()
	pubPath := filepath.Join(tmp, "release.pub")
	secPath := filepath.Join(tmp, "release.key")
	msgPath := filepath.Join(tmp, "manifest.json")
	sigPath := filepath.Join(tmp, "manifest.json.sig")

	// minisign 2.x uses -E for Ed25519 keys.
	genCmd := exec.Command(minisignBin, "-G", "-E", "-W", "-f", "-p", pubPath, "-s", secPath)
	if out, err := genCmd.CombinedOutput(); err != nil {
		t.Fatalf("minisign -G failed: %v\n%s", err, out)
	}

	payload := []byte(`{"version":"v0.2.0","artifacts":[]}`)
	if err := os.WriteFile(msgPath, payload, 0600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	signCmd := exec.Command(minisignBin, "-S", "-W", "-s", secPath, "-m", msgPath, "-x", sigPath, "-t", "release:v0.2.0")
	if out, err := signCmd.CombinedOutput(); err != nil {
		t.Fatalf("minisign -S failed: %v\n%s", err, out)
	}

	pubContent, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read pub: %v", err)
	}
	pubLine, err := ExtractMinisignPublicKeyLine(string(pubContent))
	if err != nil {
		t.Fatalf("extract pub line: %v", err)
	}
	sigContent, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatalf("read sig: %v", err)
	}

	if err := VerifyMinisign(pubLine, payload, string(sigContent)); err != nil {
		t.Fatalf("expected valid minisign signature to verify: %v", err)
	}

	// Tampered data must fail.
	tampered := []byte(`{"version":"v0.2.1","artifacts":[]}`)
	if err := VerifyMinisign(pubLine, tampered, string(sigContent)); err == nil {
		t.Fatalf("expected tampered payload to fail verification")
	}

	// Tampered trusted comment must fail.
	tamperedComment := strings.Replace(string(sigContent), "release:v0.2.0", "release:v9.9.9", 1)
	if err := VerifyMinisign(pubLine, payload, tamperedComment); err == nil {
		t.Fatalf("expected tampered trusted comment to fail verification")
	}

	// Wrong public key must fail.
	otherPub := filepath.Join(tmp, "other.pub")
	otherSec := filepath.Join(tmp, "other.key")
	if out, err := exec.Command(minisignBin, "-G", "-E", "-W", "-f", "-p", otherPub, "-s", otherSec).CombinedOutput(); err != nil {
		t.Fatalf("minisign -G other failed: %v\n%s", err, out)
	}
	otherPubRaw, _ := os.ReadFile(otherPub)
	otherPubLine, _ := ExtractMinisignPublicKeyLine(string(otherPubRaw))
	if err := VerifyMinisign(otherPubLine, payload, string(sigContent)); err == nil {
		t.Fatalf("expected wrong public key to fail verification")
	}
}
