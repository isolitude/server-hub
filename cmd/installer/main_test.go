package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"server-hub/internal/common"
	"server-hub/proto"
)

func createSignedRelease(t *testing.T, minisignBin, secKey, version, artifactName string, payload []byte, baseURL string) (manifestBytes, sigBytes []byte) {
	t.Helper()
	tmp := t.TempDir()
	sum := sha256.Sum256(payload)
	m := proto.ReleaseManifest{
		Version:     version,
		PublishedAt: "2026-12-19T00:00:00Z",
		Artifacts: []proto.ReleaseArtifact{
			{
				Name:   artifactName,
				OS:     "linux",
				Arch:   "amd64",
				URL:    baseURL + "/" + artifactName + "_linux_amd64",
				SHA256: hex.EncodeToString(sum[:]),
				Size:   int64(len(payload)),
			},
		},
	}
	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	mPath := filepath.Join(tmp, "manifest.json")
	sPath := filepath.Join(tmp, "manifest.json.sig")
	if err := os.WriteFile(mPath, manifestBytes, 0600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	cmd := exec.Command(minisignBin, "-S", "-W", "-s", secKey, "-m", mPath, "-x", sPath, "-t", "release:"+version)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("minisign sign failed: %v\n%s", err, out)
	}
	sigBytes, err = os.ReadFile(sPath)
	if err != nil {
		t.Fatalf("read sig: %v", err)
	}
	return manifestBytes, sigBytes
}

func TestInstallerVerificationAndAntiDowngrade(t *testing.T) {
	minisignBin, err := exec.LookPath("minisign")
	if err != nil {
		t.Skip("minisign CLI not installed")
	}

	keyDir := t.TempDir()
	pubPath := filepath.Join(keyDir, "release.pub")
	secPath := filepath.Join(keyDir, "release.key")
	if out, err := exec.Command(minisignBin, "-G", "-E", "-W", "-f", "-p", pubPath, "-s", secPath).CombinedOutput(); err != nil {
		t.Fatalf("minisign keygen failed: %v\n%s", err, out)
	}
	pubRaw, _ := os.ReadFile(pubPath)
	pubLine, err := common.ExtractMinisignPublicKeyLine(string(pubRaw))
	if err != nil {
		t.Fatalf("extract pubkey: %v", err)
	}

	files := make(map[string][]byte)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	// 1. Valid signed v0.2.0 installs cleanly in user mode and prefixed system mode.
	binV2 := []byte("#!/bin/sh\necho v0.2.0\n")
	mV2, sV2 := createSignedRelease(t, minisignBin, secPath, "v0.2.0", "server-hub-agent", binV2, srv.URL)
	files["manifest.json"] = mV2
	files["manifest.json.sig"] = sV2
	files["server-hub-agent_linux_amd64"] = binV2

	homeDir := t.TempDir()
	if err := runInstall(installOptions{
		Source:   srv.URL,
		PubKey:   pubLine,
		Mode:     "user",
		HomeDir:  homeDir,
		Artifact: "server-hub-agent",
		OS:       "linux",
		Arch:     "amd64",
	}); err != nil {
		t.Fatalf("valid user-mode install failed: %v", err)
	}
	userCfg, err := os.ReadFile(filepath.Join(homeDir, ".config/server-hub/agent.yaml"))
	if err != nil {
		t.Fatalf("read user config: %v", err)
	}
	if !strings.Contains(string(userCfg), "enable_ssh_tunnel: false") ||
		!strings.Contains(string(userCfg), "allow_gpu_cmdline: false") ||
		!strings.Contains(string(userCfg), "smart_available: false") {
		t.Fatalf("unexpected user agent.yaml:\n%s", userCfg)
	}

	sysPrefix := t.TempDir()
	if err := runInstall(installOptions{
		Source:     srv.URL,
		PubKey:     pubLine,
		Mode:       "system",
		RootPrefix: sysPrefix,
		Artifact:   "server-hub-agent",
		OS:         "linux",
		Arch:       "amd64",
	}); err != nil {
		t.Fatalf("valid system-mode install failed: %v", err)
	}
	sysCfg, _ := os.ReadFile(filepath.Join(sysPrefix, "etc/server-hub/agent.yaml"))
	if !strings.Contains(string(sysCfg), "enable_ssh_tunnel: false") ||
		!strings.Contains(string(sysCfg), "smart_available: true") ||
		!strings.Contains(string(sysCfg), "state_path:") {
		t.Fatalf("unexpected system agent.yaml:\n%s", sysCfg)
	}
	// P0-4: installed.version MUST be in etc/server-hub, NOT var/lib/server-hub.
	if _, err := os.Stat(filepath.Join(sysPrefix, "etc/server-hub/installed.version")); err != nil {
		t.Fatalf("expected version file in etc/server-hub/installed.version: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sysPrefix, "var/lib/server-hub/installed.version")); !os.IsNotExist(err) {
		t.Fatalf("SECURITY: installed.version must NOT reside in sysmon-writable var/lib/server-hub")
	}

	// 2. Tampered binary (SHA-256 mismatch) must be rejected and preserve existing binary.
	files["server-hub-agent_linux_amd64"] = []byte("#!/bin/sh\necho EVIL\n")
	if err := runInstall(installOptions{
		Source:   srv.URL,
		PubKey:   pubLine,
		Mode:     "user",
		HomeDir:  homeDir,
		Artifact: "server-hub-agent",
		OS:       "linux",
		Arch:     "amd64",
	}); err == nil {
		t.Fatalf("expected tampered binary install to fail")
	}
	installedAfterTamper, _ := os.ReadFile(filepath.Join(homeDir, ".local/bin/server-hub-agent"))
	if string(installedAfterTamper) != string(binV2) {
		t.Fatalf("tampered install modified existing binary")
	}

	// 3. Attacker replacing binary AND manifest.json (forged manifest) must fail signature check.
	evilKeyDir := t.TempDir()
	evilSec := filepath.Join(evilKeyDir, "evil.key")
	evilPub := filepath.Join(evilKeyDir, "evil.pub")
	if out, err := exec.Command(minisignBin, "-G", "-E", "-W", "-f", "-p", evilPub, "-s", evilSec).CombinedOutput(); err != nil {
		t.Fatalf("evil keygen failed: %v\n%s", err, out)
	}
	evilBin := []byte("#!/bin/sh\necho FORGED\n")
	evilM, evilS := createSignedRelease(t, minisignBin, evilSec, "v0.3.0", "server-hub-agent", evilBin, srv.URL)
	files["manifest.json"] = evilM
	files["manifest.json.sig"] = evilS
	files["server-hub-agent_linux_amd64"] = evilBin
	if err := runInstall(installOptions{
		Source:   srv.URL,
		PubKey:   pubLine,
		Mode:     "user",
		HomeDir:  homeDir,
		Artifact: "server-hub-agent",
		OS:       "linux",
		Arch:     "amd64",
	}); err == nil {
		t.Fatalf("expected forged manifest signed by wrong key to fail")
	}

	// 4. Legitimately signed downgrade (v0.2.0 -> v0.1.0) must be rejected unless AllowDowngrade=true.
	binV1 := []byte("#!/bin/sh\necho v0.1.0\n")
	mV1, sV1 := createSignedRelease(t, minisignBin, secPath, "v0.1.0", "server-hub-agent", binV1, srv.URL)
	files["manifest.json"] = mV1
	files["manifest.json.sig"] = sV1
	files["server-hub-agent_linux_amd64"] = binV1
	if err := runInstall(installOptions{
		Source:   srv.URL,
		PubKey:   pubLine,
		Mode:     "user",
		HomeDir:  homeDir,
		Artifact: "server-hub-agent",
		OS:       "linux",
		Arch:     "amd64",
	}); err == nil {
		t.Fatalf("expected unsigned/unapproved downgrade to be refused")
	}

	if err := runInstall(installOptions{
		Source:         srv.URL,
		PubKey:         pubLine,
		Mode:           "user",
		HomeDir:        homeDir,
		Artifact:       "server-hub-agent",
		OS:             "linux",
		Arch:           "amd64",
		AllowDowngrade: true,
	}); err != nil {
		t.Fatalf("expected explicit AllowDowngrade install to succeed: %v", err)
	}
}

func makeTarGz(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range entries {
		data := []byte(content)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(data))}); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("tar write: %v", err)
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes()
}

func TestInstallerWebTerminalSignedDeployAndRollback(t *testing.T) {
	minisignBin, err := exec.LookPath("minisign")
	if err != nil {
		t.Skip("minisign CLI not installed")
	}
	keyDir := t.TempDir()
	pubPath := filepath.Join(keyDir, "release.pub")
	secPath := filepath.Join(keyDir, "release.key")
	if out, err := exec.Command(minisignBin, "-G", "-E", "-W", "-f", "-p", pubPath, "-s", secPath).CombinedOutput(); err != nil {
		t.Fatalf("minisign keygen: %v\n%s", err, out)
	}
	pubRaw, _ := os.ReadFile(pubPath)
	pubLine, _ := common.ExtractMinisignPublicKeyLine(string(pubRaw))

	files := make(map[string][]byte)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	signWebBundle := func(version string, tarBytes []byte) {
		sum := sha256.Sum256(tarBytes)
		m := proto.ReleaseManifest{
			Version:     version,
			PublishedAt: "2026-12-19T00:00:00Z",
			Artifacts: []proto.ReleaseArtifact{{
				Name: "web-terminal", OS: "any", Arch: "any",
				URL: srv.URL + "/web-terminal.tar.gz", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(tarBytes)),
			}},
		}
		mb, _ := json.MarshalIndent(m, "", "  ")
		tmp := t.TempDir()
		mp, sp := filepath.Join(tmp, "manifest.json"), filepath.Join(tmp, "manifest.json.sig")
		_ = os.WriteFile(mp, mb, 0600)
		if out, err := exec.Command(minisignBin, "-S", "-W", "-s", secPath, "-m", mp, "-x", sp, "-t", "release:"+version).CombinedOutput(); err != nil {
			t.Fatalf("minisign sign: %v\n%s", err, out)
		}
		sb, _ := os.ReadFile(sp)
		files["manifest.json"] = mb
		files["manifest.json.sig"] = sb
		files["web-terminal.tar.gz"] = tarBytes
	}

	prefix := t.TempDir()
	webRoot := filepath.Join(prefix, "srv/web-terminal")
	_ = os.MkdirAll(webRoot, 0755)
	_ = os.WriteFile(filepath.Join(webRoot, "config.json"), []byte(`{"hubOrigin":"https://monitor.prod.example"}`), 0644)

	signWebBundle("v1.0.0", makeTarGz(t, map[string]string{"index.html": "<h1>v1</h1>", "config.json": `{"hubOrigin":""}`}))
	if err := runInstall(installOptions{Source: srv.URL, PubKey: pubLine, Mode: "web-terminal", RootPrefix: prefix}); err != nil {
		t.Fatalf("install web-terminal v1: %v", err)
	}
	cfgAfterV1, _ := os.ReadFile(filepath.Join(webRoot, "config.json"))
	if !strings.Contains(string(cfgAfterV1), "monitor.prod.example") {
		t.Fatalf("expected existing config.json preserved, got %s", cfgAfterV1)
	}

	// Upgrade v1 -> v2, then rollback to v1.
	signWebBundle("v1.1.0", makeTarGz(t, map[string]string{"index.html": "<h1>v2</h1>"}))
	if err := runInstall(installOptions{Source: srv.URL, PubKey: pubLine, Mode: "web-terminal", RootPrefix: prefix}); err != nil {
		t.Fatalf("upgrade web-terminal v1.1: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(webRoot, "index.html")); string(got) != "<h1>v2</h1>" {
		t.Fatalf("expected v2 active, got %s", got)
	}

	// Reject downgrade.
	signWebBundle("v0.9.0", makeTarGz(t, map[string]string{"index.html": "<h1>old</h1>"}))
	if err := runInstall(installOptions{Source: srv.URL, PubKey: pubLine, Mode: "web-terminal", RootPrefix: prefix}); err == nil {
		t.Fatalf("expected web-terminal downgrade rejected")
	}

	// Rollback restores v1.
	if err := runInstall(installOptions{Mode: "web-terminal", RootPrefix: prefix, Rollback: true}); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(webRoot, "index.html")); string(got) != "<h1>v1</h1>" {
		t.Fatalf("expected v1 after rollback, got %s", got)
	}
}
