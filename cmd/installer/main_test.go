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
	_ = os.WriteFile(filepath.Join(webRoot, "config.yaml"), []byte("hub_origin: \"https://monitor.prod.example\"\n"), 0644)

	signWebBundle("v1.0.0", makeTarGz(t, map[string]string{"index.html": "<h1>v1</h1>", "config.yaml": "hub_origin: \"\"\n"}))
	if err := runInstall(installOptions{Source: srv.URL, PubKey: pubLine, Mode: "web-terminal", RootPrefix: prefix}); err != nil {
		t.Fatalf("install web-terminal v1: %v", err)
	}
	cfgAfterV1, _ := os.ReadFile(filepath.Join(webRoot, "config.yaml"))
	if !strings.Contains(string(cfgAfterV1), "monitor.prod.example") {
		t.Fatalf("expected existing config.yaml preserved, got %s", cfgAfterV1)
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

func TestInteractiveClientInstallerSystemUserAndUpgrade(t *testing.T) {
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

	agentBin := []byte("#!/bin/sh\necho agent-v0.3.0\n")
	smartBin := []byte("#!/bin/sh\necho smart-v0.3.0\n")
	files := map[string][]byte{
		"server-hub-agent_linux_amd64":           agentBin,
		"server-hub-smart-collector_linux_amd64": smartBin,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	signMulti := func(version string) {
		aSum := sha256.Sum256(agentBin)
		sSum := sha256.Sum256(smartBin)
		m := proto.ReleaseManifest{
			Version:     version,
			PublishedAt: "2026-12-20T00:00:00Z",
			Artifacts: []proto.ReleaseArtifact{
				{
					Name: "server-hub-agent", OS: "linux", Arch: "amd64",
					URL: srv.URL + "/server-hub-agent_linux_amd64", SHA256: hex.EncodeToString(aSum[:]), Size: int64(len(agentBin)),
				},
				{
					Name: "server-hub-smart-collector", OS: "linux", Arch: "amd64",
					URL: srv.URL + "/server-hub-smart-collector_linux_amd64", SHA256: hex.EncodeToString(sSum[:]), Size: int64(len(smartBin)),
				},
			},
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
	}
	signMulti("v0.3.0")

	// 1. System mode: installs agent + smart-collector + docker compose + registers via stdin ONLY.
	sysPrefix := t.TempDir()
	var (
		capturedCmd   string
		capturedArgs  []string
		capturedStdin string
		outBuf        bytes.Buffer
	)
	answers := strings.Join([]string{
		"",                       // accept default proxy
		"1",                      // mode: system
		"y",                      // gpu
		"y",                      // nas_disk + smart-collector
		"n",                      // allow_usb_bridges
		"y",                      // docker
		"http://127.0.0.1:2375",  // docker_proxy_url
		"y",                      // write docker-socket-proxy.compose.yml
		"n",                      // enable_ssh_tunnel
		"y",                      // confirm install
		"y",                      // register now
		"https://hub.example.cn", // hub URL
	}, "\n") + "\n"

	secretToken := "reg_secret_token_xyz"
	env := interactiveEnv{
		In:         strings.NewReader(answers),
		Out:        &outBuf,
		IsRoot:     func() bool { return true },
		LookPath:   func(name string) (string, error) { return "/usr/bin/" + name, nil },
		RootPrefix: sysPrefix,
		PubKey:      pubLine,
		OS:          "linux",
		Arch:        "amd64",
		ProxyDetect: &proxyDetectDeps{goos: "linux"},
		ReadSecret:  func(_ string) (string, error) { return secretToken, nil },
		RunCmd: func(name string, args []string, stdin string, _ string) error {
			capturedCmd = name
			capturedArgs = append([]string(nil), args...)
			capturedStdin = stdin
			return nil
		},
	}
	if err := runInteractiveClientInstall(env, srv.URL); err != nil {
		t.Fatalf("interactive system install failed: %v\noutput:\n%s", err, outBuf.String())
	}

	cfgBytes, err := os.ReadFile(filepath.Join(sysPrefix, "etc/server-hub/agent.yaml"))
	if err != nil {
		t.Fatalf("read agent.yaml: %v", err)
	}
	cfg := string(cfgBytes)
	for _, want := range []string{"- sys", "- gpu", "- nas_disk", "- docker", `docker_proxy_url: "http://127.0.0.1:2375"`, "smart_available: true", "enable_ssh_tunnel: false"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("expected agent.yaml to contain %q, got:\n%s", want, cfg)
		}
	}
	smartCfg, err := os.ReadFile(filepath.Join(sysPrefix, "etc/server-hub/smart-collector.yaml"))
	if err != nil || !strings.Contains(string(smartCfg), "allow_usb_bridges: false") {
		t.Fatalf("expected smart-collector.yaml written, err=%v content=%s", err, smartCfg)
	}
	if _, err := os.Stat(filepath.Join(sysPrefix, "etc/systemd/system/server-hub-smart.timer")); err != nil {
		t.Fatalf("expected smart timer unit written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sysPrefix, "etc/server-hub/docker-socket-proxy.compose.yml")); err != nil {
		t.Fatalf("expected docker-socket-proxy.compose.yml written: %v", err)
	}
	if capturedCmd != filepath.Join(sysPrefix, "usr/local/bin/server-hub-agent") {
		t.Fatalf("unexpected register command: %q", capturedCmd)
	}
	argsJoined := strings.Join(capturedArgs, " ")
	if !strings.Contains(argsJoined, "--token-stdin") || strings.Contains(argsJoined, secretToken) {
		t.Fatalf("SECURITY: token must be passed via stdin only, args=%v", capturedArgs)
	}
	if strings.TrimSpace(capturedStdin) != secretToken {
		t.Fatalf("expected token on stdin, got %q", capturedStdin)
	}

	// 2. Upgrade preserving existing config [K].
	sentinel := "# custom-preserved-agent-yaml\nplugins:\n  - sys\n"
	_ = os.WriteFile(filepath.Join(sysPrefix, "etc/server-hub/agent.yaml"), []byte(sentinel), 0640)
	signMulti("v0.3.1")
	outBuf.Reset()
	upgradeAnswers := strings.Join([]string{
		"",  // accept default proxy
		"1", // mode: system
		"K", // keep existing config
		"y", // confirm install
		"n", // skip register
	}, "\n") + "\n"
	env.In = strings.NewReader(upgradeAnswers)
	if err := runInteractiveClientInstall(env, srv.URL); err != nil {
		t.Fatalf("interactive upgrade failed: %v\noutput:\n%s", err, outBuf.String())
	}
	gotCfg, _ := os.ReadFile(filepath.Join(sysPrefix, "etc/server-hub/agent.yaml"))
	if string(gotCfg) != sentinel {
		t.Fatalf("expected existing agent.yaml preserved, got:\n%s", gotCfg)
	}

	// 3. User mode: no smart-collector, smart_available: false.
	homeDir := t.TempDir()
	outBuf.Reset()
	userAnswers := strings.Join([]string{
		"",  // accept default proxy
		"2", // mode: user
		"n", // gpu
		"n", // docker
		"n", // enable_ssh_tunnel
		"y", // confirm
		"n", // skip register
	}, "\n") + "\n"
	userEnv := interactiveEnv{
		In:       strings.NewReader(userAnswers),
		Out:      &outBuf,
		IsRoot:   func() bool { return false },
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
		HomeDir:  homeDir,
		PubKey:      pubLine,
		OS:          "linux",
		Arch:        "amd64",
		ProxyDetect: &proxyDetectDeps{goos: "linux"},
	}
	if err := runInteractiveClientInstall(userEnv, srv.URL); err != nil {
		t.Fatalf("interactive user install failed: %v\noutput:\n%s", err, outBuf.String())
	}
	uCfg, err := os.ReadFile(filepath.Join(homeDir, ".config/server-hub/agent.yaml"))
	if err != nil {
		t.Fatalf("read user agent.yaml: %v", err)
	}
	if !strings.Contains(string(uCfg), "smart_available: false") {
		t.Fatalf("expected smart_available: false in user mode, got:\n%s", uCfg)
	}
	if _, err := os.Stat(filepath.Join(homeDir, ".local/bin/server-hub-smart-collector")); !os.IsNotExist(err) {
		t.Fatalf("smart-collector must not be installed in user mode")
	}
}

func TestResolvePathsSystemAndWebTerminalAbsolute(t *testing.T) {
	// RootPrefix == "" must always yield absolute paths, never CWD-relative paths.
	agentPaths, err := resolvePaths(installOptions{Mode: "system", Artifact: "server-hub-agent"})
	if err != nil {
		t.Fatalf("resolvePaths system agent: %v", err)
	}
	if agentPaths.binPath != "/usr/local/bin/server-hub-agent" ||
		agentPaths.configDir != "/etc/server-hub" ||
		agentPaths.configPath != "/etc/server-hub/agent.yaml" ||
		agentPaths.stateDir != "/var/lib/server-hub" ||
		agentPaths.versionPath != "/etc/server-hub/installed.version" ||
		agentPaths.unitPath != "/etc/systemd/system/server-hub-agent.service" {
		t.Fatalf("unexpected absolute agent paths: %+v", agentPaths)
	}
	unit := renderSystemdUnit(agentPaths, "system", "server-hub-agent")
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/server-hub-agent run --config /etc/server-hub/agent.yaml") {
		t.Fatalf("unexpected systemd unit:\n%s", unit)
	}

	smartPaths, err := resolvePaths(installOptions{Mode: "system", Artifact: "server-hub-smart-collector"})
	if err != nil {
		t.Fatalf("resolvePaths smart-collector: %v", err)
	}
	if smartPaths.binPath != "/usr/local/bin/server-hub-smart-collector" ||
		smartPaths.unitPath != "/etc/systemd/system/server-hub-smart.service" ||
		smartPaths.timerPath != "/etc/systemd/system/server-hub-smart.timer" {
		t.Fatalf("unexpected absolute smart paths: %+v", smartPaths)
	}
	if got := joinRoot("", "/etc/server-hub/smart-collector.yaml"); got != "/etc/server-hub/smart-collector.yaml" {
		t.Fatalf("unexpected smart-collector.yaml path: %q", got)
	}

	webPaths, err := resolvePaths(installOptions{Mode: "web-terminal"})
	if err != nil {
		t.Fatalf("resolvePaths web-terminal: %v", err)
	}
	if webPaths.webRoot != "/srv/web-terminal" ||
		webPaths.configDir != "/etc/server-hub" ||
		webPaths.versionPath != "/etc/server-hub/web-terminal.version" {
		t.Fatalf("unexpected absolute web-terminal paths: %+v", webPaths)
	}

	// Non-empty RootPrefix must keep all paths under RootPrefix.
	stage := "/tmp/stage"
	stagedAgent, err := resolvePaths(installOptions{Mode: "system", Artifact: "server-hub-agent", RootPrefix: stage})
	if err != nil {
		t.Fatalf("resolvePaths staged agent: %v", err)
	}
	for _, p := range []string{stagedAgent.binPath, stagedAgent.configDir, stagedAgent.configPath, stagedAgent.stateDir, stagedAgent.versionPath, stagedAgent.unitPath} {
		if !strings.HasPrefix(p, stage+"/") {
			t.Fatalf("expected path %q under prefix %q", p, stage)
		}
	}
	stagedWeb, err := resolvePaths(installOptions{Mode: "web-terminal", RootPrefix: stage})
	if err != nil {
		t.Fatalf("resolvePaths staged web-terminal: %v", err)
	}
	for _, p := range []string{stagedWeb.webRoot, stagedWeb.configDir, stagedWeb.versionPath} {
		if !strings.HasPrefix(p, stage+"/") {
			t.Fatalf("expected path %q under prefix %q", p, stage)
		}
	}
	if got := joinRoot(stage, "/etc/server-hub/smart-collector.yaml"); got != "/tmp/stage/etc/server-hub/smart-collector.yaml" {
		t.Fatalf("unexpected staged smart-collector.yaml path: %q", got)
	}
}
