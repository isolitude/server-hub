package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"server-hub/internal/common"
	"server-hub/proto"
)

// EmbeddedReleasePubKey can be injected at build time with:
// -ldflags "-X main.EmbeddedReleasePubKey=<RW...>"
var EmbeddedReleasePubKey = ""

const (
	DefaultReleaseSource   = "https://github.com/isolitude/server-hub/releases/latest/download"
	maxManifestBytes       = 2 << 20   // 2 MiB
	maxArtifactBytes       = 200 << 20 // 200 MiB
	maxExtractedFileBytes  = 50 << 20  // 50 MiB per file in web-terminal.tar.gz
	maxExtractedTotalBytes = 200 << 20 // 200 MiB total extracted
)

type agentConfigRenderOptions struct {
	Plugins               []string
	EnableSSHTunnel       bool
	SSHLocalAddr          string
	AuthorizedDevicesPath string
	SmartAvailable        bool
	DockerProxyURL        string
}

type installOptions struct {
	Source         string
	PubKey         string
	PubKeyFile     string
	Mode           string // "system", "user", or "web-terminal"
	RootPrefix     string // optional prefix for testing system/web-terminal mode without root
	HomeDir        string // optional override for testing user mode
	WebRoot        string // target directory for --mode web-terminal (default /srv/web-terminal)
	Artifact       string
	OS             string
	Arch           string
	AllowDowngrade bool
	Rollback       bool
	Proxy          string
	Timeout        time.Duration
	HTTPClient     *http.Client
}

type installPaths struct {
	binPath     string
	configDir   string
	configPath  string
	stateDir    string
	statePath   string
	versionPath string
	unitPath    string
	timerPath   string
	keyPath     string
	webRoot     string
	smartAvail  bool
}

func versionFileName(artifact string) string {
	if artifact == "" || artifact == "server-hub-agent" {
		return "installed.version"
	}
	return "installed-" + strings.TrimPrefix(artifact, "server-hub-") + ".version"
}

func joinRoot(rootPrefix, absPath string) string {
	cleanAbs := "/" + strings.TrimPrefix(filepath.Clean("/"+absPath), "/")
	if strings.TrimSpace(rootPrefix) == "" {
		return cleanAbs
	}
	return filepath.Join(rootPrefix, strings.TrimPrefix(cleanAbs, "/"))
}

func resolvePaths(opts installOptions) (installPaths, error) {
	switch opts.Mode {
	case "system":
		prefix := opts.RootPrefix
		unitName := "server-hub-agent.service"
		timerPath := ""
		if opts.Artifact == "server-hub-smart-collector" {
			unitName = "server-hub-smart.service"
			timerPath = joinRoot(prefix, "/etc/systemd/system/server-hub-smart.timer")
		}
		return installPaths{
			binPath:     joinRoot(prefix, filepath.Join("/usr/local/bin", opts.Artifact)),
			configDir:   joinRoot(prefix, "/etc/server-hub"),
			configPath:  joinRoot(prefix, "/etc/server-hub/agent.yaml"),
			stateDir:    joinRoot(prefix, "/var/lib/server-hub"),
			statePath:   "/var/lib/server-hub/registration.json",
			versionPath: joinRoot(prefix, filepath.Join("/etc/server-hub", versionFileName(opts.Artifact))),
			unitPath:    joinRoot(prefix, filepath.Join("/etc/systemd/system", unitName)),
			timerPath:   timerPath,
			keyPath:     "/var/lib/server-hub/identity.key",
			smartAvail:  true,
		}, nil
	case "user":
		home := opts.HomeDir
		if home == "" {
			var err error
			home, err = os.UserHomeDir()
			if err != nil {
				return installPaths{}, fmt.Errorf("resolve home directory: %w", err)
			}
		}
		return installPaths{
			binPath:     filepath.Join(home, ".local/bin", opts.Artifact),
			configDir:   filepath.Join(home, ".config/server-hub"),
			configPath:  filepath.Join(home, ".config/server-hub/agent.yaml"),
			stateDir:    filepath.Join(home, ".local/share/server-hub"),
			statePath:   filepath.Join(home, ".local/share/server-hub/registration.json"),
			versionPath: filepath.Join(home, ".config/server-hub", versionFileName(opts.Artifact)),
			unitPath:    filepath.Join(home, ".config/systemd/user/server-hub-agent.service"),
			keyPath:     filepath.Join(home, ".local/share/server-hub/identity.key"),
			smartAvail:  false,
		}, nil
	case "web-terminal":
		prefix := opts.RootPrefix
		webRoot := opts.WebRoot
		if webRoot == "" {
			webRoot = joinRoot(prefix, "/srv/web-terminal")
		} else if prefix != "" && !strings.HasPrefix(webRoot, prefix) {
			webRoot = joinRoot(prefix, webRoot)
		}
		return installPaths{
			configDir:   joinRoot(prefix, "/etc/server-hub"),
			versionPath: joinRoot(prefix, "/etc/server-hub/web-terminal.version"),
			webRoot:     webRoot,
		}, nil
	default:
		return installPaths{}, fmt.Errorf("invalid mode %q (must be \"system\", \"user\", or \"web-terminal\")", opts.Mode)
	}
}

func fetchResource(client *http.Client, baseSource, resource string, limit int64) ([]byte, error) {
	var targetURL string
	if strings.HasPrefix(resource, "http://") || strings.HasPrefix(resource, "https://") || strings.HasPrefix(resource, "file://") {
		targetURL = resource
	} else if strings.HasPrefix(baseSource, "http://") || strings.HasPrefix(baseSource, "https://") {
		u, err := url.Parse(baseSource)
		if err != nil {
			return nil, fmt.Errorf("parse source URL: %w", err)
		}
		u.Path = strings.TrimSuffix(u.Path, "/") + "/" + strings.TrimPrefix(resource, "/")
		targetURL = u.String()
	} else {
		dir := strings.TrimPrefix(baseSource, "file://")
		full := filepath.Join(dir, filepath.Base(resource))
		f, err := os.Open(full)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readLimited(f, limit)
	}

	if strings.HasPrefix(targetURL, "file://") {
		u, err := url.Parse(targetURL)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(u.Path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readLimited(f, limit)
	}

	if client == nil {
		proxyCfg, err := resolveProxyConfig("", defaultProxyDetectDeps())
		if err != nil {
			return nil, fmt.Errorf("resolve proxy for %s: %w", targetURL, err)
		}
		client = newInstallerHTTPClient(proxyCfg, defaultFetchTimeout)
	}
	resp, err := client.Get(targetURL)
	if err != nil {
		return nil, formatFetchError(targetURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	data, err := readLimited(resp.Body, limit)
	if err != nil {
		return nil, formatFetchError(targetURL, err)
	}
	return data, nil
}

func formatFetchError(targetURL string, err error) error {
	if err == nil {
		return nil
	}
	var netErr net.Error
	isTimeout := errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) || (errors.As(err, &netErr) && netErr.Timeout())
	if isTimeout {
		return fmt.Errorf("fetch %s: %w (提示: 若处于代理环境，请确认使用 sudo -E 或通过 --proxy / --timeout 参数指定代理与超时)", targetURL, err)
	}
	return fmt.Errorf("fetch %s: %w", targetURL, err)
}

func ensureInstallHTTPClient(opts *installOptions) (proxyConfig, error) {
	if opts.HTTPClient != nil {
		return proxyConfig{}, nil
	}
	cfg, err := resolveProxyConfig(opts.Proxy, defaultProxyDetectDeps())
	if err != nil {
		return proxyConfig{}, err
	}
	opts.HTTPClient = newInstallerHTTPClient(cfg, opts.Timeout)
	return cfg, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("resource exceeds size limit (%d bytes)", limit)
	}
	return data, nil
}

func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".tmp-*")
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureSystemUser(name string) (uid, gid int, err error) {
	u, uErr := user.Lookup(name)
	g, gErr := user.LookupGroup(name)
	if uErr != nil || gErr != nil {
		if useradd, err := exec.LookPath("useradd"); err == nil {
			if out, runErr := exec.Command(useradd, "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group", name).CombinedOutput(); runErr != nil {
				return 0, 0, fmt.Errorf("create system user %q via useradd: %w (%s)", name, runErr, strings.TrimSpace(string(out)))
			}
		} else if adduser, err := exec.LookPath("adduser"); err == nil {
			if out, runErr := exec.Command(adduser, "--system", "--no-create-home", "--group", name).CombinedOutput(); runErr != nil {
				return 0, 0, fmt.Errorf("create system user %q via adduser: %w (%s)", name, runErr, strings.TrimSpace(string(out)))
			}
		} else {
			return 0, 0, fmt.Errorf("system user %q missing and neither useradd nor adduser found", name)
		}
		u, uErr = user.Lookup(name)
		g, gErr = user.LookupGroup(name)
		if uErr != nil || gErr != nil {
			return 0, 0, fmt.Errorf("lookup created system user %q failed: user=%v group=%v", name, uErr, gErr)
		}
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err = strconv.Atoi(g.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", g.Gid, err)
	}
	return uid, gid, nil
}

func renderSystemdUnit(paths installPaths, mode, artifact string) string {
	if artifact == "server-hub-smart-collector" {
		return fmt.Sprintf(`[Unit]
Description=server-hub Offline SMART Disk Collector (no network)
After=local-fs.target

[Service]
Type=oneshot
User=root
ExecStart=%s --config /etc/server-hub/smart-collector.yaml --output /run/server-hub/smart.json
PrivateNetwork=true
NoNewPrivileges=true
ProtectHome=true
RuntimeDirectory=server-hub
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
ReadOnlyPaths=/etc/server-hub
`, paths.binPath)
	}
	if mode == "user" {
		return fmt.Sprintf(`[Unit]
Description=server-hub Monitoring Agent (user mode, no SMART privileges)
After=network-online.target

[Service]
Type=simple
ExecStart=%s run --config %s
Restart=always
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=default.target
`, paths.binPath, paths.configPath)
	}
	return fmt.Sprintf(`[Unit]
Description=server-hub Monitoring Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sysmon
Group=sysmon
ExecStart=%s run --config %s
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/server-hub
ReadOnlyPaths=/etc/server-hub

[Install]
WantedBy=multi-user.target
`, paths.binPath, paths.configPath)
}

func renderSmartTimerUnit() string {
	return `[Unit]
Description=Run server-hub offline SMART collector every 20 minutes

[Timer]
OnBootSec=2m
OnUnitActiveSec=20m
RandomizedDelaySec=60s
Persistent=true

[Install]
WantedBy=timers.target
`
}

func renderDefaultAgentConfig(paths installPaths, custom *agentConfigRenderOptions) string {
	if custom == nil {
		return fmt.Sprintf(`# Local-authoritative agent configuration (root-managed, read-only to sysmon).
# Hub CANNOT remotely override enable_ssh_tunnel, allow_gpu_cmdline, or authorized devices.
# Mutable registration state (hub_url, node_id, identity_key_path) is stored in state_path.
state_path: %q
identity_key_path: %q
plugins:
  - sys
sample_interval_sec: 2
gpu_proc_interval_sec: 5
enable_ssh_tunnel: false
allow_gpu_cmdline: false
smart_available: %t
`, paths.statePath, paths.keyPath, paths.smartAvail)
	}

	plugins := custom.Plugins
	if len(plugins) == 0 {
		plugins = []string{"sys"}
	}
	var b strings.Builder
	b.WriteString(`# Local-authoritative agent configuration (root-managed, read-only to sysmon).
# Hub CANNOT remotely override enable_ssh_tunnel, allow_gpu_cmdline, or authorized devices.
# Mutable registration state (hub_url, node_id, identity_key_path) is stored in state_path.
`)
	fmt.Fprintf(&b, "state_path: %q\n", paths.statePath)
	fmt.Fprintf(&b, "identity_key_path: %q\n", paths.keyPath)
	b.WriteString("plugins:\n")
	for _, p := range plugins {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			fmt.Fprintf(&b, "  - %s\n", trimmed)
		}
	}
	b.WriteString("sample_interval_sec: 2\n")
	b.WriteString("gpu_proc_interval_sec: 5\n")
	b.WriteString("slow_interval_sec: 30\n")
	fmt.Fprintf(&b, "enable_ssh_tunnel: %t\n", custom.EnableSSHTunnel)
	if custom.EnableSSHTunnel {
		localAddr := strings.TrimSpace(custom.SSHLocalAddr)
		if localAddr == "" {
			localAddr = "127.0.0.1:22"
		}
		fmt.Fprintf(&b, "ssh_local_addr: %q\n", localAddr)
		b.WriteString("max_ssh_tunnels: 4\n")
		if authPath := strings.TrimSpace(custom.AuthorizedDevicesPath); authPath != "" {
			fmt.Fprintf(&b, "authorized_devices_path: %q\n", authPath)
		}
	}
	b.WriteString("allow_gpu_cmdline: false\n")
	fmt.Fprintf(&b, "smart_available: %t\n", custom.SmartAvailable)
	if custom.SmartAvailable {
		b.WriteString("smart_file_path: \"/run/server-hub/smart.json\"\n")
		b.WriteString("smart_stale_sec: 2700\n")
	}
	if proxyURL := strings.TrimSpace(custom.DockerProxyURL); proxyURL != "" {
		fmt.Fprintf(&b, "docker_proxy_url: %q\n", proxyURL)
	}
	return b.String()
}

func renderSmartCollectorConfig(allowUSB bool) string {
	return fmt.Sprintf(`# server-hub-smart-collector (Offline root systemd timer, no network)
output_path: "/run/server-hub/smart.json"
allow_usb_bridges: %t
`, allowUSB)
}

func verifySignedManifest(opts installOptions) (*proto.ReleaseManifest, error) {
	pubKey := strings.TrimSpace(opts.PubKey)
	if pubKey == "" && opts.PubKeyFile != "" {
		raw, err := os.ReadFile(opts.PubKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read pubkey file: %w", err)
		}
		pubKey, err = common.ExtractMinisignPublicKeyLine(string(raw))
		if err != nil {
			return nil, fmt.Errorf("parse pubkey file: %w", err)
		}
	}
	if pubKey == "" {
		pubKey = strings.TrimSpace(EmbeddedReleasePubKey)
	}
	if pubKey == "" {
		return nil, errors.New("release signing public key is required (--pubkey, --pubkey-file, or EmbeddedReleasePubKey)")
	}

	manifestBytes, err := fetchResource(opts.HTTPClient, opts.Source, "manifest.json", maxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("fetch manifest.json: %w", err)
	}
	sigBytes, err := fetchResource(opts.HTTPClient, opts.Source, "manifest.json.sig", 64<<10)
	if err != nil {
		return nil, fmt.Errorf("fetch manifest.json.sig: %w", err)
	}
	if err := common.VerifyMinisign(pubKey, manifestBytes, string(sigBytes)); err != nil {
		return nil, fmt.Errorf("SECURITY: manifest signature verification failed: %w", err)
	}

	var manifest proto.ReleaseManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest.json: %w", err)
	}
	if _, err := common.ParseSemver(manifest.Version); err != nil {
		return nil, fmt.Errorf("invalid manifest version: %w", err)
	}
	return &manifest, nil
}

func checkAntiDowngrade(versionPath, targetVersion string, allowDowngrade bool) error {
	existingRaw, err := os.ReadFile(versionPath)
	if err != nil {
		return nil
	}
	installedVer := strings.TrimSpace(string(existingRaw))
	if installedVer == "" {
		return nil
	}
	cmp, err := common.CompareSemver(targetVersion, installedVer)
	if err != nil {
		return fmt.Errorf("compare versions (%s vs %s): %w", targetVersion, installedVer, err)
	}
	if cmp < 0 && !allowDowngrade {
		return fmt.Errorf("SECURITY: refusing downgrade from %s to %s (pass --allow-downgrade to override)", installedVer, targetVersion)
	}
	return nil
}

func extractTarGzSafely(archiveBytes []byte, destDir string) error {
	gzr, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	var totalBytes int64
	cleanDest := filepath.Clean(destDir)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		name := filepath.ToSlash(hdr.Name)
		if name == "." || name == "./" || name == "" {
			continue
		}
		if strings.HasPrefix(name, "/") || strings.Contains(name, "\x00") {
			return fmt.Errorf("SECURITY: refusing unsafe archive path %q", hdr.Name)
		}
		rel := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(name, "./")))
		if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return fmt.Errorf("SECURITY: refusing path traversal entry %q", hdr.Name)
		}
		target := filepath.Join(cleanDest, rel)
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("SECURITY: archive entry escapes target dir: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			data, err := readLimited(tr, maxExtractedFileBytes)
			if err != nil {
				return fmt.Errorf("extract %q: %w", hdr.Name, err)
			}
			totalBytes += int64(len(data))
			if totalBytes > maxExtractedTotalBytes {
				return fmt.Errorf("SECURITY: archive exceeds total extracted size limit")
			}
			if err := os.WriteFile(target, data, 0644); err != nil {
				return err
			}
		default:
			return fmt.Errorf("SECURITY: refusing non-regular archive entry %q (type %d)", hdr.Name, hdr.Typeflag)
		}
	}
	return nil
}

func swapDirAtomically(targetDir, stagingDir string) error {
	prevDir := targetDir + ".prev"
	oldPrev := targetDir + ".prev-old"
	_ = os.RemoveAll(oldPrev)

	hasTarget := false
	if _, err := os.Stat(targetDir); err == nil {
		hasTarget = true
	}
	hasPrev := false
	if _, err := os.Stat(prevDir); err == nil {
		hasPrev = true
		if err := os.Rename(prevDir, oldPrev); err != nil {
			return fmt.Errorf("rotate old backup %s: %w", prevDir, err)
		}
	}

	if hasTarget {
		if err := os.Rename(targetDir, prevDir); err != nil {
			if hasPrev {
				_ = os.Rename(oldPrev, prevDir)
			}
			return fmt.Errorf("backup current %s: %w", targetDir, err)
		}
	}
	if err := os.Rename(stagingDir, targetDir); err != nil {
		if hasTarget {
			_ = os.Rename(prevDir, targetDir)
		}
		if hasPrev {
			_ = os.Rename(oldPrev, prevDir)
		}
		return fmt.Errorf("activate new %s: %w", targetDir, err)
	}
	if hasPrev {
		_ = os.RemoveAll(oldPrev)
	}
	return nil
}

func runRollbackWebTerminal(paths installPaths) error {
	prevDir := paths.webRoot + ".prev"
	if _, err := os.Stat(prevDir); err != nil {
		return fmt.Errorf("no previous web-terminal backup found at %s", prevDir)
	}
	tmpCur := paths.webRoot + ".rollback-tmp"
	_ = os.RemoveAll(tmpCur)
	hasCur := false
	if _, err := os.Stat(paths.webRoot); err == nil {
		hasCur = true
		if err := os.Rename(paths.webRoot, tmpCur); err != nil {
			return fmt.Errorf("move current web root: %w", err)
		}
	}
	if err := os.Rename(prevDir, paths.webRoot); err != nil {
		if hasCur {
			_ = os.Rename(tmpCur, paths.webRoot)
		}
		return fmt.Errorf("restore backup web root: %w", err)
	}
	if hasCur {
		_ = os.Rename(tmpCur, prevDir)
	}
	return nil
}

func runInstallWebTerminal(opts installOptions, paths installPaths) error {
	if opts.Rollback {
		return runRollbackWebTerminal(paths)
	}
	if opts.Source == "" {
		return errors.New("--source is required")
	}
	if _, err := ensureInstallHTTPClient(&opts); err != nil {
		return err
	}
	manifest, err := verifySignedManifest(opts)
	if err != nil {
		return err
	}
	if err := checkAntiDowngrade(paths.versionPath, manifest.Version, opts.AllowDowngrade); err != nil {
		return err
	}

	var target *proto.ReleaseArtifact
	for i := range manifest.Artifacts {
		a := &manifest.Artifacts[i]
		if a.Name == "web-terminal" && a.OS == "any" && a.Arch == "any" {
			target = a
			break
		}
	}
	if target == nil {
		return fmt.Errorf("artifact web-terminal (any/any) not found in manifest %s", manifest.Version)
	}

	archiveBytes, err := fetchResource(opts.HTTPClient, opts.Source, target.URL, maxArtifactBytes)
	if err != nil {
		return fmt.Errorf("fetch web-terminal archive: %w", err)
	}
	sum := sha256.Sum256(archiveBytes)
	actualSHA := strings.ToLower(hex.EncodeToString(sum[:]))
	expectedSHA := strings.ToLower(strings.TrimSpace(target.SHA256))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		return fmt.Errorf("SECURITY: SHA-256 mismatch for web-terminal: expected %s, got %s", expectedSHA, actualSHA)
	}

	parentDir := filepath.Dir(paths.webRoot)
	if err := os.MkdirAll(parentDir, 0755); err != nil {
		return err
	}
	stagingDir, err := os.MkdirTemp(parentDir, ".web-terminal-staging-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stagingDir)
		}
	}()
	if err := os.Chmod(stagingDir, 0755); err != nil {
		return err
	}
	if err := extractTarGzSafely(archiveBytes, stagingDir); err != nil {
		return err
	}

	// Preserve existing read-only /srv/web-terminal/config.yaml across upgrades.
	existingCfgPath := filepath.Join(paths.webRoot, "config.yaml")
	if existingCfg, err := os.ReadFile(existingCfgPath); err == nil {
		if err := os.WriteFile(filepath.Join(stagingDir, "config.yaml"), existingCfg, 0644); err != nil {
			return fmt.Errorf("preserve existing config.yaml: %w", err)
		}
	}

	if err := swapDirAtomically(paths.webRoot, stagingDir); err != nil {
		return err
	}
	cleanup = false

	if err := os.MkdirAll(paths.configDir, 0755); err != nil {
		return err
	}
	if err := atomicWriteFile(paths.versionPath, []byte(manifest.Version+"\n"), 0644); err != nil {
		return fmt.Errorf("record installed web-terminal version: %w", err)
	}
	return nil
}

func installArtifactWithManifest(
	opts installOptions,
	manifest *proto.ReleaseManifest,
	paths installPaths,
	customAgentCfg *agentConfigRenderOptions,
	overwriteConfig bool,
) error {
	if err := checkAntiDowngrade(paths.versionPath, manifest.Version, opts.AllowDowngrade); err != nil {
		return err
	}

	var target *proto.ReleaseArtifact
	for i := range manifest.Artifacts {
		a := &manifest.Artifacts[i]
		if a.Name == opts.Artifact && a.OS == opts.OS && a.Arch == opts.Arch {
			target = a
			break
		}
	}
	if target == nil {
		return fmt.Errorf("artifact %s (%s/%s) not found in manifest %s", opts.Artifact, opts.OS, opts.Arch, manifest.Version)
	}

	binBytes, err := fetchResource(opts.HTTPClient, opts.Source, target.URL, maxArtifactBytes)
	if err != nil {
		return fmt.Errorf("fetch artifact %s: %w", target.Name, err)
	}
	sum := sha256.Sum256(binBytes)
	actualSHA := strings.ToLower(hex.EncodeToString(sum[:]))
	expectedSHA := strings.ToLower(strings.TrimSpace(target.SHA256))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		return fmt.Errorf("SECURITY: SHA-256 mismatch for %s: expected %s, got %s", target.Name, expectedSHA, actualSHA)
	}

	if err := atomicWriteFile(paths.binPath, binBytes, 0755); err != nil {
		return fmt.Errorf("install binary: %w", err)
	}
	if err := os.MkdirAll(paths.configDir, 0750); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	if err := os.Chmod(paths.configDir, 0750); err != nil {
		return fmt.Errorf("chmod config dir: %w", err)
	}
	if err := os.MkdirAll(paths.stateDir, 0750); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if err := os.Chmod(paths.stateDir, 0750); err != nil {
		return fmt.Errorf("chmod state dir: %w", err)
	}

	// Keep anti-downgrade version file inside root-managed configDir, NEVER inside sysmon-writable stateDir.
	if err := atomicWriteFile(paths.versionPath, []byte(manifest.Version+"\n"), 0644); err != nil {
		return fmt.Errorf("record installed version: %w", err)
	}

	if opts.Artifact == "server-hub-smart-collector" {
		if _, err := os.Stat(paths.unitPath); errors.Is(err, os.ErrNotExist) {
			if err := atomicWriteFile(paths.unitPath, []byte(renderSystemdUnit(paths, opts.Mode, opts.Artifact)), 0644); err != nil {
				return fmt.Errorf("write smart service unit: %w", err)
			}
		}
		if paths.timerPath != "" {
			if _, err := os.Stat(paths.timerPath); errors.Is(err, os.ErrNotExist) {
				if err := atomicWriteFile(paths.timerPath, []byte(renderSmartTimerUnit()), 0644); err != nil {
					return fmt.Errorf("write smart timer unit: %w", err)
				}
			}
		}
	} else {
		if err := atomicWriteFile(paths.unitPath, []byte(renderSystemdUnit(paths, opts.Mode, opts.Artifact)), 0644); err != nil {
			return fmt.Errorf("write systemd unit: %w", err)
		}
		// Never overwrite existing local security configuration unless explicitly requested.
		_, statErr := os.Stat(paths.configPath)
		if overwriteConfig || errors.Is(statErr, os.ErrNotExist) {
			perm := os.FileMode(0640)
			if err := atomicWriteFile(paths.configPath, []byte(renderDefaultAgentConfig(paths, customAgentCfg)), perm); err != nil {
				return fmt.Errorf("write default agent config: %w", err)
			}
		}
	}

	// In real system mode (no --root-prefix), ensure sysmon exists and lock down ownership boundaries.
	if opts.Mode == "system" && opts.RootPrefix == "" {
		uid, gid, err := ensureSystemUser("sysmon")
		if err != nil {
			return err
		}
		if err := os.Chown(paths.configDir, 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", paths.configDir, err)
		}
		if err := os.Chown(paths.versionPath, 0, 0); err != nil {
			return fmt.Errorf("chown %s: %w", paths.versionPath, err)
		}
		if opts.Artifact != "server-hub-smart-collector" {
			if err := os.Chown(paths.configPath, 0, gid); err != nil {
				return fmt.Errorf("chown %s: %w", paths.configPath, err)
			}
			if err := os.Chmod(paths.configPath, 0640); err != nil {
				return fmt.Errorf("chmod %s: %w", paths.configPath, err)
			}
		}
		if err := os.Chown(paths.stateDir, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", paths.stateDir, err)
		}
		if err := os.Chmod(paths.stateDir, 0750); err != nil {
			return fmt.Errorf("chmod %s: %w", paths.stateDir, err)
		}
	}

	return nil
}

func runInstall(opts installOptions) error {
	if opts.Artifact == "" {
		opts.Artifact = "server-hub-agent"
	}
	if opts.OS == "" {
		opts.OS = runtime.GOOS
	}
	if opts.Arch == "" {
		opts.Arch = runtime.GOARCH
	}

	paths, err := resolvePaths(opts)
	if err != nil {
		return err
	}
	if opts.Mode == "web-terminal" {
		return runInstallWebTerminal(opts, paths)
	}
	if opts.Source == "" {
		return errors.New("--source is required")
	}
	if _, err := ensureInstallHTTPClient(&opts); err != nil {
		return err
	}

	manifest, err := verifySignedManifest(opts)
	if err != nil {
		return err
	}
	return installArtifactWithManifest(opts, manifest, paths, nil, false)
}

func isTerminalFile(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func main() {
	var (
		opts        installOptions
		interactive bool
	)
	flag.BoolVar(&interactive, "interactive", false, "Run the unified interactive client installer wizard")
	flag.BoolVar(&interactive, "i", false, "Run the unified interactive client installer wizard (shorthand)")
	flag.StringVar(&opts.Source, "source", "", "Independent release source URL or directory")
	flag.StringVar(&opts.PubKey, "pubkey", "", "Minisign Ed25519 release public key (RW...)")
	flag.StringVar(&opts.PubKeyFile, "pubkey-file", "", "Path to minisign Ed25519 release .pub file")
	flag.StringVar(&opts.Mode, "mode", "system", "Install mode: system, user, or web-terminal")
	flag.StringVar(&opts.RootPrefix, "root-prefix", "", "Optional root prefix for testing")
	flag.StringVar(&opts.WebRoot, "web-root", "", "Target directory for --mode web-terminal (default /srv/web-terminal)")
	flag.StringVar(&opts.Artifact, "artifact", "server-hub-agent", "Artifact name to install")
	flag.StringVar(&opts.OS, "os", runtime.GOOS, "Target OS")
	flag.StringVar(&opts.Arch, "arch", runtime.GOARCH, "Target architecture")
	flag.BoolVar(&opts.AllowDowngrade, "allow-downgrade", false, "Explicitly permit installing an older version")
	flag.BoolVar(&opts.Rollback, "rollback", false, "Rollback web-terminal to its previous version")
	flag.StringVar(&opts.Proxy, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL for downloading releases (or \"direct\" to disable; defaults to env/system proxy)")
	flag.DurationVar(&opts.Timeout, "timeout", defaultFetchTimeout, "HTTP download timeout for release manifests and artifacts (e.g. 5m, 10m)")
	flag.Parse()

	if !interactive && len(os.Args) == 1 && isTerminalFile(os.Stdin) {
		interactive = true
	}
	if interactive {
		env := defaultInteractiveEnv(opts)
		if err := runInteractiveClientInstall(env, opts.Source); err != nil {
			fmt.Fprintf(os.Stderr, "installer error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := runInstall(opts); err != nil {
		fmt.Fprintf(os.Stderr, "installer error: %v\n", err)
		os.Exit(1)
	}
	if opts.Rollback {
		fmt.Printf("Rolled back %s successfully.\n", opts.Mode)
	} else {
		fmt.Printf("Installed %s (%s mode) successfully.\n", opts.Artifact, opts.Mode)
	}
}
