package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"server-hub/internal/agent/collectors"
	"server-hub/proto"
)

// BuildWebSocketURL validates the Hub URL scheme and converts http(s) into ws(s) /api/agent/ws.
// Plaintext ws:// / http:// is rejected unless allowInsecureLoopback is true AND the host is loopback.
func BuildWebSocketURL(hubURL string, allowInsecureLoopback bool) (string, error) {
	u, err := ValidateHubURL(hubURL, allowInsecureLoopback)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/api/agent/ws"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// Monitor streams read-only telemetry over a persistent outbound WebSocket with exponential backoff + jitter
// and forwards any tunnel_offer notification to the local-authoritative TunnelManager.
type Monitor struct {
	cfg       *Config
	keyMu     sync.RWMutex
	privKey   ed25519.PrivateKey
	sysCol    *collectors.SysCollector
	gpuCol    *collectors.GPUCollector
	nasCol    *collectors.NASCollector
	dockerCol *collectors.DockerROCollector
	tunnelMgr *TunnelManager

	lastGPUs   []proto.GPUMetric
	lastNAS    *proto.NASMetrics
	lastNASSt  proto.PluginState
	lastDocker *proto.DockerMetrics
	lastDockSt proto.PluginState
}

func NewMonitor(cfg *Config, privKey ed25519.PrivateKey) *Monitor {
	cfg.ApplyDefaults()
	return &Monitor{
		cfg:       cfg,
		privKey:   privKey,
		sysCol:    collectors.NewSysCollector(),
		gpuCol:    collectors.NewGPUCollector(cfg.AllowGPUCmdline, cfg.GPUCmdlineAllowlist),
		nasCol:    collectors.NewNASCollector(cfg.SmartFilePath, cfg.SmartAvailable, time.Duration(cfg.SmartStaleSec)*time.Second),
		dockerCol: collectors.NewDockerROCollector(cfg.DockerProxyURL),
		tunnelMgr: NewTunnelManager(cfg, privKey),
	}
}

func (m *Monitor) SetGPUCollector(g *collectors.GPUCollector)       { m.gpuCol = g }
func (m *Monitor) SetNASCollector(n *collectors.NASCollector)       { m.nasCol = n }
func (m *Monitor) SetDockerCollector(d *collectors.DockerROCollector) { m.dockerCol = d }
func (m *Monitor) TunnelManager() *TunnelManager                    { return m.tunnelMgr }

func (m *Monitor) currentPrivateKey() ed25519.PrivateKey {
	if m.cfg.IdentityKeyPath != "" {
		if reloaded, _, raw, err := loadExistingIdentityKey(m.cfg.IdentityKeyPath); err == nil {
			clear(raw)
			m.keyMu.Lock()
			m.privKey = reloaded
			m.keyMu.Unlock()
			m.tunnelMgr.SetPrivateKey(reloaded)
			return reloaded
		}
	}
	m.keyMu.RLock()
	defer m.keyMu.RUnlock()
	return m.privKey
}

func (m *Monitor) runOnce(ctx context.Context) error {
	wsURL, err := BuildWebSocketURL(m.cfg.HubURL, m.cfg.AllowInsecureHTTP)
	if err != nil {
		return err
	}
	privKey := m.currentPrivateKey()

	dialCtx, dialCancel := context.WithTimeout(ctx, 15*time.Second)
	conn, _, err := websocket.Dial(dialCtx, wsURL, nil)
	dialCancel()
	if err != nil {
		return fmt.Errorf("dial %s: %w", wsURL, err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "bye")

	// Read challenge and reply with Ed25519 signature.
	authCtx, authCancel := context.WithTimeout(ctx, 10*time.Second)
	_, chBytes, err := conn.Read(authCtx)
	if err != nil {
		authCancel()
		return fmt.Errorf("read challenge: %w", err)
	}
	var ch proto.AgentAuthChallenge
	if err := json.Unmarshal(chBytes, &ch); err != nil {
		authCancel()
		return fmt.Errorf("parse challenge: %w", err)
	}
	payload, err := proto.CanonicalAgentAuthPayload(m.cfg.NodeID, ch.Nonce)
	if err != nil {
		authCancel()
		return err
	}
	proofBytes, _ := json.Marshal(proto.AgentAuthProof{
		ProtocolVersion: proto.ProtocolVersion,
		NodeID:          m.cfg.NodeID,
		Signature:       base64.StdEncoding.EncodeToString(ed25519.Sign(privKey, payload)),
		AgentVersion:    AgentVersion,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
	})
	if err := conn.Write(authCtx, websocket.MessageText, proofBytes); err != nil {
		authCancel()
		return fmt.Errorf("send auth proof: %w", err)
	}
	authCancel()

	// Watch for server-initiated close/revocation and decoupled tunnel_offer notifications.
	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()
	go func() {
		defer cancelConn()
		for {
			msgType, raw, rErr := conn.Read(connCtx)
			if rErr != nil {
				return
			}
			if msgType == websocket.MessageText {
				var offer proto.TunnelOffer
				if err := json.Unmarshal(raw, &offer); err == nil && offer.Type == "tunnel_offer" && offer.SessionID != "" {
					go func(o proto.TunnelOffer) {
						if tErr := m.tunnelMgr.HandleOffer(connCtx, o); tErr != nil {
							log.Printf("agent_tunnel offer %s closed/rejected: %v", o.SessionID, tErr)
						}
					}(offer)
				}
			}
		}
	}()

	interval := time.Duration(m.cfg.SampleIntervalSec) * time.Second
	gpuProcInterval := time.Duration(m.cfg.GPUProcIntervalSec) * time.Second
	slowInterval := time.Duration(m.cfg.SlowIntervalSec) * time.Second
	var lastGPUProc, lastSlow time.Time

	sendSample := func() error {
		now := time.Now()
		report := proto.TelemetryReport{
			ProtocolVersion: proto.ProtocolVersion,
			NodeID:          m.cfg.NodeID,
			Timestamp:       now.Unix(),
			Plugins:         make(map[string]proto.PluginState),
		}
		if m.cfg.HasPlugin("sys") {
			sm, st := m.sysCol.Collect(connCtx, now)
			report.Sys = sm
			report.Plugins["sys"] = st
		}
		if m.cfg.HasPlugin("gpu") && m.gpuCol != nil {
			includeProcs := lastGPUProc.IsZero() || now.Sub(lastGPUProc) >= gpuProcInterval
			gpus, st := m.gpuCol.Collect(connCtx, includeProcs, now)
			if includeProcs {
				lastGPUProc = now
				m.lastGPUs = gpus
			} else if len(m.lastGPUs) == len(gpus) {
				for i := range gpus {
					if gpus[i].UUID == m.lastGPUs[i].UUID {
						gpus[i].Processes = m.lastGPUs[i].Processes
					}
				}
			}
			report.GPUs = gpus
			report.Plugins["gpu"] = st
		}

		refreshSlow := lastSlow.IsZero() || now.Sub(lastSlow) >= slowInterval
		if m.cfg.HasPlugin("nas_disk") && m.nasCol != nil {
			if refreshSlow {
				m.lastNAS, m.lastNASSt = m.nasCol.Collect(connCtx, now)
			}
			report.NAS = m.lastNAS
			report.Plugins["nas_disk"] = m.lastNASSt
		} else if !m.cfg.SmartAvailable {
			report.Plugins["nas_disk"] = proto.PluginState{
				Status:  proto.StatusUnavailable,
				Message: "SMART collector unavailable in rootless user mode",
			}
		}

		if m.cfg.HasPlugin("docker") && m.dockerCol != nil {
			if refreshSlow {
				m.lastDocker, m.lastDockSt = m.dockerCol.Collect(connCtx, now)
			}
			report.Docker = m.lastDocker
			report.Plugins["docker"] = m.lastDockSt
		}
		if refreshSlow {
			lastSlow = now
		}

		raw, err := json.Marshal(report)
		if err != nil {
			return err
		}
		writeCtx, wCancel := context.WithTimeout(connCtx, 5*time.Second)
		err = conn.Write(writeCtx, websocket.MessageText, raw)
		wCancel()
		return err
	}

	if err := sendSample(); err != nil {
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-connCtx.Done():
			return connCtx.Err()
		case <-ticker.C:
			if err := sendSample(); err != nil {
				return err
			}
		}
	}
}

// Run maintains a persistent telemetry connection with jittered exponential backoff (1s -> 30s).
func (m *Monitor) Run(ctx context.Context) error {
	backoff := 1 * time.Second
	const maxBackoff = 30 * time.Second

	for {
		err := m.runOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("agent connection lost: %v (reconnecting)", err)
		jitter := time.Duration(rand.Int64N(int64(backoff/2) + 1))
		wait := backoff + jitter
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}
