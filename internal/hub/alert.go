package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"

	"server-hub/internal/common"
	"server-hub/proto"
)

const (
	gpuHighTempThresholdC   = 85.0
	gpuRecoverTempC         = 80.0
	defaultGPUTempSustained = 60 * time.Second

	gpuHighVRAMThresholdPct = 95.0
	gpuRecoverVRAMPct       = 85.0
	defaultGPUVRAMSustained = 5 * time.Minute
)

// AlertConfig configures Hub-side threshold evaluation and notifyd HTTP delivery.
type AlertConfig struct {
	NotifydURL          string
	NotifydToken        string
	OfflineAfter        time.Duration
	EvalInterval        time.Duration
	GPUTempSustainedFor time.Duration
	GPUVRAMSustainedFor time.Duration
	AllowLoopbackNotify bool
}

type gpuAlertState struct {
	highSince      time.Time
	notifiedFiring bool
}

type alertCandidate struct {
	nodeID  string
	payload proto.NotifyPayload
	commit  func()
}

// AlertEngine monitors node heartbeats, GPU temperature, and GPU VRAM thresholds with hysteresis,
// delivering alerts strictly through Cloud Server B's notifyd HTTP API.
// Fault state and delivered state are strictly separated: firing/resolved transitions are only
// committed once delivery succeeds, and silenced firing alerts remain pending until silence ends.
type AlertEngine struct {
	cfg      AlertConfig
	store    *Store
	registry *Registry
	traffic  *TrafficTracker
	client   *http.Client
	nowFn    func() time.Time

	evalMu        sync.Mutex
	offlineAlert  map[string]bool // notifiedFiring per node
	gpuStates     map[string]*gpuAlertState
	gpuVRAMStates map[string]*gpuAlertState
	trafficStates map[string]TrafficAlertStateRecord
}

func NewAlertEngine(cfg AlertConfig, store *Store, registry *Registry) *AlertEngine {
	if cfg.OfflineAfter <= 0 {
		cfg.OfflineAfter = 30 * time.Second
	}
	if cfg.EvalInterval <= 0 {
		cfg.EvalInterval = 5 * time.Second
	}
	if cfg.GPUTempSustainedFor <= 0 {
		cfg.GPUTempSustainedFor = defaultGPUTempSustained
	}
	if cfg.GPUVRAMSustainedFor <= 0 {
		cfg.GPUVRAMSustainedFor = defaultGPUVRAMSustained
	}
	policy := common.SSRFPolicy{AllowLoopback: cfg.AllowLoopbackNotify}
	trafficStates, err := store.LoadTrafficAlertStates(context.Background())
	if err != nil || trafficStates == nil {
		trafficStates = make(map[string]TrafficAlertStateRecord)
	}
	return &AlertEngine{
		cfg:           cfg,
		store:         store,
		registry:      registry,
		client:        common.NewSafeHTTPClient(policy, 10*time.Second),
		nowFn:         time.Now,
		offlineAlert:  make(map[string]bool),
		gpuStates:     make(map[string]*gpuAlertState),
		gpuVRAMStates: make(map[string]*gpuAlertState),
		trafficStates: trafficStates,
	}
}

func (e *AlertEngine) SetTrafficTracker(t *TrafficTracker) {
	e.evalMu.Lock()
	e.traffic = t
	e.evalMu.Unlock()
}

func sanitizeNotifydErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("notifyd %s failed: %v", ue.Op, ue.Err)
	}
	return errors.New("notifyd request failed")
}

func (e *AlertEngine) send(ctx context.Context, payload proto.NotifyPayload) error {
	if e.cfg.NotifydURL == "" {
		return nil
	}
	payload.Source = "hub"
	if payload.Timestamp == 0 {
		payload.Timestamp = e.nowFn().Unix()
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.NotifydURL, bytes.NewReader(body))
	if err != nil {
		return sanitizeNotifydErr(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if e.cfg.NotifydToken != "" {
		req.Header.Set("Authorization", "Bearer "+e.cfg.NotifydToken)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		safeErr := sanitizeNotifydErr(err)
		log.Printf("alert send to notifyd failed (%s): %v", payload.DedupKey, safeErr)
		return safeErr
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("alert send to notifyd returned HTTP %d (%s)", resp.StatusCode, payload.DedupKey)
		return fmt.Errorf("notifyd returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Evaluate checks all nodes once and sends firing/resolved transitions to notifyd.
func (e *AlertEngine) Evaluate(ctx context.Context) {
	e.evalMu.Lock()
	defer e.evalMu.Unlock()

	nodes, err := e.store.ListNodes(ctx)
	if err != nil {
		return
	}
	now := e.nowFn()

	var candidates []alertCandidate
	for _, n := range nodes {
		if n.RevokedAt != nil {
			delete(e.offlineAlert, n.ID)
			continue
		}
		latest, connected := e.registry.GetNodeLatest(n.ID)
		lastSeen := n.LastSeenAt
		if latest != nil && latest.Timestamp > lastSeen {
			lastSeen = latest.Timestamp
		}

		// Only trigger offline alerts once the node has checked in at least once.
		if lastSeen > 0 {
			offline := !connected && now.Sub(time.Unix(lastSeen, 0)) >= e.cfg.OfflineAfter
			notified := e.offlineAlert[n.ID]
			nodeID := n.ID
			if offline && !notified {
				candidates = append(candidates, alertCandidate{
					nodeID: nodeID,
					payload: proto.NotifyPayload{
						Severity: "critical",
						DedupKey: "node-offline:" + nodeID,
						Title:    fmt.Sprintf("节点离线: %s", n.Name),
						Message:  fmt.Sprintf("节点 %s (%s) 已超过 %s 未上报心跳", n.Name, n.GroupName, e.cfg.OfflineAfter),
						Status:   "firing",
					},
					commit: func() { e.offlineAlert[nodeID] = true },
				})
			} else if connected && notified {
				candidates = append(candidates, alertCandidate{
					nodeID: nodeID,
					payload: proto.NotifyPayload{
						Severity: "info",
						DedupKey: "node-offline:" + nodeID,
						Title:    fmt.Sprintf("节点恢复: %s", n.Name),
						Message:  fmt.Sprintf("节点 %s (%s) 已重新上线", n.Name, n.GroupName),
						Status:   "resolved",
					},
					commit: func() { e.offlineAlert[nodeID] = false },
				})
			}
		}

		// Evaluate per-GPU sustained temperature & VRAM thresholds without ever including cmdlines.
		if connected && latest != nil {
			for _, g := range latest.GPUs {
				key := n.ID + ":" + g.UUID
				nodeID := n.ID

				tempSt := e.gpuStates[key]
				if tempSt == nil {
					tempSt = &gpuAlertState{}
					e.gpuStates[key] = tempSt
				}
				if g.TempC > gpuHighTempThresholdC {
					if tempSt.highSince.IsZero() {
						tempSt.highSince = now
					}
					if !tempSt.notifiedFiring && now.Sub(tempSt.highSince) >= e.cfg.GPUTempSustainedFor {
						st := tempSt
						candidates = append(candidates, alertCandidate{
							nodeID: nodeID,
							payload: proto.NotifyPayload{
								Severity: "warn",
								DedupKey: "gpu-temp:" + key,
								Title:    fmt.Sprintf("GPU 高温告警: %s", n.Name),
								Message:  fmt.Sprintf("节点 %s GPU %s (%s) 温度持续 %.1f°C", n.Name, g.Name, g.UUID, g.TempC),
								Status:   "firing",
							},
							commit: func() { st.notifiedFiring = true },
						})
					}
				} else if g.TempC < gpuRecoverTempC {
					tempSt.highSince = time.Time{}
					if tempSt.notifiedFiring {
						st := tempSt
						candidates = append(candidates, alertCandidate{
							nodeID: nodeID,
							payload: proto.NotifyPayload{
								Severity: "info",
								DedupKey: "gpu-temp:" + key,
								Title:    fmt.Sprintf("GPU 温度恢复: %s", n.Name),
								Message:  fmt.Sprintf("节点 %s GPU %s (%s) 温度已回落至 %.1f°C", n.Name, g.Name, g.UUID, g.TempC),
								Status:   "resolved",
							},
							commit: func() { st.notifiedFiring = false },
						})
					}
				}

				if g.MemTotalMiB > 0 {
					vramPct := float64(g.MemUsedMiB) * 100.0 / float64(g.MemTotalMiB)
					vramSt := e.gpuVRAMStates[key]
					if vramSt == nil {
						vramSt = &gpuAlertState{}
						e.gpuVRAMStates[key] = vramSt
					}
					if vramPct >= gpuHighVRAMThresholdPct {
						if vramSt.highSince.IsZero() {
							vramSt.highSince = now
						}
						if !vramSt.notifiedFiring && now.Sub(vramSt.highSince) >= e.cfg.GPUVRAMSustainedFor {
							st := vramSt
							candidates = append(candidates, alertCandidate{
								nodeID: nodeID,
								payload: proto.NotifyPayload{
									Severity: "warn",
									DedupKey: "gpu-vram:" + key,
									Title:    fmt.Sprintf("GPU 显存高占用告警: %s", n.Name),
									Message:  fmt.Sprintf("节点 %s GPU %s (%s) 显存持续 %.1f%% (%d/%d MiB)", n.Name, g.Name, g.UUID, vramPct, g.MemUsedMiB, g.MemTotalMiB),
									Status:   "firing",
								},
								commit: func() { st.notifiedFiring = true },
							})
						}
					} else if vramPct < gpuRecoverVRAMPct {
						vramSt.highSince = time.Time{}
						if vramSt.notifiedFiring {
							st := vramSt
							candidates = append(candidates, alertCandidate{
								nodeID: nodeID,
								payload: proto.NotifyPayload{
									Severity: "info",
									DedupKey: "gpu-vram:" + key,
									Title:    fmt.Sprintf("GPU 显存恢复: %s", n.Name),
									Message:  fmt.Sprintf("节点 %s GPU %s (%s) 显存已回落至 %.1f%% (%d/%d MiB)", n.Name, g.Name, g.UUID, vramPct, g.MemUsedMiB, g.MemTotalMiB),
									Status:   "resolved",
								},
								commit: func() { st.notifiedFiring = false },
							})
						}
					}
				}
			}
		}

		// Evaluate monthly traffic quota thresholds with persisted per-cycle deduplication.
		if e.traffic != nil && n.TrafficEnabled && n.TrafficQuotaGB > 0 {
			sum := e.traffic.GetNodeSummaryAt(ctx, n, now)
			nodeID := n.ID
			nodeName := n.Name
			st := e.trafficStates[nodeID]
			billedGB := float64(sum.BilledBytes) / float64(BytesPerGB)
			quotaGB := float64(sum.QuotaBytes) / float64(BytesPerGB)

			if st.CycleKey != "" && st.CycleKey != sum.CycleKey {
				oldCycle := st.CycleKey
				if !st.WarnFired && !st.CritFired {
					st.CycleKey = sum.CycleKey
					e.trafficStates[nodeID] = st
					_ = e.store.SaveTrafficAlertState(ctx, nodeID, st)
				} else {
					if st.CritFired {
						candidates = append(candidates, alertCandidate{
							nodeID: nodeID,
							payload: proto.NotifyPayload{
								Severity: "info",
								DedupKey: "traffic-crit:" + nodeID + ":" + oldCycle,
								Title:    fmt.Sprintf("月流量账期已重置: %s", nodeName),
								Message:  fmt.Sprintf("节点 %s 已进入新账期 (%s)，上一账期 (%s) 严重流量告警已解除", nodeName, sum.CycleKey, oldCycle),
								Status:   "resolved",
							},
							commit: func() {
								cur := e.trafficStates[nodeID]
								cur.CritFired = false
								if !cur.WarnFired {
									cur.CycleKey = sum.CycleKey
								}
								e.trafficStates[nodeID] = cur
								_ = e.store.SaveTrafficAlertState(ctx, nodeID, cur)
							},
						})
					}
					if st.WarnFired {
						candidates = append(candidates, alertCandidate{
							nodeID: nodeID,
							payload: proto.NotifyPayload{
								Severity: "info",
								DedupKey: "traffic-warn:" + nodeID + ":" + oldCycle,
								Title:    fmt.Sprintf("月流量账期已重置: %s", nodeName),
								Message:  fmt.Sprintf("节点 %s 已进入新账期 (%s)，上一账期 (%s) 流量预警已解除", nodeName, sum.CycleKey, oldCycle),
								Status:   "resolved",
							},
							commit: func() {
								cur := e.trafficStates[nodeID]
								cur.WarnFired = false
								if !cur.CritFired {
									cur.CycleKey = sum.CycleKey
								}
								e.trafficStates[nodeID] = cur
								_ = e.store.SaveTrafficAlertState(ctx, nodeID, cur)
							},
						})
					}
					continue
				}
			} else if st.CycleKey == "" {
				st.CycleKey = sum.CycleKey
				e.trafficStates[nodeID] = st
				_ = e.store.SaveTrafficAlertState(ctx, nodeID, st)
			}

			if sum.CritPercent > 0 && sum.UsedPercent >= sum.CritPercent {
				if !st.CritFired {
					cycleKey := sum.CycleKey
					candidates = append(candidates, alertCandidate{
						nodeID: nodeID,
						payload: proto.NotifyPayload{
							Severity: "critical",
							DedupKey: "traffic-crit:" + nodeID + ":" + cycleKey,
							Title:    fmt.Sprintf("月流量严重告警: %s", nodeName),
							Message:  fmt.Sprintf("节点 %s 当前账期 (%s) 已用 %.2f / %.2f GB (%.1f%%，阈值 %.0f%%)", nodeName, cycleKey, billedGB, quotaGB, sum.UsedPercent, sum.CritPercent),
							Status:   "firing",
						},
						commit: func() {
							cur := e.trafficStates[nodeID]
							cur.CycleKey = cycleKey
							cur.CritFired = true
							e.trafficStates[nodeID] = cur
							_ = e.store.SaveTrafficAlertState(ctx, nodeID, cur)
						},
					})
				}
			} else if sum.WarnPercent > 0 && sum.UsedPercent >= sum.WarnPercent {
				if st.CritFired {
					cycleKey := sum.CycleKey
					candidates = append(candidates, alertCandidate{
						nodeID: nodeID,
						payload: proto.NotifyPayload{
							Severity: "info",
							DedupKey: "traffic-crit:" + nodeID + ":" + cycleKey,
							Title:    fmt.Sprintf("月流量严重告警解除: %s", nodeName),
							Message:  fmt.Sprintf("节点 %s 当前账期 (%s) 已回落至 %.2f / %.2f GB (%.1f%%)", nodeName, cycleKey, billedGB, quotaGB, sum.UsedPercent),
							Status:   "resolved",
						},
						commit: func() {
							cur := e.trafficStates[nodeID]
							cur.CritFired = false
							e.trafficStates[nodeID] = cur
							_ = e.store.SaveTrafficAlertState(ctx, nodeID, cur)
						},
					})
				} else if !st.WarnFired {
					cycleKey := sum.CycleKey
					candidates = append(candidates, alertCandidate{
						nodeID: nodeID,
						payload: proto.NotifyPayload{
							Severity: "warn",
							DedupKey: "traffic-warn:" + nodeID + ":" + cycleKey,
							Title:    fmt.Sprintf("月流量预警: %s", nodeName),
							Message:  fmt.Sprintf("节点 %s 当前账期 (%s) 已用 %.2f / %.2f GB (%.1f%%，阈值 %.0f%%)", nodeName, cycleKey, billedGB, quotaGB, sum.UsedPercent, sum.WarnPercent),
							Status:   "firing",
						},
						commit: func() {
							cur := e.trafficStates[nodeID]
							cur.CycleKey = cycleKey
							cur.WarnFired = true
							e.trafficStates[nodeID] = cur
							_ = e.store.SaveTrafficAlertState(ctx, nodeID, cur)
						},
					})
				}
			} else {
				if st.CritFired {
					cycleKey := sum.CycleKey
					candidates = append(candidates, alertCandidate{
						nodeID: nodeID,
						payload: proto.NotifyPayload{
							Severity: "info",
							DedupKey: "traffic-crit:" + nodeID + ":" + cycleKey,
							Title:    fmt.Sprintf("月流量严重告警解除: %s", nodeName),
							Message:  fmt.Sprintf("节点 %s 当前账期 (%s) 已回落至 %.2f / %.2f GB (%.1f%%)", nodeName, cycleKey, billedGB, quotaGB, sum.UsedPercent),
							Status:   "resolved",
						},
						commit: func() {
							cur := e.trafficStates[nodeID]
							cur.CritFired = false
							e.trafficStates[nodeID] = cur
							_ = e.store.SaveTrafficAlertState(ctx, nodeID, cur)
						},
					})
				}
				if st.WarnFired {
					cycleKey := sum.CycleKey
					candidates = append(candidates, alertCandidate{
						nodeID: nodeID,
						payload: proto.NotifyPayload{
							Severity: "info",
							DedupKey: "traffic-warn:" + nodeID + ":" + cycleKey,
							Title:    fmt.Sprintf("月流量预警解除: %s", nodeName),
							Message:  fmt.Sprintf("节点 %s 当前账期 (%s) 已回落至 %.2f / %.2f GB (%.1f%%)", nodeName, cycleKey, billedGB, quotaGB, sum.UsedPercent),
							Status:   "resolved",
						},
						commit: func() {
							cur := e.trafficStates[nodeID]
							cur.WarnFired = false
							e.trafficStates[nodeID] = cur
							_ = e.store.SaveTrafficAlertState(ctx, nodeID, cur)
						},
					})
				}
			}
		}
	}

	for _, c := range candidates {
		// Suppress firing alerts during active maintenance silence windows WITHOUT committing
		// notifiedFiring, so once the silence window expires and the fault persists, it will fire.
		if c.payload.Status == "firing" {
			if silenced, sErr := e.store.IsNodeSilenced(ctx, c.nodeID, now.Unix()); sErr == nil && silenced {
				continue
			}
		}
		if err := e.send(ctx, c.payload); err == nil {
			c.commit()
		}
	}
}

// Run runs the alert evaluator until ctx is canceled.
func (e *AlertEngine) Run(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.EvalInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.Evaluate(ctx)
		}
	}
}
