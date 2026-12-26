package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"server-hub/proto"
)

const (
	ringBufferCap   = 450 // ~15 minutes at 2-second sampling interval
	agentReadLimit  = 128 * 1024
	defaultStaleSec = 30
)

type GPUSeriesPoint struct {
	UUID        string  `json:"uuid"`
	Name        string  `json:"name,omitempty"`
	UtilPercent float64 `json:"util_percent"`
	TempC       float64 `json:"temp_c"`
	PowerW      float64 `json:"power_w"`
	PowerLimitW float64 `json:"power_limit_w,omitempty"`
	MemUsedMiB  uint64  `json:"mem_used_mib"`
	MemTotalMiB uint64  `json:"mem_total_mib"`
}

type SeriesPoint struct {
	Timestamp  int64            `json:"timestamp"`
	CPUPercent float64          `json:"cpu_percent"`
	MemPercent float64          `json:"mem_percent"`
	NetRxPerS  float64          `json:"net_rx_per_s"`
	NetTxPerS  float64          `json:"net_tx_per_s"`
	GPUs       []GPUSeriesPoint `json:"gpus,omitempty"`
}

type NodeView struct {
	NodeRecord
	Status  string                 `json:"status"`
	Latest  *proto.TelemetryReport `json:"latest,omitempty"`
	Traffic *TrafficSummary        `json:"traffic,omitempty"`
}

type liveAgent struct {
	nodeID  string
	conn    *websocket.Conn
	writeMu sync.Mutex
	cancel  context.CancelFunc
}

type nodeState struct {
	latest *proto.TelemetryReport
	series []SeriesPoint
}

type dashSub struct {
	sessionID string
	conn      *websocket.Conn
	sendCh    chan []byte
}

// Registry tracks active Agent WebSocket connections, 15m in-memory ring buffers,
// and authenticated Dashboard WebSocket subscribers tagged by session ID.
type Registry struct {
	store          *Store
	history        *HistoryAggregator
	traffic        *TrafficTracker
	allowedOrigins map[string]struct{}
	offlineAfter   time.Duration
	nowFn          func() time.Time

	mu     sync.RWMutex
	agents map[string]*liveAgent
	nodes  map[string]*nodeState
	subs   map[*dashSub]struct{}
}

func (r *Registry) SetHistoryAggregator(h *HistoryAggregator) {
	r.mu.Lock()
	r.history = h
	r.mu.Unlock()
}

func (r *Registry) SetTrafficTracker(t *TrafficTracker) {
	r.mu.Lock()
	r.traffic = t
	r.mu.Unlock()
}

func (r *Registry) SendToAgent(ctx context.Context, nodeID string, payload any) error {
	r.mu.RLock()
	ag := r.agents[nodeID]
	r.mu.RUnlock()
	if ag == nil {
		return errors.New("agent not connected")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ag.writeMu.Lock()
	defer ag.writeMu.Unlock()
	return ag.conn.Write(ctx, websocket.MessageText, raw)
}

func NewRegistry(store *Store, allowedOrigins []string, offlineAfter time.Duration) *Registry {
	if offlineAfter <= 0 {
		offlineAfter = defaultStaleSec * time.Second
	}
	origins := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins[trimmed] = struct{}{}
		}
	}
	return &Registry{
		store:          store,
		allowedOrigins: origins,
		offlineAfter:   offlineAfter,
		nowFn:          time.Now,
		agents:         make(map[string]*liveAgent),
		nodes:          make(map[string]*nodeState),
		subs:           make(map[*dashSub]struct{}),
	}
}

func stripGPUCmdlines(report *proto.TelemetryReport) {
	if report == nil {
		return
	}
	for i := range report.GPUs {
		for j := range report.GPUs[i].Processes {
			report.GPUs[i].Processes[j].CmdlineArgs = nil
		}
	}
}

func computeNodeStatus(rec NodeRecord, connected bool, latest *proto.TelemetryReport, now time.Time, offlineAfter time.Duration) string {
	if rec.RevokedAt != nil {
		return proto.StatusOffline
	}
	if !connected {
		return proto.StatusOffline
	}
	if latest == nil {
		return proto.StatusOnline
	}
	if now.Unix()-latest.Timestamp > int64(offlineAfter.Seconds()) {
		return proto.StatusStale
	}
	hasPluginErr := false
	hasStale := false
	for _, st := range latest.Plugins {
		if st.Status == proto.StatusPluginError {
			hasPluginErr = true
		} else if st.Status == proto.StatusStale {
			hasStale = true
		}
	}
	if hasPluginErr {
		return proto.StatusPluginError
	}
	if hasStale {
		return proto.StatusStale
	}
	return proto.StatusOnline
}

func (r *Registry) BuildClusterSnapshot(ctx context.Context) ([]NodeView, error) {
	records, err := r.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	now := r.nowFn()

	r.mu.RLock()
	traffic := r.traffic
	views := make([]NodeView, 0, len(records))
	for _, rec := range records {
		_, connected := r.agents[rec.ID]
		var latest *proto.TelemetryReport
		if ns := r.nodes[rec.ID]; ns != nil {
			latest = ns.latest
		}
		views = append(views, NodeView{
			NodeRecord: rec,
			Status:     computeNodeStatus(rec, connected, latest, now, r.offlineAfter),
			Latest:     latest,
		})
	}
	r.mu.RUnlock()

	if traffic != nil {
		for i := range views {
			sum := traffic.GetNodeSummaryAt(ctx, views[i].NodeRecord, now)
			views[i].Traffic = &sum
		}
	}
	return views, nil
}

func (r *Registry) BuildNodeView(ctx context.Context, nodeID string) (*NodeView, error) {
	rec, err := r.store.GetNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	now := r.nowFn()

	r.mu.RLock()
	traffic := r.traffic
	_, connected := r.agents[rec.ID]
	var latest *proto.TelemetryReport
	if ns := r.nodes[rec.ID]; ns != nil {
		latest = ns.latest
	}
	r.mu.RUnlock()

	view := NodeView{
		NodeRecord: *rec,
		Status:     computeNodeStatus(*rec, connected, latest, now, r.offlineAfter),
		Latest:     latest,
	}
	if traffic != nil {
		sum := traffic.GetNodeSummaryAt(ctx, view.NodeRecord, now)
		view.Traffic = &sum
	}
	return &view, nil
}

func (r *Registry) GetNodeSeries(nodeID string) []SeriesPoint {
	return r.GetNodeSeriesSince(nodeID, 0)
}

func (r *Registry) GetNodeSeriesSince(nodeID string, sinceTS int64) []SeriesPoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ns := r.nodes[nodeID]
	if ns == nil || len(ns.series) == 0 {
		return []SeriesPoint{}
	}
	if sinceTS <= 0 {
		out := make([]SeriesPoint, len(ns.series))
		copy(out, ns.series)
		return out
	}
	start := 0
	for start < len(ns.series) && ns.series[start].Timestamp <= sinceTS {
		start++
	}
	if start >= len(ns.series) {
		return []SeriesPoint{}
	}
	out := make([]SeriesPoint, len(ns.series)-start)
	copy(out, ns.series[start:])
	return out
}

func (r *Registry) GetNodeLatest(nodeID string) (*proto.TelemetryReport, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, connected := r.agents[nodeID]
	ns := r.nodes[nodeID]
	if ns == nil {
		return nil, connected
	}
	return ns.latest, connected
}

func (r *Registry) DisconnectAgent(nodeID string, reason string) {
	r.mu.Lock()
	ag, ok := r.agents[nodeID]
	if ok {
		delete(r.agents, nodeID)
	}
	r.mu.Unlock()
	if ok && ag != nil {
		ag.cancel()
		_ = ag.conn.Close(websocket.StatusPolicyViolation, reason)
	}
	r.BroadcastNodeUpdate(nodeID)
}

func (r *Registry) KickDashboardSession(sessionID string) {
	r.mu.Lock()
	var targets []*dashSub
	for sub := range r.subs {
		if sub.sessionID == sessionID {
			delete(r.subs, sub)
			targets = append(targets, sub)
		}
	}
	r.mu.Unlock()
	for _, sub := range targets {
		close(sub.sendCh)
		_ = sub.conn.Close(websocket.StatusPolicyViolation, "session revoked")
	}
}

func (r *Registry) KickAllDashboardSessions() {
	r.mu.Lock()
	targets := make([]*dashSub, 0, len(r.subs))
	for sub := range r.subs {
		delete(r.subs, sub)
		targets = append(targets, sub)
	}
	r.mu.Unlock()
	for _, sub := range targets {
		close(sub.sendCh)
		_ = sub.conn.Close(websocket.StatusPolicyViolation, "all sessions revoked")
	}
}

func (r *Registry) hasSubscribers() bool {
	r.mu.RLock()
	n := len(r.subs)
	r.mu.RUnlock()
	return n > 0
}

func (r *Registry) broadcastRaw(msg []byte) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for sub := range r.subs {
		select {
		case sub.sendCh <- msg:
		default:
			// Drop slow consumer frame to avoid unbounded memory growth.
		}
	}
}

func (r *Registry) BroadcastClusterSnapshot() {
	if !r.hasSubscribers() {
		return
	}
	views, err := r.BuildClusterSnapshot(context.Background())
	if err != nil {
		return
	}
	msg, err := json.Marshal(map[string]any{
		"type":  "cluster_snapshot",
		"nodes": views,
	})
	if err != nil {
		return
	}
	r.broadcastRaw(msg)
}

func (r *Registry) BroadcastNodeUpdate(nodeID string) {
	if !r.hasSubscribers() {
		return
	}
	view, err := r.BuildNodeView(context.Background(), nodeID)
	if err != nil {
		return
	}
	msg, err := json.Marshal(map[string]any{
		"type": "node_update",
		"node": view,
	})
	if err != nil {
		return
	}
	r.broadcastRaw(msg)
}

func (r *Registry) HandleAgentWS(w http.ResponseWriter, req *http.Request) {
	// Agents are non-browser clients authenticated cryptographically via Ed25519 challenge.
	conn, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		log.Printf("agent ws accept failed: %v", err)
		return
	}
	conn.SetReadLimit(agentReadLimit)
	defer conn.Close(websocket.StatusNormalClosure, "closed")

	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()

	// Step 1: Issue random 32B nonce challenge.
	nonceRaw := make([]byte, 32)
	if _, err := rand.Read(nonceRaw); err != nil {
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
	chBytes, _ := json.Marshal(proto.AgentAuthChallenge{
		ProtocolVersion: proto.ProtocolVersion,
		Nonce:           nonce,
	})
	authCtx, authCancel := context.WithTimeout(ctx, 10*time.Second)
	err = conn.Write(authCtx, websocket.MessageText, chBytes)
	if err != nil {
		authCancel()
		return
	}

	// Step 2: Read and verify Ed25519 proof.
	_, proofBytes, err := conn.Read(authCtx)
	authCancel()
	if err != nil {
		return
	}
	var proof proto.AgentAuthProof
	if err := json.Unmarshal(proofBytes, &proof); err != nil {
		return
	}
	if proof.ProtocolVersion != proto.ProtocolVersion {
		_ = conn.Close(websocket.StatusPolicyViolation, "unsupported protocol version")
		return
	}

	node, err := r.store.GetNode(ctx, proof.NodeID)
	if err != nil || node.RevokedAt != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "node unknown or revoked")
		return
	}
	_, edPub, err := parseCanonicalEd25519PubKey(node.PublicKey)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "invalid stored key")
		return
	}
	payload, err := proto.CanonicalAgentAuthPayload(node.ID, nonce)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid auth payload")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(proof.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(edPub, payload, sig) {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid signature")
		return
	}

	// Step 3: Register active connection, closing any stale duplicate connection for same node_id.
	ag := &liveAgent{nodeID: node.ID, conn: conn, cancel: cancel}
	r.mu.Lock()
	old := r.agents[node.ID]
	r.agents[node.ID] = ag
	r.mu.Unlock()
	if old != nil {
		old.cancel()
		_ = old.conn.Close(websocket.StatusNormalClosure, "replaced by new connection")
		_ = r.store.InsertAudit(ctx, "agent:"+node.ID, "node.replaced_connection", node.Name, "duplicate session replaced")
	}

	now := r.nowFn().Unix()
	_ = r.store.UpdateNodeSeen(ctx, node.ID, "", proof.OS, proof.Arch, proof.AgentVersion, now)
	r.BroadcastNodeUpdate(node.ID)

	defer func() {
		r.mu.Lock()
		if cur := r.agents[node.ID]; cur == ag {
			delete(r.agents, node.ID)
		}
		r.mu.Unlock()
		r.BroadcastNodeUpdate(node.ID)
	}()

	// Step 4: Consume periodic read-only telemetry frames.
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var report proto.TelemetryReport
		if err := json.Unmarshal(data, &report); err != nil {
			continue
		}
		report.NodeID = node.ID
		report.ProtocolVersion = proto.ProtocolVersion
		if report.Timestamp <= 0 {
			report.Timestamp = r.nowFn().Unix()
		}
		// Defense-in-depth: strip any GPU cmdline args in Stage 2 before storing/broadcasting/alerting.
		stripGPUCmdlines(&report)

		r.recordTelemetry(node.ID, &report)
		hostname := ""
		if report.Sys != nil {
			hostname = report.Sys.Hostname
		}
		_ = r.store.UpdateNodeSeen(ctx, node.ID, hostname, "", "", "", report.Timestamp)
		r.BroadcastNodeUpdate(node.ID)
	}
}

func (r *Registry) recordTelemetry(nodeID string, report *proto.TelemetryReport) {
	point := SeriesPoint{Timestamp: report.Timestamp}
	if report.Sys != nil {
		point.CPUPercent = report.Sys.CPUPercent
		point.MemPercent = report.Sys.MemPercent
		var rx, tx float64
		for _, n := range report.Sys.Networks {
			rx += n.RxBytesPerS
			tx += n.TxBytesPerS
		}
		point.NetRxPerS = rx
		point.NetTxPerS = tx
	}
	for _, g := range report.GPUs {
		point.GPUs = append(point.GPUs, GPUSeriesPoint{
			UUID:        g.UUID,
			Name:        g.Name,
			UtilPercent: g.UtilPercent,
			TempC:       g.TempC,
			PowerW:      g.PowerW,
			PowerLimitW: g.PowerLimitW,
			MemUsedMiB:  g.MemUsedMiB,
			MemTotalMiB: g.MemTotalMiB,
		})
	}

	r.mu.Lock()
	ns := r.nodes[nodeID]
	if ns == nil {
		ns = &nodeState{}
		r.nodes[nodeID] = ns
	}
	ns.latest = report
	ns.series = append(ns.series, point)
	if len(ns.series) > ringBufferCap {
		ns.series = append([]SeriesPoint(nil), ns.series[len(ns.series)-ringBufferCap:]...)
	}
	hist := r.history
	traffic := r.traffic
	r.mu.Unlock()
	if hist != nil {
		hist.Ingest(report)
	}
	if traffic != nil {
		traffic.Ingest(report)
	}
}

func (r *Registry) isDashboardOriginAllowed(req *http.Request) bool {
	origin := req.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	canonical := u.Scheme + "://" + u.Host
	if _, ok := r.allowedOrigins[canonical]; ok {
		return true
	}
	return strings.EqualFold(u.Host, req.Host)
}

func (r *Registry) HandleDashboardWS(auth *AuthService) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if !r.isDashboardOriginAllowed(req) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		sess, err := auth.GetSessionFromRequest(req)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		remaining := time.Unix(sess.ExpiresAt, 0).Sub(r.nowFn())
		if remaining <= 0 {
			http.Error(w, "session expired", http.StatusUnauthorized)
			return
		}

		conn, err := websocket.Accept(w, req, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
			CompressionMode:    websocket.CompressionContextTakeover,
		})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "closed")

		expTimer := time.NewTimer(remaining)
		defer expTimer.Stop()

		sub := &dashSub{
			sessionID: sess.ID,
			conn:      conn,
			sendCh:    make(chan []byte, 64),
		}
		r.mu.Lock()
		r.subs[sub] = struct{}{}
		r.mu.Unlock()
		defer func() {
			r.mu.Lock()
			delete(r.subs, sub)
			r.mu.Unlock()
		}()

		// Push initial cluster snapshot immediately.
		if views, err := r.BuildClusterSnapshot(req.Context()); err == nil {
			if msg, err := json.Marshal(map[string]any{"type": "cluster_snapshot", "nodes": views}); err == nil {
				select {
				case sub.sendCh <- msg:
				default:
				}
			}
		}

		ctx, cancel := context.WithCancel(req.Context())
		defer cancel()

		go func() {
			defer cancel()
			for {
				if _, _, err := conn.Read(ctx); err != nil {
					return
				}
			}
		}()

		for {
			select {
			case <-ctx.Done():
				return
			case <-expTimer.C:
				_ = conn.Close(websocket.StatusPolicyViolation, "session expired")
				return
			case msg, ok := <-sub.sendCh:
				if !ok {
					return
				}
				writeCtx, wCancel := context.WithTimeout(ctx, 5*time.Second)
				err := conn.Write(writeCtx, websocket.MessageText, msg)
				wCancel()
				if err != nil {
					return
				}
			}
		}
	}
}
