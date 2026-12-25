package hub

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"server-hub/internal/common"
	"server-hub/internal/hub/webui"
	"server-hub/proto"
)

// ServerConfig configures Cloud Server A's Hub instance.
type ServerConfig struct {
	DataDir                string
	TerminalURL            string
	AllowedOrigins         []string
	AllowedTerminalOrigins []string
	DevInsecureCookies     bool
	DevStaticDir           string
	NotifydURL             string
	NotifydToken           string
	AllowLoopbackNotify    bool
	DirectTCPSSRFPolicy    common.SSRFPolicy
	OfflineAfter           time.Duration
	AlertEvalInterval      time.Duration
}

// Server coordinates SQLite store, auth, registration, live telemetry registry, historical aggregation,
// maintenance silences, alerts, blind SSH relay, and embedded dashboard.
type Server struct {
	cfg      ServerConfig
	store    *Store
	auth     *AuthService
	identity *IdentityHandler
	registry *Registry
	history  *HistoryAggregator
	traffic  *TrafficTracker
	alerts   *AlertEngine
	relay    *Relay
	router   chi.Router
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "./data"
	}
	if cfg.OfflineAfter <= 0 {
		cfg.OfflineAfter = 30 * time.Second
	}
	store, err := OpenStore(cfg.DataDir + "/hub.db")
	if err != nil {
		return nil, err
	}
	reg := NewRegistry(store, cfg.AllowedOrigins, cfg.OfflineAfter)
	history := NewHistoryAggregator(store)
	reg.SetHistoryAggregator(history)

	traffic, err := NewTrafficTracker(store)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	reg.SetTrafficTracker(traffic)

	auth, err := NewAuthService(store, cfg.DataDir, cfg.DevInsecureCookies, cfg.TerminalURL, cfg.AllowedTerminalOrigins, reg.KickDashboardSession, reg.KickAllDashboardSessions)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	identity := NewIdentityHandler(store, auth)
	alerts := NewAlertEngine(AlertConfig{
		NotifydURL:          cfg.NotifydURL,
		NotifydToken:        cfg.NotifydToken,
		OfflineAfter:        cfg.OfflineAfter,
		EvalInterval:        cfg.AlertEvalInterval,
		AllowLoopbackNotify: cfg.AllowLoopbackNotify,
	}, store, reg)
	alerts.SetTrafficTracker(traffic)
	relay := NewRelay(store, auth, reg, cfg.TerminalURL, cfg.AllowedTerminalOrigins, cfg.DirectTCPSSRFPolicy)
	auth.SetRelayRevoker(relay)

	s := &Server{
		cfg:      cfg,
		store:    store,
		auth:     auth,
		identity: identity,
		registry: reg,
		history:  history,
		traffic:  traffic,
		alerts:   alerts,
		relay:    relay,
	}
	s.router = s.buildRouter()
	return s, nil
}

func (s *Server) Handler() http.Handler        { return s.router }
func (s *Server) Store() *Store              { return s.store }
func (s *Server) Auth() *AuthService         { return s.auth }
func (s *Server) Registry() *Registry        { return s.registry }
func (s *Server) History() *HistoryAggregator { return s.history }
func (s *Server) Traffic() *TrafficTracker   { return s.traffic }
func (s *Server) AlertEngine() *AlertEngine  { return s.alerts }
func (s *Server) Relay() *Relay              { return s.relay }
func (s *Server) Close() error               { return s.store.Close() }

func (s *Server) buildRouter() chi.Router {
	r := chi.NewRouter()

	r.Get("/healthz", func(w http.ResponseWriter, req *http.Request) {
		if err := s.store.Ping(req.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "error", "db": "down"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "db": "ok"})
	})

	// Public auth endpoints (leak zero business metadata).
	r.Get("/api/auth/status", s.auth.HandleStatus)
	r.Post("/api/auth/bootstrap/begin", s.auth.HandleBootstrapBegin)
	r.Options("/api/auth/bootstrap/complete-passkey", s.auth.HandleTerminalPreflight)
	r.Post("/api/auth/bootstrap/complete-passkey", s.auth.HandleBootstrapCompletePasskey)
	r.Post("/api/auth/login/begin", s.auth.HandleLoginBegin)
	r.Options("/api/auth/login/complete-passkey", s.auth.HandleTerminalPreflight)
	r.Post("/api/auth/login/complete-passkey", s.auth.HandleLoginCompletePasskey)
	r.Post("/api/auth/session/exchange", s.auth.HandleSessionExchange)
	r.Post("/api/auth/login", s.auth.HandleLoginRecovery)
	r.Post("/api/auth/login/recovery", s.auth.HandleLoginRecovery)
	r.Options("/api/auth/recovery-reset/complete", s.auth.HandleTerminalPreflight)
	r.Post("/api/auth/recovery-reset/complete", s.auth.HandleRecoveryResetComplete)
	r.Post("/api/auth/logout", s.auth.HandleLogout)

	// CORS-isolated standalone terminal auth & encrypted SSH identity endpoints (zero shared cookies).
	r.Options("/api/terminal/auth/begin", s.auth.HandleTerminalPreflight)
	r.Post("/api/terminal/auth/begin", s.auth.HandleTerminalAuthBegin)
	r.Options("/api/terminal/auth/complete", s.auth.HandleTerminalPreflight)
	r.Post("/api/terminal/auth/complete", s.auth.HandleTerminalAuthComplete)
	r.Options("/api/identity/bundle", s.auth.HandleTerminalPreflight)
	r.Get("/api/identity/bundle", s.identity.HandleGetBundle)
	r.Options("/api/identity/passkeys/begin", s.auth.HandleTerminalPreflight)
	r.Post("/api/identity/passkeys/begin", s.identity.HandleAddPasskeyBegin)
	r.Options("/api/identity/passkeys/complete", s.auth.HandleTerminalPreflight)
	r.Post("/api/identity/passkeys/complete", s.identity.HandleAddPasskeyComplete)
	r.Options("/api/identity/passkeys/{id}", s.auth.HandleTerminalPreflight)
	r.Delete("/api/identity/passkeys/{id}", s.identity.HandleRemovePasskey)
	r.Options("/api/identity/rotate/begin", s.auth.HandleTerminalPreflight)
	r.Post("/api/identity/rotate/begin", s.identity.HandleRotateBegin)
	r.Options("/api/identity/rotate", s.auth.HandleTerminalPreflight)
	r.Post("/api/identity/rotate", s.identity.HandleRotate)
	r.Options("/api/identity/restore", s.auth.HandleTerminalPreflight)
	r.Post("/api/identity/restore", s.identity.HandleRestore)

	// Agent registration, telemetry WSS, and decoupled per-session tunnel WSS.
	r.Get("/api/agent/register", s.HandleAgentRegisterGET)
	r.Post("/api/agent/register", s.HandleAgentRegister)
	r.Post("/api/agent/rotate-key", s.HandleAgentRotateKey)
	r.Get("/api/agent/ws", s.registry.HandleAgentWS)
	r.Get("/api/agent/tunnel/{session_id}", s.relay.HandleAgentTunnelWS)

	// CORS-isolated standalone terminal relay endpoints (zero shared cookies).
	r.Options("/api/relay/tickets", s.relay.HandleTicketPreflight)
	r.Post("/api/relay/tickets", s.relay.HandleIssueTicketWithAuth)
	r.Get("/api/relay/ws", s.relay.HandleRelayWS)

	// Authenticated admin API & dashboard WSS.
	r.Group(func(pr chi.Router) {
		pr.Use(s.auth.RequireAuth)
		pr.Post("/api/auth/recovery-reset/begin", s.auth.HandleRecoveryResetBegin)
		pr.Post("/api/auth/change-password", s.auth.HandleChangePassword)
		pr.Post("/api/auth/sessions/revoke-all", s.auth.HandleRevokeAllSessions)
		pr.Get("/api/config/ui", s.handleUIConfig)
		pr.Get("/api/nodes", s.handleListNodes)
		pr.Get("/api/nodes/{id}", s.handleGetNode)
		pr.Get("/api/nodes/{id}/series", s.handleGetNodeSeries)
		pr.Get("/api/nodes/{id}/traffic", s.handleGetNodeTraffic)
		pr.Put("/api/nodes/{id}/settings", s.handleUpdateNodeSettings)
		pr.Put("/api/nodes/{id}/ssh-config", s.handleUpdateNodeSSHConfig)
		pr.Post("/api/nodes/{id}/relay-ticket", s.relay.HandleDashboardIssueTicket)
		pr.Post("/api/nodes/{id}/revoke", s.handleRevokeNode)
		pr.Post("/api/nodes/registration-tokens", s.HandleCreateRegistrationToken)
		pr.Get("/api/silences", s.handleListSilences)
		pr.Post("/api/silences", s.handleCreateSilence)
		pr.Delete("/api/silences/{id}", s.handleDeleteSilence)
		pr.Get("/api/audit", s.handleListAudit)
		pr.Get("/api/dashboard/ws", s.registry.HandleDashboardWS(s.auth))
	})

	// Serve static embedded web-dashboard (never returns API data).
	r.NotFound(s.serveStaticDashboard)
	return r
}

func (s *Server) handleUIConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"terminal_url": s.cfg.TerminalURL,
	})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	views, err := s.registry.BuildClusterSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": views})
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	nodeID := chi.URLParam(r, "id")
	v, err := s.registry.BuildNodeView(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleGetNodeSeries(w http.ResponseWriter, r *http.Request) {
	nodeID := chi.URLParam(r, "id")
	if _, err := s.store.GetNode(r.Context(), nodeID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}

	var sinceParam int64
	if rawSince := strings.TrimSpace(r.URL.Query().Get("since")); rawSince != "" {
		parsed, err := strconv.ParseInt(rawSince, 10, 64)
		if err != nil || parsed < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid since timestamp"})
			return
		}
		sinceParam = parsed
	}

	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	if rng == "" || rng == "15m" {
		writeJSON(w, http.StatusOK, map[string]any{
			"node_id":     nodeID,
			"range":       "15m",
			"granularity": "raw",
			"points":      s.registry.GetNodeSeriesSince(nodeID, sinceParam),
		})
		return
	}

	var (
		table       string
		since       time.Time
		granularity string
		now         = time.Now()
	)
	switch rng {
	case "6h":
		table, granularity, since = "metrics_1m", "1m", now.Add(-6*time.Hour)
	case "24h":
		table, granularity, since = "metrics_1m", "1m", now.Add(-24*time.Hour)
	case "7d":
		table, granularity, since = "metrics_1m", "1m", now.Add(-7*24*time.Hour)
	case "30d":
		table, granularity, since = "metrics_5m", "5m", now.Add(-30*24*time.Hour)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid range (expected 15m, 6h, 24h, 7d, 30d)"})
		return
	}

	querySince := since.Unix()
	if sinceParam > querySince {
		querySince = sinceParam
	}

	pts, err := s.store.QueryMetricHistory(r.Context(), nodeID, table, querySince)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":     nodeID,
		"range":       rng,
		"granularity": granularity,
		"points":      pts,
	})
}

func (s *Server) handleUpdateNodeSettings(w http.ResponseWriter, r *http.Request) {
	nodeID := chi.URLParam(r, "id")
	var req NodeSettingsUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	actor := "admin"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	updated, err := s.store.UpdateNodeSettings(r.Context(), nodeID, req, time.Now(), actor)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if updated.SSHMode == proto.SSHModeDisabled {
		s.relay.RevokeByNode(nodeID)
	}
	s.traffic.InvalidateNodeCache(nodeID)
	s.registry.BroadcastNodeUpdate(nodeID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleGetNodeTraffic(w http.ResponseWriter, r *http.Request) {
	nodeID := chi.URLParam(r, "id")
	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	var latestNets []proto.NetMetric
	if latest, _ := s.registry.GetNodeLatest(nodeID); latest != nil && latest.Sys != nil {
		latestNets = latest.Sys.Networks
	}
	detail, err := s.traffic.GetNodeTrafficDetail(r.Context(), *node, latestNets)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleUpdateNodeSSHConfig(w http.ResponseWriter, r *http.Request) {
	nodeID := chi.URLParam(r, "id")
	var req struct {
		SSHMode       string `json:"ssh_mode"`
		SSHUsername   string `json:"ssh_username"`
		SSHTargetHost string `json:"ssh_target_host"`
		SSHTargetPort int    `json:"ssh_target_port"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	actor := "admin"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	if err := s.store.UpdateNodeSSHConfig(r.Context(), nodeID, req.SSHMode, req.SSHTargetHost, req.SSHTargetPort, req.SSHUsername, actor); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.SSHMode == proto.SSHModeDisabled {
		s.relay.RevokeByNode(nodeID)
	}
	s.registry.BroadcastNodeUpdate(nodeID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleListSilences(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSilenceWindows(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"silences": list})
}

func (s *Server) handleCreateSilence(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID      string `json:"node_id"`
		Reason      string `json:"reason"`
		DurationMin int    `json:"duration_min"`
		StartAt     int64  `json:"start_at"`
		EndAt       int64  `json:"end_at"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	now := time.Now().Unix()
	startAt := req.StartAt
	endAt := req.EndAt
	if startAt == 0 && endAt == 0 {
		if req.DurationMin <= 0 {
			req.DurationMin = 60
		}
		startAt = now
		endAt = now + int64(req.DurationMin)*60
	}
	actor := "admin"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	id, err := s.store.CreateSilenceWindow(r.Context(), SilenceWindow{
		NodeID:    req.NodeID,
		Reason:    req.Reason,
		StartAt:   startAt,
		EndAt:     endAt,
		CreatedBy: actor,
		CreatedAt: now,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "start_at": startAt, "end_at": endAt})
}

func (s *Server) handleDeleteSilence(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid silence id"})
		return
	}
	actor := "admin"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	if err := s.store.DeleteSilenceWindow(r.Context(), id, actor); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "silence window not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleRevokeNode(w http.ResponseWriter, r *http.Request) {
	nodeID := chi.URLParam(r, "id")
	actor := "admin"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	if err := s.store.RevokeNode(r.Context(), nodeID, actor, time.Now().Unix()); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.registry.DisconnectAgent(nodeID, "node revoked")
	s.relay.RevokeByNode(nodeID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	logs, err := s.store.ListAuditLogs(r.Context(), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) serveStaticDashboard(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}

	var fsys fs.FS
	if s.cfg.DevStaticDir != "" {
		fsys = os.DirFS(s.cfg.DevStaticDir)
	} else {
		var err error
		fsys, err = webui.DistFS()
		if err != nil {
			http.Error(w, "dashboard assets unavailable", http.StatusInternalServerError)
			return
		}
	}

	cleaned := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if cleaned == "" {
		cleaned = "index.html"
	}
	if _, err := fs.Stat(fsys, cleaned); err != nil {
		cleaned = "index.html"
	}
	if _, err := fs.Stat(fsys, cleaned); err != nil {
		http.Error(w, "dashboard not built", http.StatusNotFound)
		return
	}
	http.ServeFileFS(w, r, fsys, cleaned)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
