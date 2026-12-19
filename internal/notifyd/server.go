package notifyd

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"server-hub/internal/notifyd/channels"
	"server-hub/proto"
)

const (
	defaultMaxBodyBytes   int64 = 16 * 1024
	defaultRateLimitPerM        = 20
	defaultDedupWindow          = 5 * time.Minute
	defaultRetryAttempts        = 3
	defaultRetryBaseDelay       = 100 * time.Millisecond
)

// SilenceWindow suppresses matching alerts during planned maintenance.
type SilenceWindow struct {
	Start  time.Time `yaml:"start" json:"start"`
	End    time.Time `yaml:"end" json:"end"`
	Source string    `yaml:"source,omitempty" json:"source,omitempty"`
}

// Config configures the standalone notifyd HTTP API and watchdog.
type Config struct {
	ListenAddr      string
	Tokens          map[string]string // callerName -> Bearer token
	RateLimitPerMin int
	DedupWindow     time.Duration
	MaxBodyBytes    int64
	SilenceWindows  []SilenceWindow
	RetryAttempts   int
	RetryBaseDelay  time.Duration
	Watchdog        WatchdogConfig
}

// Server serves POST /api/v1/notify and GET /healthz.
type Server struct {
	cfg      Config
	channels []channels.Channel
	nowFn    func() time.Time

	mu          sync.Mutex
	rateHistory map[string][]time.Time
	dedupCache  map[string]time.Time
	inFlight    map[string]struct{}
}

// NewServer constructs a notifyd Server.
func NewServer(cfg Config, chs []channels.Channel) *Server {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.RateLimitPerMin <= 0 {
		cfg.RateLimitPerMin = defaultRateLimitPerM
	}
	if cfg.DedupWindow <= 0 {
		cfg.DedupWindow = defaultDedupWindow
	}
	if cfg.RetryAttempts <= 0 {
		cfg.RetryAttempts = defaultRetryAttempts
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = defaultRetryBaseDelay
	}
	return &Server{
		cfg:         cfg,
		channels:    chs,
		nowFn:       time.Now,
		rateHistory: make(map[string][]time.Time),
		dedupCache:  make(map[string]time.Time),
		inFlight:    make(map[string]struct{}),
	}
}

// Handler returns the HTTP handler for notifyd.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("POST /api/v1/notify", s.handleNotify)
	return mux
}

func (s *Server) authenticateCaller(r *http.Request) (string, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", false
	}
	token := strings.TrimPrefix(auth, "Bearer ")
	if token == "" {
		return "", false
	}
	tokenBytes := []byte(token)
	matchedCaller := ""
	found := false
	for caller, expected := range s.cfg.Tokens {
		if expected == "" {
			continue
		}
		if subtle.ConstantTimeCompare(tokenBytes, []byte(expected)) == 1 {
			matchedCaller = caller
			found = true
		}
	}
	return matchedCaller, found
}

func (s *Server) allowRate(caller string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := now.Add(-1 * time.Minute)
	history := s.rateHistory[caller]
	kept := history[:0]
	for _, ts := range history {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= s.cfg.RateLimitPerMin {
		s.rateHistory[caller] = kept
		return false
	}
	s.rateHistory[caller] = append(kept, now)
	return true
}

func (s *Server) isSilenced(source string, now time.Time) bool {
	for _, w := range s.cfg.SilenceWindows {
		if !now.Before(w.Start) && now.Before(w.End) {
			if w.Source == "" || w.Source == source {
				return true
			}
		}
	}
	return false
}

func dedupHash(caller string, p proto.NotifyPayload) string {
	h := sha256.New()
	_, _ = io.WriteString(h, caller)
	h.Write([]byte{0})
	_, _ = io.WriteString(h, p.DedupKey)
	h.Write([]byte{0})
	_, _ = io.WriteString(h, p.Status)
	h.Write([]byte{0})
	_, _ = io.WriteString(h, p.Title)
	h.Write([]byte{0})
	_, _ = io.WriteString(h, p.Message)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) beginDedup(caller string, p proto.NotifyPayload, now time.Time) (string, bool) {
	key := dedupHash(caller, p)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Prune expired entries opportunistically.
	for k, exp := range s.dedupCache {
		if now.After(exp) {
			delete(s.dedupCache, k)
		}
	}
	if exp, ok := s.dedupCache[key]; ok && now.Before(exp) {
		return key, true
	}
	if _, busy := s.inFlight[key]; busy {
		return key, true
	}
	s.inFlight[key] = struct{}{}
	return key, false
}

func (s *Server) finishDedup(key string, delivered bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inFlight, key)
	if delivered {
		s.dedupCache[key] = now.Add(s.cfg.DedupWindow)
	}
}

func validatePayload(p *proto.NotifyPayload) error {
	switch p.Severity {
	case "info", "warn", "critical":
	default:
		return fmt.Errorf("invalid severity %q", p.Severity)
	}
	switch p.Status {
	case "firing", "resolved":
	default:
		return fmt.Errorf("invalid status %q", p.Status)
	}
	if strings.TrimSpace(p.Title) == "" {
		return errors.New("title is required")
	}
	if strings.TrimSpace(p.Message) == "" {
		return errors.New("message is required")
	}
	return nil
}

func (s *Server) handleNotify(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticateCaller(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}

	var payload proto.NotifyPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if payload.Source == "" {
		payload.Source = caller
	}
	now := s.nowFn()
	if payload.Timestamp == 0 {
		payload.Timestamp = now.Unix()
	}
	if err := validatePayload(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if !s.allowRate(caller, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}
	if s.isSilenced(payload.Source, now) {
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "silenced"})
		return
	}
	dedupKey, dup := s.beginDedup(caller, payload, now)
	if dup {
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "deduplicated"})
		return
	}

	if err := s.DispatchDirect(r.Context(), payload); err != nil {
		s.finishDedup(dedupKey, false, now)
		log.Printf("notifyd dispatch error (caller=%s dedup=%s): %v", caller, payload.DedupKey, err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "delivery failed"})
		return
	}
	s.finishDedup(dedupKey, true, now)
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

// DispatchDirect sends an alert directly to all configured upstream channels with retry.
// Used by the built-in Hub watchdog (bypassing caller HTTP rate limits).
func (s *Server) DispatchDirect(ctx context.Context, p proto.NotifyPayload) error {
	if p.Timestamp == 0 {
		p.Timestamp = s.nowFn().Unix()
	}
	if len(s.channels) == 0 {
		log.Printf("notifyd (no channels configured): [%s/%s] %s - %s", p.Severity, p.Status, p.Title, p.Message)
		return nil
	}

	sentAny := false
	var errs []error
	for _, ch := range s.channels {
		var lastErr error
		delay := s.cfg.RetryBaseDelay
		for attempt := 0; attempt < s.cfg.RetryAttempts; attempt++ {
			if err := ch.Send(ctx, p); err == nil {
				sentAny = true
				lastErr = nil
				break
			} else {
				lastErr = err
			}
			if attempt+1 < s.cfg.RetryAttempts {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(delay):
				}
				delay *= 2
			}
		}
		if lastErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", ch.Name(), lastErr))
		}
	}
	if sentAny {
		return nil
	}
	return errors.Join(errs...)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
