package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	sessionCookieName = "server_hub_session"
	sessionTTL        = 24 * time.Hour
	recoveryCodeCount = 8

	identityReadTokenTTL = 5 * time.Minute
	terminalFullTokenTTL = 15 * time.Minute

	scopeReadIdentity = "read_identity"
	scopeFull         = "full"

	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
)

type ctxKey string

const sessionCtxKey ctxKey = "hub_session"

type pendingBootstrap struct {
	username     string
	passwordHash string
	challenge    string
	expiresAt    time.Time
}

type pendingLogin struct {
	adminID   int64
	username  string
	challenge string
	expiresAt time.Time
}

type pendingReset struct {
	adminID   int64
	username  string
	challenge string
	expiresAt time.Time
}

type exchangeCodeEntry struct {
	adminID   int64
	username  string
	expiresAt time.Time
}

type terminalChallengeEntry struct {
	challenge string
	purpose   string
	adminID   int64
	expiresAt time.Time
}

type terminalTokenEntry struct {
	tokenID   string
	adminID   int64
	username  string
	scope     string
	sessionID string
	expiresAt time.Time
}

// RelayRevoker disconnects active SSH relays and invalidates unused relay tickets.
type RelayRevoker interface {
	RevokeBySession(sessionID string)
	RevokeByAdmin(adminID int64)
	RevokeAll()
}

type ipFailState struct {
	failures    []time.Time
	lockedUntil time.Time
}

// AuthService manages bootstrap secret initialization, Argon2id passwords, Passkey WebAuthn 2FA
// (bound strictly to the standalone web-terminal rpId), single-use recovery codes, short-lived
// terminal Bearer tokens, rate-limited login, and session revocation.
type AuthService struct {
	store                  *Store
	dataDir                string
	devInsecureCookies     bool
	terminalURL            string
	allowedTerminalOrigins map[string]struct{}
	kickSessionFn          func(sessionID string)
	kickAllSessionsFn      func()
	relayRevoker           RelayRevoker
	nowFn                  func() time.Time

	mu                 sync.Mutex
	bootstrapSecret    string
	bootstrapPath      string
	pending            map[string]pendingBootstrap
	pendingLogins      map[string]pendingLogin
	pendingResets      map[string]pendingReset
	exchangeCodes      map[string]exchangeCodeEntry
	terminalChallenges map[string]terminalChallengeEntry
	terminalTokens     map[string]terminalTokenEntry
	loginFails         map[string]*ipFailState
}

func NewAuthService(
	store *Store,
	dataDir string,
	devInsecureCookies bool,
	terminalURL string,
	extraTerminalOrigins []string,
	kickSessionFn func(string),
	kickAllSessionsFn func(),
) (*AuthService, error) {
	origins := make(map[string]struct{})
	if o := normalizeOrigin(terminalURL); o != "" {
		origins[o] = struct{}{}
	}
	for _, raw := range extraTerminalOrigins {
		if o := normalizeOrigin(raw); o != "" {
			origins[o] = struct{}{}
		}
	}

	a := &AuthService{
		store:                  store,
		dataDir:                dataDir,
		devInsecureCookies:     devInsecureCookies,
		terminalURL:            strings.TrimRight(strings.TrimSpace(terminalURL), "/"),
		allowedTerminalOrigins: origins,
		kickSessionFn:          kickSessionFn,
		kickAllSessionsFn:      kickAllSessionsFn,
		nowFn:                  time.Now,
		bootstrapPath:          filepath.Join(dataDir, "bootstrap.secret"),
		pending:                make(map[string]pendingBootstrap),
		pendingLogins:          make(map[string]pendingLogin),
		pendingResets:          make(map[string]pendingReset),
		exchangeCodes:          make(map[string]exchangeCodeEntry),
		terminalChallenges:     make(map[string]terminalChallengeEntry),
		terminalTokens:         make(map[string]terminalTokenEntry),
		loginFails:             make(map[string]*ipFailState),
	}

	hasAdmin, err := store.HasAdmin(context.Background())
	if err != nil {
		return nil, err
	}
	if !hasAdmin {
		if err := a.ensureBootstrapSecret(); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (a *AuthService) ensureBootstrapSecret() error {
	if err := os.MkdirAll(a.dataDir, 0700); err != nil {
		return err
	}
	if raw, err := os.ReadFile(a.bootstrapPath); err == nil {
		secret := strings.TrimSpace(string(raw))
		if len(secret) >= 24 {
			a.bootstrapSecret = secret
			log.Printf("Hub not initialized. Read local bootstrap secret from %s", a.bootstrapPath)
			return nil
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)[:32]
	if err := os.WriteFile(a.bootstrapPath, []byte(secret+"\n"), 0600); err != nil {
		return err
	}
	a.bootstrapSecret = secret
	log.Printf("Hub not initialized. Generated local bootstrap secret at %s (0600)", a.bootstrapPath)
	return nil
}

// BootstrapSecret returns the in-memory secret (intended for local startup/tests only).
func (a *AuthService) BootstrapSecret() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bootstrapSecret
}

// SetRelayRevoker wires Relay lifecycle revocation into AuthService logout/kick/reset/password flows.
func (a *AuthService) SetRelayRevoker(r RelayRevoker) {
	a.mu.Lock()
	a.relayRevoker = r
	a.mu.Unlock()
}

// ApplyTerminalCORS validates Origin against allowed terminal origins and emits strict CORS headers
// WITHOUT Access-Control-Allow-Credentials so Hub session cookies are never shared cross-origin.
// Origin validation is strictly defense-in-depth for browser isolation and never replaces Bearer/WebAuthn auth.
func (a *AuthService) ApplyTerminalCORS(w http.ResponseWriter, r *http.Request) (matchedOrigin string, ok bool) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return "", false
	}
	norm := normalizeOrigin(origin)
	if norm == "" {
		return "", false
	}
	if _, allowed := a.allowedTerminalOrigins[norm]; !allowed {
		return "", false
	}
	w.Header().Set("Access-Control-Allow-Origin", norm)
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	return norm, true
}

func (a *AuthService) HandleTerminalPreflight(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.ApplyTerminalCORS(w, r); !ok {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *AuthService) resolveWebAuthnOriginAndRPID(matchedOrigin string) (origin, rpID string, err error) {
	candidate := matchedOrigin
	if candidate == "" {
		candidate = a.terminalURL
	}
	return ParseOriginAndRPID(candidate)
}

func hashArgon2id(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum),
	), nil
}

func verifyArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	wantHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(wantHash) == 0 {
		return false
	}
	gotHash := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(wantHash)))
	return subtle.ConstantTimeCompare(gotHash, wantHash) == 1
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func normalizeRecoveryCode(raw string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(raw), "-", ""))
}

func generateRecoveryCodes() (plain []string, hashes []string, err error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	plain = make([]string, recoveryCodeCount)
	hashes = make([]string, recoveryCodeCount)
	for i := 0; i < recoveryCodeCount; i++ {
		buf := make([]byte, 12)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		chars := make([]byte, 12)
		for j := range buf {
			chars[j] = alphabet[int(buf[j])%len(alphabet)]
		}
		formatted := fmt.Sprintf("%s-%s-%s", chars[0:4], chars[4:8], chars[8:12])
		plain[i] = formatted
		hashes[i] = sha256Hex(normalizeRecoveryCode(formatted))
	}
	return plain, hashes, nil
}

func randomTokenHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func randomChallenge() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (a *AuthService) issueExchangeCodeLocked(adminID int64, username string, ttl time.Duration, now time.Time) (string, error) {
	for k, v := range a.exchangeCodes {
		if now.After(v.expiresAt) {
			delete(a.exchangeCodes, k)
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	code := "xc_" + base64.RawURLEncoding.EncodeToString(buf)
	a.exchangeCodes[sha256Hex(code)] = exchangeCodeEntry{
		adminID:   adminID,
		username:  username,
		expiresAt: now.Add(ttl),
	}
	return code, nil
}

func (a *AuthService) issueTerminalTokenLocked(adminID int64, sessionID, username, scope string, ttl time.Duration, now time.Time) (string, int64, error) {
	for k, v := range a.terminalTokens {
		if now.After(v.expiresAt) {
			delete(a.terminalTokens, k)
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", 0, err
	}
	prefix := "trm_"
	if scope == scopeReadIdentity {
		prefix = "idt_"
	}
	tok := prefix + base64.RawURLEncoding.EncodeToString(buf)
	tokenID := sha256Hex(tok)
	exp := now.Add(ttl)
	a.terminalTokens[tokenID] = terminalTokenEntry{
		tokenID:   tokenID,
		adminID:   adminID,
		username:  username,
		scope:     scope,
		sessionID: sessionID,
		expiresAt: exp,
	}
	return tok, exp.Unix(), nil
}

func (a *AuthService) IssueIdentityReadToken(adminID int64, sessionID, username string) (string, int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.issueTerminalTokenLocked(adminID, sessionID, username, scopeReadIdentity, identityReadTokenTTL, a.nowFn())
}

func (a *AuthService) IsTerminalTokenActive(tokenID string) bool {
	if tokenID == "" {
		return false
	}
	now := a.nowFn()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.terminalTokens[tokenID]
	if !ok {
		return false
	}
	if now.After(entry.expiresAt) {
		delete(a.terminalTokens, tokenID)
		return false
	}
	return true
}

func (a *AuthService) revokeTerminalTokensForSessionLocked(sessionID string) {
	if sessionID == "" {
		return
	}
	for k, v := range a.terminalTokens {
		if v.sessionID == sessionID {
			delete(a.terminalTokens, k)
		}
	}
}

func (a *AuthService) revokeTerminalTokensForAdminLocked(adminID int64) {
	for k, v := range a.terminalTokens {
		if v.adminID == adminID {
			delete(a.terminalTokens, k)
		}
	}
}

func (a *AuthService) revokeAllTerminalTokensLocked() {
	clear(a.terminalTokens)
}

func (a *AuthService) VerifyTerminalBearer(r *http.Request, requiredScope string) (*terminalTokenEntry, error) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authHdr, "Bearer ") {
		return nil, errors.New("missing bearer token")
	}
	tok := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
	if tok == "" {
		return nil, errors.New("empty bearer token")
	}
	hash := sha256Hex(tok)
	now := a.nowFn()

	a.mu.Lock()
	entry, ok := a.terminalTokens[hash]
	if ok && now.After(entry.expiresAt) {
		delete(a.terminalTokens, hash)
		ok = false
	}
	a.mu.Unlock()

	if !ok {
		return nil, errors.New("invalid or expired terminal token")
	}
	if requiredScope == scopeFull && entry.scope != scopeFull {
		return nil, errors.New("insufficient token scope (Passkey verification required)")
	}
	return &entry, nil
}

// ClientIP trusts X-Real-IP / X-Forwarded-For ONLY when RemoteAddr is a loopback reverse proxy (Nginx).
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remoteIP, parseErr := netip.ParseAddr(host)
	if parseErr == nil && remoteIP.Unmap().IsLoopback() {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip, err := netip.ParseAddr(xri); err == nil {
				return ip.Unmap().String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip, err := netip.ParseAddr(first); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	if parseErr == nil {
		return remoteIP.Unmap().String()
	}
	return host
}

func (a *AuthService) checkLockout(ip string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.loginFails[ip]
	if st == nil {
		return true
	}
	return !now.Before(st.lockedUntil)
}

func (a *AuthService) recordFailure(ip string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.loginFails[ip]
	if st == nil {
		st = &ipFailState{}
		a.loginFails[ip] = st
	}
	cutoff := now.Add(-15 * time.Minute)
	kept := st.failures[:0]
	for _, ts := range st.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	st.failures = kept
	if len(st.failures) >= 5 {
		st.lockedUntil = now.Add(5 * time.Minute)
	}
}

func (a *AuthService) clearFailures(ip string) {
	a.mu.Lock()
	delete(a.loginFails, ip)
	a.mu.Unlock()
}

func (a *AuthService) setSessionCookie(w http.ResponseWriter, sessionID string, expires time.Time) {
	// Strictly NO Domain= attribute so session cookies stay host-only on monitor.example.com.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionID,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   !a.devInsecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *AuthService) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   !a.devInsecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

// GetSessionFromRequest validates the host-only session cookie against SQLite.
func (a *AuthService) GetSessionFromRequest(r *http.Request) (*SessionRecord, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, ErrNotFound
	}
	return a.store.GetValidSession(r.Context(), cookie.Value, a.nowFn().Unix())
}

// RequireAuth middleware protects admin APIs and returns bare 401 on unauthenticated access.
func (a *AuthService) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := a.GetSessionFromRequest(r)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		ctx := context.WithValue(r.Context(), sessionCtxKey, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func SessionFromContext(ctx context.Context) *SessionRecord {
	sess, _ := ctx.Value(sessionCtxKey).(*SessionRecord)
	return sess
}

func (a *AuthService) HandleStatus(w http.ResponseWriter, r *http.Request) {
	hasAdmin, err := a.store.HasAdmin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	sess, sessErr := a.GetSessionFromRequest(r)
	hasPasskey := false
	if sessErr == nil && sess != nil {
		if creds, err := a.store.ListWebAuthnCredentials(r.Context(), sess.AdminID); err == nil {
			hasPasskey = len(creds) > 0
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{
		"initialized":   hasAdmin,
		"authenticated": sessErr == nil,
		"has_passkey":   hasPasskey,
	})
}

// HandleBootstrapBegin validates local bootstrap.secret + admin credentials and returns a Passkey
// registration challenge to be completed on the standalone web-terminal origin.
func (a *AuthService) HandleBootstrapBegin(w http.ResponseWriter, r *http.Request) {
	ip := ClientIP(r)
	now := a.nowFn()
	if !a.checkLockout(ip, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts, try again later"})
		return
	}
	if _, _, err := ParseOriginAndRPID(a.terminalURL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	hasAdmin, err := a.store.HasAdmin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if hasAdmin {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already initialized"})
		return
	}

	var req struct {
		BootstrapSecret string `json:"bootstrap_secret"`
		Username        string `json:"username"`
		Password        string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	a.mu.Lock()
	expectedSecret := a.bootstrapSecret
	a.mu.Unlock()
	if expectedSecret == "" || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.BootstrapSecret)), []byte(expectedSecret)) != 1 {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid bootstrap secret"})
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || len(username) > 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid username"})
		return
	}
	if len(req.Password) < 12 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password must be at least 12 characters"})
		return
	}

	pwHash, err := hashArgon2id(req.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	challenge, err := randomChallenge()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	pendingID, err := randomTokenHex(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	a.mu.Lock()
	for id, p := range a.pending {
		if now.After(p.expiresAt) {
			delete(a.pending, id)
		}
	}
	a.pending[pendingID] = pendingBootstrap{
		username:     username,
		passwordHash: pwHash,
		challenge:    challenge,
		expiresAt:    now.Add(10 * time.Minute),
	}
	a.mu.Unlock()
	a.clearFailures(ip)

	writeJSON(w, http.StatusOK, map[string]string{
		"pending_id":   pendingID,
		"challenge":    challenge,
		"username":     username,
		"terminal_url": a.terminalURL,
	})
}

// HandleBootstrapCompletePasskey runs on CORS terminal-only origin (credentials: 'omit').
// It verifies the Passkey attestation bound to the terminal rpId and atomically stores
// the admin user, Passkey credential, two-layer encrypted SSH identity, and 8 recovery codes.
func (a *AuthService) HandleBootstrapCompletePasskey(w http.ResponseWriter, r *http.Request) {
	matchedOrigin, ok := a.ApplyTerminalCORS(w, r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	origin, rpID, err := a.resolveWebAuthnOriginAndRPID(matchedOrigin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	now := a.nowFn()
	var req struct {
		PendingID   string                     `json:"pending_id"`
		Attestation WebAuthnAttestationPayload `json:"attestation"`
		Identity    EncryptedIdentityInput     `json:"identity"`
		Wrapper     EncryptedWrapperInput      `json:"wrapper"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	a.mu.Lock()
	pending, exists := a.pending[req.PendingID]
	a.mu.Unlock()
	if !exists || now.After(pending.expiresAt) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pending bootstrap session expired or invalid"})
		return
	}

	verified, err := VerifyWebAuthnAttestation(req.Attestation, pending.challenge, origin, rpID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Passkey verification failed: " + err.Error()})
		return
	}
	idRec, wrapRec, err := parseEncryptedIdentityAndWrapper(req.Identity, req.Wrapper, verified.CredentialID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	plainCodes, codeHashes, err := generateRecoveryCodes()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	label := strings.TrimSpace(req.Attestation.Label)
	if label == "" {
		label = "Primary Passkey"
	}
	credRec := WebAuthnCredentialRecord{
		ID:            verified.CredentialID,
		Label:         label,
		PublicKeyCOSE: verified.PublicKeyCOSE,
		Alg:           verified.Alg,
		SignCount:     verified.SignCount,
		Transports:    strings.Join(req.Attestation.Transports, ","),
	}

	adminID, err := a.store.CreateAdminWithPasskeyIdentity(r.Context(), pending.username, pending.passwordHash, codeHashes, credRec, idRec, wrapRec, now.Unix())
	if err != nil {
		if errors.Is(err, ErrAdminAlreadyExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "already initialized"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	a.mu.Lock()
	delete(a.pending, req.PendingID)
	a.bootstrapSecret = ""
	exchangeCode, errXC := a.issueExchangeCodeLocked(adminID, pending.username, 5*time.Minute, now)
	termTok, _, errTT := a.issueTerminalTokenLocked(adminID, "", pending.username, scopeFull, 10*time.Minute, now)
	a.mu.Unlock()
	_ = os.Remove(a.bootstrapPath)

	if errXC != nil || errTT != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed issuing session tokens"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"username":       pending.username,
		"recovery_codes": plainCodes,
		"exchange_code":  exchangeCode,
		"terminal_token": termTok,
	})
}

// HandleLoginBegin verifies password + IP lockout and returns a Passkey assertion challenge.
func (a *AuthService) HandleLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := ClientIP(r)
	now := a.nowFn()
	if !a.checkLockout(ip, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	user, err := a.store.GetAdminByUsername(r.Context(), strings.TrimSpace(req.Username))
	if err != nil || !verifyArgon2id(req.Password, user.PasswordHash) {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	creds, err := a.store.ListWebAuthnCredentials(r.Context(), user.ID)
	if err != nil || len(creds) == 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no Passkey configured; sign in with a recovery code"})
		return
	}
	allowIDs := make([]string, 0, len(creds))
	for _, c := range creds {
		allowIDs = append(allowIDs, c.ID)
	}

	challenge, err := randomChallenge()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	loginID, err := randomTokenHex(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	a.mu.Lock()
	for id, l := range a.pendingLogins {
		if now.After(l.expiresAt) {
			delete(a.pendingLogins, id)
		}
	}
	a.pendingLogins[loginID] = pendingLogin{
		adminID:   user.ID,
		username:  user.Username,
		challenge: challenge,
		expiresAt: now.Add(3 * time.Minute),
	}
	a.mu.Unlock()
	a.clearFailures(ip)

	writeJSON(w, http.StatusOK, map[string]any{
		"login_id":          loginID,
		"challenge":         challenge,
		"allow_credentials": allowIDs,
		"terminal_url":      a.terminalURL,
	})
}

// HandleLoginCompletePasskey runs on CORS terminal-only origin (no PRF requested).
func (a *AuthService) HandleLoginCompletePasskey(w http.ResponseWriter, r *http.Request) {
	matchedOrigin, ok := a.ApplyTerminalCORS(w, r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	origin, rpID, err := a.resolveWebAuthnOriginAndRPID(matchedOrigin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	ip := ClientIP(r)
	now := a.nowFn()
	if !a.checkLockout(ip, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return
	}

	var req struct {
		LoginID   string                   `json:"login_id"`
		Assertion WebAuthnAssertionPayload `json:"assertion"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	a.mu.Lock()
	pending, exists := a.pendingLogins[req.LoginID]
	if exists {
		delete(a.pendingLogins, req.LoginID)
	}
	a.mu.Unlock()
	if !exists || now.After(pending.expiresAt) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login challenge expired or already used"})
		return
	}

	cred, err := a.store.GetWebAuthnCredential(r.Context(), strings.TrimSpace(req.Assertion.CredentialID))
	if err != nil || cred.AdminID != pending.adminID {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown Passkey credential"})
		return
	}
	newCount, err := VerifyWebAuthnAssertion(req.Assertion, *cred, pending.challenge, origin, rpID)
	if err != nil {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Passkey assertion failed: " + err.Error()})
		return
	}
	_ = a.store.UpdateWebAuthnSignCount(r.Context(), cred.ID, newCount, now.Unix())

	a.mu.Lock()
	exchangeCode, err := a.issueExchangeCodeLocked(pending.adminID, pending.username, 60*time.Second, now)
	a.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	a.clearFailures(ip)

	writeJSON(w, http.StatusOK, map[string]string{
		"exchange_code": exchangeCode,
		"username":      pending.username,
	})
}

// HandleSessionExchange exchanges a short-lived single-use exchange_code for a host-only HttpOnly session cookie.
func (a *AuthService) HandleSessionExchange(w http.ResponseWriter, r *http.Request) {
	now := a.nowFn()
	var req struct {
		ExchangeCode string `json:"exchange_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	hash := sha256Hex(strings.TrimSpace(req.ExchangeCode))

	a.mu.Lock()
	entry, exists := a.exchangeCodes[hash]
	if exists {
		delete(a.exchangeCodes, hash)
	}
	a.mu.Unlock()
	if !exists || now.After(entry.expiresAt) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "exchange code invalid or expired"})
		return
	}

	sessionID, err := randomTokenHex(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	expires := now.Add(sessionTTL)
	ip := ClientIP(r)
	if err := a.store.CreateSession(r.Context(), sessionID, entry.adminID, ip, now.Unix(), expires.Unix()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	a.setSessionCookie(w, sessionID, expires)
	_ = a.store.InsertAudit(r.Context(), entry.username, "admin.login_passkey", ip, "")
	writeJSON(w, http.StatusOK, map[string]string{"username": entry.username})
}

// HandleLoginRecovery authenticates strictly with password + single-use offline recovery code.
func (a *AuthService) HandleLoginRecovery(w http.ResponseWriter, r *http.Request) {
	ip := ClientIP(r)
	now := a.nowFn()
	if !a.checkLockout(ip, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return
	}

	var req struct {
		Username     string `json:"username"`
		Password     string `json:"password"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	user, err := a.store.GetAdminByUsername(r.Context(), strings.TrimSpace(req.Username))
	if err != nil || !verifyArgon2id(req.Password, user.PasswordHash) {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	if strings.TrimSpace(req.RecoveryCode) == "" {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Passkey 2FA or recovery code required"})
		return
	}
	codeHash := sha256Hex(normalizeRecoveryCode(req.RecoveryCode))
	if err := a.store.ConsumeRecoveryCode(r.Context(), user.ID, codeHash, now.Unix()); err != nil {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid recovery code"})
		return
	}

	sessionID, err := randomTokenHex(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	expires := now.Add(sessionTTL)
	if err := a.store.CreateSession(r.Context(), sessionID, user.ID, ip, now.Unix(), expires.Unix()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	a.clearFailures(ip)
	a.setSessionCookie(w, sessionID, expires)
	_ = a.store.InsertAudit(r.Context(), user.Username, "admin.login_recovery", ip, "")

	writeJSON(w, http.StatusOK, map[string]any{
		"username":      user.Username,
		"used_recovery": true,
	})
}

// HandleRecoveryResetBegin starts a Passkey + SSH identity replacement flow for an authenticated admin.
func (a *AuthService) HandleRecoveryResetBegin(w http.ResponseWriter, r *http.Request) {
	sess := SessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if _, _, err := ParseOriginAndRPID(a.terminalURL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	user, err := a.store.GetAdminByID(r.Context(), sess.AdminID)
	if err != nil || !verifyArgon2id(req.Password, user.PasswordHash) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid password"})
		return
	}

	challenge, err := randomChallenge()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	resetID, err := randomTokenHex(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	now := a.nowFn()
	a.mu.Lock()
	for id, pr := range a.pendingResets {
		if now.After(pr.expiresAt) {
			delete(a.pendingResets, id)
		}
	}
	a.pendingResets[resetID] = pendingReset{
		adminID:   user.ID,
		username:  user.Username,
		challenge: challenge,
		expiresAt: now.Add(10 * time.Minute),
	}
	a.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"reset_id":     resetID,
		"challenge":    challenge,
		"username":     user.Username,
		"terminal_url": a.terminalURL,
	})
}

func (a *AuthService) HandleRecoveryResetComplete(w http.ResponseWriter, r *http.Request) {
	matchedOrigin, ok := a.ApplyTerminalCORS(w, r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	origin, rpID, err := a.resolveWebAuthnOriginAndRPID(matchedOrigin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := a.nowFn()
	var req struct {
		ResetID     string                     `json:"reset_id"`
		Attestation WebAuthnAttestationPayload `json:"attestation"`
		Identity    EncryptedIdentityInput     `json:"identity"`
		Wrapper     EncryptedWrapperInput      `json:"wrapper"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	a.mu.Lock()
	pr, exists := a.pendingResets[req.ResetID]
	a.mu.Unlock()
	if !exists || now.After(pr.expiresAt) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reset session expired or invalid"})
		return
	}
	verified, err := VerifyWebAuthnAttestation(req.Attestation, pr.challenge, origin, rpID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Passkey verification failed: " + err.Error()})
		return
	}
	idRec, wrapRec, err := parseEncryptedIdentityAndWrapper(req.Identity, req.Wrapper, verified.CredentialID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	label := strings.TrimSpace(req.Attestation.Label)
	if label == "" {
		label = "Reset Passkey"
	}
	credRec := WebAuthnCredentialRecord{
		ID:            verified.CredentialID,
		Label:         label,
		PublicKeyCOSE: verified.PublicKeyCOSE,
		Alg:           verified.Alg,
		SignCount:     verified.SignCount,
		Transports:    strings.Join(req.Attestation.Transports, ","),
	}
	if err := a.store.ReplaceAdminPasskeyIdentity(r.Context(), pr.adminID, credRec, idRec, wrapRec, pr.username, now.Unix()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	_ = a.store.RevokeAllSessions(r.Context(), now.Unix())
	a.mu.Lock()
	delete(a.pendingResets, req.ResetID)
	a.revokeTerminalTokensForAdminLocked(pr.adminID)
	rr := a.relayRevoker
	termTok, _, err := a.issueTerminalTokenLocked(pr.adminID, "", pr.username, scopeFull, 10*time.Minute, now)
	a.mu.Unlock()
	if a.kickAllSessionsFn != nil {
		a.kickAllSessionsFn()
	}
	if rr != nil {
		rr.RevokeByAdmin(pr.adminID)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":         "reset",
		"terminal_token": termTok,
	})
}

// HandleTerminalAuthBegin creates an anonymous WebAuthn challenge for standalone terminal auth.
func (a *AuthService) HandleTerminalAuthBegin(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.ApplyTerminalCORS(w, r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	challenge, err := randomChallenge()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	cid, err := randomTokenHex(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	now := a.nowFn()
	a.mu.Lock()
	for id, c := range a.terminalChallenges {
		if now.After(c.expiresAt) {
			delete(a.terminalChallenges, id)
		}
	}
	a.terminalChallenges[cid] = terminalChallengeEntry{
		challenge: challenge,
		purpose:   "terminal_auth",
		expiresAt: now.Add(3 * time.Minute),
	}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{
		"challenge_id": cid,
		"challenge":    challenge,
	})
}

// HandleTerminalAuthComplete verifies a Passkey assertion and mints a 15-minute full terminal Bearer token.
func (a *AuthService) HandleTerminalAuthComplete(w http.ResponseWriter, r *http.Request) {
	matchedOrigin, ok := a.ApplyTerminalCORS(w, r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	origin, rpID, err := a.resolveWebAuthnOriginAndRPID(matchedOrigin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ip := ClientIP(r)
	now := a.nowFn()
	if !a.checkLockout(ip, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts"})
		return
	}

	var req struct {
		ChallengeID string                   `json:"challenge_id"`
		Assertion   WebAuthnAssertionPayload `json:"assertion"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	a.mu.Lock()
	chEntry, exists := a.terminalChallenges[req.ChallengeID]
	if exists && chEntry.purpose == "terminal_auth" {
		delete(a.terminalChallenges, req.ChallengeID)
	}
	a.mu.Unlock()
	if !exists || chEntry.purpose != "terminal_auth" || now.After(chEntry.expiresAt) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "challenge expired or invalid"})
		return
	}

	cred, err := a.store.GetWebAuthnCredential(r.Context(), strings.TrimSpace(req.Assertion.CredentialID))
	if err != nil {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown Passkey credential"})
		return
	}
	newCount, err := VerifyWebAuthnAssertion(req.Assertion, *cred, chEntry.challenge, origin, rpID)
	if err != nil {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Passkey verification failed: " + err.Error()})
		return
	}
	_ = a.store.UpdateWebAuthnSignCount(r.Context(), cred.ID, newCount, now.Unix())

	user, err := a.store.GetAdminByID(r.Context(), cred.AdminID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "account not found"})
		return
	}

	a.mu.Lock()
	tok, exp, err := a.issueTerminalTokenLocked(user.ID, "", user.Username, scopeFull, terminalFullTokenTTL, now)
	a.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	a.clearFailures(ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"terminal_token": tok,
		"username":       user.Username,
		"expires_at":     exp,
	})
}

func (a *AuthService) HandleChangePassword(w http.ResponseWriter, r *http.Request) {
	sess := SessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ip := ClientIP(r)
	now := a.nowFn()
	if !a.checkLockout(ip, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts"})
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if len(req.NewPassword) < 12 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new password must be at least 12 characters"})
		return
	}
	if req.NewPassword == req.CurrentPassword {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new password must differ from current password"})
		return
	}
	user, err := a.store.GetAdminByID(r.Context(), sess.AdminID)
	if err != nil || !verifyArgon2id(req.CurrentPassword, user.PasswordHash) {
		a.recordFailure(ip, now)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid current password"})
		return
	}
	newHash, err := hashArgon2id(req.NewPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if err := a.store.UpdateAdminPasswordAndRevokeSessions(r.Context(), user.ID, newHash, user.Username, now.Unix()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	a.clearFailures(ip)
	a.mu.Lock()
	a.revokeTerminalTokensForAdminLocked(user.ID)
	rr := a.relayRevoker
	a.mu.Unlock()
	if a.kickAllSessionsFn != nil {
		a.kickAllSessionsFn()
	}
	if rr != nil {
		rr.RevokeByAdmin(user.ID)
	}
	a.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "password_changed",
		"relogin_required": true,
	})
}

func (a *AuthService) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if sess, err := a.GetSessionFromRequest(r); err == nil {
		_ = a.store.RevokeSession(r.Context(), sess.ID, a.nowFn().Unix())
		a.mu.Lock()
		a.revokeTerminalTokensForSessionLocked(sess.ID)
		rr := a.relayRevoker
		a.mu.Unlock()
		_ = a.store.InsertAudit(r.Context(), sess.Username, "admin.logout", ClientIP(r), "")
		if a.kickSessionFn != nil {
			a.kickSessionFn(sess.ID)
		}
		if rr != nil {
			rr.RevokeBySession(sess.ID)
		}
	}
	a.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (a *AuthService) HandleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	sess := SessionFromContext(r.Context())
	if err := a.store.RevokeAllSessions(r.Context(), a.nowFn().Unix()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	a.mu.Lock()
	a.revokeAllTerminalTokensLocked()
	rr := a.relayRevoker
	a.mu.Unlock()
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = a.store.InsertAudit(r.Context(), actor, "admin.sessions_revoked_all", ClientIP(r), "")
	if a.kickAllSessionsFn != nil {
		a.kickAllSessionsFn()
	}
	if rr != nil {
		rr.RevokeAll()
	}
	a.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked_all"})
}
