package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"server-hub/internal/common"
	"server-hub/proto"
)

const (
	relayTicketTTL = 60 * time.Second
	tunnelWaitTTL  = 10 * time.Second
)

type relayTicket struct {
	nodeID           string
	adminID          int64
	actor            string
	sourceSessionID  string
	sourceTokenID    string
	sessionExpiresAt int64
	expiresAt        time.Time
}

type activeRelay struct {
	id              uint64
	nodeID          string
	adminID         int64
	sourceSessionID string
	sourceTokenID   string
	cancel          context.CancelFunc
	closeTerm       func()
}

type pendingTunnel struct {
	sessionID string
	nodeID    string
	connCh    chan *websocket.Conn
	doneCh    chan struct{}
}

// Relay coordinates CORS-isolated single-use relay tickets and zero-trust blind SSHv2 WebSocket forwarding
// for both direct_tcp (SSRF-hardened) and agent_tunnel (decoupled outbound Agent WSS + device challenge passthrough).
type Relay struct {
	store          *Store
	auth           *AuthService
	registry       *Registry
	allowedOrigins map[string]struct{}
	directSSRF     common.SSRFPolicy
	nowFn          func() time.Time

	mu          sync.Mutex
	tickets     map[string]relayTicket
	pending     map[string]*pendingTunnel
	nextRelayID uint64
	active      map[uint64]*activeRelay
}

func normalizeOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func NewRelay(store *Store, auth *AuthService, reg *Registry, terminalURL string, extraOrigins []string, directSSRF common.SSRFPolicy) *Relay {
	origins := make(map[string]struct{})
	if o := normalizeOrigin(terminalURL); o != "" {
		origins[o] = struct{}{}
	}
	for _, raw := range extraOrigins {
		if o := normalizeOrigin(raw); o != "" {
			origins[o] = struct{}{}
		}
	}
	return &Relay{
		store:          store,
		auth:           auth,
		registry:       reg,
		allowedOrigins: origins,
		directSSRF:     directSSRF,
		nowFn:          time.Now,
		tickets:        make(map[string]relayTicket),
		pending:        make(map[string]*pendingTunnel),
		active:         make(map[uint64]*activeRelay),
	}
}

func (rl *Relay) isTerminalOriginAllowed(origin string) (string, bool) {
	norm := normalizeOrigin(origin)
	if norm == "" {
		return "", false
	}
	_, ok := rl.allowedOrigins[norm]
	return norm, ok
}

// ApplyCORS applies strict origin-only CORS headers (NEVER Access-Control-Allow-Credentials)
// to prevent sharing Hub session cookies with the standalone terminal origin.
func (rl *Relay) ApplyCORS(w http.ResponseWriter, r *http.Request) bool {
	_, ok := rl.auth.ApplyTerminalCORS(w, r)
	return ok
}

func (rl *Relay) IssueTicket(nodeID, actor string) (token string, expiresAt int64, err error) {
	return rl.IssueTicketWithOrigin(nodeID, 0, actor, "", "")
}

func (rl *Relay) IssueTicketWithOrigin(nodeID string, adminID int64, actor, sourceSessionID, sourceTokenID string) (token string, expiresAt int64, err error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", 0, err
	}
	token = "rly_" + base64.RawURLEncoding.EncodeToString(buf)
	now := rl.nowFn()
	exp := now.Add(relayTicketTTL)

	rl.mu.Lock()
	for k, v := range rl.tickets {
		if now.After(v.expiresAt) {
			delete(rl.tickets, k)
		}
	}
	rl.tickets[sha256Hex(token)] = relayTicket{
		nodeID:          nodeID,
		adminID:         adminID,
		actor:           actor,
		sourceSessionID: sourceSessionID,
		sourceTokenID:   sourceTokenID,
		expiresAt:       exp,
	}
	rl.mu.Unlock()
	return token, exp.Unix(), nil
}

func (rl *Relay) RevokeBySession(sessionID string) {
	if sessionID == "" {
		return
	}
	var toClose []*activeRelay
	rl.mu.Lock()
	for k, v := range rl.tickets {
		if v.sourceSessionID == sessionID {
			delete(rl.tickets, k)
		}
	}
	for id, ar := range rl.active {
		if ar.sourceSessionID == sessionID {
			toClose = append(toClose, ar)
			delete(rl.active, id)
		}
	}
	rl.mu.Unlock()
	for _, ar := range toClose {
		ar.cancel()
		ar.closeTerm()
	}
}

func (rl *Relay) RevokeByAdmin(adminID int64) {
	if adminID <= 0 {
		return
	}
	var toClose []*activeRelay
	rl.mu.Lock()
	for k, v := range rl.tickets {
		if v.adminID == adminID {
			delete(rl.tickets, k)
		}
	}
	for id, ar := range rl.active {
		if ar.adminID == adminID {
			toClose = append(toClose, ar)
			delete(rl.active, id)
		}
	}
	rl.mu.Unlock()
	for _, ar := range toClose {
		ar.cancel()
		ar.closeTerm()
	}
}

func (rl *Relay) RevokeAll() {
	var toClose []*activeRelay
	rl.mu.Lock()
	clear(rl.tickets)
	for id, ar := range rl.active {
		toClose = append(toClose, ar)
		delete(rl.active, id)
	}
	rl.mu.Unlock()
	for _, ar := range toClose {
		ar.cancel()
		ar.closeTerm()
	}
}

func (rl *Relay) RevokeByNode(nodeID string) {
	if nodeID == "" {
		return
	}
	var toClose []*activeRelay
	rl.mu.Lock()
	for k, v := range rl.tickets {
		if v.nodeID == nodeID {
			delete(rl.tickets, k)
		}
	}
	for sid, pt := range rl.pending {
		if pt.nodeID == nodeID {
			delete(rl.pending, sid)
		}
	}
	for id, ar := range rl.active {
		if ar.nodeID == nodeID {
			toClose = append(toClose, ar)
			delete(rl.active, id)
		}
	}
	rl.mu.Unlock()
	for _, ar := range toClose {
		ar.cancel()
		ar.closeTerm()
	}
}

func (rl *Relay) consumeTicket(ctx context.Context, token, nodeID string) (relayTicket, error) {
	if token == "" {
		return relayTicket{}, errors.New("missing relay ticket")
	}
	hash := sha256Hex(token)
	now := rl.nowFn()

	rl.mu.Lock()
	tk, ok := rl.tickets[hash]
	if ok {
		// Always consume immediately (strict single-use).
		delete(rl.tickets, hash)
	}
	rl.mu.Unlock()

	if !ok {
		return relayTicket{}, errors.New("invalid or already-used relay ticket")
	}
	if now.After(tk.expiresAt) {
		return relayTicket{}, errors.New("relay ticket expired")
	}
	if tk.nodeID != nodeID {
		return relayTicket{}, errors.New("relay ticket does not match requested node_id")
	}
	if tk.sourceSessionID != "" {
		sess, err := rl.store.GetValidSession(ctx, tk.sourceSessionID, now.Unix())
		if err != nil {
			return relayTicket{}, errors.New("issuing session revoked or expired")
		}
		tk.sessionExpiresAt = sess.ExpiresAt
	}
	if tk.sourceTokenID != "" && !rl.auth.IsTerminalTokenActive(tk.sourceTokenID) {
		return relayTicket{}, errors.New("issuing terminal authorization revoked or expired")
	}
	return tk, nil
}

func (rl *Relay) HandleTicketPreflight(w http.ResponseWriter, r *http.Request) {
	if !rl.ApplyCORS(w, r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleIssueTicketWithAuth allows the standalone trusted terminal (with zero shared cookies)
// to obtain a single-use 60s single-node relay ticket using a Passkey-issued full Bearer token.
func (rl *Relay) HandleIssueTicketWithAuth(w http.ResponseWriter, r *http.Request) {
	if !rl.ApplyCORS(w, r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := rl.auth.VerifyTerminalBearer(r, scopeFull)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}

	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	node, err := rl.store.GetNode(r.Context(), strings.TrimSpace(req.NodeID))
	if err != nil || node.RevokedAt != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found or revoked"})
		return
	}
	if node.SSHMode == proto.SSHModeDisabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "SSH is disabled for this node"})
		return
	}

	token, exp, err := rl.IssueTicketWithOrigin(node.ID, tok.adminID, tok.username, "", tok.tokenID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	_ = rl.store.InsertAudit(r.Context(), tok.username, "ssh.relay_ticket_issued", node.ID, "source=passkey mode="+node.SSHMode)
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":     token,
		"node_id":    node.ID,
		"mode":       node.SSHMode,
		"expires_at": exp,
	})
}

func (rl *Relay) HandleDashboardIssueTicket(w http.ResponseWriter, r *http.Request) {
	nodeID := chi.URLParam(r, "id")
	node, err := rl.store.GetNode(r.Context(), nodeID)
	if err != nil || node.RevokedAt != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found or revoked"})
		return
	}
	if node.SSHMode == proto.SSHModeDisabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "SSH is disabled for this node"})
		return
	}
	actor := "admin"
	var adminID int64
	var sessionID string
	var idTok string
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
		adminID = sess.AdminID
		sessionID = sess.ID
		if t, _, tErr := rl.auth.IssueIdentityReadToken(sess.AdminID, sess.ID, sess.Username); tErr == nil {
			idTok = t
		}
	}
	token, exp, err := rl.IssueTicketWithOrigin(node.ID, adminID, actor, sessionID, "")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	_ = rl.store.InsertAudit(r.Context(), actor, "ssh.relay_ticket_issued", node.ID, "source=dashboard mode="+node.SSHMode)
	resp := map[string]any{
		"ticket":     token,
		"node_id":    node.ID,
		"mode":       node.SSHMode,
		"expires_at": exp,
	}
	if idTok != "" {
		resp["identity_token"] = idTok
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeRelayCtrl(ctx context.Context, conn *websocket.Conn, msg proto.RelayControlMsg) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, raw)
}

func (rl *Relay) HandleRelayWS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		http.Error(w, "missing origin", http.StatusForbidden)
		return
	}
	if _, ok := rl.isTerminalOriginAllowed(origin); !ok {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}

	termConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer termConn.Close(websocket.StatusNormalClosure, "relay closed")

	ctx := r.Context()
	initCtx, initCancel := context.WithTimeout(ctx, 10*time.Second)
	msgType, rawInit, err := termConn.Read(initCtx)
	initCancel()
	if err != nil || msgType != websocket.MessageText {
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "BAD_INIT", Message: "expected initial relay JSON frame",
		})
		return
	}

	var initReq proto.RelayInitRequest
	if err := json.Unmarshal(rawInit, &initReq); err != nil {
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "BAD_INIT", Message: "invalid init JSON",
		})
		return
	}

	tk, err := rl.consumeTicket(ctx, initReq.Ticket, initReq.NodeID)
	if err != nil {
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "UNAUTHORIZED", Message: err.Error(),
		})
		return
	}

	node, err := rl.store.GetNode(ctx, initReq.NodeID)
	if err != nil || node.RevokedAt != nil || node.SSHMode == proto.SSHModeDisabled {
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "NODE_UNAVAILABLE", Message: "node revoked or SSH disabled",
		})
		return
	}

	var (
		relayCtx    context.Context
		relayCancel context.CancelFunc
	)
	if tk.sourceSessionID != "" && tk.sessionExpiresAt > 0 {
		relayCtx, relayCancel = context.WithDeadline(ctx, time.Unix(tk.sessionExpiresAt, 0))
	} else {
		relayCtx, relayCancel = context.WithCancel(ctx)
	}
	defer relayCancel()

	rl.mu.Lock()
	rl.nextRelayID++
	relayID := rl.nextRelayID
	rl.active[relayID] = &activeRelay{
		id:              relayID,
		nodeID:          node.ID,
		adminID:         tk.adminID,
		sourceSessionID: tk.sourceSessionID,
		sourceTokenID:   tk.sourceTokenID,
		cancel:          relayCancel,
		closeTerm: func() {
			_ = termConn.Close(websocket.StatusPolicyViolation, "relay revoked")
		},
	}
	rl.mu.Unlock()
	defer func() {
		rl.mu.Lock()
		delete(rl.active, relayID)
		rl.mu.Unlock()
	}()

	_ = rl.store.InsertAudit(ctx, tk.actor, "ssh.relay_started", node.ID, "mode="+node.SSHMode)

	switch node.SSHMode {
	case proto.SSHModeDirectTCP:
		rl.serveDirectTCP(relayCtx, termConn, node)
	case proto.SSHModeAgentTunnel:
		rl.serveAgentTunnel(relayCtx, termConn, node)
	default:
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "UNSUPPORTED_MODE", Message: "unsupported ssh_mode",
		})
	}
}

func (rl *Relay) serveDirectTCP(ctx context.Context, termConn *websocket.Conn, node *NodeRecord) {
	port := node.SSHTargetPort
	if port <= 0 {
		port = 22
	}
	targetAddr := net.JoinHostPort(node.SSHTargetHost, strconv.Itoa(port))
	safeDial := common.SafeDialContext(rl.directSSRF, 10*time.Second)

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	tcpConn, err := safeDial(dialCtx, "tcp", targetAddr)
	cancel()
	if err != nil {
		log.Printf("direct_tcp relay rejected/failed for node %s (%s): %v", node.ID, targetAddr, err)
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "DIRECT_DIAL_FAILED", Message: err.Error(),
		})
		return
	}
	defer tcpConn.Close()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = tcpConn.Close()
		_ = termConn.Close(websocket.StatusPolicyViolation, "relay revoked")
	})
	defer stopCancel()

	if err := writeRelayCtrl(ctx, termConn, proto.RelayControlMsg{
		Type: "ready", Mode: proto.SSHModeDirectTCP,
	}); err != nil {
		return
	}

	wsNetConn := websocket.NetConn(ctx, termConn, websocket.MessageBinary)
	defer wsNetConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(tcpConn, wsNetConn)
		if tc, ok := tcpConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(wsNetConn, tcpConn)
		_ = wsNetConn.Close()
		_ = tcpConn.Close()
	}()
	wg.Wait()
}

func (rl *Relay) serveAgentTunnel(ctx context.Context, termConn *websocket.Conn, node *NodeRecord) {
	sidBuf := make([]byte, 16)
	if _, err := rand.Read(sidBuf); err != nil {
		return
	}
	sessionID := "tun_" + base64.RawURLEncoding.EncodeToString(sidBuf)
	pt := &pendingTunnel{
		sessionID: sessionID,
		nodeID:    node.ID,
		connCh:    make(chan *websocket.Conn, 1),
		doneCh:    make(chan struct{}),
	}

	rl.mu.Lock()
	rl.pending[sessionID] = pt
	rl.mu.Unlock()
	defer func() {
		rl.mu.Lock()
		delete(rl.pending, sessionID)
		rl.mu.Unlock()
	}()

	offerCtx, offerCancel := context.WithTimeout(ctx, 5*time.Second)
	err := rl.registry.SendToAgent(offerCtx, node.ID, proto.TunnelOffer{
		Type:      "tunnel_offer",
		SessionID: sessionID,
	})
	offerCancel()
	if err != nil {
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "AGENT_OFFLINE", Message: "agent is not connected",
		})
		return
	}

	var agentConn *websocket.Conn
	select {
	case agentConn = <-pt.connCh:
	case <-time.After(tunnelWaitTTL):
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "TUNNEL_TIMEOUT", Message: "agent did not open tunnel (possibly disabled locally or missing authorized_devices.pub)",
		})
		return
	case <-ctx.Done():
		return
	}
	defer func() {
		_ = agentConn.Close(websocket.StatusNormalClosure, "relay finished")
		close(pt.doneCh)
	}()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = agentConn.Close(websocket.StatusPolicyViolation, "relay revoked")
		_ = termConn.Close(websocket.StatusPolicyViolation, "relay revoked")
	})
	defer stopCancel()

	// Blindly forward JSON control handshake frames (tunnel_challenge -> tunnel_auth -> ready/error).
	hsCtx, hsCancel := context.WithTimeout(ctx, 20*time.Second)
	defer hsCancel()

	// 1. Agent -> Terminal: tunnel_challenge (or early error).
	mType, chRaw, err := agentConn.Read(hsCtx)
	if err != nil || mType != websocket.MessageText {
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "TUNNEL_HANDSHAKE_FAILED", Message: "failed reading agent challenge",
		})
		return
	}
	if err := termConn.Write(hsCtx, websocket.MessageText, chRaw); err != nil {
		return
	}
	var chMsg proto.RelayControlMsg
	if json.Unmarshal(chRaw, &chMsg) == nil && chMsg.Type == "error" {
		return
	}

	// 2. Terminal -> Agent: tunnel_auth signature proof.
	mType, authRaw, err := termConn.Read(hsCtx)
	if err != nil || mType != websocket.MessageText {
		return
	}
	if err := agentConn.Write(hsCtx, websocket.MessageText, authRaw); err != nil {
		return
	}

	// 3. Agent -> Terminal: ready or error.
	mType, readyRaw, err := agentConn.Read(hsCtx)
	if err != nil || mType != websocket.MessageText {
		_ = writeRelayCtrl(context.Background(), termConn, proto.RelayControlMsg{
			Type: "error", Code: "TUNNEL_HANDSHAKE_FAILED", Message: "failed waiting for agent ready",
		})
		return
	}
	if err := termConn.Write(hsCtx, websocket.MessageText, readyRaw); err != nil {
		return
	}
	var readyMsg proto.RelayControlMsg
	if err := json.Unmarshal(readyRaw, &readyMsg); err != nil || readyMsg.Type != "ready" {
		return
	}

	// 4. Blind bidirectional binary SSHv2 stream copy (Hub never inspects or decrypts SSHv2).
	termNet := websocket.NetConn(ctx, termConn, websocket.MessageBinary)
	agentNet := websocket.NetConn(ctx, agentConn, websocket.MessageBinary)
	defer termNet.Close()
	defer agentNet.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(agentNet, termNet)
		_ = agentNet.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(termNet, agentNet)
		_ = termNet.Close()
	}()
	wg.Wait()
}

// HandleAgentTunnelWS accepts an Agent's dedicated outbound tunnel WSS, verifies its Ed25519 identity
// against the pending tunnel's node_id, and hands the connection to serveAgentTunnel.
func (rl *Relay) HandleAgentTunnelWS(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "session_id")
	rl.mu.Lock()
	pt := rl.pending[sessionID]
	rl.mu.Unlock()
	if pt == nil {
		http.Error(w, "unknown or expired tunnel session", http.StatusNotFound)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}

	ctx := r.Context()
	nonceRaw := make([]byte, 32)
	if _, err := rand.Read(nonceRaw); err != nil {
		_ = conn.Close(websocket.StatusInternalError, "rng failure")
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
	chBytes, _ := json.Marshal(proto.AgentAuthChallenge{ProtocolVersion: proto.ProtocolVersion, Nonce: nonce})

	authCtx, authCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := conn.Write(authCtx, websocket.MessageText, chBytes); err != nil {
		authCancel()
		_ = conn.Close(websocket.StatusProtocolError, "write challenge failed")
		return
	}
	_, proofBytes, err := conn.Read(authCtx)
	authCancel()
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "read proof failed")
		return
	}
	var proof proto.AgentAuthProof
	if err := json.Unmarshal(proofBytes, &proof); err != nil || proof.NodeID != pt.nodeID {
		_ = conn.Close(websocket.StatusPolicyViolation, "node_id mismatch")
		return
	}

	node, err := rl.store.GetNode(ctx, pt.nodeID)
	if err != nil || node.RevokedAt != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "node revoked")
		return
	}
	_, edPub, err := parseCanonicalEd25519PubKey(node.PublicKey)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "invalid stored key")
		return
	}
	payload, err := proto.CanonicalAgentAuthPayload(node.ID, nonce)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "bad payload")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(proof.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(edPub, payload, sig) {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid signature")
		return
	}

	select {
	case pt.connCh <- conn:
		<-pt.doneCh
	default:
		_ = conn.Close(websocket.StatusPolicyViolation, "tunnel already attached")
	}
}
