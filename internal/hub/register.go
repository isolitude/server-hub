package hub

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"server-hub/proto"
)

const registrationTokenTTL = 15 * time.Minute

func parseCanonicalEd25519PubKey(raw string) (canonical string, edPub ed25519.PublicKey, err error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(raw)))
	if err != nil {
		return "", nil, err
	}
	if pub.Type() != ssh.KeyAlgoED25519 {
		return "", nil, errors.New("only ssh-ed25519 node identity keys are accepted")
	}
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return "", nil, errors.New("public key does not expose crypto key")
	}
	ed, ok := cpk.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return "", nil, errors.New("invalid Ed25519 public key")
	}
	canonical = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return canonical, ed, nil
}

func (s *Server) HandleCreateRegistrationToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		GroupName string `json:"group_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node name is required (max 128 chars)"})
		return
	}
	group := strings.TrimSpace(req.GroupName)
	if group == "" {
		group = "default"
	}
	if len(group) > 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "group name too long"})
		return
	}

	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	token := "reg_" + base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now()
	exp := now.Add(registrationTokenTTL)

	actor := "admin"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	if err := s.store.CreateRegistrationToken(r.Context(), sha256Hex(token), name, group, exp.Unix(), now.Unix(), actor); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":      token,
		"name":       name,
		"group_name": group,
		"expires_at": exp.Unix(),
	})
}

func (s *Server) HandleAgentRegisterGET(w http.ResponseWriter, _ *http.Request) {
	// Ordinary GET must never consume a registration token.
	w.Header().Set("Allow", "POST")
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use POST /api/agent/register"})
}

func (s *Server) HandleAgentRegister(w http.ResponseWriter, r *http.Request) {
	var req proto.RegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required"})
		return
	}
	canonicalPubKey, _, err := parseCanonicalEd25519PubKey(req.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	resp, err := s.store.ClaimRegistrationToken(r.Context(), sha256Hex(token), canonicalPubKey, req, time.Now().Unix())
	if err != nil {
		switch {
		case errors.Is(err, ErrTokenInvalid):
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrTokenExpired):
			writeJSON(w, http.StatusGone, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrTokenAlreadyClaimed):
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrNodeRevoked):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "registration failed"})
		}
		return
	}

	s.registry.BroadcastClusterSnapshot()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) HandleAgentRotateKey(w http.ResponseWriter, r *http.Request) {
	var req proto.RotateKeyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	now := time.Now().Unix()
	if req.Timestamp < now-60 || req.Timestamp > now+60 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "timestamp skew too large"})
		return
	}

	node, err := s.store.GetNode(r.Context(), req.NodeID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	if node.RevokedAt != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "node revoked"})
		return
	}

	_, oldEdPub, err := parseCanonicalEd25519PubKey(node.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored key invalid"})
		return
	}
	newCanonical, newEdPub, err := parseCanonicalEd25519PubKey(req.NewPublicKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	payload, err := proto.CanonicalKeyRotatePayload(req.NodeID, newCanonical, req.Timestamp)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	oldSig, err := base64.StdEncoding.DecodeString(req.OldKeySignature)
	if err != nil || len(oldSig) != ed25519.SignatureSize || !ed25519.Verify(oldEdPub, payload, oldSig) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid old key signature"})
		return
	}
	newSig, err := base64.StdEncoding.DecodeString(req.NewKeySignature)
	if err != nil || len(newSig) != ed25519.SignatureSize || !ed25519.Verify(newEdPub, payload, newSig) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid new key signature"})
		return
	}

	if err := s.store.RotateNodePublicKey(r.Context(), req.NodeID, newCanonical, now); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "key rotation failed"})
		return
	}
	s.registry.DisconnectAgent(req.NodeID, "identity key rotated")
	writeJSON(w, http.StatusOK, map[string]string{"status": "rotated"})
}
