package hub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

type EncryptedIdentityInput struct {
	ID         string `json:"id"`
	Version    int    `json:"version"`
	KeyType    string `json:"key_type"`
	Ciphertext string `json:"ciphertext"`
	Nonce      string `json:"nonce"`
}

type EncryptedWrapperInput struct {
	CredentialID string `json:"credential_id"`
	PRFSalt      string `json:"prf_salt"`
	WrappedDEK   string `json:"wrapped_dek"`
	WrapNonce    string `json:"wrap_nonce"`
	KDFParams    string `json:"kdf_params"`
}

func parseEncryptedIdentity(in EncryptedIdentityInput) (SSHIdentityRecord, error) {
	id := strings.TrimSpace(in.ID)
	if id == "" || len(id) > 128 {
		return SSHIdentityRecord{}, errors.New("invalid identity id")
	}
	if in.Version <= 0 {
		in.Version = 1
	}
	keyType := strings.TrimSpace(in.KeyType)
	if keyType == "" {
		keyType = "ssh-ed25519"
	}
	ciphertext, err := decodeBase64URL(in.Ciphertext)
	if err != nil || len(ciphertext) < 32 {
		return SSHIdentityRecord{}, errors.New("invalid identity ciphertext (must be >= 32 bytes)")
	}
	nonce, err := decodeBase64URL(in.Nonce)
	if err != nil || len(nonce) != 12 {
		return SSHIdentityRecord{}, errors.New("invalid identity nonce (must be 12 bytes)")
	}
	return SSHIdentityRecord{
		ID:         id,
		Version:    in.Version,
		KeyType:    keyType,
		Ciphertext: ciphertext,
		Nonce:      nonce,
	}, nil
}

func parseEncryptedWrapper(in EncryptedWrapperInput, expectedCredID string) (SSHIdentityWrapperRecord, error) {
	credID := strings.TrimSpace(in.CredentialID)
	if expectedCredID != "" {
		if credID == "" {
			credID = expectedCredID
		} else if credID != expectedCredID {
			return SSHIdentityWrapperRecord{}, errors.New("wrapper credential_id mismatch")
		}
	}
	if credID == "" {
		return SSHIdentityWrapperRecord{}, errors.New("wrapper credential_id required")
	}
	prfSalt, err := decodeBase64URL(in.PRFSalt)
	if err != nil || len(prfSalt) != 32 {
		return SSHIdentityWrapperRecord{}, errors.New("invalid prf_salt (must be 32 bytes)")
	}
	wrapNonce, err := decodeBase64URL(in.WrapNonce)
	if err != nil || len(wrapNonce) != 12 {
		return SSHIdentityWrapperRecord{}, errors.New("invalid wrap_nonce (must be 12 bytes)")
	}
	wrappedDEK, err := decodeBase64URL(in.WrappedDEK)
	if err != nil || len(wrappedDEK) != 48 {
		return SSHIdentityWrapperRecord{}, errors.New("invalid wrapped_dek (must be 48 bytes: 32B DEK + 16B GCM tag)")
	}
	kdfParams := strings.TrimSpace(in.KDFParams)
	if kdfParams == "" {
		kdfParams = `{"alg":"HKDF-SHA-256","wrap":"AES-256-GCM"}`
	}
	return SSHIdentityWrapperRecord{
		CredentialID: credID,
		PRFSalt:      prfSalt,
		WrappedDEK:   wrappedDEK,
		WrapNonce:    wrapNonce,
		KDFParams:    kdfParams,
	}, nil
}

func parseEncryptedIdentityAndWrapper(idIn EncryptedIdentityInput, wrapIn EncryptedWrapperInput, expectedCredID string) (SSHIdentityRecord, SSHIdentityWrapperRecord, error) {
	idRec, err := parseEncryptedIdentity(idIn)
	if err != nil {
		return SSHIdentityRecord{}, SSHIdentityWrapperRecord{}, err
	}
	wrapRec, err := parseEncryptedWrapper(wrapIn, expectedCredID)
	if err != nil {
		return SSHIdentityRecord{}, SSHIdentityWrapperRecord{}, err
	}
	wrapRec.IdentityID = idRec.ID
	return idRec, wrapRec, nil
}

// IdentityHandler serves CORS-isolated, Bearer-authenticated encrypted SSH identity APIs
// to the standalone trusted web-terminal origin. Hub never sees plaintext keys or PRF outputs.
type IdentityHandler struct {
	store *Store
	auth  *AuthService
	nowFn func() time.Time
}

func NewIdentityHandler(store *Store, auth *AuthService) *IdentityHandler {
	return &IdentityHandler{
		store: store,
		auth:  auth,
		nowFn: time.Now,
	}
}

func (ih *IdentityHandler) HandleGetBundle(w http.ResponseWriter, r *http.Request) {
	if _, ok := ih.auth.ApplyTerminalCORS(w, r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := ih.auth.VerifyTerminalBearer(r, scopeReadIdentity)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	bundle, err := ih.store.GetSSHIdentityBundle(r.Context(), tok.adminID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "SSH identity not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	type wrapperDTO struct {
		CredentialID string   `json:"credential_id"`
		Label        string   `json:"label"`
		Transports   []string `json:"transports,omitempty"`
		PRFSalt      string   `json:"prf_salt"`
		WrappedDEK   string   `json:"wrapped_dek"`
		WrapNonce    string   `json:"wrap_nonce"`
		KDFParams    string   `json:"kdf_params"`
		CreatedAt    int64    `json:"created_at"`
		LastUsedAt   int64    `json:"last_used_at"`
	}
	wrappers := make([]wrapperDTO, 0, len(bundle.Wrappers))
	for _, wr := range bundle.Wrappers {
		wrappers = append(wrappers, wrapperDTO{
			CredentialID: wr.CredentialID,
			Label:        wr.Label,
			Transports:   splitTransports(wr.Transports),
			PRFSalt:      base64.RawURLEncoding.EncodeToString(wr.PRFSalt),
			WrappedDEK:   base64.RawURLEncoding.EncodeToString(wr.WrappedDEK),
			WrapNonce:    base64.RawURLEncoding.EncodeToString(wr.WrapNonce),
			KDFParams:    wr.KDFParams,
			CreatedAt:    wr.CreatedAt,
			LastUsedAt:   wr.LastUsedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"identity": map[string]any{
			"id":         bundle.Identity.ID,
			"version":    bundle.Identity.Version,
			"key_type":   bundle.Identity.KeyType,
			"ciphertext": base64.RawURLEncoding.EncodeToString(bundle.Identity.Ciphertext),
			"nonce":      base64.RawURLEncoding.EncodeToString(bundle.Identity.Nonce),
			"created_at": bundle.Identity.CreatedAt,
			"rotated_at": bundle.Identity.RotatedAt,
		},
		"wrappers":    wrappers,
		"credentials": bundle.Credentials,
	})
}

func (ih *IdentityHandler) HandleAddPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if _, ok := ih.auth.ApplyTerminalCORS(w, r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := ih.auth.VerifyTerminalBearer(r, scopeFull)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	creds, err := ih.store.ListWebAuthnCredentials(r.Context(), tok.adminID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	exclude := make([]string, 0, len(creds))
	for _, c := range creds {
		exclude = append(exclude, c.ID)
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
	now := ih.nowFn()
	ih.auth.mu.Lock()
	ih.auth.terminalChallenges[cid] = terminalChallengeEntry{
		challenge: challenge,
		purpose:   "add_passkey",
		adminID:   tok.adminID,
		expiresAt: now.Add(3 * time.Minute),
	}
	ih.auth.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id":        cid,
		"challenge":           challenge,
		"exclude_credentials": exclude,
		"username":            tok.username,
	})
}

func (ih *IdentityHandler) HandleAddPasskeyComplete(w http.ResponseWriter, r *http.Request) {
	matchedOrigin, ok := ih.auth.ApplyTerminalCORS(w, r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := ih.auth.VerifyTerminalBearer(r, scopeFull)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	origin, rpID, err := ih.auth.resolveWebAuthnOriginAndRPID(matchedOrigin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		ChallengeID string                     `json:"challenge_id"`
		Attestation WebAuthnAttestationPayload `json:"attestation"`
		Wrapper     EncryptedWrapperInput      `json:"wrapper"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	now := ih.nowFn()
	ih.auth.mu.Lock()
	chEntry, exists := ih.auth.terminalChallenges[req.ChallengeID]
	if exists && chEntry.purpose == "add_passkey" && chEntry.adminID == tok.adminID {
		delete(ih.auth.terminalChallenges, req.ChallengeID)
	}
	ih.auth.mu.Unlock()
	if !exists || chEntry.purpose != "add_passkey" || chEntry.adminID != tok.adminID || now.After(chEntry.expiresAt) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "challenge expired or invalid"})
		return
	}

	verified, err := VerifyWebAuthnAttestation(req.Attestation, chEntry.challenge, origin, rpID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Passkey verification failed: " + err.Error()})
		return
	}
	wrapRec, err := parseEncryptedWrapper(req.Wrapper, verified.CredentialID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	label := strings.TrimSpace(req.Attestation.Label)
	if label == "" {
		label = "Backup Passkey"
	}
	credRec := WebAuthnCredentialRecord{
		ID:            verified.CredentialID,
		Label:         label,
		PublicKeyCOSE: verified.PublicKeyCOSE,
		Alg:           verified.Alg,
		SignCount:     verified.SignCount,
		Transports:    strings.Join(req.Attestation.Transports, ","),
	}
	if err := ih.store.AddPasskeyWrapper(r.Context(), tok.adminID, credRec, wrapRec, tok.username, now.Unix()); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":        "added",
		"credential_id": credRec.ID,
	})
}

func (ih *IdentityHandler) HandleRemovePasskey(w http.ResponseWriter, r *http.Request) {
	if _, ok := ih.auth.ApplyTerminalCORS(w, r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := ih.auth.VerifyTerminalBearer(r, scopeFull)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	credID := chi.URLParam(r, "id")
	if err := ih.store.RemovePasskeyCredential(r.Context(), tok.adminID, credID, tok.username); err != nil {
		if errors.Is(err, ErrLastPasskey) || errors.Is(err, ErrLastIdentityWrapper) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Passkey not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (ih *IdentityHandler) HandleRotateBegin(w http.ResponseWriter, r *http.Request) {
	if _, ok := ih.auth.ApplyTerminalCORS(w, r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := ih.auth.VerifyTerminalBearer(r, scopeFull)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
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
	now := ih.nowFn()
	ih.auth.mu.Lock()
	ih.auth.terminalChallenges[cid] = terminalChallengeEntry{
		challenge: challenge,
		purpose:   "rotate_identity",
		adminID:   tok.adminID,
		expiresAt: now.Add(2 * time.Minute),
	}
	ih.auth.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{
		"challenge_id": cid,
		"challenge":    challenge,
	})
}

func (ih *IdentityHandler) HandleRotate(w http.ResponseWriter, r *http.Request) {
	matchedOrigin, ok := ih.auth.ApplyTerminalCORS(w, r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := ih.auth.VerifyTerminalBearer(r, scopeFull)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	origin, rpID, err := ih.auth.resolveWebAuthnOriginAndRPID(matchedOrigin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		ChallengeID string                   `json:"challenge_id"`
		Assertion   WebAuthnAssertionPayload `json:"assertion"`
		Identity    EncryptedIdentityInput   `json:"identity"`
		Wrapper     EncryptedWrapperInput    `json:"wrapper"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	now := ih.nowFn()
	ih.auth.mu.Lock()
	chEntry, exists := ih.auth.terminalChallenges[req.ChallengeID]
	if exists && chEntry.purpose == "rotate_identity" && chEntry.adminID == tok.adminID {
		delete(ih.auth.terminalChallenges, req.ChallengeID)
	}
	ih.auth.mu.Unlock()
	if !exists || chEntry.purpose != "rotate_identity" || chEntry.adminID != tok.adminID || now.After(chEntry.expiresAt) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "rotation challenge expired or invalid"})
		return
	}

	cred, err := ih.store.GetWebAuthnCredential(r.Context(), strings.TrimSpace(req.Assertion.CredentialID))
	if err != nil || cred.AdminID != tok.adminID {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown Passkey credential"})
		return
	}
	newCount, err := VerifyWebAuthnAssertion(req.Assertion, *cred, chEntry.challenge, origin, rpID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Passkey re-verification failed: " + err.Error()})
		return
	}
	_ = ih.store.UpdateWebAuthnSignCount(r.Context(), cred.ID, newCount, now.Unix())

	idRec, wrapRec, err := parseEncryptedIdentityAndWrapper(req.Identity, req.Wrapper, cred.ID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := ih.store.RotateSSHIdentity(r.Context(), tok.adminID, idRec, wrapRec, tok.username, now.Unix()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":      "rotated",
		"identity_id": idRec.ID,
	})
}

func (ih *IdentityHandler) HandleRestore(w http.ResponseWriter, r *http.Request) {
	if _, ok := ih.auth.ApplyTerminalCORS(w, r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
		return
	}
	tok, err := ih.auth.VerifyTerminalBearer(r, scopeFull)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		Identity EncryptedIdentityInput  `json:"identity"`
		Wrappers []EncryptedWrapperInput `json:"wrappers"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	idRec, err := parseEncryptedIdentity(req.Identity)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	wrappers := make([]SSHIdentityWrapperRecord, 0, len(req.Wrappers))
	for _, wIn := range req.Wrappers {
		wRec, err := parseEncryptedWrapper(wIn, "")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		wRec.IdentityID = idRec.ID
		wrappers = append(wrappers, wRec)
	}
	if err := ih.store.RestoreSSHIdentityBundle(r.Context(), tok.adminID, idRec, wrappers, tok.username, ih.nowFn().Unix()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":      "restored",
		"identity_id": idRec.ID,
	})
}
