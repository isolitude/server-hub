package proto

import (
	"fmt"
	"strings"
)

const (
	// AgentAuthDomain separates Agent WebSocket login signatures from other signatures.
	AgentAuthDomain = "server-hub-agent-auth-v1"
	// KeyRotateDomain separates node identity key rotation signatures.
	KeyRotateDomain = "server-hub-agent-key-rotate-v1"
)

// RegisterRequest is submitted via POST /api/agent/register (never via URL query).
type RegisterRequest struct {
	Token        string   `json:"token"`
	PublicKey    string   `json:"public_key"`
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	AgentVersion string   `json:"agent_version"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// RegisterResponse contains only node identity metadata — never scripts or security policy overrides.
type RegisterResponse struct {
	NodeID    string `json:"node_id"`
	NodeName  string `json:"node_name"`
	GroupName string `json:"group_name"`
}

// RotateKeyRequest allows an authenticated node to smoothly rotate its Ed25519 identity key.
type RotateKeyRequest struct {
	NodeID          string `json:"node_id"`
	NewPublicKey    string `json:"new_public_key"`
	Timestamp       int64  `json:"timestamp"`
	OldKeySignature string `json:"old_key_signature"`
	NewKeySignature string `json:"new_key_signature"`
}

// AgentAuthChallenge is issued by Hub on each incoming Agent WebSocket connection.
type AgentAuthChallenge struct {
	ProtocolVersion int    `json:"protocol_version"`
	Nonce           string `json:"nonce"`
}

// AgentAuthProof responds to AgentAuthChallenge with an Ed25519 signature over CanonicalAgentAuthPayload.
type AgentAuthProof struct {
	ProtocolVersion int    `json:"protocol_version"`
	NodeID          string `json:"node_id"`
	Signature       string `json:"signature"`
	AgentVersion    string `json:"agent_version,omitempty"`
	OS              string `json:"os,omitempty"`
	Arch            string `json:"arch,omitempty"`
}

// CanonicalAgentAuthPayload returns the domain-separated payload for Agent WebSocket authentication.
func CanonicalAgentAuthPayload(nodeID, nonce string) ([]byte, error) {
	if nodeID == "" || strings.ContainsAny(nodeID, "\r\n") {
		return nil, fmt.Errorf("invalid node_id for auth payload")
	}
	if nonce == "" || strings.ContainsAny(nonce, "\r\n") {
		return nil, fmt.Errorf("invalid nonce for auth payload")
	}
	return []byte(fmt.Sprintf("%s\nnode_id=%s\nnonce=%s", AgentAuthDomain, nodeID, nonce)), nil
}

// CanonicalKeyRotatePayload returns the domain-separated payload signed by both old and new node keys.
func CanonicalKeyRotatePayload(nodeID, newPubKey string, ts int64) ([]byte, error) {
	if nodeID == "" || strings.ContainsAny(nodeID, "\r\n") {
		return nil, fmt.Errorf("invalid node_id for key rotate payload")
	}
	if newPubKey == "" || strings.ContainsAny(newPubKey, "\r\n") {
		return nil, fmt.Errorf("invalid new_public_key for key rotate payload")
	}
	if ts <= 0 {
		return nil, fmt.Errorf("invalid timestamp for key rotate payload")
	}
	return []byte(fmt.Sprintf("%s\nnode_id=%s\nnew_public_key=%s\ntimestamp=%d", KeyRotateDomain, nodeID, newPubKey, ts)), nil
}
