package webauthntest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"time"

	"github.com/fxamacker/cbor/v2"
)

type SyntheticPasskey struct {
	CredID    string
	rawCredID []byte
	alg       int64
	signer    crypto.Signer
	coseKey   map[int64]any
	signCount uint32
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func NewES256() *SyntheticPasskey {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	return &SyntheticPasskey{
		CredID:    base64.RawURLEncoding.EncodeToString(credID),
		rawCredID: credID,
		alg:       -7,
		signer:    priv,
		coseKey: map[int64]any{
			1:  2,
			3:  -7,
			-1: 1,
			-2: pad32(priv.PublicKey.X.Bytes()),
			-3: pad32(priv.PublicKey.Y.Bytes()),
		},
	}
}

func NewEd25519() *SyntheticPasskey {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	return &SyntheticPasskey{
		CredID:    base64.RawURLEncoding.EncodeToString(credID),
		rawCredID: credID,
		alg:       -8,
		signer:    priv,
		coseKey: map[int64]any{
			1:  1,
			3:  -8,
			-1: 6,
			-2: []byte(pub),
		},
	}
}

func NewRS256() *SyntheticPasskey {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	eBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(eBuf, uint32(priv.PublicKey.E))
	for len(eBuf) > 1 && eBuf[0] == 0 {
		eBuf = eBuf[1:]
	}
	return &SyntheticPasskey{
		CredID:    base64.RawURLEncoding.EncodeToString(credID),
		rawCredID: credID,
		alg:       -257,
		signer:    priv,
		coseKey: map[int64]any{
			1:  3,
			3:  -257,
			-1: priv.PublicKey.N.Bytes(),
			-2: eBuf,
		},
	}
}

func (p *SyntheticPasskey) Attestation(challenge, origin, rpID string, withTrailingED bool) map[string]any {
	return p.AttestationWithFlags(challenge, origin, rpID, 0x01|0x04|0x40, withTrailingED)
}

func (p *SyntheticPasskey) AttestationWithFlags(challenge, origin, rpID string, flags byte, withTrailingED bool) map[string]any {
	rpHash := sha256.Sum256([]byte(rpID))
	if withTrailingED {
		flags |= 0x80
	}
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	sc := make([]byte, 4)
	binary.BigEndian.PutUint32(sc, p.signCount)
	authData = append(authData, sc...)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	lenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBuf, uint16(len(p.rawCredID)))
	authData = append(authData, lenBuf...)
	authData = append(authData, p.rawCredID...)
	coseBytes, err := cbor.Marshal(p.coseKey)
	if err != nil {
		panic(err)
	}
	authData = append(authData, coseBytes...)
	if withTrailingED {
		extBytes, _ := cbor.Marshal(map[string]any{"prf": map[string]any{"enabled": true}})
		authData = append(authData, extBytes...)
	}

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	if err != nil {
		panic(err)
	}
	cdRaw, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": challenge,
		"origin":    origin,
	})
	return map[string]any{
		"credential_id":      p.CredID,
		"client_data_json":   base64.RawURLEncoding.EncodeToString(cdRaw),
		"attestation_object": base64.RawURLEncoding.EncodeToString(attObj),
		"transports":         []string{"internal"},
		"label":              "Test Passkey",
	}
}

func (p *SyntheticPasskey) Assertion(challenge, origin, rpID string) map[string]any {
	p.signCount++
	return p.AssertionWith(challenge, origin, rpID, 0x01|0x04, p.signCount)
}

func (p *SyntheticPasskey) AssertionWith(challenge, origin, rpID string, flags byte, signCount uint32) map[string]any {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	sc := make([]byte, 4)
	binary.BigEndian.PutUint32(sc, signCount)
	authData = append(authData, sc...)

	cdRaw, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    origin,
	})
	cdHash := sha256.Sum256(cdRaw)
	signedData := append(append([]byte(nil), authData...), cdHash[:]...)

	var sig []byte
	var err error
	switch p.alg {
	case -7, -257:
		digest := sha256.Sum256(signedData)
		sig, err = p.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	case -8:
		sig, err = p.signer.Sign(rand.Reader, signedData, crypto.Hash(0))
	}
	if err != nil {
		panic(err)
	}
	return map[string]any{
		"credential_id":      p.CredID,
		"client_data_json":   base64.RawURLEncoding.EncodeToString(cdRaw),
		"authenticator_data": base64.RawURLEncoding.EncodeToString(authData),
		"signature":          base64.RawURLEncoding.EncodeToString(sig),
	}
}

// MakeDummyIdentityPayload creates structurally valid encrypted identity bytes for Hub API tests.
func MakeDummyIdentityPayload(id string, credID string) (map[string]any, map[string]any) {
	now := time.Now().Unix()
	_ = now
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ciphertext := make([]byte, 128)
	_, _ = rand.Read(ciphertext)
	prfSalt := make([]byte, 32)
	_, _ = rand.Read(prfSalt)
	wrapNonce := make([]byte, 12)
	_, _ = rand.Read(wrapNonce)
	wrappedDEK := make([]byte, 48)
	_, _ = rand.Read(wrappedDEK)
	identity := map[string]any{
		"id":         id,
		"version":    1,
		"key_type":   "ssh-ed25519",
		"ciphertext": base64.RawURLEncoding.EncodeToString(ciphertext),
		"nonce":      base64.RawURLEncoding.EncodeToString(nonce),
	}
	wrapper := map[string]any{
		"credential_id": credID,
		"prf_salt":      base64.RawURLEncoding.EncodeToString(prfSalt),
		"wrapped_dek":   base64.RawURLEncoding.EncodeToString(wrappedDEK),
		"wrap_nonce":    base64.RawURLEncoding.EncodeToString(wrapNonce),
		"kdf_params":    `{"alg":"HKDF-SHA-256","wrap":"AES-256-GCM"}`,
	}
	return identity, wrapper
}
