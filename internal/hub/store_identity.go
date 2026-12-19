package hub

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ErrLastPasskey prevents deleting the final bound Passkey credential.
var ErrLastPasskey = errors.New("cannot remove the last Passkey")

// ErrLastIdentityWrapper prevents deleting the final Passkey that can unlock the current SSH identity.
var ErrLastIdentityWrapper = errors.New("cannot remove the last Passkey that can unlock the current SSH identity")

type WebAuthnCredentialRecord struct {
	ID            string
	AdminID       int64
	Label         string
	PublicKeyCOSE []byte
	Alg           int64
	SignCount     uint32
	Transports    string
	CreatedAt     int64
	LastUsedAt    int64
}

type WebAuthnCredentialSummary struct {
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	Alg        int64    `json:"alg"`
	Transports []string `json:"transports,omitempty"`
	HasWrapper bool     `json:"has_wrapper"`
	CreatedAt  int64    `json:"created_at"`
	LastUsedAt int64    `json:"last_used_at"`
}

type SSHIdentityRecord struct {
	ID         string
	AdminID    int64
	Version    int
	KeyType    string
	Ciphertext []byte
	Nonce      []byte
	CreatedAt  int64
	RotatedAt  int64
}

type SSHIdentityWrapperRecord struct {
	CredentialID string
	IdentityID   string
	Label        string
	Transports   string
	PRFSalt      []byte
	WrappedDEK   []byte
	WrapNonce    []byte
	KDFParams    string
	CreatedAt    int64
	LastUsedAt   int64
}

type SSHIdentityBundle struct {
	Identity    SSHIdentityRecord
	Wrappers    []SSHIdentityWrapperRecord
	Credentials []WebAuthnCredentialSummary
}

func (s *Store) migrateIdentity() error {
	const schema = `
CREATE TABLE IF NOT EXISTS webauthn_credentials (
	id TEXT PRIMARY KEY,
	admin_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
	label TEXT NOT NULL DEFAULT '',
	public_key_cose BLOB NOT NULL,
	alg INTEGER NOT NULL,
	sign_count INTEGER NOT NULL DEFAULT 0,
	transports TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	last_used_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ssh_identities (
	id TEXT PRIMARY KEY,
	admin_id INTEGER NOT NULL UNIQUE REFERENCES admin_users(id) ON DELETE CASCADE,
	version INTEGER NOT NULL DEFAULT 1,
	key_type TEXT NOT NULL,
	ciphertext BLOB NOT NULL,
	nonce BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	rotated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ssh_identity_wrappers (
	credential_id TEXT PRIMARY KEY REFERENCES webauthn_credentials(id) ON DELETE CASCADE,
	identity_id TEXT NOT NULL REFERENCES ssh_identities(id) ON DELETE CASCADE,
	prf_salt BLOB NOT NULL,
	wrapped_dek BLOB NOT NULL,
	wrap_nonce BLOB NOT NULL,
	kdf_params TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`
	_, err := s.db.Exec(schema)
	return err
}

func splitTransports(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (s *Store) GetAdminByID(ctx context.Context, adminID int64) (*AdminUser, error) {
	var u AdminUser
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, totp_secret, last_totp_step, created_at FROM admin_users WHERE id = ?`,
		adminID,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecret, &u.LastTOTPStep, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) CreateAdminWithPasskeyIdentity(
	ctx context.Context,
	username, passwordHash string,
	recoveryHashes []string,
	cred WebAuthnCredentialRecord,
	identity SSHIdentityRecord,
	wrapper SSHIdentityWrapperRecord,
	now int64,
) (int64, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return 0, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	var count int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&count); err != nil {
		return 0, err
	}
	if count > 0 {
		return 0, ErrAdminAlreadyExists
	}

	res, err := conn.ExecContext(ctx,
		`INSERT INTO admin_users (username, password_hash, totp_secret, last_totp_step, created_at) VALUES (?, ?, '', 0, ?)`,
		username, passwordHash, now,
	)
	if err != nil {
		return 0, err
	}
	adminID, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	for _, h := range recoveryHashes {
		if _, err := conn.ExecContext(ctx, `INSERT INTO recovery_codes (admin_id, code_hash) VALUES (?, ?)`, adminID, h); err != nil {
			return 0, err
		}
	}

	if _, err := conn.ExecContext(ctx,
		`INSERT INTO webauthn_credentials (id, admin_id, label, public_key_cose, alg, sign_count, transports, created_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cred.ID, adminID, cred.Label, cred.PublicKeyCOSE, cred.Alg, cred.SignCount, cred.Transports, now, now,
	); err != nil {
		return 0, err
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identities (id, admin_id, version, key_type, ciphertext, nonce, created_at, rotated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		identity.ID, adminID, identity.Version, identity.KeyType, identity.Ciphertext, identity.Nonce, now,
	); err != nil {
		return 0, err
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identity_wrappers (credential_id, identity_id, prf_salt, wrapped_dek, wrap_nonce, kdf_params, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		cred.ID, identity.ID, wrapper.PRFSalt, wrapper.WrappedDEK, wrapper.WrapNonce, wrapper.KDFParams, now,
	); err != nil {
		return 0, err
	}

	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, username, "admin.bootstrap", username, "initial admin created with Passkey 2FA, encrypted SSH identity, and recovery codes",
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return 0, err
	}
	committed = true
	return adminID, nil
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, adminID int64) ([]WebAuthnCredentialRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, admin_id, label, public_key_cose, alg, sign_count, transports, created_at, last_used_at
		 FROM webauthn_credentials WHERE admin_id = ? ORDER BY created_at ASC`,
		adminID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebAuthnCredentialRecord{}
	for rows.Next() {
		var c WebAuthnCredentialRecord
		if err := rows.Scan(&c.ID, &c.AdminID, &c.Label, &c.PublicKeyCOSE, &c.Alg, &c.SignCount, &c.Transports, &c.CreatedAt, &c.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetWebAuthnCredential(ctx context.Context, credID string) (*WebAuthnCredentialRecord, error) {
	var c WebAuthnCredentialRecord
	err := s.db.QueryRowContext(ctx,
		`SELECT id, admin_id, label, public_key_cose, alg, sign_count, transports, created_at, last_used_at
		 FROM webauthn_credentials WHERE id = ?`,
		credID,
	).Scan(&c.ID, &c.AdminID, &c.Label, &c.PublicKeyCOSE, &c.Alg, &c.SignCount, &c.Transports, &c.CreatedAt, &c.LastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) UpdateWebAuthnSignCount(ctx context.Context, credID string, newCount uint32, lastUsedAt int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?`,
		newCount, lastUsedAt, credID,
	)
	return err
}

func (s *Store) GetSSHIdentityBundle(ctx context.Context, adminID int64) (*SSHIdentityBundle, error) {
	var id SSHIdentityRecord
	err := s.db.QueryRowContext(ctx,
		`SELECT id, admin_id, version, key_type, ciphertext, nonce, created_at, rotated_at
		 FROM ssh_identities WHERE admin_id = ?`,
		adminID,
	).Scan(&id.ID, &id.AdminID, &id.Version, &id.KeyType, &id.Ciphertext, &id.Nonce, &id.CreatedAt, &id.RotatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	creds, err := s.ListWebAuthnCredentials(ctx, adminID)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT w.credential_id, w.identity_id, c.label, c.transports, w.prf_salt, w.wrapped_dek, w.wrap_nonce, w.kdf_params, w.created_at, c.last_used_at
		 FROM ssh_identity_wrappers w
		 JOIN webauthn_credentials c ON c.id = w.credential_id
		 WHERE w.identity_id = ? AND c.admin_id = ?
		 ORDER BY w.created_at ASC`,
		id.ID, adminID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	wrappers := []SSHIdentityWrapperRecord{}
	hasWrapper := make(map[string]bool)
	for rows.Next() {
		var w SSHIdentityWrapperRecord
		if err := rows.Scan(&w.CredentialID, &w.IdentityID, &w.Label, &w.Transports, &w.PRFSalt, &w.WrappedDEK, &w.WrapNonce, &w.KDFParams, &w.CreatedAt, &w.LastUsedAt); err != nil {
			return nil, err
		}
		hasWrapper[w.CredentialID] = true
		wrappers = append(wrappers, w)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	summaries := make([]WebAuthnCredentialSummary, 0, len(creds))
	for _, c := range creds {
		summaries = append(summaries, WebAuthnCredentialSummary{
			ID:         c.ID,
			Label:      c.Label,
			Alg:        c.Alg,
			Transports: splitTransports(c.Transports),
			HasWrapper: hasWrapper[c.ID],
			CreatedAt:  c.CreatedAt,
			LastUsedAt: c.LastUsedAt,
		})
	}

	return &SSHIdentityBundle{
		Identity:    id,
		Wrappers:    wrappers,
		Credentials: summaries,
	}, nil
}

func (s *Store) AddPasskeyWrapper(ctx context.Context, adminID int64, cred WebAuthnCredentialRecord, wrapper SSHIdentityWrapperRecord, actor string, now int64) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	var identityID string
	if err := conn.QueryRowContext(ctx, `SELECT id FROM ssh_identities WHERE admin_id = ?`, adminID).Scan(&identityID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	if _, err := conn.ExecContext(ctx,
		`INSERT INTO webauthn_credentials (id, admin_id, label, public_key_cose, alg, sign_count, transports, created_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cred.ID, adminID, cred.Label, cred.PublicKeyCOSE, cred.Alg, cred.SignCount, cred.Transports, now, now,
	); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identity_wrappers (credential_id, identity_id, prf_salt, wrapped_dek, wrap_nonce, kdf_params, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		cred.ID, identityID, wrapper.PRFSalt, wrapper.WrappedDEK, wrapper.WrapNonce, wrapper.KDFParams, now,
	); err != nil {
		return err
	}
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, actor, "identity.passkey_added", cred.Label, fmt.Sprintf("alg=%d", cred.Alg),
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) RemovePasskeyCredential(ctx context.Context, adminID int64, credID, actor string) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	var count int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM webauthn_credentials WHERE admin_id = ?`, adminID).Scan(&count); err != nil {
		return err
	}
	if count <= 1 {
		return ErrLastPasskey
	}

	var identityID string
	idErr := conn.QueryRowContext(ctx, `SELECT id FROM ssh_identities WHERE admin_id = ? LIMIT 1`, adminID).Scan(&identityID)
	if idErr == nil && identityID != "" {
		var remainingWrappers int
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM ssh_identity_wrappers WHERE identity_id = ? AND credential_id != ?`,
			identityID, credID,
		).Scan(&remainingWrappers); err != nil {
			return err
		}
		if remainingWrappers < 1 {
			return ErrLastIdentityWrapper
		}
	} else if idErr != nil && !errors.Is(idErr, sql.ErrNoRows) {
		return idErr
	}

	res, err := conn.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE id = ? AND admin_id = ?`, credID, adminID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (strftime('%s','now'), ?, ?, ?, ?)`,
		actor, "identity.passkey_removed", credID, "",
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) RotateSSHIdentity(ctx context.Context, adminID int64, newIdentity SSHIdentityRecord, keepWrapper SSHIdentityWrapperRecord, actor string, now int64) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	var owner int64
	if err := conn.QueryRowContext(ctx, `SELECT admin_id FROM webauthn_credentials WHERE id = ?`, keepWrapper.CredentialID).Scan(&owner); err != nil || owner != adminID {
		return errors.New("credential does not belong to admin")
	}

	var oldID string
	if err := conn.QueryRowContext(ctx, `SELECT id FROM ssh_identities WHERE admin_id = ?`, adminID).Scan(&oldID); err == nil {
		if _, err := conn.ExecContext(ctx, `DELETE FROM ssh_identity_wrappers WHERE identity_id = ?`, oldID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM ssh_identities WHERE id = ?`, oldID); err != nil {
			return err
		}
	}

	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identities (id, admin_id, version, key_type, ciphertext, nonce, created_at, rotated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		newIdentity.ID, adminID, newIdentity.Version, newIdentity.KeyType, newIdentity.Ciphertext, newIdentity.Nonce, now, now,
	); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identity_wrappers (credential_id, identity_id, prf_salt, wrapped_dek, wrap_nonce, kdf_params, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		keepWrapper.CredentialID, newIdentity.ID, keepWrapper.PRFSalt, keepWrapper.WrappedDEK, keepWrapper.WrapNonce, keepWrapper.KDFParams, now,
	); err != nil {
		return err
	}
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, actor, "identity.rotated", newIdentity.ID, fmt.Sprintf("key_type=%s", newIdentity.KeyType),
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) RestoreSSHIdentityBundle(ctx context.Context, adminID int64, identity SSHIdentityRecord, wrappers []SSHIdentityWrapperRecord, actor string, now int64) error {
	if len(wrappers) == 0 {
		return errors.New("at least one wrapper is required")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	matched := 0
	validWrappers := make([]SSHIdentityWrapperRecord, 0, len(wrappers))
	for _, w := range wrappers {
		var owner int64
		err := conn.QueryRowContext(ctx, `SELECT admin_id FROM webauthn_credentials WHERE id = ?`, w.CredentialID).Scan(&owner)
		if err == nil && owner == adminID {
			validWrappers = append(validWrappers, w)
			matched++
		}
	}
	if matched == 0 {
		return errors.New("none of the backup wrappers match a Passkey bound to this account")
	}

	var oldID string
	if err := conn.QueryRowContext(ctx, `SELECT id FROM ssh_identities WHERE admin_id = ?`, adminID).Scan(&oldID); err == nil {
		_, _ = conn.ExecContext(ctx, `DELETE FROM ssh_identity_wrappers WHERE identity_id = ?`, oldID)
		_, _ = conn.ExecContext(ctx, `DELETE FROM ssh_identities WHERE id = ?`, oldID)
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identities (id, admin_id, version, key_type, ciphertext, nonce, created_at, rotated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		identity.ID, adminID, identity.Version, identity.KeyType, identity.Ciphertext, identity.Nonce, now, now,
	); err != nil {
		return err
	}
	for _, w := range validWrappers {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO ssh_identity_wrappers (credential_id, identity_id, prf_salt, wrapped_dek, wrap_nonce, kdf_params, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			w.CredentialID, identity.ID, w.PRFSalt, w.WrappedDEK, w.WrapNonce, w.KDFParams, now,
		); err != nil {
			return err
		}
	}
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, actor, "identity.restored", identity.ID, fmt.Sprintf("wrappers=%d", len(validWrappers)),
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) ReplaceAdminPasskeyIdentity(
	ctx context.Context,
	adminID int64,
	cred WebAuthnCredentialRecord,
	identity SSHIdentityRecord,
	wrapper SSHIdentityWrapperRecord,
	actor string,
	now int64,
) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	if _, err := conn.ExecContext(ctx, `DELETE FROM ssh_identity_wrappers WHERE identity_id IN (SELECT id FROM ssh_identities WHERE admin_id = ?)`, adminID); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM ssh_identities WHERE admin_id = ?`, adminID); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE admin_id = ?`, adminID); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx,
		`INSERT INTO webauthn_credentials (id, admin_id, label, public_key_cose, alg, sign_count, transports, created_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cred.ID, adminID, cred.Label, cred.PublicKeyCOSE, cred.Alg, cred.SignCount, cred.Transports, now, now,
	); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identities (id, admin_id, version, key_type, ciphertext, nonce, created_at, rotated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		identity.ID, adminID, identity.Version, identity.KeyType, identity.Ciphertext, identity.Nonce, now,
	); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO ssh_identity_wrappers (credential_id, identity_id, prf_salt, wrapped_dek, wrap_nonce, kdf_params, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		cred.ID, identity.ID, wrapper.PRFSalt, wrapper.WrappedDEK, wrapper.WrapNonce, wrapper.KDFParams, now,
	); err != nil {
		return err
	}
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, actor, "identity.recovery_reset", actor, "all previous Passkeys and SSH identity replaced via recovery flow",
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}
