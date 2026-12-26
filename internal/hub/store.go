package hub

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"server-hub/proto"
)

var (
	ErrNotFound             = errors.New("not found")
	ErrTokenInvalid         = errors.New("invalid registration token")
	ErrTokenExpired         = errors.New("registration token expired")
	ErrTokenAlreadyClaimed  = errors.New("registration token already claimed by another identity")
	ErrNodeRevoked          = errors.New("node has been revoked")
	ErrAdminAlreadyExists   = errors.New("admin user already initialized")
	ErrRecoveryCodeNotFound = errors.New("invalid or already used recovery code")
)

type AdminUser struct {
	ID           int64
	Username     string
	PasswordHash string
	TOTPSecret   string
	LastTOTPStep int64
	CreatedAt    int64
}

type SessionRecord struct {
	ID        string
	AdminID   int64
	Username  string
	IP        string
	CreatedAt int64
	ExpiresAt int64
	RevokedAt sql.NullInt64
}

type NodeRecord struct {
	ID                 string  `json:"id"`
	Name               string  `json:"name"`
	GroupName          string  `json:"group_name"`
	PublicKey          string  `json:"public_key"`
	SSHMode            string  `json:"ssh_mode"`
	SSHUsername        string  `json:"ssh_username,omitempty"`
	SSHTargetHost      string  `json:"ssh_target_host,omitempty"`
	SSHTargetPort      int     `json:"ssh_target_port,omitempty"`
	TrafficEnabled     bool    `json:"traffic_enabled"`
	TrafficIface       string  `json:"traffic_iface,omitempty"`
	TrafficBillingMode string  `json:"traffic_billing_mode"`
	TrafficResetDay    int     `json:"traffic_reset_day"`
	TrafficQuotaGB     float64 `json:"traffic_quota_gb"`
	TrafficOffsetBytes uint64  `json:"traffic_offset_bytes"`
	TrafficOffsetCycle string  `json:"traffic_offset_cycle,omitempty"`
	TrafficWarnPercent float64         `json:"traffic_warn_percent"`
	TrafficCritPercent float64         `json:"traffic_crit_percent"`
	PanelVisibility    map[string]bool `json:"panel_visibility,omitempty"`
	PanelOrder         []string        `json:"panel_order,omitempty"`
	Hostname           string          `json:"hostname"`
	OS                 string  `json:"os"`
	Arch               string  `json:"arch"`
	AgentVersion       string  `json:"agent_version"`
	CreatedAt          int64   `json:"created_at"`
	LastSeenAt         int64   `json:"last_seen_at"`
	RevokedAt          *int64  `json:"revoked_at,omitempty"`
}

type AuditLogEntry struct {
	ID        int64  `json:"id"`
	Timestamp int64  `json:"timestamp"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Detail    string `json:"detail"`
}

// Store wraps SQLite WAL persistence via pure-Go modernc.org/sqlite.
type Store struct {
	db *sql.DB
}

func OpenStore(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS admin_users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	totp_secret TEXT NOT NULL,
	last_totp_step INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	admin_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
	code_hash TEXT NOT NULL UNIQUE,
	used_at INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	admin_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
	ip TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	group_name TEXT NOT NULL DEFAULT 'default',
	public_key TEXT NOT NULL UNIQUE,
	ssh_mode TEXT NOT NULL DEFAULT 'disabled',
	hostname TEXT NOT NULL DEFAULT '',
	os TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	agent_version TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL DEFAULT 0,
	revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS reg_tokens (
	token_hash TEXT PRIMARY KEY,
	node_name TEXT NOT NULL,
	group_name TEXT NOT NULL DEFAULT 'default',
	expires_at INTEGER NOT NULL,
	claimed_by_pubkey TEXT,
	claimed_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
	claimed_at INTEGER,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp INTEGER NOT NULL,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS node_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	timestamp INTEGER NOT NULL,
	event_type TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT ''
);
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return err
	}
	if err := s.migrateStage34(); err != nil {
		return err
	}
	if err := s.migrateIdentity(); err != nil {
		return err
	}
	return s.migrateTraffic()
}

func (s *Store) HasAdmin(ctx context.Context) (bool, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) CreateAdminWithRecoveryCodes(ctx context.Context, username, passwordHash, totpSecret string, recoveryHashes []string, now int64) (int64, error) {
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
		`INSERT INTO admin_users (username, password_hash, totp_secret, last_totp_step, created_at) VALUES (?, ?, ?, 0, ?)`,
		username, passwordHash, totpSecret, now,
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
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, username, "admin.bootstrap", username, "initial admin created with TOTP and recovery codes",
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return 0, err
	}
	committed = true
	return adminID, nil
}

func (s *Store) GetAdminByUsername(ctx context.Context, username string) (*AdminUser, error) {
	var u AdminUser
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, totp_secret, last_totp_step, created_at FROM admin_users WHERE username = ?`,
		username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecret, &u.LastTOTPStep, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) UpdateAdminLastTOTPStep(ctx context.Context, adminID, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE admin_users SET last_totp_step = ? WHERE id = ? AND last_totp_step < ?`,
		step, adminID, step,
	)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (s *Store) ConsumeRecoveryCode(ctx context.Context, adminID int64, codeHash string, now int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE recovery_codes SET used_at = ? WHERE admin_id = ? AND code_hash = ? AND used_at IS NULL`,
		now, adminID, codeHash,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrRecoveryCodeNotFound
	}
	return nil
}

func (s *Store) CreateSession(ctx context.Context, sessionID string, adminID int64, ip string, now, expiresAt int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, admin_id, ip, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		sessionID, adminID, ip, now, expiresAt,
	)
	return err
}

func (s *Store) GetValidSession(ctx context.Context, sessionID string, now int64) (*SessionRecord, error) {
	var rec SessionRecord
	err := s.db.QueryRowContext(ctx,
		`SELECT s.id, s.admin_id, u.username, s.ip, s.created_at, s.expires_at, s.revoked_at
		 FROM sessions s JOIN admin_users u ON u.id = s.admin_id
		 WHERE s.id = ? AND s.revoked_at IS NULL AND s.expires_at > ?`,
		sessionID, now,
	).Scan(&rec.ID, &rec.AdminID, &rec.Username, &rec.IP, &rec.CreatedAt, &rec.ExpiresAt, &rec.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) RevokeSession(ctx context.Context, sessionID string, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, now, sessionID)
	return err
}

func (s *Store) RevokeAllSessions(ctx context.Context, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL`, now)
	return err
}

func (s *Store) UpdateAdminPasswordAndRevokeSessions(ctx context.Context, adminID int64, newPasswordHash, actor string, now int64) error {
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

	res, err := conn.ExecContext(ctx, `UPDATE admin_users SET password_hash = ? WHERE id = ?`, newPasswordHash, adminID)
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
	if _, err := conn.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE admin_id = ? AND revoked_at IS NULL`, now, adminID); err != nil {
		return err
	}
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, actor, "admin.password_changed", actor, "all sessions revoked",
	)
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) CreateRegistrationToken(ctx context.Context, tokenHash, nodeName, groupName string, expiresAt, now int64, actor string) error {
	if groupName == "" {
		groupName = "default"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO reg_tokens (token_hash, node_name, group_name, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
		tokenHash, nodeName, groupName, expiresAt, now,
	)
	if err != nil {
		return err
	}
	_ = s.InsertAudit(ctx, actor, "node.token_created", nodeName, fmt.Sprintf("group=%s expires_at=%d", groupName, expiresAt))
	return nil
}

// ClaimRegistrationToken atomically binds a one-time reg_token to a node public key inside BEGIN IMMEDIATE.
// Same public key retries inside the TTL return the existing node idempotently; any other public key fails with ErrTokenAlreadyClaimed.
func (s *Store) ClaimRegistrationToken(ctx context.Context, tokenHash, canonicalPubKey string, req proto.RegisterRequest, now int64) (*proto.RegisterResponse, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	var (
		nodeName       string
		groupName      string
		expiresAt      int64
		claimedPubKey  sql.NullString
		claimedNodeID  sql.NullString
	)
	err = conn.QueryRowContext(ctx,
		`SELECT node_name, group_name, expires_at, claimed_by_pubkey, claimed_node_id
		 FROM reg_tokens WHERE token_hash = ?`,
		tokenHash,
	).Scan(&nodeName, &groupName, &expiresAt, &claimedPubKey, &claimedNodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}

	if claimedPubKey.Valid && claimedPubKey.String != "" {
		if subtle.ConstantTimeCompare([]byte(claimedPubKey.String), []byte(canonicalPubKey)) != 1 {
			return nil, ErrTokenAlreadyClaimed
		}
		if now > expiresAt {
			return nil, ErrTokenExpired
		}
		if !claimedNodeID.Valid {
			return nil, ErrTokenAlreadyClaimed
		}
		var revoked sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT revoked_at FROM nodes WHERE id = ?`, claimedNodeID.String).Scan(&revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			return nil, ErrNodeRevoked
		}
		if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
			return nil, err
		}
		committed = true
		return &proto.RegisterResponse{
			NodeID:    claimedNodeID.String,
			NodeName:  nodeName,
			GroupName: groupName,
		}, nil
	}

	if now > expiresAt {
		return nil, ErrTokenExpired
	}

	nodeID := uuid.NewString()
	_, err = conn.ExecContext(ctx,
		`INSERT INTO nodes (id, name, group_name, public_key, ssh_mode, hostname, os, arch, agent_version, created_at, last_seen_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		nodeID, nodeName, groupName, canonicalPubKey, proto.SSHModeDisabled, req.Hostname, req.OS, req.Arch, req.AgentVersion, now,
	)
	if err != nil {
		return nil, err
	}
	_, err = conn.ExecContext(ctx,
		`UPDATE reg_tokens SET claimed_by_pubkey = ?, claimed_node_id = ?, claimed_at = ? WHERE token_hash = ? AND claimed_by_pubkey IS NULL`,
		canonicalPubKey, nodeID, now, tokenHash,
	)
	if err != nil {
		return nil, err
	}
	_, _ = conn.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, "agent:"+nodeID, "node.registered", nodeName, fmt.Sprintf("group=%s host=%s os=%s/%s", groupName, req.Hostname, req.OS, req.Arch),
	)

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return nil, err
	}
	committed = true
	return &proto.RegisterResponse{
		NodeID:    nodeID,
		NodeName:  nodeName,
		GroupName: groupName,
	}, nil
}

func decodePanelVisibility(raw string) map[string]bool {
	if raw == "" {
		return nil
	}
	var m map[string]bool
	if err := json.Unmarshal([]byte(raw), &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

func decodePanelOrder(raw string) []string {
	if raw == "" {
		return nil
	}
	var order []string
	if err := json.Unmarshal([]byte(raw), &order); err != nil || len(order) == 0 {
		return nil
	}
	return order
}

func (s *Store) GetNode(ctx context.Context, nodeID string) (*NodeRecord, error) {
	var n NodeRecord
	var revoked sql.NullInt64
	var trafficEnabled int
	var trafficOffsetBytes int64
	var panelVisRaw string
	var panelOrderRaw string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, group_name, public_key, ssh_mode, ssh_username, ssh_target_host, ssh_target_port,
		        traffic_enabled, traffic_iface, traffic_billing_mode, traffic_reset_day, traffic_quota_gb,
		        traffic_offset_bytes, traffic_offset_cycle, traffic_warn_percent, traffic_crit_percent,
		        panel_visibility, panel_order, hostname, os, arch, agent_version, created_at, last_seen_at, revoked_at
		 FROM nodes WHERE id = ?`,
		nodeID,
	).Scan(
		&n.ID, &n.Name, &n.GroupName, &n.PublicKey, &n.SSHMode, &n.SSHUsername, &n.SSHTargetHost, &n.SSHTargetPort,
		&trafficEnabled, &n.TrafficIface, &n.TrafficBillingMode, &n.TrafficResetDay, &n.TrafficQuotaGB,
		&trafficOffsetBytes, &n.TrafficOffsetCycle, &n.TrafficWarnPercent, &n.TrafficCritPercent,
		&panelVisRaw, &panelOrderRaw, &n.Hostname, &n.OS, &n.Arch, &n.AgentVersion, &n.CreatedAt, &n.LastSeenAt, &revoked,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	n.TrafficEnabled = trafficEnabled != 0
	if trafficOffsetBytes > 0 {
		n.TrafficOffsetBytes = uint64(trafficOffsetBytes)
	}
	n.PanelVisibility = decodePanelVisibility(panelVisRaw)
	n.PanelOrder = decodePanelOrder(panelOrderRaw)
	if revoked.Valid {
		v := revoked.Int64
		n.RevokedAt = &v
	}
	return &n, nil
}

func (s *Store) ListNodes(ctx context.Context) ([]NodeRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, group_name, public_key, ssh_mode, ssh_username, ssh_target_host, ssh_target_port,
		        traffic_enabled, traffic_iface, traffic_billing_mode, traffic_reset_day, traffic_quota_gb,
		        traffic_offset_bytes, traffic_offset_cycle, traffic_warn_percent, traffic_crit_percent,
		        panel_visibility, panel_order, hostname, os, arch, agent_version, created_at, last_seen_at, revoked_at
		 FROM nodes ORDER BY group_name, name, id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []NodeRecord
	for rows.Next() {
		var n NodeRecord
		var revoked sql.NullInt64
		var trafficEnabled int
		var trafficOffsetBytes int64
		var panelVisRaw string
		var panelOrderRaw string
		if err := rows.Scan(
			&n.ID, &n.Name, &n.GroupName, &n.PublicKey, &n.SSHMode, &n.SSHUsername, &n.SSHTargetHost, &n.SSHTargetPort,
			&trafficEnabled, &n.TrafficIface, &n.TrafficBillingMode, &n.TrafficResetDay, &n.TrafficQuotaGB,
			&trafficOffsetBytes, &n.TrafficOffsetCycle, &n.TrafficWarnPercent, &n.TrafficCritPercent,
			&panelVisRaw, &panelOrderRaw, &n.Hostname, &n.OS, &n.Arch, &n.AgentVersion, &n.CreatedAt, &n.LastSeenAt, &revoked,
		); err != nil {
			return nil, err
		}
		n.TrafficEnabled = trafficEnabled != 0
		if trafficOffsetBytes > 0 {
			n.TrafficOffsetBytes = uint64(trafficOffsetBytes)
		}
		n.PanelVisibility = decodePanelVisibility(panelVisRaw)
		n.PanelOrder = decodePanelOrder(panelOrderRaw)
		if revoked.Valid {
			v := revoked.Int64
			n.RevokedAt = &v
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) UpdateNodeSeen(ctx context.Context, nodeID, hostname, osName, arch, agentVersion string, ts int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET
			last_seen_at = ?,
			hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
			os = CASE WHEN ? != '' THEN ? ELSE os END,
			arch = CASE WHEN ? != '' THEN ? ELSE arch END,
			agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END
		 WHERE id = ?`,
		ts, hostname, hostname, osName, osName, arch, arch, agentVersion, agentVersion, nodeID,
	)
	return err
}

func (s *Store) RotateNodePublicKey(ctx context.Context, nodeID, newCanonicalPubKey string, now int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET public_key = ? WHERE id = ? AND revoked_at IS NULL`,
		newCanonicalPubKey, nodeID,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return ErrNodeRevoked
	}
	_ = s.InsertAudit(ctx, "agent:"+nodeID, "node.key_rotated", nodeID, "identity key rotated")
	return nil
}

func (s *Store) RevokeNode(ctx context.Context, nodeID, actor string, now int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		now, nodeID,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		if _, err := s.GetNode(ctx, nodeID); err != nil {
			return err
		}
		return nil
	}
	_ = s.InsertAudit(ctx, actor, "node.revoked", nodeID, "node identity revoked")
	return nil
}

func (s *Store) InsertAudit(ctx context.Context, actor, action, target, detail string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		time.Now().Unix(), actor, action, target, detail,
	)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, limit int) ([]AuditLogEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, timestamp, actor, action, target, detail FROM audit_logs ORDER BY id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditLogEntry
	for rows.Next() {
		var e AuditLogEntry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Actor, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
