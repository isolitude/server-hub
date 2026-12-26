package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"server-hub/proto"
)

const (
	BytesPerGB uint64 = 1024 * 1024 * 1024

	TrafficBillingTxOnly = "tx_only"
	TrafficBillingRxOnly = "rx_only"
	TrafficBillingBoth   = "both"
	TrafficBillingMax    = "max"

	defaultTrafficWarnPercent = 80.0
	defaultTrafficCritPercent = 95.0
)

var validTrafficIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9._:@,*-]{1,128}$`)

var validPanelKeys = map[string]struct{}{
	"cpu_mem": {},
	"network": {},
	"traffic": {},
	"ssh":     {},
	"plugins": {},
	"nas":     {},
	"docker":  {},
	"gpu":     {},
	"mounts":  {},
}

// TrafficCheckpoint persists the last observed monotonic network counter for a (node_id, iface).
type TrafficCheckpoint struct {
	LastRX uint64
	LastTX uint64
	LastTS int64
}

// TrafficIfaceKey identifies a node network interface.
type TrafficIfaceKey struct {
	NodeID string
	Iface  string
}

// TrafficDailyKey identifies a node network interface on a YYYY-MM-DD calendar day.
type TrafficDailyKey struct {
	NodeID string
	Iface  string
	Day    string
}

// TrafficPair accumulates RX/TX byte deltas.
type TrafficPair struct {
	RxBytes uint64
	TxBytes uint64
}

// TrafficDailyRow is one persisted row from traffic_daily.
type TrafficDailyRow struct {
	Iface   string
	Day     string
	RxBytes uint64
	TxBytes uint64
}

// TrafficAlertStateRecord persists per-node quota alert state across Hub restarts.
type TrafficAlertStateRecord struct {
	CycleKey  string
	WarnFired bool
	CritFired bool
}

// NodeSettingsUpdate carries partial or full updates for a node's mutable Hub settings.
type NodeSettingsUpdate struct {
	Name               *string  `json:"name"`
	GroupName          *string  `json:"group_name"`
	SSHMode            *string  `json:"ssh_mode"`
	SSHUsername        *string  `json:"ssh_username"`
	SSHTargetHost      *string  `json:"ssh_target_host"`
	SSHTargetPort      *int     `json:"ssh_target_port"`
	TrafficEnabled     *bool    `json:"traffic_enabled"`
	TrafficIface       *string  `json:"traffic_iface"`
	TrafficBillingMode *string  `json:"traffic_billing_mode"`
	TrafficResetDay    *int     `json:"traffic_reset_day"`
	TrafficQuotaGB     *float64 `json:"traffic_quota_gb"`
	TrafficOffsetGB    *float64 `json:"traffic_offset_gb"`
	TrafficWarnPercent *float64        `json:"traffic_warn_percent"`
	TrafficCritPercent *float64        `json:"traffic_crit_percent"`
	PanelVisibility    map[string]bool `json:"panel_visibility"`
	PanelOrder         *[]string       `json:"panel_order"`
}

func (s *Store) migrateTraffic() error {
	columns := []struct {
		name string
		def  string
	}{
		{"traffic_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"traffic_iface", "TEXT NOT NULL DEFAULT ''"},
		{"traffic_billing_mode", "TEXT NOT NULL DEFAULT 'both'"},
		{"traffic_reset_day", "INTEGER NOT NULL DEFAULT 1"},
		{"traffic_quota_gb", "REAL NOT NULL DEFAULT 0"},
		{"traffic_offset_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"traffic_offset_cycle", "TEXT NOT NULL DEFAULT ''"},
		{"traffic_warn_percent", "REAL NOT NULL DEFAULT 80"},
		{"traffic_crit_percent", "REAL NOT NULL DEFAULT 95"},
		{"panel_visibility", "TEXT NOT NULL DEFAULT ''"},
		{"panel_order", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range columns {
		if err := s.ensureColumn("nodes", col.name, col.def); err != nil {
			return err
		}
	}

	const schema = `
CREATE TABLE IF NOT EXISTS traffic_checkpoints (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	iface TEXT NOT NULL,
	last_rx INTEGER NOT NULL,
	last_tx INTEGER NOT NULL,
	last_ts INTEGER NOT NULL,
	PRIMARY KEY (node_id, iface)
);

CREATE TABLE IF NOT EXISTS traffic_daily (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	iface TEXT NOT NULL,
	day TEXT NOT NULL,
	rx_bytes INTEGER NOT NULL DEFAULT 0,
	tx_bytes INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, iface, day)
);

CREATE INDEX IF NOT EXISTS idx_traffic_daily_node_day ON traffic_daily(node_id, day);

CREATE TABLE IF NOT EXISTS traffic_alert_state (
	node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
	cycle_key TEXT NOT NULL DEFAULT '',
	warn_fired INTEGER NOT NULL DEFAULT 0,
	crit_fired INTEGER NOT NULL DEFAULT 0
);
`
	_, err := s.db.Exec(schema)
	return err
}

func normalizeTrafficBillingMode(mode string) string {
	switch mode {
	case TrafficBillingTxOnly, TrafficBillingRxOnly, TrafficBillingBoth, TrafficBillingMax:
		return mode
	default:
		return TrafficBillingBoth
	}
}

func isFiniteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func (s *Store) UpdateNodeSettings(ctx context.Context, nodeID string, upd NodeSettingsUpdate, now time.Time, actor string) (*NodeRecord, error) {
	cur, err := s.GetNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	merged := *cur

	if upd.Name != nil {
		name := strings.TrimSpace(*upd.Name)
		if name == "" {
			return nil, errors.New("节点名称不能为空")
		}
		if utf8.RuneCountInString(name) > 64 {
			return nil, errors.New("节点名称长度不能超过 64 个字符")
		}
		merged.Name = name
	}
	if upd.GroupName != nil {
		group := strings.TrimSpace(*upd.GroupName)
		if group == "" {
			group = "default"
		}
		if utf8.RuneCountInString(group) > 64 {
			return nil, errors.New("分组名称长度不能超过 64 个字符")
		}
		merged.GroupName = group
	}

	if upd.SSHMode != nil {
		merged.SSHMode = strings.TrimSpace(*upd.SSHMode)
	}
	switch merged.SSHMode {
	case proto.SSHModeDisabled, proto.SSHModeDirectTCP, proto.SSHModeAgentTunnel:
	default:
		return nil, fmt.Errorf("invalid ssh_mode %q", merged.SSHMode)
	}
	if upd.SSHUsername != nil {
		merged.SSHUsername = strings.TrimSpace(*upd.SSHUsername)
	}
	if merged.SSHUsername != "" && !validSSHUsernameRe.MatchString(merged.SSHUsername) {
		return nil, errors.New("invalid ssh_username (must match ^[a-zA-Z0-9._-]{1,64}$)")
	}
	if upd.SSHTargetHost != nil {
		merged.SSHTargetHost = strings.TrimSpace(*upd.SSHTargetHost)
	}
	if upd.SSHTargetPort != nil {
		merged.SSHTargetPort = *upd.SSHTargetPort
	}
	if merged.SSHTargetPort <= 0 {
		merged.SSHTargetPort = 22
	}
	if merged.SSHTargetPort > 65535 {
		return nil, fmt.Errorf("invalid ssh_target_port %d", merged.SSHTargetPort)
	}
	if merged.SSHMode == proto.SSHModeDirectTCP && merged.SSHTargetHost == "" {
		return nil, errors.New("ssh_target_host is required for direct_tcp mode")
	}

	if upd.TrafficEnabled != nil {
		merged.TrafficEnabled = *upd.TrafficEnabled
	}
	if upd.TrafficIface != nil {
		merged.TrafficIface = strings.TrimSpace(*upd.TrafficIface)
	}
	if merged.TrafficIface != "" && !validTrafficIfaceRe.MatchString(merged.TrafficIface) {
		return nil, errors.New("invalid traffic_iface format")
	}
	if upd.TrafficBillingMode != nil {
		mode := strings.TrimSpace(*upd.TrafficBillingMode)
		switch mode {
		case TrafficBillingTxOnly, TrafficBillingRxOnly, TrafficBillingBoth, TrafficBillingMax:
			merged.TrafficBillingMode = mode
		default:
			return nil, fmt.Errorf("invalid traffic_billing_mode %q", mode)
		}
	} else {
		merged.TrafficBillingMode = normalizeTrafficBillingMode(merged.TrafficBillingMode)
	}
	if upd.TrafficResetDay != nil {
		merged.TrafficResetDay = *upd.TrafficResetDay
	}
	if merged.TrafficResetDay < 1 || merged.TrafficResetDay > 28 {
		return nil, errors.New("traffic_reset_day must be between 1 and 28")
	}
	if upd.TrafficQuotaGB != nil {
		if !isFiniteNonNeg(*upd.TrafficQuotaGB) {
			return nil, errors.New("traffic_quota_gb must be a non-negative finite number")
		}
		merged.TrafficQuotaGB = *upd.TrafficQuotaGB
	}
	if upd.TrafficWarnPercent != nil {
		if !isFiniteNonNeg(*upd.TrafficWarnPercent) || *upd.TrafficWarnPercent > 100 {
			return nil, errors.New("traffic_warn_percent must be between 0 and 100")
		}
		merged.TrafficWarnPercent = *upd.TrafficWarnPercent
	}
	if upd.TrafficCritPercent != nil {
		if !isFiniteNonNeg(*upd.TrafficCritPercent) || *upd.TrafficCritPercent > 100 {
			return nil, errors.New("traffic_crit_percent must be between 0 and 100")
		}
		merged.TrafficCritPercent = *upd.TrafficCritPercent
	}
	if merged.TrafficWarnPercent > 0 && merged.TrafficCritPercent > 0 && merged.TrafficCritPercent < merged.TrafficWarnPercent {
		return nil, errors.New("traffic_crit_percent must be greater than or equal to traffic_warn_percent")
	}

	if upd.TrafficOffsetGB != nil {
		if !isFiniteNonNeg(*upd.TrafficOffsetGB) {
			return nil, errors.New("traffic_offset_gb must be a non-negative finite number")
		}
		if *upd.TrafficOffsetGB == 0 {
			merged.TrafficOffsetBytes = 0
			merged.TrafficOffsetCycle = ""
		} else {
			maxGB := float64(math.MaxInt64) / float64(BytesPerGB)
			if *upd.TrafficOffsetGB > maxGB {
				return nil, errors.New("traffic_offset_gb is too large")
			}
			cycle := BillingCycleWindow(now, merged.TrafficResetDay)
			merged.TrafficOffsetBytes = uint64(math.Round(*upd.TrafficOffsetGB * float64(BytesPerGB)))
			merged.TrafficOffsetCycle = cycle.CycleKey
		}
	}

	if upd.PanelVisibility != nil {
		cleaned := make(map[string]bool, len(upd.PanelVisibility))
		for k, v := range upd.PanelVisibility {
			if _, ok := validPanelKeys[k]; !ok {
				return nil, fmt.Errorf("invalid panel_visibility key %q", k)
			}
			cleaned[k] = v
		}
		if len(cleaned) == 0 {
			merged.PanelVisibility = nil
		} else {
			merged.PanelVisibility = cleaned
		}
	}

	if upd.PanelOrder != nil {
		seen := make(map[string]struct{}, len(*upd.PanelOrder))
		cleaned := make([]string, 0, len(*upd.PanelOrder))
		for _, k := range *upd.PanelOrder {
			if _, ok := validPanelKeys[k]; !ok {
				return nil, fmt.Errorf("invalid panel_order key %q", k)
			}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			cleaned = append(cleaned, k)
		}
		if len(cleaned) == 0 {
			merged.PanelOrder = nil
		} else {
			merged.PanelOrder = cleaned
		}
	}

	panelVisRaw := ""
	if len(merged.PanelVisibility) > 0 {
		b, err := json.Marshal(merged.PanelVisibility)
		if err != nil {
			return nil, fmt.Errorf("marshal panel_visibility: %w", err)
		}
		panelVisRaw = string(b)
	}
	panelOrderRaw := ""
	if len(merged.PanelOrder) > 0 {
		b, err := json.Marshal(merged.PanelOrder)
		if err != nil {
			return nil, fmt.Errorf("marshal panel_order: %w", err)
		}
		panelOrderRaw = string(b)
	}

	enabledInt := 0
	if merged.TrafficEnabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET
			name = ?, group_name = ?,
			ssh_mode = ?, ssh_username = ?, ssh_target_host = ?, ssh_target_port = ?,
			traffic_enabled = ?, traffic_iface = ?, traffic_billing_mode = ?, traffic_reset_day = ?,
			traffic_quota_gb = ?, traffic_offset_bytes = ?, traffic_offset_cycle = ?,
			traffic_warn_percent = ?, traffic_crit_percent = ?, panel_visibility = ?, panel_order = ?
		 WHERE id = ?`,
		merged.Name, merged.GroupName,
		merged.SSHMode, merged.SSHUsername, merged.SSHTargetHost, merged.SSHTargetPort,
		enabledInt, merged.TrafficIface, merged.TrafficBillingMode, merged.TrafficResetDay,
		merged.TrafficQuotaGB, int64(merged.TrafficOffsetBytes), merged.TrafficOffsetCycle,
		merged.TrafficWarnPercent, merged.TrafficCritPercent, panelVisRaw, panelOrderRaw,
		nodeID,
	)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	_ = s.InsertAudit(ctx, actor, "node.settings_updated", nodeID,
		fmt.Sprintf("name=%s group=%s ssh=%s traffic=%t iface=%s billing=%s reset_day=%d quota_gb=%.2f",
			merged.Name, merged.GroupName, merged.SSHMode, merged.TrafficEnabled, merged.TrafficIface,
			merged.TrafficBillingMode, merged.TrafficResetDay, merged.TrafficQuotaGB))
	return &merged, nil
}

func (s *Store) LoadTrafficCheckpoints(ctx context.Context) (map[string]map[string]TrafficCheckpoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id, iface, last_rx, last_tx, last_ts FROM traffic_checkpoints`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]map[string]TrafficCheckpoint)
	for rows.Next() {
		var (
			nodeID string
			iface  string
			lastRX int64
			lastTX int64
			lastTS int64
		)
		if err := rows.Scan(&nodeID, &iface, &lastRX, &lastTX, &lastTS); err != nil {
			return nil, err
		}
		if out[nodeID] == nil {
			out[nodeID] = make(map[string]TrafficCheckpoint)
		}
		var rx, tx uint64
		if lastRX > 0 {
			rx = uint64(lastRX)
		}
		if lastTX > 0 {
			tx = uint64(lastTX)
		}
		out[nodeID][iface] = TrafficCheckpoint{LastRX: rx, LastTX: tx, LastTS: lastTS}
	}
	return out, rows.Err()
}

func (s *Store) FlushTrafficBatch(ctx context.Context, daily map[TrafficDailyKey]TrafficPair, checkpoints map[TrafficIfaceKey]TrafficCheckpoint) error {
	if len(daily) == 0 && len(checkpoints) == 0 {
		return nil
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

	for k, pair := range daily {
		if pair.RxBytes == 0 && pair.TxBytes == 0 {
			continue
		}
		// Skip deleted/unknown nodes safely via INSERT ... SELECT WHERE EXISTS to avoid FK errors on concurrent node deletes.
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO traffic_daily (node_id, iface, day, rx_bytes, tx_bytes)
			 SELECT ?, ?, ?, ?, ?
			 WHERE EXISTS (SELECT 1 FROM nodes WHERE id = ?)
			 ON CONFLICT(node_id, iface, day) DO UPDATE SET
			   rx_bytes = rx_bytes + excluded.rx_bytes,
			   tx_bytes = tx_bytes + excluded.tx_bytes`,
			k.NodeID, k.Iface, k.Day, int64(pair.RxBytes), int64(pair.TxBytes), k.NodeID,
		); err != nil {
			return err
		}
	}

	for k, cp := range checkpoints {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO traffic_checkpoints (node_id, iface, last_rx, last_tx, last_ts)
			 SELECT ?, ?, ?, ?, ?
			 WHERE EXISTS (SELECT 1 FROM nodes WHERE id = ?)
			 ON CONFLICT(node_id, iface) DO UPDATE SET
			   last_rx = excluded.last_rx,
			   last_tx = excluded.last_tx,
			   last_ts = excluded.last_ts`,
			k.NodeID, k.Iface, int64(cp.LastRX), int64(cp.LastTX), cp.LastTS, k.NodeID,
		); err != nil {
			return err
		}
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) QueryTrafficRange(ctx context.Context, nodeID, startDay, endDayExclusive string) ([]TrafficDailyRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT iface, day, rx_bytes, tx_bytes
		 FROM traffic_daily
		 WHERE node_id = ? AND day >= ? AND day < ?
		 ORDER BY day ASC, iface ASC`,
		nodeID, startDay, endDayExclusive,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TrafficDailyRow
	for rows.Next() {
		var r TrafficDailyRow
		var rx, tx int64
		if err := rows.Scan(&r.Iface, &r.Day, &rx, &tx); err != nil {
			return nil, err
		}
		if rx > 0 {
			r.RxBytes = uint64(rx)
		}
		if tx > 0 {
			r.TxBytes = uint64(tx)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListNodeTrafficInterfaces(ctx context.Context, nodeID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT iface FROM traffic_checkpoints WHERE node_id = ?
		 UNION
		 SELECT iface FROM traffic_daily WHERE node_id = ?
		 ORDER BY iface ASC`,
		nodeID, nodeID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func (s *Store) PruneOldTraffic(ctx context.Context, cutoffDay string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM traffic_daily WHERE day < ?`, cutoffDay)
	return err
}

func (s *Store) LoadTrafficAlertStates(ctx context.Context) (map[string]TrafficAlertStateRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id, cycle_key, warn_fired, crit_fired FROM traffic_alert_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]TrafficAlertStateRecord)
	for rows.Next() {
		var nodeID, cycleKey string
		var warnInt, critInt int
		if err := rows.Scan(&nodeID, &cycleKey, &warnInt, &critInt); err != nil {
			return nil, err
		}
		out[nodeID] = TrafficAlertStateRecord{
			CycleKey:  cycleKey,
			WarnFired: warnInt != 0,
			CritFired: critInt != 0,
		}
	}
	return out, rows.Err()
}

func (s *Store) SaveTrafficAlertState(ctx context.Context, nodeID string, st TrafficAlertStateRecord) error {
	warnInt := 0
	if st.WarnFired {
		warnInt = 1
	}
	critInt := 0
	if st.CritFired {
		critInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO traffic_alert_state (node_id, cycle_key, warn_fired, crit_fired)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(node_id) DO UPDATE SET
		   cycle_key = excluded.cycle_key,
		   warn_fired = excluded.warn_fired,
		   crit_fired = excluded.crit_fired`,
		nodeID, st.CycleKey, warnInt, critInt,
	)
	return err
}
