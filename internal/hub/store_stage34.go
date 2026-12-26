package hub

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"server-hub/proto"
)

var validSSHUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// SilenceWindow suppresses firing alerts for a node (or globally if NodeID == "") during maintenance.
type SilenceWindow struct {
	ID        int64  `json:"id"`
	NodeID    string `json:"node_id"`
	Reason    string `json:"reason"`
	StartAt   int64  `json:"start_at"`
	EndAt     int64  `json:"end_at"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

func (s *Store) ensureColumn(table, column, colDef string) error {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid        int
			name       string
			ctype      string
			notnull    int
			dfltValue  sql.NullString
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &primaryKey); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, colDef))
	return err
}

func (s *Store) migrateStage34() error {
	if err := s.ensureColumn("nodes", "ssh_target_host", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("nodes", "ssh_target_port", "INTEGER NOT NULL DEFAULT 22"); err != nil {
		return err
	}
	if err := s.ensureColumn("nodes", "ssh_username", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	const schema = `
CREATE TABLE IF NOT EXISTS metrics_1m (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	bucket_ts INTEGER NOT NULL,
	cpu_min REAL NOT NULL,
	cpu_max REAL NOT NULL,
	cpu_avg REAL NOT NULL,
	cpu_last REAL NOT NULL,
	mem_min REAL NOT NULL,
	mem_max REAL NOT NULL,
	mem_avg REAL NOT NULL,
	mem_last REAL NOT NULL,
	net_rx_avg REAL NOT NULL,
	net_tx_avg REAL NOT NULL,
	sample_count INTEGER NOT NULL,
	PRIMARY KEY (node_id, bucket_ts)
);

CREATE TABLE IF NOT EXISTS gpu_metrics_1m (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	gpu_uuid TEXT NOT NULL,
	gpu_name TEXT NOT NULL DEFAULT '',
	bucket_ts INTEGER NOT NULL,
	util_min REAL NOT NULL,
	util_max REAL NOT NULL,
	util_avg REAL NOT NULL,
	util_last REAL NOT NULL,
	temp_min REAL NOT NULL,
	temp_max REAL NOT NULL,
	temp_avg REAL NOT NULL,
	temp_last REAL NOT NULL,
	power_min REAL NOT NULL DEFAULT 0,
	power_max REAL NOT NULL DEFAULT 0,
	power_avg REAL NOT NULL DEFAULT 0,
	power_last REAL NOT NULL DEFAULT 0,
	mem_used_max INTEGER NOT NULL,
	mem_total INTEGER NOT NULL,
	sample_count INTEGER NOT NULL,
	PRIMARY KEY (node_id, gpu_uuid, bucket_ts)
);

CREATE TABLE IF NOT EXISTS metrics_5m (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	bucket_ts INTEGER NOT NULL,
	cpu_min REAL NOT NULL,
	cpu_max REAL NOT NULL,
	cpu_avg REAL NOT NULL,
	cpu_last REAL NOT NULL,
	mem_min REAL NOT NULL,
	mem_max REAL NOT NULL,
	mem_avg REAL NOT NULL,
	mem_last REAL NOT NULL,
	net_rx_avg REAL NOT NULL,
	net_tx_avg REAL NOT NULL,
	sample_count INTEGER NOT NULL,
	PRIMARY KEY (node_id, bucket_ts)
);

CREATE TABLE IF NOT EXISTS gpu_metrics_5m (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	gpu_uuid TEXT NOT NULL,
	gpu_name TEXT NOT NULL DEFAULT '',
	bucket_ts INTEGER NOT NULL,
	util_min REAL NOT NULL,
	util_max REAL NOT NULL,
	util_avg REAL NOT NULL,
	util_last REAL NOT NULL,
	temp_min REAL NOT NULL,
	temp_max REAL NOT NULL,
	temp_avg REAL NOT NULL,
	temp_last REAL NOT NULL,
	power_min REAL NOT NULL DEFAULT 0,
	power_max REAL NOT NULL DEFAULT 0,
	power_avg REAL NOT NULL DEFAULT 0,
	power_last REAL NOT NULL DEFAULT 0,
	mem_used_max INTEGER NOT NULL,
	mem_total INTEGER NOT NULL,
	sample_count INTEGER NOT NULL,
	PRIMARY KEY (node_id, gpu_uuid, bucket_ts)
);

CREATE TABLE IF NOT EXISTS silence_windows (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node_id TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	start_at INTEGER NOT NULL,
	end_at INTEGER NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	for _, tbl := range []string{"gpu_metrics_1m", "gpu_metrics_5m"} {
		for _, col := range []string{"power_min", "power_max", "power_avg", "power_last"} {
			if err := s.ensureColumn(tbl, col, "REAL NOT NULL DEFAULT 0"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateMetricTable(table string) (gpuTable string, err error) {
	switch table {
	case "metrics_1m":
		return "gpu_metrics_1m", nil
	case "metrics_5m":
		return "gpu_metrics_5m", nil
	default:
		return "", fmt.Errorf("invalid metric table %q", table)
	}
}

func (s *Store) UpdateNodeSSHConfig(ctx context.Context, nodeID, sshMode, host string, port int, sshUsername, actor string) error {
	switch sshMode {
	case proto.SSHModeDisabled, proto.SSHModeDirectTCP, proto.SSHModeAgentTunnel:
	default:
		return fmt.Errorf("invalid ssh_mode %q", sshMode)
	}
	host = strings.TrimSpace(host)
	sshUsername = strings.TrimSpace(sshUsername)
	if sshUsername != "" && !validSSHUsernameRe.MatchString(sshUsername) {
		return errors.New("invalid ssh_username (must match ^[a-zA-Z0-9._-]{1,64}$)")
	}
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return fmt.Errorf("invalid ssh_target_port %d", port)
	}
	if sshMode == proto.SSHModeDirectTCP && host == "" {
		return errors.New("ssh_target_host is required for direct_tcp mode")
	}

	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET ssh_mode = ?, ssh_target_host = ?, ssh_target_port = ?, ssh_username = ? WHERE id = ?`,
		sshMode, host, port, sshUsername, nodeID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	_ = s.InsertAudit(ctx, actor, "node.ssh_config_updated", nodeID, fmt.Sprintf("mode=%s host=%s port=%d user=%s", sshMode, host, port, sshUsername))
	return nil
}

func (s *Store) UpsertHostMetricBucket(ctx context.Context, table, nodeID string, p AggregatedPoint) error {
	if _, err := validateMetricTable(table); err != nil {
		return err
	}
	q := fmt.Sprintf(`
INSERT INTO %s (
	node_id, bucket_ts, cpu_min, cpu_max, cpu_avg, cpu_last,
	mem_min, mem_max, mem_avg, mem_last, net_rx_avg, net_tx_avg, sample_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id, bucket_ts) DO UPDATE SET
	cpu_min = MIN(cpu_min, excluded.cpu_min),
	cpu_max = MAX(cpu_max, excluded.cpu_max),
	cpu_avg = (cpu_avg * sample_count + excluded.cpu_avg * excluded.sample_count) / (sample_count + excluded.sample_count),
	cpu_last = excluded.cpu_last,
	mem_min = MIN(mem_min, excluded.mem_min),
	mem_max = MAX(mem_max, excluded.mem_max),
	mem_avg = (mem_avg * sample_count + excluded.mem_avg * excluded.sample_count) / (sample_count + excluded.sample_count),
	mem_last = excluded.mem_last,
	net_rx_avg = (net_rx_avg * sample_count + excluded.net_rx_avg * excluded.sample_count) / (sample_count + excluded.sample_count),
	net_tx_avg = (net_tx_avg * sample_count + excluded.net_tx_avg * excluded.sample_count) / (sample_count + excluded.sample_count),
	sample_count = sample_count + excluded.sample_count`, table)
	_, err := s.db.ExecContext(ctx, q,
		nodeID, p.Timestamp, p.CPUMin, p.CPUMax, p.CPUAvg, p.CPULast,
		p.MemMin, p.MemMax, p.MemAvg, p.MemLast, p.NetRxAvg, p.NetTxAvg, p.SampleCount,
	)
	return err
}

func (s *Store) UpsertGPUMetricBucket(ctx context.Context, gpuTable, nodeID string, bucketTS int64, g GPUAggregatedPoint) error {
	if gpuTable != "gpu_metrics_1m" && gpuTable != "gpu_metrics_5m" {
		return fmt.Errorf("invalid gpu metric table %q", gpuTable)
	}
	q := fmt.Sprintf(`
INSERT INTO %s (
	node_id, gpu_uuid, gpu_name, bucket_ts,
	util_min, util_max, util_avg, util_last,
	temp_min, temp_max, temp_avg, temp_last,
	power_min, power_max, power_avg, power_last,
	mem_used_max, mem_total, sample_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id, gpu_uuid, bucket_ts) DO UPDATE SET
	gpu_name = excluded.gpu_name,
	util_min = MIN(util_min, excluded.util_min),
	util_max = MAX(util_max, excluded.util_max),
	util_avg = (util_avg * sample_count + excluded.util_avg * excluded.sample_count) / (sample_count + excluded.sample_count),
	util_last = excluded.util_last,
	temp_min = MIN(temp_min, excluded.temp_min),
	temp_max = MAX(temp_max, excluded.temp_max),
	temp_avg = (temp_avg * sample_count + excluded.temp_avg * excluded.sample_count) / (sample_count + excluded.sample_count),
	temp_last = excluded.temp_last,
	power_min = MIN(power_min, excluded.power_min),
	power_max = MAX(power_max, excluded.power_max),
	power_avg = (power_avg * sample_count + excluded.power_avg * excluded.sample_count) / (sample_count + excluded.sample_count),
	power_last = excluded.power_last,
	mem_used_max = MAX(mem_used_max, excluded.mem_used_max),
	mem_total = excluded.mem_total,
	sample_count = sample_count + excluded.sample_count`, gpuTable)
	_, err := s.db.ExecContext(ctx, q,
		nodeID, g.UUID, g.Name, bucketTS,
		g.UtilMin, g.UtilMax, g.UtilAvg, g.UtilLast,
		g.TempMin, g.TempMax, g.TempAvg, g.TempLast,
		g.PowerMin, g.PowerMax, g.PowerAvg, g.PowerLast,
		g.MemUsedMax, g.MemTotalMiB, g.SampleCount,
	)
	return err
}

// QueryMetricHistory returns sparse aggregated buckets with NO zero-filling for missing intervals.
func (s *Store) QueryMetricHistory(ctx context.Context, nodeID, table string, sinceTS int64) ([]AggregatedPoint, error) {
	gpuTable, err := validateMetricTable(table)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT bucket_ts, cpu_min, cpu_max, cpu_avg, cpu_last, mem_min, mem_max, mem_avg, mem_last, net_rx_avg, net_tx_avg, sample_count
FROM %s WHERE node_id = ? AND bucket_ts >= ? ORDER BY bucket_ts ASC`, table),
		nodeID, sinceTS,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	points := []AggregatedPoint{}
	byTS := make(map[int64]int)
	for rows.Next() {
		var p AggregatedPoint
		if err := rows.Scan(&p.Timestamp, &p.CPUMin, &p.CPUMax, &p.CPUAvg, &p.CPULast, &p.MemMin, &p.MemMax, &p.MemAvg, &p.MemLast, &p.NetRxAvg, &p.NetTxAvg, &p.SampleCount); err != nil {
			return nil, err
		}
		byTS[p.Timestamp] = len(points)
		points = append(points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	gRows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT bucket_ts, gpu_uuid, gpu_name, util_min, util_max, util_avg, util_last, temp_min, temp_max, temp_avg, temp_last, power_min, power_max, power_avg, power_last, mem_used_max, mem_total, sample_count
FROM %s WHERE node_id = ? AND bucket_ts >= ? ORDER BY bucket_ts ASC, gpu_uuid ASC`, gpuTable),
		nodeID, sinceTS,
	)
	if err != nil {
		return nil, err
	}
	defer gRows.Close()

	for gRows.Next() {
		var ts int64
		var g GPUAggregatedPoint
		if err := gRows.Scan(&ts, &g.UUID, &g.Name, &g.UtilMin, &g.UtilMax, &g.UtilAvg, &g.UtilLast, &g.TempMin, &g.TempMax, &g.TempAvg, &g.TempLast, &g.PowerMin, &g.PowerMax, &g.PowerAvg, &g.PowerLast, &g.MemUsedMax, &g.MemTotalMiB, &g.SampleCount); err != nil {
			return nil, err
		}
		if idx, ok := byTS[ts]; ok {
			points[idx].GPUs = append(points[idx].GPUs, g)
		}
	}
	return points, gRows.Err()
}

func (s *Store) PruneOldMetrics(ctx context.Context, now time.Time) error {
	cutoff1m := now.Add(-retention1m).Unix()
	cutoff5m := now.Add(-retention5m).Unix()
	stmts := []struct {
		q   string
		arg int64
	}{
		{`DELETE FROM metrics_1m WHERE bucket_ts < ?`, cutoff1m},
		{`DELETE FROM gpu_metrics_1m WHERE bucket_ts < ?`, cutoff1m},
		{`DELETE FROM metrics_5m WHERE bucket_ts < ?`, cutoff5m},
		{`DELETE FROM gpu_metrics_5m WHERE bucket_ts < ?`, cutoff5m},
	}
	for _, st := range stmts {
		if _, err := s.db.ExecContext(ctx, st.q, st.arg); err != nil {
			return err
		}
	}
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE);`)
	return nil
}

func (s *Store) CreateSilenceWindow(ctx context.Context, w SilenceWindow) (int64, error) {
	if w.EndAt <= w.StartAt {
		return 0, errors.New("end_at must be greater than start_at")
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO silence_windows (node_id, reason, start_at, end_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		strings.TrimSpace(w.NodeID), strings.TrimSpace(w.Reason), w.StartAt, w.EndAt, w.CreatedBy, w.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		_ = s.InsertAudit(ctx, w.CreatedBy, "silence.created", w.NodeID, fmt.Sprintf("id=%d %d..%d %s", id, w.StartAt, w.EndAt, w.Reason))
	}
	return id, err
}

func (s *Store) DeleteSilenceWindow(ctx context.Context, id int64, actor string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM silence_windows WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	_ = s.InsertAudit(ctx, actor, "silence.deleted", fmt.Sprintf("%d", id), "")
	return nil
}

func (s *Store) ListSilenceWindows(ctx context.Context) ([]SilenceWindow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, node_id, reason, start_at, end_at, created_by, created_at FROM silence_windows ORDER BY end_at DESC, id DESC LIMIT 100`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SilenceWindow{}
	for rows.Next() {
		var w SilenceWindow
		if err := rows.Scan(&w.ID, &w.NodeID, &w.Reason, &w.StartAt, &w.EndAt, &w.CreatedBy, &w.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) IsNodeSilenced(ctx context.Context, nodeID string, nowUnix int64) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM silence_windows WHERE start_at <= ? AND end_at > ? AND (node_id = '' OR node_id = ?)`,
		nowUnix, nowUnix, nodeID,
	).Scan(&count)
	return count > 0, err
}
