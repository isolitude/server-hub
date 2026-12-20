package hub

import (
	"context"
	"log"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"server-hub/proto"
)

const (
	trafficRetentionDays = 400
	trafficHistoryCycles = 6
)

var virtualIfacePrefixes = []string{
	"docker",
	"br-",
	"veth",
	"virbr",
	"cni",
	"flannel",
	"cali",
	"kube",
	"wg",
	"tailscale",
	"tun",
	"tap",
	"zt",
	"utun",
	"podman",
	"lxc",
	"vxlan",
	"cilium",
	"dummy",
}

// IsVirtualInterface reports whether a Linux network interface is a loopback or container/tunnel virtual interface.
func IsVirtualInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || lower == "lo" {
		return true
	}
	for _, prefix := range virtualIfacePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// MatchTrafficInterface checks whether iface matches a node's configured traffic_iface selector.
// Empty or "auto" selects all non-virtual interfaces; "*" or "all" selects all non-lo interfaces;
// otherwise a comma-separated list of exact interface names is matched.
func MatchTrafficInterface(configIface, iface string) bool {
	iface = strings.TrimSpace(iface)
	if iface == "" || strings.EqualFold(iface, "lo") {
		return false
	}
	sel := strings.TrimSpace(configIface)
	if sel == "" || strings.EqualFold(sel, "auto") {
		return !IsVirtualInterface(iface)
	}
	if sel == "*" || strings.EqualFold(sel, "all") {
		return true
	}
	for _, part := range strings.Split(sel, ",") {
		if strings.TrimSpace(part) == iface {
			return true
		}
	}
	return false
}

// CycleWindow describes a monthly billing cycle bounded by resetDay (1..28).
type CycleWindow struct {
	CycleKey        string
	StartDay        string
	EndDayExclusive string
	EndDayInclusive string
	DaysTotal       int
	DaysElapsed     int
	DaysRemaining   int
}

func clampResetDay(resetDay int) int {
	if resetDay < 1 || resetDay > 28 {
		return 1
	}
	return resetDay
}

// BillingCycleWindow returns the billing cycle containing now, using resetDay in 1..28.
func BillingCycleWindow(now time.Time, resetDay int) CycleWindow {
	resetDay = clampResetDay(resetDay)
	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	localNow := now.In(loc)

	var cycleStart, nextReset time.Time
	if localNow.Day() >= resetDay {
		cycleStart = time.Date(localNow.Year(), localNow.Month(), resetDay, 0, 0, 0, 0, loc)
		nextReset = cycleStart.AddDate(0, 1, 0)
	} else {
		nextReset = time.Date(localNow.Year(), localNow.Month(), resetDay, 0, 0, 0, 0, loc)
		cycleStart = nextReset.AddDate(0, -1, 0)
	}

	// Compute day counts using UTC calendar midnights to avoid DST off-by-one errors.
	startUTC := time.Date(cycleStart.Year(), cycleStart.Month(), cycleStart.Day(), 0, 0, 0, 0, time.UTC)
	nextUTC := time.Date(nextReset.Year(), nextReset.Month(), nextReset.Day(), 0, 0, 0, 0, time.UTC)
	todayUTC := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, time.UTC)

	daysTotal := int(nextUTC.Sub(startUTC).Hours() / 24)
	if daysTotal < 1 {
		daysTotal = 1
	}
	daysElapsed := int(todayUTC.Sub(startUTC).Hours()/24) + 1
	if daysElapsed < 1 {
		daysElapsed = 1
	}
	if daysElapsed > daysTotal {
		daysElapsed = daysTotal
	}
	daysRemaining := int(nextUTC.Sub(todayUTC).Hours() / 24)
	if daysRemaining < 0 {
		daysRemaining = 0
	}

	startDay := cycleStart.Format("2006-01-02")
	endExclusive := nextReset.Format("2006-01-02")
	endInclusive := nextReset.AddDate(0, 0, -1).Format("2006-01-02")

	return CycleWindow{
		CycleKey:        startDay,
		StartDay:        startDay,
		EndDayExclusive: endExclusive,
		EndDayInclusive: endInclusive,
		DaysTotal:       daysTotal,
		DaysElapsed:     daysElapsed,
		DaysRemaining:   daysRemaining,
	}
}

// ComputeBilledBytes calculates billable bytes according to the configured billing mode.
func ComputeBilledBytes(mode string, rx, tx uint64) uint64 {
	switch mode {
	case TrafficBillingTxOnly:
		return tx
	case TrafficBillingRxOnly:
		return rx
	case TrafficBillingMax:
		if rx > tx {
			return rx
		}
		return tx
	default:
		return rx + tx
	}
}

// TrafficSummary is the compact current-cycle summary embedded in NodeView and NodeTrafficDetail.
type TrafficSummary struct {
	Enabled           bool     `json:"enabled"`
	CycleKey          string   `json:"cycle_key"`
	StartDay          string   `json:"start_day"`
	EndDay            string   `json:"end_day"`
	DaysTotal         int      `json:"days_total"`
	DaysElapsed       int      `json:"days_elapsed"`
	DaysRemaining     int      `json:"days_remaining"`
	BillingMode       string   `json:"billing_mode"`
	IfaceFilter       string   `json:"iface_filter"`
	MatchedInterfaces []string `json:"matched_interfaces,omitempty"`
	RxBytes           uint64   `json:"rx_bytes"`
	TxBytes           uint64   `json:"tx_bytes"`
	OffsetBytes       uint64   `json:"offset_bytes"`
	BilledBytes       uint64   `json:"billed_bytes"`
	QuotaBytes        uint64   `json:"quota_bytes"`
	QuotaGB           float64  `json:"quota_gb"`
	UsedPercent       float64  `json:"used_percent"`
	ProjectedBytes    uint64   `json:"projected_bytes"`
	WarnPercent       float64  `json:"warn_percent"`
	CritPercent       float64  `json:"crit_percent"`
}

// TrafficDailyPoint represents one day inside the active billing cycle.
type TrafficDailyPoint struct {
	Day         string `json:"day"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytes     uint64 `json:"tx_bytes"`
	BilledBytes uint64 `json:"billed_bytes"`
}

// TrafficMonthlyPoint summarizes one billing cycle in historical trend views.
type TrafficMonthlyPoint struct {
	CycleKey    string `json:"cycle_key"`
	StartDay    string `json:"start_day"`
	EndDay      string `json:"end_day"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytes     uint64 `json:"tx_bytes"`
	OffsetBytes uint64 `json:"offset_bytes"`
	BilledBytes uint64 `json:"billed_bytes"`
}

// NodeTrafficDetail is returned by GET /api/nodes/{id}/traffic.
type NodeTrafficDetail struct {
	NodeID              string                `json:"node_id"`
	Summary             TrafficSummary        `json:"summary"`
	AvailableInterfaces []string              `json:"available_interfaces"`
	Daily               []TrafficDailyPoint   `json:"daily"`
	Monthly             []TrafficMonthlyPoint `json:"monthly"`
}

type nodeCycleCache struct {
	cycleKey        string
	startDay        string
	endDayExclusive string
	byIface         map[string]TrafficPair
}

// TrafficTracker accumulates exact per-interface byte deltas from monotonic kernel counters,
// persists daily totals and checkpoints in SQLite, and serves billing-cycle summaries from cache.
type TrafficTracker struct {
	store *Store
	nowFn func() time.Time

	mu               sync.Mutex
	checkpoints      map[string]map[string]TrafficCheckpoint
	dirtyCheckpoints map[TrafficIfaceKey]TrafficCheckpoint
	pendingDaily     map[TrafficDailyKey]TrafficPair
	cycleCache       map[string]*nodeCycleCache
	cacheGen         map[string]uint64
	lastPrune        time.Time
}

func NewTrafficTracker(store *Store) (*TrafficTracker, error) {
	cps, err := store.LoadTrafficCheckpoints(context.Background())
	if err != nil {
		return nil, err
	}
	if cps == nil {
		cps = make(map[string]map[string]TrafficCheckpoint)
	}
	return &TrafficTracker{
		store:            store,
		nowFn:            time.Now,
		checkpoints:      cps,
		dirtyCheckpoints: make(map[TrafficIfaceKey]TrafficCheckpoint),
		pendingDaily:     make(map[TrafficDailyKey]TrafficPair),
		cycleCache:       make(map[string]*nodeCycleCache),
		cacheGen:         make(map[string]uint64),
	}, nil
}

// Ingest processes network interface cumulative counters from a TelemetryReport.
// On the first observation of a (node_id, iface), it initializes the checkpoint with delta 0
// to avoid counting historical boot-time traffic as a spike.
func (t *TrafficTracker) Ingest(report *proto.TelemetryReport) {
	if report == nil || report.NodeID == "" || report.Sys == nil || len(report.Sys.Networks) == 0 {
		return
	}
	ts := report.Timestamp
	if ts <= 0 {
		ts = t.nowFn().Unix()
	}
	loc := t.nowFn().Location()
	if loc == nil {
		loc = time.Local
	}
	day := time.Unix(ts, 0).In(loc).Format("2006-01-02")

	t.mu.Lock()
	defer t.mu.Unlock()

	nodeCPs := t.checkpoints[report.NodeID]
	if nodeCPs == nil {
		nodeCPs = make(map[string]TrafficCheckpoint)
		t.checkpoints[report.NodeID] = nodeCPs
	}

	for _, n := range report.Sys.Networks {
		iface := strings.TrimSpace(n.Interface)
		if iface == "" || strings.EqualFold(iface, "lo") {
			continue
		}
		cp, seen := nodeCPs[iface]
		if !seen {
			next := TrafficCheckpoint{LastRX: n.RxBytes, LastTX: n.TxBytes, LastTS: ts}
			nodeCPs[iface] = next
			t.dirtyCheckpoints[TrafficIfaceKey{NodeID: report.NodeID, Iface: iface}] = next
			continue
		}
		if ts < cp.LastTS {
			// Ignore out-of-order stale frame.
			continue
		}
		var dRX, dTX uint64
		if n.RxBytes >= cp.LastRX {
			dRX = n.RxBytes - cp.LastRX
		} else {
			// Counter reset / reboot: count current counter from 0.
			dRX = n.RxBytes
		}
		if n.TxBytes >= cp.LastTX {
			dTX = n.TxBytes - cp.LastTX
		} else {
			dTX = n.TxBytes
		}

		next := TrafficCheckpoint{LastRX: n.RxBytes, LastTX: n.TxBytes, LastTS: ts}
		nodeCPs[iface] = next
		t.dirtyCheckpoints[TrafficIfaceKey{NodeID: report.NodeID, Iface: iface}] = next

		if dRX > 0 || dTX > 0 {
			dk := TrafficDailyKey{NodeID: report.NodeID, Iface: iface, Day: day}
			cur := t.pendingDaily[dk]
			cur.RxBytes += dRX
			cur.TxBytes += dTX
			t.pendingDaily[dk] = cur
		}
	}
}

// Flush persists all pending daily traffic increments and dirty checkpoints into SQLite.
// On error, unflushed data is restored into memory to avoid dropping counters.
func (t *TrafficTracker) Flush(ctx context.Context) error {
	t.mu.Lock()
	if len(t.pendingDaily) == 0 && len(t.dirtyCheckpoints) == 0 {
		t.mu.Unlock()
		return nil
	}
	daily := t.pendingDaily
	cps := t.dirtyCheckpoints
	t.pendingDaily = make(map[TrafficDailyKey]TrafficPair)
	t.dirtyCheckpoints = make(map[TrafficIfaceKey]TrafficCheckpoint)
	t.mu.Unlock()

	if err := t.store.FlushTrafficBatch(ctx, daily, cps); err != nil {
		t.mu.Lock()
		for k, pair := range daily {
			cur := t.pendingDaily[k]
			cur.RxBytes += pair.RxBytes
			cur.TxBytes += pair.TxBytes
			t.pendingDaily[k] = cur
		}
		for k, cp := range cps {
			if existing, ok := t.dirtyCheckpoints[k]; !ok || cp.LastTS > existing.LastTS {
				t.dirtyCheckpoints[k] = cp
			}
		}
		t.mu.Unlock()
		return err
	}

	t.mu.Lock()
	for k, pair := range daily {
		cc := t.cycleCache[k.NodeID]
		if cc != nil && k.Day >= cc.startDay && k.Day < cc.endDayExclusive {
			cur := cc.byIface[k.Iface]
			cur.RxBytes += pair.RxBytes
			cur.TxBytes += pair.TxBytes
			cc.byIface[k.Iface] = cur
		}
	}
	t.mu.Unlock()
	return nil
}

// InvalidateNodeCache drops cached billing-cycle totals for a node (e.g. after settings change).
func (t *TrafficTracker) InvalidateNodeCache(nodeID string) {
	t.mu.Lock()
	delete(t.cycleCache, nodeID)
	t.cacheGen[nodeID]++
	t.mu.Unlock()
}

func (t *TrafficTracker) ensureCycleCache(ctx context.Context, nodeID string, cycle CycleWindow) map[string]TrafficPair {
	t.mu.Lock()
	if cc := t.cycleCache[nodeID]; cc != nil && cc.cycleKey == cycle.CycleKey && cc.endDayExclusive == cycle.EndDayExclusive {
		cp := make(map[string]TrafficPair, len(cc.byIface))
		for k, v := range cc.byIface {
			cp[k] = v
		}
		t.mu.Unlock()
		return cp
	}
	gen := t.cacheGen[nodeID]
	t.mu.Unlock()

	rows, err := t.store.QueryTrafficRange(ctx, nodeID, cycle.StartDay, cycle.EndDayExclusive)
	if err != nil {
		return map[string]TrafficPair{}
	}
	byIface := make(map[string]TrafficPair)
	for _, r := range rows {
		cur := byIface[r.Iface]
		cur.RxBytes += r.RxBytes
		cur.TxBytes += r.TxBytes
		byIface[r.Iface] = cur
	}

	t.mu.Lock()
	if t.cacheGen[nodeID] == gen {
		t.cycleCache[nodeID] = &nodeCycleCache{
			cycleKey:        cycle.CycleKey,
			startDay:        cycle.StartDay,
			endDayExclusive: cycle.EndDayExclusive,
			byIface:         byIface,
		}
	}
	out := make(map[string]TrafficPair, len(byIface))
	for k, v := range byIface {
		out[k] = v
	}
	t.mu.Unlock()
	return out
}

func (t *TrafficTracker) buildSummary(rec NodeRecord, cycle CycleWindow, byIface map[string]TrafficPair) TrafficSummary {
	billingMode := normalizeTrafficBillingMode(rec.TrafficBillingMode)
	ifaceFilter := strings.TrimSpace(rec.TrafficIface)
	if ifaceFilter == "" {
		ifaceFilter = "auto"
	}

	var (
		totalRX uint64
		totalTX uint64
		matched []string
	)
	for iface, pair := range byIface {
		if MatchTrafficInterface(rec.TrafficIface, iface) {
			totalRX += pair.RxBytes
			totalTX += pair.TxBytes
			matched = append(matched, iface)
		}
	}
	sort.Strings(matched)

	rawBilled := ComputeBilledBytes(billingMode, totalRX, totalTX)
	var offsetBytes uint64
	if rec.TrafficOffsetCycle == cycle.CycleKey {
		offsetBytes = rec.TrafficOffsetBytes
	}
	billed := rawBilled + offsetBytes

	var quotaBytes uint64
	var usedPercent float64
	if rec.TrafficQuotaGB > 0 {
		quotaBytes = uint64(math.Round(rec.TrafficQuotaGB * float64(BytesPerGB)))
		if quotaBytes > 0 {
			usedPercent = (float64(billed) / float64(quotaBytes)) * 100.0
		}
	}

	var projected uint64
	if cycle.DaysElapsed > 0 {
		projected = uint64(math.Round(float64(billed) * float64(cycle.DaysTotal) / float64(cycle.DaysElapsed)))
	}

	return TrafficSummary{
		Enabled:           rec.TrafficEnabled,
		CycleKey:          cycle.CycleKey,
		StartDay:          cycle.StartDay,
		EndDay:            cycle.EndDayInclusive,
		DaysTotal:         cycle.DaysTotal,
		DaysElapsed:       cycle.DaysElapsed,
		DaysRemaining:     cycle.DaysRemaining,
		BillingMode:       billingMode,
		IfaceFilter:       ifaceFilter,
		MatchedInterfaces: matched,
		RxBytes:           totalRX,
		TxBytes:           totalTX,
		OffsetBytes:       offsetBytes,
		BilledBytes:       billed,
		QuotaBytes:        quotaBytes,
		QuotaGB:           rec.TrafficQuotaGB,
		UsedPercent:       usedPercent,
		ProjectedBytes:    projected,
		WarnPercent:       rec.TrafficWarnPercent,
		CritPercent:       rec.TrafficCritPercent,
	}
}

// GetNodeSummary computes the node's current billing-cycle traffic summary using cached persisted totals + pending deltas.
func (t *TrafficTracker) GetNodeSummary(ctx context.Context, rec NodeRecord) TrafficSummary {
	return t.GetNodeSummaryAt(ctx, rec, t.nowFn())
}

// GetNodeSummaryAt computes the billing-cycle traffic summary evaluated at now.
func (t *TrafficTracker) GetNodeSummaryAt(ctx context.Context, rec NodeRecord, now time.Time) TrafficSummary {
	cycle := BillingCycleWindow(now, rec.TrafficResetDay)
	byIface := t.ensureCycleCache(ctx, rec.ID, cycle)

	t.mu.Lock()
	for dk, pair := range t.pendingDaily {
		if dk.NodeID == rec.ID && dk.Day >= cycle.StartDay && dk.Day < cycle.EndDayExclusive {
			cur := byIface[dk.Iface]
			cur.RxBytes += pair.RxBytes
			cur.TxBytes += pair.TxBytes
			byIface[dk.Iface] = cur
		}
	}
	t.mu.Unlock()

	return t.buildSummary(rec, cycle, byIface)
}

func enumerateDaysInclusive(startDay, endDay string) []string {
	start, err := time.Parse("2006-01-02", startDay)
	if err != nil {
		return nil
	}
	end, err := time.Parse("2006-01-02", endDay)
	if err != nil || end.Before(start) {
		return nil
	}
	var out []string
	for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
		out = append(out, d.Format("2006-01-02"))
	}
	return out
}

// GetNodeTrafficDetail returns the full current-cycle summary, daily breakdown, 6-cycle history, and detected interfaces.
func (t *TrafficTracker) GetNodeTrafficDetail(ctx context.Context, rec NodeRecord, latestNets []proto.NetMetric) (*NodeTrafficDetail, error) {
	return t.GetNodeTrafficDetailAt(ctx, rec, latestNets, t.nowFn())
}

// GetNodeTrafficDetailAt returns the node traffic detail evaluated at now.
func (t *TrafficTracker) GetNodeTrafficDetailAt(ctx context.Context, rec NodeRecord, latestNets []proto.NetMetric, now time.Time) (*NodeTrafficDetail, error) {
	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	localNow := now.In(loc)
	curCycle := BillingCycleWindow(localNow, rec.TrafficResetDay)
	billingMode := normalizeTrafficBillingMode(rec.TrafficBillingMode)

	// Build last N billing cycles from oldest to newest.
	cycles := make([]CycleWindow, trafficHistoryCycles)
	curStart, _ := time.ParseInLocation("2006-01-02", curCycle.StartDay, loc)
	for i := 0; i < trafficHistoryCycles; i++ {
		shift := -(trafficHistoryCycles - 1 - i)
		anchor := curStart.AddDate(0, shift, 0)
		cycles[i] = BillingCycleWindow(anchor, rec.TrafficResetDay)
	}

	oldestStart := cycles[0].StartDay
	rows, err := t.store.QueryTrafficRange(ctx, rec.ID, oldestStart, curCycle.EndDayExclusive)
	if err != nil {
		return nil, err
	}

	ifaceSet := make(map[string]struct{})
	if dbIfaces, err := t.store.ListNodeTrafficInterfaces(ctx, rec.ID); err == nil {
		for _, iface := range dbIfaces {
			if iface != "" && !strings.EqualFold(iface, "lo") {
				ifaceSet[iface] = struct{}{}
			}
		}
	}
	for _, n := range latestNets {
		iface := strings.TrimSpace(n.Interface)
		if iface != "" && !strings.EqualFold(iface, "lo") {
			ifaceSet[iface] = struct{}{}
		}
	}

	// Merge persisted rows with unflushed pending deltas.
	allRows := make([]TrafficDailyRow, 0, len(rows))
	allRows = append(allRows, rows...)

	t.mu.Lock()
	for cpIface := range t.checkpoints[rec.ID] {
		if cpIface != "" && !strings.EqualFold(cpIface, "lo") {
			ifaceSet[cpIface] = struct{}{}
		}
	}
	for dk, pair := range t.pendingDaily {
		if dk.NodeID != rec.ID {
			continue
		}
		if dk.Iface != "" && !strings.EqualFold(dk.Iface, "lo") {
			ifaceSet[dk.Iface] = struct{}{}
		}
		if dk.Day >= oldestStart && dk.Day < curCycle.EndDayExclusive {
			allRows = append(allRows, TrafficDailyRow{
				Iface:   dk.Iface,
				Day:     dk.Day,
				RxBytes: pair.RxBytes,
				TxBytes: pair.TxBytes,
			})
		}
	}
	t.mu.Unlock()

	curByIface := make(map[string]TrafficPair)
	dailyTotals := make(map[string]TrafficPair)
	monthlyTotals := make([]TrafficPair, len(cycles))

	for _, r := range allRows {
		if r.Day >= curCycle.StartDay && r.Day < curCycle.EndDayExclusive {
			c := curByIface[r.Iface]
			c.RxBytes += r.RxBytes
			c.TxBytes += r.TxBytes
			curByIface[r.Iface] = c
		}
		if !MatchTrafficInterface(rec.TrafficIface, r.Iface) {
			continue
		}
		if r.Day >= curCycle.StartDay && r.Day < curCycle.EndDayExclusive {
			d := dailyTotals[r.Day]
			d.RxBytes += r.RxBytes
			d.TxBytes += r.TxBytes
			dailyTotals[r.Day] = d
		}
		for i, cyc := range cycles {
			if r.Day >= cyc.StartDay && r.Day < cyc.EndDayExclusive {
				monthlyTotals[i].RxBytes += r.RxBytes
				monthlyTotals[i].TxBytes += r.TxBytes
				break
			}
		}
	}

	todayStr := localNow.Format("2006-01-02")
	endDaily := curCycle.EndDayInclusive
	if todayStr < endDaily {
		endDaily = todayStr
	}
	days := enumerateDaysInclusive(curCycle.StartDay, endDaily)
	dailyPoints := make([]TrafficDailyPoint, 0, len(days))
	for _, day := range days {
		pair := dailyTotals[day]
		dailyPoints = append(dailyPoints, TrafficDailyPoint{
			Day:         day,
			RxBytes:     pair.RxBytes,
			TxBytes:     pair.TxBytes,
			BilledBytes: ComputeBilledBytes(billingMode, pair.RxBytes, pair.TxBytes),
		})
	}

	monthlyPoints := make([]TrafficMonthlyPoint, len(cycles))
	for i, cyc := range cycles {
		pair := monthlyTotals[i]
		var offset uint64
		if rec.TrafficOffsetCycle == cyc.CycleKey {
			offset = rec.TrafficOffsetBytes
		}
		monthlyPoints[i] = TrafficMonthlyPoint{
			CycleKey:    cyc.CycleKey,
			StartDay:    cyc.StartDay,
			EndDay:      cyc.EndDayInclusive,
			RxBytes:     pair.RxBytes,
			TxBytes:     pair.TxBytes,
			OffsetBytes: offset,
			BilledBytes: ComputeBilledBytes(billingMode, pair.RxBytes, pair.TxBytes) + offset,
		}
	}

	avail := make([]string, 0, len(ifaceSet))
	for iface := range ifaceSet {
		avail = append(avail, iface)
	}
	sort.Strings(avail)

	return &NodeTrafficDetail{
		NodeID:              rec.ID,
		Summary:             t.buildSummary(rec, curCycle, curByIface),
		AvailableInterfaces: avail,
		Daily:               dailyPoints,
		Monthly:             monthlyPoints,
	}, nil
}

// Run flushes pending traffic deltas every 15s and prunes old daily rows hourly.
func (t *TrafficTracker) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = t.Flush(context.Background())
			return
		case now := <-ticker.C:
			if err := t.Flush(ctx); err != nil {
				log.Printf("traffic flush error: %v", err)
			}
			t.mu.Lock()
			doPrune := t.lastPrune.IsZero() || now.Sub(t.lastPrune) >= time.Hour
			if doPrune {
				t.lastPrune = now
			}
			t.mu.Unlock()
			if doPrune {
				cutoff := now.AddDate(0, 0, -trafficRetentionDays).Format("2006-01-02")
				if err := t.store.PruneOldTraffic(ctx, cutoff); err != nil {
					log.Printf("traffic prune error: %v", err)
				}
			}
		}
	}
}
