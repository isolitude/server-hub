package hub

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"server-hub/proto"
)

const (
	retention1m = 7 * 24 * time.Hour
	retention5m = 30 * 24 * time.Hour
)

// GPUAggregatedPoint holds multi-stat GPU telemetry for a single bucket keyed by GPU UUID.
type GPUAggregatedPoint struct {
	UUID        string  `json:"uuid"`
	Name        string  `json:"name"`
	UtilMin     float64 `json:"util_min"`
	UtilMax     float64 `json:"util_max"`
	UtilAvg     float64 `json:"util_avg"`
	UtilLast    float64 `json:"util_last"`
	TempMin     float64 `json:"temp_min"`
	TempMax     float64 `json:"temp_max"`
	TempAvg     float64 `json:"temp_avg"`
	TempLast    float64 `json:"temp_last"`
	PowerMin    float64 `json:"power_min"`
	PowerMax    float64 `json:"power_max"`
	PowerAvg    float64 `json:"power_avg"`
	PowerLast   float64 `json:"power_last"`
	MemUsedMax  uint64  `json:"mem_used_max"`
	MemTotalMiB uint64  `json:"mem_total_mib"`
	SampleCount int     `json:"sample_count"`
}

// AggregatedPoint holds multi-stat host telemetry for a 1m or 5m SQLite bucket.
type AggregatedPoint struct {
	Timestamp   int64                `json:"timestamp"`
	CPUMin      float64              `json:"cpu_min"`
	CPUMax      float64              `json:"cpu_max"`
	CPUAvg      float64              `json:"cpu_avg"`
	CPULast     float64              `json:"cpu_last"`
	MemMin      float64              `json:"mem_min"`
	MemMax      float64              `json:"mem_max"`
	MemAvg      float64              `json:"mem_avg"`
	MemLast     float64              `json:"mem_last"`
	NetRxAvg    float64              `json:"net_rx_avg"`
	NetTxAvg    float64              `json:"net_tx_avg"`
	SampleCount int                  `json:"sample_count"`
	GPUs        []GPUAggregatedPoint `json:"gpus,omitempty"`
}

type gpuAccum struct {
	uuid       string
	name       string
	utilMin    float64
	utilMax    float64
	utilSum    float64
	utilLast   float64
	tempMin    float64
	tempMax    float64
	tempSum    float64
	tempLast   float64
	powerMin   float64
	powerMax   float64
	powerSum   float64
	powerLast  float64
	memUsedMax uint64
	memTotal   uint64
	count      int
}

type hostAccum struct {
	nodeID   string
	bucketTS int64
	cpuMin   float64
	cpuMax   float64
	cpuSum   float64
	cpuLast  float64
	memMin   float64
	memMax   float64
	memSum   float64
	memLast  float64
	netRxSum float64
	netTxSum float64
	count    int
	gpus     map[string]*gpuAccum
}

func (a *hostAccum) add(report *proto.TelemetryReport) {
	if report.Sys != nil {
		cpu := report.Sys.CPUPercent
		mem := report.Sys.MemPercent
		var rx, tx float64
		for _, n := range report.Sys.Networks {
			rx += n.RxBytesPerS
			tx += n.TxBytesPerS
		}
		if a.count == 0 {
			a.cpuMin, a.cpuMax = cpu, cpu
			a.memMin, a.memMax = mem, mem
		} else {
			if cpu < a.cpuMin {
				a.cpuMin = cpu
			}
			if cpu > a.cpuMax {
				a.cpuMax = cpu
			}
			if mem < a.memMin {
				a.memMin = mem
			}
			if mem > a.memMax {
				a.memMax = mem
			}
		}
		a.cpuSum += cpu
		a.cpuLast = cpu
		a.memSum += mem
		a.memLast = mem
		a.netRxSum += rx
		a.netTxSum += tx
		a.count++
	}
	if a.gpus == nil {
		a.gpus = make(map[string]*gpuAccum)
	}
	for _, g := range report.GPUs {
		ga := a.gpus[g.UUID]
		if ga == nil {
			ga = &gpuAccum{
				uuid:     g.UUID,
				name:     g.Name,
				utilMin:  g.UtilPercent,
				utilMax:  g.UtilPercent,
				tempMin:  g.TempC,
				tempMax:  g.TempC,
				powerMin: g.PowerW,
				powerMax: g.PowerW,
				memTotal: g.MemTotalMiB,
			}
			a.gpus[g.UUID] = ga
		} else {
			if g.UtilPercent < ga.utilMin {
				ga.utilMin = g.UtilPercent
			}
			if g.UtilPercent > ga.utilMax {
				ga.utilMax = g.UtilPercent
			}
			if g.TempC < ga.tempMin {
				ga.tempMin = g.TempC
			}
			if g.TempC > ga.tempMax {
				ga.tempMax = g.TempC
			}
			if g.PowerW < ga.powerMin {
				ga.powerMin = g.PowerW
			}
			if g.PowerW > ga.powerMax {
				ga.powerMax = g.PowerW
			}
		}
		ga.name = g.Name
		ga.utilSum += g.UtilPercent
		ga.utilLast = g.UtilPercent
		ga.tempSum += g.TempC
		ga.tempLast = g.TempC
		ga.powerSum += g.PowerW
		ga.powerLast = g.PowerW
		if g.MemUsedMiB > ga.memUsedMax {
			ga.memUsedMax = g.MemUsedMiB
		}
		if g.MemTotalMiB > 0 {
			ga.memTotal = g.MemTotalMiB
		}
		ga.count++
	}
}

func (a *hostAccum) toPoint() AggregatedPoint {
	var p AggregatedPoint
	p.Timestamp = a.bucketTS
	p.SampleCount = a.count
	if a.count > 0 {
		p.CPUMin = a.cpuMin
		p.CPUMax = a.cpuMax
		p.CPUAvg = a.cpuSum / float64(a.count)
		p.CPULast = a.cpuLast
		p.MemMin = a.memMin
		p.MemMax = a.memMax
		p.MemAvg = a.memSum / float64(a.count)
		p.MemLast = a.memLast
		p.NetRxAvg = a.netRxSum / float64(a.count)
		p.NetTxAvg = a.netTxSum / float64(a.count)
	}
	for _, ga := range a.gpus {
		if ga.count == 0 {
			continue
		}
		p.GPUs = append(p.GPUs, GPUAggregatedPoint{
			UUID:        ga.uuid,
			Name:        ga.name,
			UtilMin:     ga.utilMin,
			UtilMax:     ga.utilMax,
			UtilAvg:     ga.utilSum / float64(ga.count),
			UtilLast:    ga.utilLast,
			TempMin:     ga.tempMin,
			TempMax:     ga.tempMax,
			TempAvg:     ga.tempSum / float64(ga.count),
			TempLast:    ga.tempLast,
			PowerMin:    ga.powerMin,
			PowerMax:    ga.powerMax,
			PowerAvg:    ga.powerSum / float64(ga.count),
			PowerLast:   ga.powerLast,
			MemUsedMax:  ga.memUsedMax,
			MemTotalMiB: ga.memTotal,
			SampleCount: ga.count,
		})
	}
	return p
}

// HistoryAggregator aggregates live telemetry into 1-minute (7d) and 5-minute (30d) SQLite buckets
// with min/max/avg/last/sample_count and zero missing-bucket zero-filling.
type HistoryAggregator struct {
	store *Store

	mu      sync.Mutex
	acc1m   map[string]*hostAccum
	acc5m   map[string]*hostAccum
	lastPrn time.Time
}

func NewHistoryAggregator(store *Store) *HistoryAggregator {
	return &HistoryAggregator{
		store: store,
		acc1m: make(map[string]*hostAccum),
		acc5m: make(map[string]*hostAccum),
	}
}

func bucketKey(nodeID string, bucketTS int64) string {
	return fmt.Sprintf("%s:%d", nodeID, bucketTS)
}

func (h *HistoryAggregator) Ingest(report *proto.TelemetryReport) {
	if report == nil || report.NodeID == "" || report.Timestamp <= 0 {
		return
	}
	b1 := (report.Timestamp / 60) * 60
	b5 := (report.Timestamp / 300) * 300

	h.mu.Lock()
	defer h.mu.Unlock()

	k1 := bucketKey(report.NodeID, b1)
	a1 := h.acc1m[k1]
	if a1 == nil {
		a1 = &hostAccum{nodeID: report.NodeID, bucketTS: b1, gpus: make(map[string]*gpuAccum)}
		h.acc1m[k1] = a1
	}
	a1.add(report)

	k5 := bucketKey(report.NodeID, b5)
	a5 := h.acc5m[k5]
	if a5 == nil {
		a5 = &hostAccum{nodeID: report.NodeID, bucketTS: b5, gpus: make(map[string]*gpuAccum)}
		h.acc5m[k5] = a5
	}
	a5.add(report)
}

// FlushAll persists all accumulated 1m and 5m buckets into SQLite and clears the in-memory batch.
func (h *HistoryAggregator) FlushAll(ctx context.Context) error {
	h.mu.Lock()
	batch1 := h.acc1m
	batch5 := h.acc5m
	h.acc1m = make(map[string]*hostAccum)
	h.acc5m = make(map[string]*hostAccum)
	h.mu.Unlock()

	flushMap := func(hostTable, gpuTable string, batch map[string]*hostAccum) error {
		for _, acc := range batch {
			pt := acc.toPoint()
			if pt.SampleCount > 0 {
				if err := h.store.UpsertHostMetricBucket(ctx, hostTable, acc.nodeID, pt); err != nil {
					return err
				}
			}
			for _, g := range pt.GPUs {
				if err := h.store.UpsertGPUMetricBucket(ctx, gpuTable, acc.nodeID, pt.Timestamp, g); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := flushMap("metrics_1m", "gpu_metrics_1m", batch1); err != nil {
		return err
	}
	return flushMap("metrics_5m", "gpu_metrics_5m", batch5)
}

// Run flushes aggregated buckets every 15s and runs retention pruning hourly.
func (h *HistoryAggregator) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = h.FlushAll(context.Background())
			return
		case now := <-ticker.C:
			if err := h.FlushAll(ctx); err != nil {
				log.Printf("history flush error: %v", err)
			}
			h.mu.Lock()
			doPrune := h.lastPrn.IsZero() || now.Sub(h.lastPrn) >= time.Hour
			if doPrune {
				h.lastPrn = now
			}
			h.mu.Unlock()
			if doPrune {
				if err := h.store.PruneOldMetrics(ctx, now); err != nil {
					log.Printf("history prune error: %v", err)
				}
			}
		}
	}
}
