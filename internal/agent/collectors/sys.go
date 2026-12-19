package collectors

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"

	"server-hub/proto"
)

type netPrev struct {
	rx uint64
	tx uint64
	ts time.Time
}

// ComputeNetRate calculates bytes/s while safely returning 0 on counter reset/reboot or wraparound.
func ComputeNetRate(prevBytes, curBytes uint64, dtSec float64) float64 {
	if dtSec <= 0 || curBytes < prevBytes {
		return 0
	}
	return float64(curBytes-prevBytes) / dtSec
}

func isPseudoFS(fsType string) bool {
	fsType = strings.ToLower(fsType)
	switch fsType {
	case "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
		"pstore", "securityfs", "debugfs", "tracefs", "fusectl", "configfs",
		"squashfs", "overlay", "autofs", "mqueue", "hugetlbfs", "bpf", "nsfs":
		return true
	default:
		return strings.HasPrefix(fsType, "fuse.gvfs") || strings.HasPrefix(fsType, "fuse.portal")
	}
}

// SysCollector collects read-only host metrics using gopsutil/v4.
type SysCollector struct {
	mu      sync.Mutex
	prevNet map[string]netPrev
}

func NewSysCollector() *SysCollector {
	return &SysCollector{prevNet: make(map[string]netPrev)}
}

func (c *SysCollector) Collect(ctx context.Context, now time.Time) (*proto.SysMetrics, proto.PluginState) {
	sm := &proto.SysMetrics{}

	if pcts, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(pcts) > 0 {
		sm.CPUPercent = pcts[0]
	}
	if avg, err := load.AvgWithContext(ctx); err == nil && avg != nil {
		sm.Load1 = avg.Load1
		sm.Load5 = avg.Load5
		sm.Load15 = avg.Load15
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		sm.MemTotal = vm.Total
		sm.MemUsed = vm.Used
		sm.MemPercent = vm.UsedPercent
	}
	if sw, err := mem.SwapMemoryWithContext(ctx); err == nil && sw != nil {
		sm.SwapTotal = sw.Total
		sm.SwapUsed = sw.Used
	}
	if hi, err := host.InfoWithContext(ctx); err == nil && hi != nil {
		sm.UptimeSec = hi.Uptime
		sm.Hostname = hi.Hostname
		sm.Kernel = hi.KernelVersion
		if hi.Platform != "" {
			sm.OSPrettyName = strings.TrimSpace(hi.Platform + " " + hi.PlatformVersion)
		}
	}

	if parts, err := disk.PartitionsWithContext(ctx, false); err == nil {
		for _, p := range parts {
			if isPseudoFS(p.Fstype) {
				continue
			}
			usage, err := disk.UsageWithContext(ctx, p.Mountpoint)
			if err != nil || usage == nil || usage.Total == 0 {
				continue
			}
			sm.Mounts = append(sm.Mounts, proto.MountMetric{
				Mountpoint:  p.Mountpoint,
				Device:      p.Device,
				FSType:      p.Fstype,
				TotalBytes:  usage.Total,
				UsedBytes:   usage.Used,
				UsedPercent: usage.UsedPercent,
			})
		}
	}

	if counters, err := gnet.IOCountersWithContext(ctx, true); err == nil {
		c.mu.Lock()
		for _, ct := range counters {
			if ct.Name == "lo" {
				continue
			}
			var rxRate, txRate float64
			if prev, ok := c.prevNet[ct.Name]; ok {
				dt := now.Sub(prev.ts).Seconds()
				rxRate = ComputeNetRate(prev.rx, ct.BytesRecv, dt)
				txRate = ComputeNetRate(prev.tx, ct.BytesSent, dt)
			}
			c.prevNet[ct.Name] = netPrev{rx: ct.BytesRecv, tx: ct.BytesSent, ts: now}
			sm.Networks = append(sm.Networks, proto.NetMetric{
				Interface:   ct.Name,
				RxBytes:     ct.BytesRecv,
				TxBytes:     ct.BytesSent,
				RxBytesPerS: rxRate,
				TxBytesPerS: txRate,
			})
		}
		c.mu.Unlock()
	}

	return sm, proto.PluginState{
		Status:      proto.StatusOnline,
		CollectedAt: now.Unix(),
	}
}
