package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"server-hub/proto"
)

var (
	mdHeaderRe = regexp.MustCompile(`^(md\d+)\s*:\s*(\S+)\s+(\S+)`)
	mdRatioRe  = regexp.MustCompile(`\[(\d+)/(\d+)\]`)
)

// NASCollector reads the offline root smart-collector JSON file, /proc/mdstat, and optional read-only zpool status.
type NASCollector struct {
	SmartFilePath  string
	SmartAvailable bool
	StaleAfter     time.Duration
	ProcMDStatPath string
	Runner         CommandRunner
}

func NewNASCollector(smartFilePath string, smartAvailable bool, staleAfter time.Duration) *NASCollector {
	if smartFilePath == "" {
		smartFilePath = "/run/server-hub/smart.json"
	}
	if staleAfter <= 0 {
		staleAfter = 45 * time.Minute
	}
	return &NASCollector{
		SmartFilePath:  smartFilePath,
		SmartAvailable: smartAvailable,
		StaleAfter:     staleAfter,
		ProcMDStatPath: "/proc/mdstat",
		Runner:         defaultExecRunner,
	}
}

func ParseMDStat(raw string) []proto.RAIDArrayMetric {
	var arrays []proto.RAIDArrayMetric
	lines := strings.Split(raw, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		m := mdHeaderRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		arr := proto.RAIDArrayMetric{
			Name:  m[1],
			State: m[2],
			Level: m[3],
		}
		if i+1 < len(lines) {
			next := strings.TrimSpace(lines[i+1])
			if rm := mdRatioRe.FindStringSubmatch(next); rm != nil {
				arr.TotalDisks, _ = strconv.Atoi(rm[1])
				arr.ActiveDisks, _ = strconv.Atoi(rm[2])
			}
		}
		if i+2 < len(lines) {
			syncLine := strings.TrimSpace(lines[i+2])
			if strings.Contains(syncLine, "recovery") || strings.Contains(syncLine, "resync") || strings.Contains(syncLine, "check") {
				arr.SyncAction = syncLine
			}
		}
		arrays = append(arrays, arr)
	}
	return arrays
}

func ParseZPoolList(raw string) []proto.ZFSPoolMetric {
	var pools []proto.ZFSPoolMetric
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 5 {
			continue
		}
		size, _ := strconv.ParseUint(strings.TrimSpace(cols[1]), 10, 64)
		alloc, _ := strconv.ParseUint(strings.TrimSpace(cols[2]), 10, 64)
		free, _ := strconv.ParseUint(strings.TrimSpace(cols[3]), 10, 64)
		pools = append(pools, proto.ZFSPoolMetric{
			Name:       strings.TrimSpace(cols[0]),
			SizeBytes:  size,
			AllocBytes: alloc,
			FreeBytes:  free,
			Health:     strings.TrimSpace(cols[4]),
		})
	}
	return pools
}

func (c *NASCollector) Collect(ctx context.Context, now time.Time) (*proto.NASMetrics, proto.PluginState) {
	nm := &proto.NASMetrics{}
	pluginState := proto.PluginState{Status: proto.StatusOnline, CollectedAt: now.Unix()}

	if !c.SmartAvailable {
		nm.SmartStatus = proto.StatusUnavailable
		pluginState.Status = proto.StatusUnavailable
		pluginState.Message = "SMART collector unavailable in rootless user mode"
	} else {
		raw, err := os.ReadFile(c.SmartFilePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				nm.SmartStatus = proto.StatusUnavailable
				pluginState.Status = proto.StatusUnavailable
				pluginState.Message = fmt.Sprintf("SMART report file %s not found", c.SmartFilePath)
			} else {
				nm.SmartStatus = proto.StatusPluginError
				pluginState.Status = proto.StatusPluginError
				pluginState.Message = fmt.Sprintf("read SMART file: %v", err)
			}
		} else {
			var file proto.SMARTReportFile
			if err := json.Unmarshal(raw, &file); err != nil {
				nm.SmartStatus = proto.StatusPluginError
				pluginState.Status = proto.StatusPluginError
				pluginState.Message = fmt.Sprintf("parse SMART JSON: %v", err)
			} else {
				nm.SmartCollectedAt = file.CollectedAt
				nm.Disks = file.Disks
				age := now.Unix() - file.CollectedAt
				if file.CollectedAt <= 0 || age > int64(c.StaleAfter.Seconds()) {
					nm.SmartStatus = proto.StatusStale
					pluginState.Status = proto.StatusStale
					pluginState.Message = fmt.Sprintf("SMART data is stale (age %ds > %ds)", age, int64(c.StaleAfter.Seconds()))
				} else {
					nm.SmartStatus = proto.StatusOnline
				}
				pluginState.CollectedAt = file.CollectedAt
			}
		}
	}

	if c.ProcMDStatPath != "" {
		if mdRaw, err := os.ReadFile(c.ProcMDStatPath); err == nil {
			nm.RAIDArrays = ParseMDStat(string(mdRaw))
		}
	}

	runner := c.Runner
	if runner == nil {
		runner = defaultExecRunner
	}
	if zOut, err := runner(ctx, "zpool", "list", "-H", "-p", "-o", "name,size,alloc,free,health"); err == nil {
		nm.ZFSPools = ParseZPoolList(string(zOut))
	} else if !errors.Is(err, exec.ErrNotFound) {
		// Non-missing zpool error is logged in message only if SMART was healthy.
		if pluginState.Status == proto.StatusOnline {
			pluginState.Message = "zpool unavailable"
		}
	}

	return nm, pluginState
}
