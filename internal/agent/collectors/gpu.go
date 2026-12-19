package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"server-hub/proto"
)

// CommandRunner abstracts executing nvidia-smi for deterministic unit testing.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}

// GPUCollector collects per-GPU metrics keyed by immutable GPU UUID and redacted process summaries.
// By default it NEVER reads /proc/<pid>/cmdline and NEVER reads /proc/<pid>/environ.
type GPUCollector struct {
	Runner           CommandRunner
	ProcFSRoot       string
	AllowCmdline     bool
	CmdlineAllowlist []string
	ClockTicksPerSec uint64
}

func NewGPUCollector(allowCmdline bool, allowlist []string) *GPUCollector {
	return &GPUCollector{
		Runner:           defaultExecRunner,
		ProcFSRoot:       "/proc",
		AllowCmdline:     allowCmdline,
		CmdlineAllowlist: allowlist,
		ClockTicksPerSec: 100, // standard Linux USER_HZ
	}
}

func parseFloatCSV(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "" || s == "[N/A]" || s == "N/A" || s == "[Not Supported]" {
		return 0
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return v
}

func parseUintCSV(s string) uint64 {
	return uint64(parseFloatCSV(s))
}

func (g *GPUCollector) readUptimeSec() uint64 {
	raw, err := os.ReadFile(filepath.Join(g.ProcFSRoot, "uptime"))
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return uint64(v)
}

func (g *GPUCollector) inspectProcess(pid int32, uptimeSec uint64) (comm string, runtimeSec uint64, visibility string, cmdArgs []string) {
	pidDir := filepath.Join(g.ProcFSRoot, strconv.Itoa(int(pid)))

	commRaw, err := os.ReadFile(filepath.Join(pidDir, "comm"))
	if err != nil {
		// Do not elevate privileges to read other users' process metadata.
		return "", 0, "hidden", nil
	}
	comm = strings.TrimSpace(string(commRaw))
	visibility = "visible"

	if statRaw, err := os.ReadFile(filepath.Join(pidDir, "stat")); err == nil && uptimeSec > 0 && g.ClockTicksPerSec > 0 {
		statStr := string(statRaw)
		if closeParen := strings.LastIndexByte(statStr, ')'); closeParen != -1 && closeParen+2 < len(statStr) {
			fields := strings.Fields(statStr[closeParen+2:])
			// Field 22 (1-indexed) is starttime; after "(comm) " field 3 is index 0, so index 19.
			if len(fields) > 19 {
				if startTicks, err := strconv.ParseUint(fields[19], 10, 64); err == nil {
					startSec := startTicks / g.ClockTicksPerSec
					if uptimeSec >= startSec {
						runtimeSec = uptimeSec - startSec
					}
				}
			}
		}
	}

	// Strictly opt-in only, filtered against local allowlist; NEVER read /proc/<pid>/environ.
	if g.AllowCmdline && len(g.CmdlineAllowlist) > 0 {
		if raw, err := os.ReadFile(filepath.Join(pidDir, "cmdline")); err == nil {
			parts := bytes.Split(raw, []byte{0})
			allow := make(map[string]struct{}, len(g.CmdlineAllowlist))
			for _, a := range g.CmdlineAllowlist {
				allow[a] = struct{}{}
			}
			for _, p := range parts {
				s := string(p)
				if _, ok := allow[s]; ok {
					cmdArgs = append(cmdArgs, s)
				}
			}
		}
	}

	return comm, runtimeSec, visibility, cmdArgs
}

func (g *GPUCollector) Collect(ctx context.Context, includeProcesses bool, now time.Time) ([]proto.GPUMetric, proto.PluginState) {
	runner := g.Runner
	if runner == nil {
		runner = defaultExecRunner
	}
	if g.ProcFSRoot == "" {
		g.ProcFSRoot = "/proc"
	}
	if g.ClockTicksPerSec == 0 {
		g.ClockTicksPerSec = 100
	}

	out, err := runner(
		ctx,
		"nvidia-smi",
		"--query-gpu=uuid,name,utilization.gpu,memory.total,memory.used,temperature.gpu,power.draw,power.limit",
		"--format=csv,noheader,nounits",
	)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, proto.PluginState{Status: proto.StatusUnavailable, Message: "nvidia-smi not found", CollectedAt: now.Unix()}
		}
		return nil, proto.PluginState{Status: proto.StatusPluginError, Message: fmt.Sprintf("nvidia-smi failed: %v", err), CollectedAt: now.Unix()}
	}

	var gpus []proto.GPUMetric
	byUUID := make(map[string]int)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, ",")
		if len(cols) < 8 {
			continue
		}
		uuid := strings.TrimSpace(cols[0])
		if uuid == "" {
			continue
		}
		metric := proto.GPUMetric{
			UUID:        uuid,
			Name:        strings.TrimSpace(cols[1]),
			UtilPercent: parseFloatCSV(cols[2]),
			MemTotalMiB: parseUintCSV(cols[3]),
			MemUsedMiB:  parseUintCSV(cols[4]),
			TempC:       parseFloatCSV(cols[5]),
			PowerW:      parseFloatCSV(cols[6]),
			PowerLimitW: parseFloatCSV(cols[7]),
		}
		byUUID[uuid] = len(gpus)
		gpus = append(gpus, metric)
	}

	if includeProcesses && len(gpus) > 0 {
		procOut, pErr := runner(
			ctx,
			"nvidia-smi",
			"--query-compute-apps=gpu_uuid,pid,used_gpu_memory",
			"--format=csv,noheader,nounits",
		)
		if pErr == nil {
			uptimeSec := g.readUptimeSec()
			for _, line := range strings.Split(strings.TrimSpace(string(procOut)), "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				cols := strings.Split(line, ",")
				if len(cols) < 3 {
					continue
				}
				uuid := strings.TrimSpace(cols[0])
				idx, ok := byUUID[uuid]
				if !ok {
					continue
				}
				pid64, err := strconv.ParseInt(strings.TrimSpace(cols[1]), 10, 32)
				if err != nil || pid64 <= 0 {
					continue
				}
				pid := int32(pid64)
				usedMiB := parseUintCSV(cols[2])
				comm, runtimeSec, visibility, cmdArgs := g.inspectProcess(pid, uptimeSec)
				gpus[idx].Processes = append(gpus[idx].Processes, proto.GPUProcessSummary{
					PID:         pid,
					Comm:        comm,
					UsedMemMiB:  usedMiB,
					RuntimeSec:  runtimeSec,
					Visibility:  visibility,
					CmdlineArgs: cmdArgs,
				})
			}
		}
	}

	return gpus, proto.PluginState{Status: proto.StatusOnline, CollectedAt: now.Unix()}
}
