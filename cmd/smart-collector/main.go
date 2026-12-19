package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"server-hub/proto"
)

// Offline SMART collector: intentionally contains zero networking imports or calls.
// Accepts NO device paths or arguments from Hub or Agent.

type collectorConfig struct {
	OutputPath      string `yaml:"output_path"`
	AllowUSBBridges bool   `yaml:"allow_usb_bridges"`
}

type commandRunner func(ctx context.Context, name string, args ...string) (stdout []byte, exitCode int, err error)

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return out.Bytes(), exitErr.ExitCode(), nil
		}
		return out.Bytes(), -1, err
	}
	return out.Bytes(), 0, nil
}

type scanOpenOutput struct {
	Devices []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"devices"`
}

type smartctlOutput struct {
	ModelName   string `json:"model_name"`
	SmartStatus *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current float64 `json:"current"`
	} `json:"temperature"`
	PowerOnTime *struct {
		Hours uint64 `json:"hours"`
	} `json:"power_on_time"`
	NVMeLog *struct {
		Temperature  float64 `json:"temperature"`
		PowerOnHours uint64  `json:"power_on_hours"`
	} `json:"nvme_smart_health_information_log"`
}

type collector struct {
	runner          commandRunner
	sysBlockDir     string
	allowUSBBridges bool
	outputPath      string
	nowFn           func() time.Time
}

func isAllowedDiskPath(dev string) bool {
	if !strings.HasPrefix(dev, "/dev/") {
		return false
	}
	base := filepath.Base(dev)
	return strings.HasPrefix(base, "sd") || strings.HasPrefix(base, "nvme") || strings.HasPrefix(base, "hd")
}

func (c *collector) isUSBDevice(dev string) bool {
	base := filepath.Base(dev)
	link, err := os.Readlink(filepath.Join(c.sysBlockDir, base))
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(link), "/usb")
}

func loadPreviousReport(path string) map[string]proto.DiskSMARTMetric {
	out := make(map[string]proto.DiskSMARTMetric)
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var prev proto.SMARTReportFile
	if err := json.Unmarshal(raw, &prev); err != nil {
		return out
	}
	for _, d := range prev.Disks {
		out[d.Device] = d
	}
	return out
}

func atomicWrite0644(dest string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".smart-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (c *collector) collect(ctx context.Context) (*proto.SMARTReportFile, error) {
	runner := c.runner
	if runner == nil {
		runner = defaultRunner
	}
	if c.sysBlockDir == "" {
		c.sysBlockDir = "/sys/block"
	}
	if c.nowFn == nil {
		c.nowFn = time.Now
	}

	now := c.nowFn().Unix()
	prevMap := loadPreviousReport(c.outputPath)

	scanBytes, _, err := runner(ctx, "smartctl", "--scan-open", "-j")
	if err != nil {
		return nil, fmt.Errorf("smartctl --scan-open: %w", err)
	}
	var scan scanOpenOutput
	if err := json.Unmarshal(scanBytes, &scan); err != nil {
		return nil, fmt.Errorf("parse smartctl scan JSON: %w", err)
	}

	report := &proto.SMARTReportFile{
		Version:     1,
		CollectedAt: now,
		Disks:       make([]proto.DiskSMARTMetric, 0, len(scan.Devices)),
	}

	seen := make(map[string]struct{})
	for _, dev := range scan.Devices {
		if !isAllowedDiskPath(dev.Name) {
			continue
		}
		if _, dup := seen[dev.Name]; dup {
			continue
		}
		seen[dev.Name] = struct{}{}

		prev := prevMap[dev.Name]
		devType := strings.ToLower(strings.TrimSpace(dev.Type))
		isUSB := c.isUSBDevice(dev.Name) || strings.Contains(devType, "usb")

		if isUSB && !c.allowUSBBridges {
			metric := prev
			metric.Device = dev.Name
			metric.DeviceType = "usb"
			metric.StandbySafe = false
			metric.State = "standby"
			metric.Error = "USB bridge skipped to avoid unintended wake (set allow_usb_bridges: true after hardware test)"
			report.Disks = append(report.Disks, metric)
			continue
		}

		args := []string{"-n", "standby", "-j", "-i", "-A", "-H"}
		if dev.Type != "" {
			args = append(args, "-d", dev.Type)
		}
		args = append(args, dev.Name)

		out, exitCode, runErr := runner(ctx, "smartctl", args...)
		// Bit 1 (value 2) in smartctl exit bitmask indicates device is in STANDBY/SLEEP mode.
		if exitCode >= 0 && (exitCode&2) != 0 {
			metric := prev
			metric.Device = dev.Name
			if devType != "" {
				metric.DeviceType = devType
			}
			metric.State = "standby"
			metric.StandbySafe = !isUSB
			metric.Error = ""
			report.Disks = append(report.Disks, metric)
			continue
		}
		if runErr != nil {
			metric := prev
			metric.Device = dev.Name
			metric.DeviceType = devType
			metric.State = "error"
			metric.StandbySafe = !isUSB
			metric.Error = runErr.Error()
			report.Disks = append(report.Disks, metric)
			continue
		}

		var parsed smartctlOutput
		if err := json.Unmarshal(out, &parsed); err != nil {
			metric := prev
			metric.Device = dev.Name
			metric.DeviceType = devType
			metric.State = "error"
			metric.StandbySafe = !isUSB
			metric.Error = fmt.Sprintf("parse SMART JSON: %v", err)
			report.Disks = append(report.Disks, metric)
			continue
		}

		metric := proto.DiskSMARTMetric{
			Device:        dev.Name,
			Model:         parsed.ModelName,
			DeviceType:    devType,
			State:         "active",
			StandbySafe:   !isUSB,
			LastSuccessAt: now,
		}
		if parsed.SmartStatus != nil {
			p := parsed.SmartStatus.Passed
			metric.HealthPassed = &p
		}
		if parsed.Temperature != nil {
			t := parsed.Temperature.Current
			metric.TempC = &t
		} else if parsed.NVMeLog != nil {
			t := parsed.NVMeLog.Temperature
			metric.TempC = &t
		}
		if parsed.PowerOnTime != nil {
			h := parsed.PowerOnTime.Hours
			metric.PowerOnHours = &h
		} else if parsed.NVMeLog != nil {
			h := parsed.NVMeLog.PowerOnHours
			metric.PowerOnHours = &h
		}
		report.Disks = append(report.Disks, metric)
	}

	return report, nil
}

func main() {
	cfgPath := flag.String("config", "/etc/server-hub/smart-collector.yaml", "Optional local YAML configuration")
	outPath := flag.String("output", "/run/server-hub/smart.json", "Output path for read-only SMART JSON")
	flag.Parse()

	cfg := collectorConfig{OutputPath: *outPath}
	if raw, err := os.ReadFile(*cfgPath); err == nil {
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			log.Fatalf("parse smart-collector config %q: %v", *cfgPath, err)
		}
		if cfg.OutputPath == "" {
			cfg.OutputPath = *outPath
		}
	}

	col := &collector{
		runner:          defaultRunner,
		sysBlockDir:     "/sys/block",
		allowUSBBridges: cfg.AllowUSBBridges,
		outputPath:      cfg.OutputPath,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	report, err := col.collect(ctx)
	if err != nil {
		log.Fatalf("smart-collector failed: %v", err)
	}

	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		log.Fatalf("marshal smart report: %v", err)
	}
	if err := atomicWrite0644(cfg.OutputPath, append(raw, '\n')); err != nil {
		log.Fatalf("write %s: %v", cfg.OutputPath, err)
	}
}
