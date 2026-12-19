package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSmartCollectorActiveStandbyAndAtomic0644(t *testing.T) {
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "smart.json")
	now := time.Unix(1797645000, 0)

	sdaStandby := false
	col := &collector{
		outputPath:  outPath,
		sysBlockDir: filepath.Join(tmp, "sys-block"),
		nowFn:       func() time.Time { return now },
		runner: func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "--scan-open") {
				return []byte(`{"devices":[
					{"name":"/dev/sda","type":"sat"},
					{"name":"/dev/nvme0","type":"nvme"}
				]}`), 0, nil
			}
			if strings.HasSuffix(joined, "/dev/sda") {
				if sdaStandby {
					return []byte(`{"smartctl":{"exit_status":2}}`), 2, nil
				}
				return []byte(`{
					"model_name": "ST8000VN004",
					"smart_status": {"passed": true},
					"temperature": {"current": 36},
					"power_on_time": {"hours": 1234}
				}`), 0, nil
			}
			if strings.HasSuffix(joined, "/dev/nvme0") {
				return []byte(`{
					"model_name": "WD_BLACK SN850X",
					"smart_status": {"passed": true},
					"nvme_smart_health_information_log": {"temperature": 41, "power_on_hours": 500}
				}`), 0, nil
			}
			return nil, 1, nil
		},
	}

	// Pass 1: both disks active.
	r1, err := col.collect(context.Background())
	if err != nil {
		t.Fatalf("collect 1 failed: %v", err)
	}
	raw1, _ := json.Marshal(r1)
	if err := atomicWrite0644(outPath, raw1); err != nil {
		t.Fatalf("write report 1: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("expected 0644 output file, got err=%v mode=%o", err, info.Mode().Perm())
	}
	if len(r1.Disks) != 2 || r1.Disks[0].State != "active" || *r1.Disks[0].TempC != 36 {
		t.Fatalf("unexpected pass 1 disks: %+v", r1.Disks)
	}
	if r1.Disks[1].State != "active" || *r1.Disks[1].TempC != 41 || *r1.Disks[1].PowerOnHours != 500 {
		t.Fatalf("unexpected nvme disk: %+v", r1.Disks[1])
	}

	// Pass 2: /dev/sda enters standby (exit code 2) -> must preserve previous TempC & LastSuccessAt!
	sdaStandby = true
	now = now.Add(20 * time.Minute)
	r2, err := col.collect(context.Background())
	if err != nil {
		t.Fatalf("collect 2 failed: %v", err)
	}
	sda := r2.Disks[0]
	if sda.State != "standby" {
		t.Fatalf("expected sda standby, got %s", sda.State)
	}
	if sda.TempC == nil || *sda.TempC != 36 || sda.LastSuccessAt != 1797645000 {
		t.Fatalf("standby disk lost previous cached values: %+v", sda)
	}
	if sda.Model != "ST8000VN004" || sda.PowerOnHours == nil || *sda.PowerOnHours != 1234 {
		t.Fatalf("standby disk lost model/power_on_hours: %+v", sda)
	}
}
