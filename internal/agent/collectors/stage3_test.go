package collectors

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"server-hub/proto"
)

func TestNASCollectorOnlineStaleUnavailableAndRAIDZFS(t *testing.T) {
	tmp := t.TempDir()
	smartPath := filepath.Join(tmp, "smart.json")
	mdPath := filepath.Join(tmp, "mdstat")
	now := time.Unix(1797650000, 0)

	_ = os.WriteFile(mdPath, []byte(`Personalities : [raid1]
md0 : active raid1 sda1[0] sdb1[1]
      7813894144 blocks super 1.2 [2/2] [UU]
      bitmap: 1/59 pages [4KB], 65536KB chunk
`), 0644)

	temp := 34.0
	fresh, _ := json.Marshal(proto.SMARTReportFile{
		Version:     1,
		CollectedAt: now.Add(-5 * time.Minute).Unix(),
		Disks: []proto.DiskSMARTMetric{
			{Device: "/dev/sda", Model: "IronWolf", State: "active", TempC: &temp, LastSuccessAt: now.Add(-5 * time.Minute).Unix()},
		},
	})
	_ = os.WriteFile(smartPath, fresh, 0644)

	col := NewNASCollector(smartPath, true, 45*time.Minute)
	col.ProcMDStatPath = mdPath
	col.Runner = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "zpool" {
			return []byte("tank\t16000000000000\t4000000000000\t12000000000000\tONLINE\n"), nil
		}
		return nil, exec.ErrNotFound
	}

	nm, st := col.Collect(context.Background(), now)
	if nm.SmartStatus != proto.StatusOnline || st.Status != proto.StatusOnline {
		t.Fatalf("expected online SMART, got nas=%s plugin=%s", nm.SmartStatus, st.Status)
	}
	if len(nm.RAIDArrays) != 1 || nm.RAIDArrays[0].Name != "md0" || nm.RAIDArrays[0].ActiveDisks != 2 {
		t.Fatalf("unexpected RAID parse: %+v", nm.RAIDArrays)
	}
	if len(nm.ZFSPools) != 1 || nm.ZFSPools[0].Name != "tank" || nm.ZFSPools[0].Health != "ONLINE" {
		t.Fatalf("unexpected ZFS parse: %+v", nm.ZFSPools)
	}

	// Age SMART file past StaleAfter -> must become stale!
	nmStale, stStale := col.Collect(context.Background(), now.Add(60*time.Minute))
	if nmStale.SmartStatus != proto.StatusStale || stStale.Status != proto.StatusStale {
		t.Fatalf("expected stale SMART, got nas=%s plugin=%s", nmStale.SmartStatus, stStale.Status)
	}

	// Rootless user mode -> unavailable!
	colUser := NewNASCollector(smartPath, false, 45*time.Minute)
	nmUser, stUser := colUser.Collect(context.Background(), now)
	if nmUser.SmartStatus != proto.StatusUnavailable || stUser.Status != proto.StatusUnavailable {
		t.Fatalf("expected unavailable SMART in user mode, got nas=%s plugin=%s", nmUser.SmartStatus, stUser.Status)
	}
}

func TestDockerROCollectorGetOnlyAndBlocksUnixSocket(t *testing.T) {
	// Reject direct unix:// socket or raw path.
	for _, bad := range []string{"unix:///var/run/docker.sock", "/var/run/docker.sock"} {
		col := NewDockerROCollector(bad)
		if _, st := col.Collect(context.Background(), time.Now()); st.Status != proto.StatusPluginError {
			t.Fatalf("expected plugin_error refusing %q, got %+v", bad, st)
		}
	}

	// Valid read-only HTTP proxy works via GET only and enriches RestartCount, CPU %, and Memory.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/containers/json":
			_, _ = w.Write([]byte(`[
				{"Id":"abcdef1234567890","Names":["/plex"],"Image":"lscr.io/linuxserver/plex","State":"running","Status":"Up 2 days","Created":1797600000},
				{"Id":"1111222233334444","Names":["/backup"],"Image":"alpine","State":"exited","Status":"Exited (0)","Created":1797600001}
			]`))
		case "/containers/abcdef1234567890/json":
			_, _ = w.Write([]byte(`{"RestartCount":3}`))
		case "/containers/abcdef1234567890/stats":
			_, _ = w.Write([]byte(`{
				"cpu_stats":{"cpu_usage":{"total_usage":200000000,"percpu_usage":[100,100]},"system_cpu_usage":1000000000,"online_cpus":2},
				"precpu_stats":{"cpu_usage":{"total_usage":100000000},"system_cpu_usage":500000000},
				"memory_stats":{"usage":536870912,"limit":2147483648,"stats":{"inactive_file":134217728}}
			}`))
		case "/containers/1111222233334444/json":
			// Simulate restricted inspect endpoint -> graceful degradation.
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	col := NewDockerROCollector(srv.URL)
	dm, st := col.Collect(context.Background(), time.Now())
	if st.Status != proto.StatusOnline {
		t.Fatalf("expected online docker state, got %+v", st)
	}
	if len(dm.Containers) != 2 {
		t.Fatalf("expected 2 containers, got %d", len(dm.Containers))
	}
	plex := dm.Containers[0]
	if plex.ID != "abcdef123456" || plex.Name != "plex" || plex.RestartCount != 3 {
		t.Fatalf("unexpected plex container: %+v", plex)
	}
	if plex.CPUPercent < 39.9 || plex.CPUPercent > 40.1 {
		t.Fatalf("expected CPU ~40%%, got %f", plex.CPUPercent)
	}
	if plex.MemUsageBytes != 402653184 || plex.MemLimitBytes != 2147483648 {
		t.Fatalf("unexpected memory stats: used=%d limit=%d", plex.MemUsageBytes, plex.MemLimitBytes)
	}
}
