package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"server-hub/proto"
)

const (
	dockerMaxContainers   = 64
	dockerStatsWorkers    = 4
	dockerDetailTimeout   = 2 * time.Second
)

// DockerROCollector queries a read-only docker-socket-proxy over HTTP GET only.
// Direct Unix socket access (/var/run/docker.sock or unix://) is strictly refused.
type DockerROCollector struct {
	ProxyURL   string
	HTTPClient *http.Client
}

func NewDockerROCollector(proxyURL string) *DockerROCollector {
	return &DockerROCollector{
		ProxyURL: strings.TrimSpace(proxyURL),
		HTTPClient: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("redirects disabled")
			},
		},
	}
}

type dockerAPIContainer struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	State   string   `json:"State"`
	Status  string   `json:"Status"`
	Created int64    `json:"Created"`
}

type dockerInspectResponse struct {
	RestartCount int `json:"RestartCount"`
}

type dockerStatsResponse struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage  uint64   `json:"total_usage"`
			PercpuUsage []uint64 `json:"percpu_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs     uint64 `json:"online_cpus"`
	} `json:"cpu_stats"`
	PreCPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
	} `json:"precpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
}

func computeDockerCPUPercent(st dockerStatsResponse) float64 {
	if st.CPUStats.CPUUsage.TotalUsage <= st.PreCPUStats.CPUUsage.TotalUsage ||
		st.CPUStats.SystemCPUUsage <= st.PreCPUStats.SystemCPUUsage {
		return 0
	}
	cpuDelta := float64(st.CPUStats.CPUUsage.TotalUsage - st.PreCPUStats.CPUUsage.TotalUsage)
	sysDelta := float64(st.CPUStats.SystemCPUUsage - st.PreCPUStats.SystemCPUUsage)
	cpus := st.CPUStats.OnlineCPUs
	if cpus == 0 {
		cpus = uint64(len(st.CPUStats.CPUUsage.PercpuUsage))
	}
	if cpus == 0 {
		cpus = 1
	}
	return (cpuDelta / sysDelta) * float64(cpus) * 100.0
}

func computeDockerMemoryUsage(st dockerStatsResponse) (used, limit uint64) {
	limit = st.MemoryStats.Limit
	used = st.MemoryStats.Usage
	if used == 0 {
		return 0, limit
	}
	if inactiveFile, ok := st.MemoryStats.Stats["inactive_file"]; ok && inactiveFile < used {
		used -= inactiveFile
	} else if cache, ok := st.MemoryStats.Stats["cache"]; ok && cache < used {
		used -= cache
	}
	return used, limit
}

func (c *DockerROCollector) getJSON(ctx context.Context, client *http.Client, endpoint string, dst any) error {
	reqCtx, cancel := context.WithTimeout(ctx, dockerDetailTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func (c *DockerROCollector) Collect(ctx context.Context, now time.Time) (*proto.DockerMetrics, proto.PluginState) {
	if c.ProxyURL == "" {
		return nil, proto.PluginState{
			Status:      proto.StatusUnavailable,
			Message:     "docker_proxy_url not configured",
			CollectedAt: now.Unix(),
		}
	}

	u, err := url.Parse(c.ProxyURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, proto.PluginState{
			Status:      proto.StatusPluginError,
			Message:     "refusing non-HTTP docker source (direct docker.sock is prohibited; use read-only docker-socket-proxy)",
			CollectedAt: now.Unix(),
		}
	}

	base := strings.TrimSuffix(c.ProxyURL, "/")
	endpoint := base + "/containers/json?all=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, proto.PluginState{Status: proto.StatusPluginError, Message: err.Error(), CollectedAt: now.Unix()}
	}

	client := c.HTTPClient
	if client == nil {
		client = NewDockerROCollector(c.ProxyURL).HTTPClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, proto.PluginState{Status: proto.StatusPluginError, Message: fmt.Sprintf("docker proxy error: %v", err), CollectedAt: now.Unix()}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, proto.PluginState{Status: proto.StatusPluginError, Message: fmt.Sprintf("docker proxy HTTP %d", resp.StatusCode), CollectedAt: now.Unix()}
	}

	var raw []dockerAPIContainer
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, proto.PluginState{Status: proto.StatusPluginError, Message: fmt.Sprintf("decode docker JSON: %v", err), CollectedAt: now.Unix()}
	}
	if len(raw) > dockerMaxContainers {
		raw = raw[:dockerMaxContainers]
	}

	dm := &proto.DockerMetrics{Containers: make([]proto.DockerContainerSummary, len(raw))}
	sem := make(chan struct{}, dockerStatsWorkers)
	var wg sync.WaitGroup

	for i, ct := range raw {
		shortID := ct.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := ""
		if len(ct.Names) > 0 {
			name = strings.TrimPrefix(ct.Names[0], "/")
		}
		dm.Containers[i] = proto.DockerContainerSummary{
			ID:      shortID,
			Name:    name,
			Image:   ct.Image,
			State:   ct.State,
			Status:  ct.Status,
			Created: ct.Created,
		}

		if ct.ID == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, fullID, state string) {
			defer wg.Done()
			defer func() { <-sem }()

			escapedID := url.PathEscape(fullID)
			var insp dockerInspectResponse
			if err := c.getJSON(ctx, client, base+"/containers/"+escapedID+"/json", &insp); err == nil {
				dm.Containers[idx].RestartCount = insp.RestartCount
			}
			if state == "running" {
				var st dockerStatsResponse
				if err := c.getJSON(ctx, client, base+"/containers/"+escapedID+"/stats?stream=false", &st); err == nil {
					dm.Containers[idx].CPUPercent = computeDockerCPUPercent(st)
					used, limit := computeDockerMemoryUsage(st)
					dm.Containers[idx].MemUsageBytes = used
					dm.Containers[idx].MemLimitBytes = limit
				}
			}
		}(i, ct.ID, ct.State)
	}
	wg.Wait()

	return dm, proto.PluginState{Status: proto.StatusOnline, CollectedAt: now.Unix()}
}
