package proto

// ProtocolVersion is the current monitoring & registration protocol version.
const ProtocolVersion = 1

const (
	StatusOnline      = "online"
	StatusOffline     = "offline"
	StatusPluginError = "plugin_error"
	StatusStale       = "stale"
	StatusUnavailable = "unavailable"
)

const (
	SSHModeDisabled    = "disabled"
	SSHModeDirectTCP   = "direct_tcp"
	SSHModeAgentTunnel = "agent_tunnel"
)

// MountMetric reports filesystem capacity for a mount point.
type MountMetric struct {
	Mountpoint  string  `json:"mountpoint"`
	Device      string  `json:"device"`
	FSType      string  `json:"fstype"`
	TotalBytes  uint64  `json:"total_bytes"`
	UsedBytes   uint64  `json:"used_bytes"`
	UsedPercent float64 `json:"used_percent"`
}

// NetMetric reports cumulative network interface counters and computed rates.
type NetMetric struct {
	Interface   string  `json:"interface"`
	RxBytes     uint64  `json:"rx_bytes"`
	TxBytes     uint64  `json:"tx_bytes"`
	RxBytesPerS float64 `json:"rx_bytes_per_s"`
	TxBytesPerS float64 `json:"tx_bytes_per_s"`
}

// SysMetrics holds host-level read-only system metrics.
type SysMetrics struct {
	CPUPercent   float64       `json:"cpu_percent"`
	Load1        float64       `json:"load1"`
	Load5        float64       `json:"load5"`
	Load15       float64       `json:"load15"`
	MemTotal     uint64        `json:"mem_total"`
	MemUsed      uint64        `json:"mem_used"`
	MemPercent   float64       `json:"mem_percent"`
	SwapTotal    uint64        `json:"swap_total"`
	SwapUsed     uint64        `json:"swap_used"`
	UptimeSec    uint64        `json:"uptime_sec"`
	Mounts       []MountMetric `json:"mounts,omitempty"`
	Networks     []NetMetric   `json:"networks,omitempty"`
	Hostname     string        `json:"hostname,omitempty"`
	Kernel       string        `json:"kernel,omitempty"`
	OSPrettyName string        `json:"os_pretty_name,omitempty"`
}

// GPUProcessSummary reports a redacted view of a GPU compute process.
// CmdlineArgs is omitted by default and stripped server-side in Stage 2.
type GPUProcessSummary struct {
	PID         int32    `json:"pid"`
	Comm        string   `json:"comm"`
	UsedMemMiB  uint64   `json:"used_mem_mib"`
	RuntimeSec  uint64   `json:"runtime_sec"`
	Username    string   `json:"username,omitempty"`
	Visibility  string   `json:"visibility"` // "visible" or "hidden"
	CmdlineArgs []string `json:"cmdline_args,omitempty"`
}

// GPUMetric reports per-device telemetry keyed strictly by immutable GPU UUID.
type GPUMetric struct {
	UUID        string              `json:"uuid"`
	Name        string              `json:"name"`
	UtilPercent float64             `json:"util_percent"`
	MemTotalMiB uint64              `json:"mem_total_mib"`
	MemUsedMiB  uint64              `json:"mem_used_mib"`
	TempC       float64             `json:"temp_c"`
	PowerW      float64             `json:"power_w"`
	PowerLimitW float64             `json:"power_limit_w"`
	Processes   []GPUProcessSummary `json:"processes,omitempty"`
}

// PluginState reports the health of an individual collector plugin.
type PluginState struct {
	Status      string `json:"status"` // online / plugin_error / stale / unavailable
	Message     string `json:"message,omitempty"`
	CollectedAt int64  `json:"collected_at,omitempty"`
}

// DiskSMARTMetric holds one physical disk's SMART status written offline by root systemd timer.
type DiskSMARTMetric struct {
	Device        string   `json:"device"`
	Model         string   `json:"model,omitempty"`
	DeviceType    string   `json:"device_type,omitempty"` // nvme / sat / ata / scsi / usb
	State         string   `json:"state"`                 // active / standby / error
	StandbySafe   bool     `json:"standby_safe"`
	HealthPassed  *bool    `json:"health_passed,omitempty"`
	TempC         *float64 `json:"temp_c,omitempty"`
	PowerOnHours  *uint64  `json:"power_on_hours,omitempty"`
	LastSuccessAt int64    `json:"last_success_at,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// SMARTReportFile is the atomic 0644 JSON document produced by cmd/smart-collector.
type SMARTReportFile struct {
	Version     int               `json:"version"`
	CollectedAt int64             `json:"collected_at"`
	Disks       []DiskSMARTMetric `json:"disks"`
}

// RAIDArrayMetric describes a Linux mdadm RAID array parsed from /proc/mdstat.
type RAIDArrayMetric struct {
	Name        string `json:"name"`
	Level       string `json:"level"`
	State       string `json:"state"`
	ActiveDisks int    `json:"active_disks"`
	TotalDisks  int    `json:"total_disks"`
	SyncAction  string `json:"sync_action,omitempty"`
}

// ZFSPoolMetric describes a ZFS storage pool from read-only `zpool list`.
type ZFSPoolMetric struct {
	Name       string `json:"name"`
	SizeBytes  uint64 `json:"size_bytes"`
	AllocBytes uint64 `json:"alloc_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	Health     string `json:"health"`
}

// NASMetrics aggregates offline SMART, mdadm RAID, and ZFS health.
type NASMetrics struct {
	SmartStatus      string            `json:"smart_status"` // online / stale / unavailable / plugin_error
	SmartCollectedAt int64             `json:"smart_collected_at,omitempty"`
	Disks            []DiskSMARTMetric `json:"disks,omitempty"`
	RAIDArrays       []RAIDArrayMetric `json:"raid_arrays,omitempty"`
	ZFSPools         []ZFSPoolMetric   `json:"zfs_pools,omitempty"`
}

// DockerContainerSummary reports read-only container state and optional stats from docker-socket-proxy.
type DockerContainerSummary struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Image         string  `json:"image"`
	State         string  `json:"state"`
	Status        string  `json:"status"`
	Created       int64   `json:"created"`
	RestartCount  int     `json:"restart_count,omitempty"`
	CPUPercent    float64 `json:"cpu_percent,omitempty"`
	MemUsageBytes uint64  `json:"mem_usage_bytes,omitempty"`
	MemLimitBytes uint64  `json:"mem_limit_bytes,omitempty"`
}

// DockerMetrics holds read-only container inventory.
type DockerMetrics struct {
	Containers []DockerContainerSummary `json:"containers,omitempty"`
}

// TelemetryReport is the periodic read-only snapshot uploaded by an Agent.
type TelemetryReport struct {
	ProtocolVersion int                    `json:"protocol_version"`
	NodeID          string                 `json:"node_id"`
	Timestamp       int64                  `json:"timestamp"`
	Sys             *SysMetrics            `json:"sys,omitempty"`
	GPUs            []GPUMetric            `json:"gpus,omitempty"`
	NAS             *NASMetrics            `json:"nas,omitempty"`
	Docker          *DockerMetrics         `json:"docker,omitempty"`
	Plugins         map[string]PluginState `json:"plugins,omitempty"`
}
