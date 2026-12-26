export type NodeStatus = 'online' | 'offline' | 'plugin_error' | 'stale' | 'unavailable';
export type HistoryRange = '15m' | '6h' | '24h' | '7d' | '30d';

export interface MountMetric {
  mountpoint: string;
  device: string;
  fstype: string;
  total_bytes: number;
  used_bytes: number;
  used_percent: number;
}

export interface NetMetric {
  interface: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_bytes_per_s: number;
  tx_bytes_per_s: number;
}

export interface SysMetrics {
  cpu_percent: number;
  load1: number;
  load5: number;
  load15: number;
  mem_total: number;
  mem_used: number;
  mem_percent: number;
  swap_total: number;
  swap_used: number;
  uptime_sec: number;
  mounts?: MountMetric[];
  networks?: NetMetric[];
  hostname?: string;
  kernel?: string;
  os_pretty_name?: string;
}

export interface GPUProcessSummary {
  pid: number;
  comm: string;
  used_mem_mib: number;
  runtime_sec: number;
  username?: string;
  visibility: 'visible' | 'hidden';
}

export interface GPUMetric {
  uuid: string;
  name: string;
  util_percent: number;
  mem_total_mib: number;
  mem_used_mib: number;
  temp_c: number;
  power_w: number;
  power_limit_w: number;
  processes?: GPUProcessSummary[];
}

export interface DiskSMARTMetric {
  device: string;
  model?: string;
  device_type?: string;
  state: 'active' | 'standby' | 'error';
  standby_safe: boolean;
  health_passed?: boolean;
  temp_c?: number;
  power_on_hours?: number;
  last_success_at?: number;
  error?: string;
}

export interface RAIDArrayMetric {
  name: string;
  level: string;
  state: string;
  active_disks: number;
  total_disks: number;
  sync_action?: string;
}

export interface ZFSPoolMetric {
  name: string;
  size_bytes: number;
  alloc_bytes: number;
  free_bytes: number;
  health: string;
}

export interface NASMetrics {
  smart_status: string;
  smart_collected_at?: number;
  disks?: DiskSMARTMetric[];
  raid_arrays?: RAIDArrayMetric[];
  zfs_pools?: ZFSPoolMetric[];
}

export interface DockerContainerSummary {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  created: number;
  restart_count?: number;
  cpu_percent?: number;
  mem_usage_bytes?: number;
  mem_limit_bytes?: number;
}

export interface DockerMetrics {
  containers?: DockerContainerSummary[];
}

export interface PluginState {
  status: string;
  message?: string;
  collected_at?: number;
}

export interface TelemetryReport {
  protocol_version: number;
  node_id: string;
  timestamp: number;
  sys?: SysMetrics;
  gpus?: GPUMetric[];
  nas?: NASMetrics;
  docker?: DockerMetrics;
  plugins?: Record<string, PluginState>;
}

export type TrafficBillingMode = 'tx_only' | 'rx_only' | 'both' | 'max';

export interface TrafficSummary {
  enabled: boolean;
  cycle_key: string;
  start_day: string;
  end_day: string;
  days_total: number;
  days_elapsed: number;
  days_remaining: number;
  billing_mode: TrafficBillingMode;
  iface_filter: string;
  matched_interfaces?: string[];
  rx_bytes: number;
  tx_bytes: number;
  offset_bytes: number;
  billed_bytes: number;
  quota_bytes: number;
  quota_gb: number;
  used_percent: number;
  projected_bytes: number;
  warn_percent: number;
  crit_percent: number;
}

export interface TrafficDailyPoint {
  day: string;
  rx_bytes: number;
  tx_bytes: number;
  billed_bytes: number;
}

export interface TrafficMonthlyPoint {
  cycle_key: string;
  start_day: string;
  end_day: string;
  rx_bytes: number;
  tx_bytes: number;
  offset_bytes: number;
  billed_bytes: number;
}

export interface NodeTrafficResponse {
  node_id: string;
  summary: TrafficSummary;
  available_interfaces: string[];
  daily: TrafficDailyPoint[];
  monthly: TrafficMonthlyPoint[];
}

export type NodePanelKey =
  | 'cpu_mem'
  | 'network'
  | 'traffic'
  | 'ssh'
  | 'plugins'
  | 'nas'
  | 'docker'
  | 'gpu'
  | 'mounts';

export type PanelVisibility = Partial<Record<NodePanelKey, boolean>>;

export const NODE_PANEL_OPTIONS: ReadonlyArray<{ key: NodePanelKey; label: string }> = [
  { key: 'cpu_mem', label: 'CPU & 内存图表' },
  { key: 'network', label: '网络吞吐图表' },
  { key: 'traffic', label: '月流量统计' },
  { key: 'ssh', label: 'WebSSH 中继' },
  { key: 'plugins', label: '采集插件状态' },
  { key: 'nas', label: 'NAS / SMART' },
  { key: 'docker', label: 'Docker 容器' },
  { key: 'gpu', label: 'GPU 与进程' },
  { key: 'mounts', label: '挂载点空间' },
];

export function isPanelVisible(vis: PanelVisibility | undefined, key: NodePanelKey): boolean {
  return vis?.[key] !== false;
}

const VALID_PANEL_KEYS = new Set<NodePanelKey>(NODE_PANEL_OPTIONS.map((o) => o.key));

export function getOrderedVisiblePanels(
  vis: PanelVisibility | undefined,
  order: NodePanelKey[] | undefined,
): NodePanelKey[] {
  const result: NodePanelKey[] = [];
  const seen = new Set<NodePanelKey>();
  if (order && order.length > 0) {
    for (const k of order) {
      if (VALID_PANEL_KEYS.has(k) && !seen.has(k) && isPanelVisible(vis, k)) {
        seen.add(k);
        result.push(k);
      }
    }
  }
  for (const opt of NODE_PANEL_OPTIONS) {
    if (!seen.has(opt.key) && isPanelVisible(vis, opt.key)) {
      seen.add(opt.key);
      result.push(opt.key);
    }
  }
  return result;
}

export interface NodeSettingsPayload {
  name: string;
  group_name: string;
  ssh_mode: 'disabled' | 'direct_tcp' | 'agent_tunnel';
  ssh_username: string;
  ssh_target_host: string;
  ssh_target_port: number;
  traffic_enabled: boolean;
  traffic_iface: string;
  traffic_billing_mode: TrafficBillingMode;
  traffic_reset_day: number;
  traffic_quota_gb: number;
  traffic_offset_gb: number;
  traffic_warn_percent: number;
  traffic_crit_percent: number;
  panel_visibility?: PanelVisibility;
  panel_order?: NodePanelKey[];
}

export interface NodeView {
  id: string;
  name: string;
  group_name: string;
  public_key: string;
  ssh_mode: 'disabled' | 'direct_tcp' | 'agent_tunnel';
  ssh_username?: string;
  ssh_target_host?: string;
  ssh_target_port?: number;
  traffic_enabled?: boolean;
  traffic_iface?: string;
  traffic_billing_mode?: TrafficBillingMode;
  traffic_reset_day?: number;
  traffic_quota_gb?: number;
  traffic_offset_bytes?: number;
  traffic_offset_cycle?: string;
  traffic_warn_percent?: number;
  traffic_crit_percent?: number;
  panel_visibility?: PanelVisibility;
  panel_order?: NodePanelKey[];
  hostname: string;
  os: string;
  arch: string;
  agent_version: string;
  created_at: number;
  last_seen_at: number;
  revoked_at?: number;
  status: NodeStatus;
  latest?: TelemetryReport;
  traffic?: TrafficSummary;
}

export interface GPUSeriesPoint {
  uuid: string;
  name?: string;
  // Raw (15m) fields
  util_percent?: number;
  temp_c?: number;
  power_w?: number;
  power_limit_w?: number;
  mem_used_mib?: number;
  mem_total_mib?: number;
  // Aggregated (1m / 5m) fields
  util_min?: number;
  util_max?: number;
  util_avg?: number;
  util_last?: number;
  temp_min?: number;
  temp_max?: number;
  temp_avg?: number;
  temp_last?: number;
  power_min?: number;
  power_max?: number;
  power_avg?: number;
  power_last?: number;
  mem_used_max?: number;
  sample_count?: number;
}

export interface SeriesPoint {
  timestamp: number;
  cpu_percent?: number;
  mem_percent?: number;
  net_rx_per_s?: number;
  net_tx_per_s?: number;
  // Multi-stat fields for 1m/5m SQLite aggregated history
  cpu_min?: number;
  cpu_max?: number;
  cpu_avg?: number;
  mem_min?: number;
  mem_max?: number;
  mem_avg?: number;
  net_rx_avg?: number;
  net_tx_avg?: number;
  sample_count?: number;
  gpus?: GPUSeriesPoint[];
}

export interface SeriesResponse {
  node_id: string;
  range: HistoryRange;
  granularity: 'raw' | '1m' | '5m';
  points: SeriesPoint[];
}

export interface SilenceWindow {
  id: number;
  node_id: string;
  reason: string;
  start_at: number;
  end_at: number;
  created_by: string;
  created_at: number;
}

export interface AuditLogEntry {
  id: number;
  timestamp: number;
  actor: string;
  action: string;
  target: string;
  detail: string;
}

export interface AuthStatus {
  initialized: boolean;
  authenticated: boolean;
  has_passkey?: boolean;
}

export interface RegTokenResponse {
  token: string;
  name: string;
  group_name: string;
  expires_at: number;
}

async function requestJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export const api = {
  authStatus: () => requestJSON<AuthStatus>('/api/auth/status'),
  bootstrapBegin: (payload: { bootstrap_secret: string; username: string; password: string }) =>
    requestJSON<{
      pending_id: string;
      challenge: string;
      username: string;
      terminal_url: string;
    }>('/api/auth/bootstrap/begin', { method: 'POST', body: JSON.stringify(payload) }),
  loginBegin: (payload: { username: string; password: string }) =>
    requestJSON<{
      login_id: string;
      challenge: string;
      allow_credentials: string[];
      terminal_url: string;
    }>('/api/auth/login/begin', { method: 'POST', body: JSON.stringify(payload) }),
  exchangeAuthCode: (exchange_code: string) =>
    requestJSON<{ username: string }>('/api/auth/session/exchange', {
      method: 'POST',
      body: JSON.stringify({ exchange_code }),
    }),
  loginRecovery: (payload: { username: string; password: string; recovery_code: string }) =>
    requestJSON<{ username: string; used_recovery: boolean }>('/api/auth/login/recovery', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  recoveryResetBegin: (password: string) =>
    requestJSON<{
      reset_id: string;
      challenge: string;
      username: string;
      terminal_url: string;
    }>('/api/auth/recovery-reset/begin', { method: 'POST', body: JSON.stringify({ password }) }),
  changePassword: (payload: { current_password: string; new_password: string }) =>
    requestJSON<{ status: string; relogin_required: boolean }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  logout: () => requestJSON<{ status: string }>('/api/auth/logout', { method: 'POST' }),
  revokeAllSessions: () =>
    requestJSON<{ status: string }>('/api/auth/sessions/revoke-all', { method: 'POST' }),
  uiConfig: () => requestJSON<{ terminal_url: string }>('/api/config/ui'),
  listNodes: () => requestJSON<{ nodes: NodeView[] }>('/api/nodes'),
  getNodeSeries: (id: string, range: HistoryRange = '15m', since?: number) => {
    const params = new URLSearchParams({ range });
    if (since != null && Number.isFinite(since) && since > 0) {
      params.set('since', String(Math.floor(since)));
    }
    return requestJSON<SeriesResponse>(
      `/api/nodes/${encodeURIComponent(id)}/series?${params.toString()}`,
    );
  },
  getNodeTraffic: (id: string) =>
    requestJSON<NodeTrafficResponse>(`/api/nodes/${encodeURIComponent(id)}/traffic`),
  updateNodeSettings: (id: string, payload: NodeSettingsPayload) =>
    requestJSON<NodeView>(`/api/nodes/${encodeURIComponent(id)}/settings`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  updateNodeSSHConfig: (
    id: string,
    payload: {
      ssh_mode: 'disabled' | 'direct_tcp' | 'agent_tunnel';
      ssh_username: string;
      ssh_target_host: string;
      ssh_target_port: number;
    },
  ) =>
    requestJSON<{ status: string }>(`/api/nodes/${encodeURIComponent(id)}/ssh-config`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  createRelayTicket: (id: string) =>
    requestJSON<{
      ticket: string;
      node_id: string;
      mode: string;
      expires_at: number;
      identity_token?: string;
    }>(`/api/nodes/${encodeURIComponent(id)}/relay-ticket`, { method: 'POST' }),
  createRegToken: (name: string, group_name: string) =>
    requestJSON<RegTokenResponse>('/api/nodes/registration-tokens', {
      method: 'POST',
      body: JSON.stringify({ name, group_name }),
    }),
  revokeNode: (id: string) =>
    requestJSON<{ status: string }>(`/api/nodes/${encodeURIComponent(id)}/revoke`, {
      method: 'POST',
    }),
  listSilences: () => requestJSON<{ silences: SilenceWindow[] }>('/api/silences'),
  createSilence: (payload: { node_id: string; reason: string; duration_min: number }) =>
    requestJSON<{ id: number; start_at: number; end_at: number }>('/api/silences', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteSilence: (id: number) =>
    requestJSON<{ status: string }>(`/api/silences/${id}`, { method: 'DELETE' }),
  listAudit: () => requestJSON<{ logs: AuditLogEntry[] }>('/api/audit'),
};

export interface TerminalLaunchHints {
  sshMode?: string;
  sshUsername?: string;
  sshHost?: string;
  sshPort?: number;
  hubOrigin?: string;
  relayTicket?: string;
  ticketExpiresAt?: number;
  identityToken?: string;
}

export function buildTerminalFlowURL(
  terminalBaseURL: string,
  flow: 'bootstrap' | 'login' | 'recovery_reset',
  fragmentParams: Record<string, string | undefined>,
): string | null {
  const base = terminalBaseURL.trim();
  if (!base) return null;
  try {
    const u = new URL(base);
    u.search = '';
    u.hash = '';
    u.searchParams.set('flow', flow);
    const frag = new URLSearchParams();
    for (const [k, v] of Object.entries(fragmentParams)) {
      if (v && v.trim()) frag.set(k, v.trim());
    }
    const fragStr = frag.toString();
    if (fragStr) u.hash = fragStr;
    return u.toString();
  } catch {
    return null;
  }
}

export function buildTrustedTerminalURL(
  terminalBaseURL: string,
  nodeId: string,
  hints?: TerminalLaunchHints,
): string | null {
  const base = terminalBaseURL.trim();
  if (!base || !nodeId.trim()) return null;
  try {
    const u = new URL(base);
    u.search = '';
    u.hash = '';
    // Only non-sensitive node_id goes in query string.
    u.searchParams.set('node_id', nodeId.trim());
    if (hints) {
      const frag = new URLSearchParams();
      if (hints.sshUsername?.trim()) frag.set('user', hints.sshUsername.trim());
      if (hints.sshMode === 'direct_tcp' || hints.sshMode === 'agent_tunnel') {
        frag.set('mode', hints.sshMode);
      }
      if (hints.sshHost?.trim()) frag.set('host', hints.sshHost.trim());
      if (hints.sshPort && hints.sshPort > 0 && hints.sshPort <= 65535) {
        frag.set('port', String(hints.sshPort));
      }
      if (hints.hubOrigin?.trim()) frag.set('hub', hints.hubOrigin.trim());
      if (hints.relayTicket?.trim()) frag.set('ticket', hints.relayTicket.trim());
      if (hints.ticketExpiresAt && hints.ticketExpiresAt > 0) {
        frag.set('ticket_exp', String(Math.floor(hints.ticketExpiresAt)));
      }
      if (hints.identityToken?.trim()) frag.set('id_token', hints.identityToken.trim());
      const fragStr = frag.toString();
      if (fragStr) u.hash = fragStr;
    }
    return u.toString();
  } catch {
    return null;
  }
}

export function formatBillingMode(mode?: TrafficBillingMode | string): string {
  switch (mode) {
    case 'tx_only':
      return '仅出站 (TX)';
    case 'rx_only':
      return '仅入站 (RX)';
    case 'max':
      return '单向最大 (MAX)';
    default:
      return '双向合计 (RX+TX)';
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatDuration(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return '0s';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${Math.floor(sec)}s`;
}

const RANGE_WINDOW_SEC: Record<HistoryRange, number> = {
  '15m': 15 * 60,
  '6h': 6 * 3600,
  '24h': 24 * 3600,
  '7d': 7 * 86400,
  '30d': 30 * 86400,
};

export function applyNodeUpdate(nodes: NodeView[], nextNode: NodeView): NodeView[] {
  const idx = nodes.findIndex((n) => n.id === nextNode.id);
  if (idx === -1) return [...nodes, nextNode];
  const next = nodes.slice();
  next[idx] = nextNode;
  return next;
}

export function telemetryToSeriesPoint(report: TelemetryReport): SeriesPoint {
  let rx = 0;
  let tx = 0;
  for (const n of report.sys?.networks ?? []) {
    rx += n.rx_bytes_per_s;
    tx += n.tx_bytes_per_s;
  }
  const gpus: GPUSeriesPoint[] | undefined =
    report.gpus && report.gpus.length > 0
      ? report.gpus.map((g) => ({
          uuid: g.uuid,
          name: g.name,
          util_percent: g.util_percent,
          temp_c: g.temp_c,
          power_w: g.power_w,
          power_limit_w: g.power_limit_w,
          mem_used_mib: g.mem_used_mib,
          mem_total_mib: g.mem_total_mib,
        }))
      : undefined;
  return {
    timestamp: report.timestamp,
    cpu_percent: report.sys?.cpu_percent ?? 0,
    mem_percent: report.sys?.mem_percent ?? 0,
    net_rx_per_s: rx,
    net_tx_per_s: tx,
    ...(gpus ? { gpus } : {}),
  };
}

export function appendRawSeriesPoint(
  points: SeriesPoint[],
  report: TelemetryReport | undefined,
  maxPoints = 450,
): SeriesPoint[] {
  if (!report || !Number.isFinite(report.timestamp) || report.timestamp <= 0) {
    return points;
  }
  if (points.length > 0 && points[points.length - 1].timestamp >= report.timestamp) {
    return points;
  }
  const next = [...points, telemetryToSeriesPoint(report)];
  return next.length > maxPoints ? next.slice(next.length - maxPoints) : next;
}

export function mergeRawSeriesPoints(
  existing: SeriesPoint[],
  incoming: SeriesPoint[],
  maxPoints = 450,
): SeriesPoint[] {
  if (incoming.length === 0) return existing;
  const lastTs = existing.length > 0 ? existing[existing.length - 1].timestamp : -Infinity;
  const fresh = incoming.filter((p) => p.timestamp > lastTs);
  if (fresh.length === 0) return existing;
  const next = [...existing, ...fresh];
  return next.length > maxPoints ? next.slice(next.length - maxPoints) : next;
}

export function mergeAggregatedSeries(
  existing: SeriesPoint[],
  incoming: SeriesPoint[],
  range: HistoryRange,
  nowSec = Math.floor(Date.now() / 1000),
): SeriesPoint[] {
  const cutoff = nowSec - RANGE_WINDOW_SEC[range];
  const byTs = new Map<number, SeriesPoint>();
  for (const p of existing) {
    if (p.timestamp >= cutoff) byTs.set(p.timestamp, p);
  }
  for (const p of incoming) {
    if (p.timestamp >= cutoff) byTs.set(p.timestamp, p);
  }
  return Array.from(byTs.values()).sort((a, b) => a.timestamp - b.timestamp);
}

export function connectDashboardWS(
  onSnapshot: (nodes: NodeView[]) => void,
  onState: (state: 'connected' | 'reconnecting' | 'closed') => void,
  onNodeUpdate?: (node: NodeView) => void,
): () => void {
  let stopped = false;
  let ws: WebSocket | null = null;
  let timer: number | null = null;
  let attempt = 0;

  const open = () => {
    if (stopped) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(`${proto}//${window.location.host}/api/dashboard/ws`);
    ws.onopen = () => {
      attempt = 0;
      onState('connected');
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data)) as {
          type?: string;
          nodes?: NodeView[];
          node?: NodeView;
        };
        if (msg.type === 'cluster_snapshot' && Array.isArray(msg.nodes)) {
          onSnapshot(msg.nodes);
        } else if (msg.type === 'node_update' && msg.node && typeof msg.node.id === 'string') {
          onNodeUpdate?.(msg.node);
        }
      } catch {
        // Ignore malformed frame.
      }
    };
    ws.onclose = () => {
      if (stopped) {
        onState('closed');
        return;
      }
      onState('reconnecting');
      const delay = Math.min(15_000, 1000 * 2 ** Math.min(attempt, 4));
      attempt++;
      timer = window.setTimeout(open, delay);
    };
  };

  open();
  return () => {
    stopped = true;
    if (timer !== null) window.clearTimeout(timer);
    ws?.close();
  };
}
