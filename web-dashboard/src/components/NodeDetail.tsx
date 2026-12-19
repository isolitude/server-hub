import { useEffect, useRef, useState } from 'react';
import * as echarts from 'echarts';
import {
  ArrowLeft,
  ExternalLink,
  Ban,
  ShieldAlert,
  Ticket,
  HardDrive,
  Container,
  Terminal,
  Copy,
  Check,
} from 'lucide-react';
import {
  api,
  buildTrustedTerminalURL,
  formatBytes,
  formatDuration,
  type HistoryRange,
  type NodeView,
  type SeriesPoint,
} from '../lib/api';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import { Card } from './ui/card';
import { Input } from './ui/input';

interface NodeDetailProps {
  node: NodeView;
  terminalBaseURL: string;
  dark: boolean;
  onBack: () => void;
  onRefresh: () => void;
}

const RANGES: HistoryRange[] = ['15m', '6h', '24h', '7d', '30d'];

function LineChart({ title, option }: { title: string; option: echarts.EChartsOption }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const chart = echarts.init(el);
    chartRef.current = chart;
    const obs = new ResizeObserver(() => chart.resize());
    obs.observe(el);
    return () => {
      obs.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    chartRef.current?.setOption(option, true);
  }, [option]);

  return (
    <Card className="p-4 space-y-2">
      <div className="text-xs font-semibold text-slate-600 dark:text-slate-300">{title}</div>
      <div ref={ref} className="h-48 w-full" />
    </Card>
  );
}

export function NodeDetail({ node, terminalBaseURL, dark, onBack, onRefresh }: NodeDetailProps) {
  const [range, setRange] = useState<HistoryRange>('15m');
  const [granularity, setGranularity] = useState<'raw' | '1m' | '5m'>('raw');
  const [series, setSeries] = useState<SeriesPoint[]>([]);
  const [revoking, setRevoking] = useState(false);

  // SSH mode configuration state
  const [sshMode, setSSHMode] = useState<'disabled' | 'direct_tcp' | 'agent_tunnel'>(node.ssh_mode);
  const [sshUsername, setSSHUsername] = useState(node.ssh_username ?? '');
  const [sshHost, setSSHHost] = useState(node.ssh_target_host ?? '');
  const [sshPort, setSSHPort] = useState(node.ssh_target_port || 22);
  const [savingSSH, setSavingSSH] = useState(false);
  const [openingTerminal, setOpeningTerminal] = useState(false);
  const [sshMsg, setSSHMsg] = useState<string>();
  const [issuedTicket, setIssuedTicket] = useState<string>();
  const [fallbackLaunchURL, setFallbackLaunchURL] = useState<string | null>(null);
  const [copiedTicket, setCopiedTicket] = useState(false);

  useEffect(() => {
    setSSHMode(node.ssh_mode);
    setSSHUsername(node.ssh_username ?? '');
    setSSHHost(node.ssh_target_host ?? '');
    setSSHPort(node.ssh_target_port || 22);
    setFallbackLaunchURL(null);
  }, [node.id, node.ssh_mode, node.ssh_username, node.ssh_target_host, node.ssh_target_port]);

  useEffect(() => {
    let active = true;
    const load = () => {
      api
        .getNodeSeries(node.id, range)
        .then((res) => {
          if (!active) return;
          setGranularity(res.granularity);
          setSeries(res.points ?? []);
        })
        .catch(() => {});
    };
    load();
    const interval = range === '15m' ? 4000 : 15000;
    const t = window.setInterval(load, interval);
    return () => {
      active = false;
      window.clearInterval(t);
    };
  }, [node.id, range]);

  const times = series.map((p) => {
    const d = new Date(p.timestamp * 1000);
    return range === '7d' || range === '30d'
      ? d.toLocaleString([], { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
      : d.toLocaleTimeString([], { hour12: false });
  });
  const textColor = dark ? '#94a3b8' : '#475569';
  const gridLine = dark ? '#1e293b' : '#e2e8f0';

  const isAgg = granularity !== 'raw';
  const cpuMemOption: echarts.EChartsOption = {
    tooltip: { trigger: 'axis' },
    legend: { textStyle: { color: textColor }, top: 0 },
    grid: { left: 40, right: 16, top: 30, bottom: 24 },
    xAxis: { type: 'category', data: times, axisLabel: { color: textColor, fontSize: 10 } },
    yAxis: {
      type: 'value',
      min: 0,
      max: 100,
      axisLabel: { color: textColor, formatter: '{value}%' },
      splitLine: { lineStyle: { color: gridLine } },
    },
    series: isAgg
      ? [
          {
            name: 'CPU avg',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            data: series.map((p) => Number((p.cpu_avg ?? 0).toFixed(1))),
          },
          {
            name: 'CPU max',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            lineStyle: { type: 'dashed', opacity: 0.7 },
            data: series.map((p) => Number((p.cpu_max ?? 0).toFixed(1))),
          },
          {
            name: 'CPU min',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            lineStyle: { type: 'dotted', opacity: 0.6 },
            data: series.map((p) => Number((p.cpu_min ?? 0).toFixed(1))),
          },
          {
            name: '内存 avg',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            data: series.map((p) => Number((p.mem_avg ?? 0).toFixed(1))),
          },
        ]
      : [
          {
            name: 'CPU %',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            data: series.map((p) => Number((p.cpu_percent ?? 0).toFixed(1))),
          },
          {
            name: '内存 %',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            data: series.map((p) => Number((p.mem_percent ?? 0).toFixed(1))),
          },
        ],
  };

  const netOption: echarts.EChartsOption = {
    tooltip: { trigger: 'axis' },
    legend: { textStyle: { color: textColor }, top: 0 },
    grid: { left: 52, right: 16, top: 30, bottom: 24 },
    xAxis: { type: 'category', data: times, axisLabel: { color: textColor, fontSize: 10 } },
    yAxis: {
      type: 'value',
      axisLabel: { color: textColor, formatter: (v: number) => `${(v / 1024).toFixed(0)}KB/s` },
      splitLine: { lineStyle: { color: gridLine } },
    },
    series: [
      {
        name: 'RX',
        type: 'line',
        smooth: true,
        connectNulls: false,
        showSymbol: false,
        data: series.map((p) => Math.round(isAgg ? (p.net_rx_avg ?? 0) : (p.net_rx_per_s ?? 0))),
      },
      {
        name: 'TX',
        type: 'line',
        smooth: true,
        connectNulls: false,
        showSymbol: false,
        data: series.map((p) => Math.round(isAgg ? (p.net_tx_avg ?? 0) : (p.net_tx_per_s ?? 0))),
      },
    ],
  };

  const canOpenTerminal =
    node.ssh_mode !== 'disabled' && Boolean(buildTrustedTerminalURL(terminalBaseURL, node.id));

  const handleOpenInTerminal = async () => {
    setSSHMsg(undefined);
    setFallbackLaunchURL(null);
    setOpeningTerminal(true);
    try {
      const res = await api.createRelayTicket(node.id);
      const launchURL = buildTrustedTerminalURL(terminalBaseURL, node.id, {
        sshMode: node.ssh_mode,
        sshUsername: sshUsername.trim() || node.ssh_username || '',
        sshHost: node.ssh_target_host,
        sshPort: node.ssh_target_port,
        hubOrigin: window.location.origin,
        relayTicket: res.ticket,
        ticketExpiresAt: res.expires_at,
        identityToken: res.identity_token,
      });
      if (!launchURL) {
        setIssuedTicket(res.ticket);
        setSSHMsg('独立终端地址未配置或无效，已生成 60 秒票据');
        return;
      }
      const win = window.open(launchURL, '_blank', 'noopener,noreferrer');
      if (!win) {
        setIssuedTicket(res.ticket);
        setFallbackLaunchURL(launchURL);
        setSSHMsg('浏览器拦截了弹窗，请点击下方链接打开独立终端（票据 60 秒内有效）');
      } else {
        setSSHMsg(`已签发 60 秒单次票据并打开独立终端（仅限节点 ${res.node_id}）`);
      }
    } catch (err) {
      setSSHMsg(`签发并打开终端失败: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setOpeningTerminal(false);
    }
  };

  const handleRevoke = async () => {
    setRevoking(true);
    try {
      await api.revokeNode(node.id);
      onRefresh();
    } finally {
      setRevoking(false);
    }
  };

  const handleSaveSSH = async () => {
    setSSHMsg(undefined);
    setSavingSSH(true);
    try {
      await api.updateNodeSSHConfig(node.id, {
        ssh_mode: sshMode,
        ssh_username: sshUsername.trim(),
        ssh_target_host: sshHost.trim(),
        ssh_target_port: Number(sshPort) || 22,
      });
      setSSHMsg('SSH 模式与用户名已保存（agent_tunnel 仍须节点本地开启并配置 authorized_devices.pub）');
      onRefresh();
    } catch (err) {
      setSSHMsg(`保存失败: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingSSH(false);
    }
  };

  const handleIssueTicket = async () => {
    setSSHMsg(undefined);
    try {
      const res = await api.createRelayTicket(node.id);
      setIssuedTicket(res.ticket);
      setSSHMsg(`已签发 60 秒单次票据（仅限节点 ${res.node_id}）`);
    } catch (err) {
      setSSHMsg(`签发失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCopyTicket = async () => {
    if (!issuedTicket) return;
    try {
      await navigator.clipboard.writeText(issuedTicket);
      setCopiedTicket(true);
      window.setTimeout(() => setCopiedTicket(false), 1500);
    } catch {
      // Ignore clipboard error.
    }
  };

  const nas = node.latest?.nas;
  const docker = node.latest?.docker;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Button variant="secondary" size="sm" onClick={onBack}>
            <ArrowLeft className="h-3.5 w-3.5" />
            返回集群
          </Button>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-semibold">{node.name}</h2>
              <Badge tone={node.status === 'online' ? 'online' : 'offline'}>
                {node.revoked_at ? 'revoked' : node.status}
              </Badge>
              <Badge tone="neutral">{node.group_name}</Badge>
            </div>
            <div className="font-mono text-[11px] text-slate-500">
              {node.id} · {node.latest?.sys?.os_pretty_name || node.os} ({node.arch}) · Agent{' '}
              {node.agent_version || '—'}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white p-0.5 dark:border-slate-800 dark:bg-slate-900">
            {RANGES.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                className={`rounded px-2 py-1 font-mono text-[11px] ${
                  range === r
                    ? 'bg-sky-500/20 text-sky-400 font-semibold'
                    : 'text-slate-500 hover:text-slate-300'
                }`}
              >
                {r}
              </button>
            ))}
          </div>

          {canOpenTerminal && (
            <Button
              size="sm"
              disabled={openingTerminal}
              onClick={() => void handleOpenInTerminal()}
              className="border border-sky-500/40 bg-sky-500/15 text-sky-400 hover:bg-sky-500/25"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              {openingTerminal ? '签发票据中…' : '在独立终端打开'}
            </Button>
          )}
          {!node.revoked_at && (
            <Button variant="danger" size="sm" disabled={revoking} onClick={handleRevoke}>
              <Ban className="h-3.5 w-3.5" />
              吊销节点
            </Button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <LineChart
          title={`CPU & 内存利用率 (${range} · 粒度: ${granularity}，缺失样本不补零)`}
          option={cpuMemOption}
        />
        <LineChart title={`网络吞吐速率 (RX / TX · ${range})`} option={netOption} />
      </div>

      {/* Zero-Trust WebSSH Mode Control (Stage 4) */}
      <Card className="p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold">
            <Terminal className="h-4 w-4 text-sky-400" />
            零信任 WebSSH 中继模式（仅预登记目标 / 节点本地门禁）
          </div>
          <Badge tone={node.ssh_mode === 'disabled' ? 'neutral' : 'info'}>
            当前: {node.ssh_mode}
          </Badge>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-5">
          <select
            value={sshMode}
            onChange={(e) =>
              setSSHMode(e.target.value as 'disabled' | 'direct_tcp' | 'agent_tunnel')
            }
            className="h-9 rounded-lg border border-slate-300 bg-white px-2.5 text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="disabled">disabled (默认关闭)</option>
            <option value="direct_tcp">direct_tcp (公网/FRP 盲转)</option>
            <option value="agent_tunnel">agent_tunnel (内网本地授权)</option>
          </select>
          <Input
            value={sshUsername}
            onChange={(e) => setSSHUsername(e.target.value)}
            disabled={sshMode === 'disabled'}
            placeholder="SSH 用户名 (如 iso / ubuntu)"
            className="font-mono text-xs"
          />
          <Input
            value={sshHost}
            onChange={(e) => setSSHHost(e.target.value)}
            disabled={sshMode !== 'direct_tcp'}
            placeholder="direct_tcp 主机/IP"
            className="font-mono text-xs"
          />
          <Input
            type="number"
            min={1}
            max={65535}
            value={sshPort}
            onChange={(e) => setSSHPort(Number(e.target.value))}
            disabled={sshMode !== 'direct_tcp'}
            placeholder="端口"
            className="font-mono text-xs"
          />
          <div className="flex gap-1.5">
            <Button disabled={savingSSH} onClick={() => void handleSaveSSH()} className="flex-1">
              保存
            </Button>
            {node.ssh_mode !== 'disabled' && (
              <Button variant="secondary" onClick={() => void handleIssueTicket()}>
                <Ticket className="h-3.5 w-3.5" />
                票据
              </Button>
            )}
          </div>
        </div>

        {issuedTicket && (
          <div className="flex items-center justify-between gap-2 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs">
            <code className="truncate font-mono text-sky-300">{issuedTicket}</code>
            <div className="flex shrink-0 items-center gap-1">
              {fallbackLaunchURL && (
                <a
                  href={fallbackLaunchURL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/20 px-2 py-1 text-[11px] text-sky-300 hover:bg-sky-500/30"
                >
                  <ExternalLink className="h-3 w-3" />
                  打开终端
                </a>
              )}
              <Button variant="ghost" size="sm" onClick={() => void handleCopyTicket()}>
                {copiedTicket ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                复制
              </Button>
            </div>
          </div>
        )}
        {sshMsg && <p className="text-[11px] text-amber-400">{sshMsg}</p>}
      </Card>

      {/* Plugin states */}
      <Card className="p-4 space-y-2">
        <div className="text-xs font-semibold">采集插件状态</div>
        <div className="flex flex-wrap gap-2">
          {Object.entries(node.latest?.plugins ?? {}).map(([name, st]) => (
            <Badge
              key={name}
              tone={
                st.status === 'online'
                  ? 'online'
                  : st.status === 'unavailable'
                    ? 'neutral'
                    : 'warn'
              }
              title={st.message}
            >
              {name}: {st.status}
            </Badge>
          ))}
        </div>
      </Card>

      {/* NAS SMART / RAID / ZFS (Stage 3) */}
      {nas && (
        <Card className="p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold">
              <HardDrive className="h-4 w-4 text-sky-400" />
              NAS 存储健康（离线 root Timer SMART / mdadm / ZFS）
            </div>
            <Badge
              tone={
                nas.smart_status === 'online'
                  ? 'online'
                  : nas.smart_status === 'stale'
                    ? 'warn'
                    : 'neutral'
              }
            >
              SMART: {nas.smart_status}
            </Badge>
          </div>

          {nas.smart_collected_at ? (
            <div className="font-mono text-[10px] text-slate-500">
              最近采集文件时间: {new Date(nas.smart_collected_at * 1000).toLocaleString()}
            </div>
          ) : null}

          {nas.disks && nas.disks.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500 dark:border-slate-800">
                    <th className="py-1.5 pr-3">设备</th>
                    <th className="py-1.5 pr-3">型号</th>
                    <th className="py-1.5 pr-3">状态</th>
                    <th className="py-1.5 pr-3">温度</th>
                    <th className="py-1.5 pr-3">通电时长</th>
                    <th className="py-1.5 pr-3">健康</th>
                    <th className="py-1.5">最后成功</th>
                  </tr>
                </thead>
                <tbody className="font-mono tabular-nums">
                  {nas.disks.map((d) => (
                    <tr key={d.device} className="border-b border-slate-100 dark:border-slate-800/60">
                      <td className="py-1.5 pr-3">{d.device}</td>
                      <td className="py-1.5 pr-3">{d.model || '—'}</td>
                      <td className="py-1.5 pr-3">
                        <Badge
                          tone={
                            d.state === 'active'
                              ? 'online'
                              : d.state === 'standby'
                                ? 'info'
                                : 'warn'
                          }
                        >
                          {d.state}
                        </Badge>
                      </td>
                      <td className="py-1.5 pr-3">{d.temp_c != null ? `${d.temp_c}°C` : '—'}</td>
                      <td className="py-1.5 pr-3">
                        {d.power_on_hours != null ? `${d.power_on_hours}h` : '—'}
                      </td>
                      <td className="py-1.5 pr-3">
                        {d.health_passed == null ? '—' : d.health_passed ? 'PASSED' : 'FAIL'}
                      </td>
                      <td className="py-1.5 text-[10px] text-slate-500">
                        {d.last_success_at
                          ? new Date(d.last_success_at * 1000).toLocaleString()
                          : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {nas.raid_arrays && nas.raid_arrays.length > 0 && (
            <div className="flex flex-wrap gap-2 text-xs">
              {nas.raid_arrays.map((r) => (
                <Badge key={r.name} tone={r.active_disks === r.total_disks ? 'online' : 'warn'}>
                  {r.name} ({r.level}): {r.active_disks}/{r.total_disks} {r.state}
                </Badge>
              ))}
            </div>
          )}

          {nas.zfs_pools && nas.zfs_pools.length > 0 && (
            <div className="flex flex-wrap gap-2 text-xs">
              {nas.zfs_pools.map((z) => (
                <Badge key={z.name} tone={z.health === 'ONLINE' ? 'online' : 'warn'}>
                  ZFS {z.name}: {z.health} ({formatBytes(z.alloc_bytes)}/{formatBytes(z.size_bytes)})
                </Badge>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* Read-only Docker containers (Stage 3) */}
      {docker && docker.containers && docker.containers.length > 0 && (
        <Card className="p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold">
            <Container className="h-4 w-4 text-sky-400" />
            Docker 容器（只读代理查询）
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500 dark:border-slate-800">
                  <th className="py-1.5 pr-3">名称</th>
                  <th className="py-1.5 pr-3">镜像</th>
                  <th className="py-1.5 pr-3">状态</th>
                  <th className="py-1.5 pr-3">重启</th>
                  <th className="py-1.5 pr-3">CPU</th>
                  <th className="py-1.5 pr-3">内存</th>
                  <th className="py-1.5">运行描述</th>
                </tr>
              </thead>
              <tbody className="font-mono tabular-nums">
                {docker.containers.map((c) => (
                  <tr key={c.id} className="border-b border-slate-100 dark:border-slate-800/60">
                    <td className="py-1.5 pr-3">{c.name}</td>
                    <td className="py-1.5 pr-3 text-slate-500">{c.image}</td>
                    <td className="py-1.5 pr-3">
                      <Badge tone={c.state === 'running' ? 'online' : 'neutral'}>{c.state}</Badge>
                    </td>
                    <td className="py-1.5 pr-3 text-slate-500">{c.restart_count ?? 0}</td>
                    <td className="py-1.5 pr-3 text-slate-500">
                      {c.state === 'running' && c.cpu_percent != null
                        ? `${c.cpu_percent.toFixed(1)}%`
                        : '—'}
                    </td>
                    <td className="py-1.5 pr-3 text-slate-500">
                      {c.mem_usage_bytes != null && c.mem_usage_bytes > 0
                        ? c.mem_limit_bytes && c.mem_limit_bytes > 0
                          ? `${formatBytes(c.mem_usage_bytes)} / ${formatBytes(c.mem_limit_bytes)}`
                          : formatBytes(c.mem_usage_bytes)
                        : '—'}
                    </td>
                    <td className="py-1.5 text-slate-500">{c.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* GPU UUID metrics & redacted process summaries */}
      {node.latest?.gpus && node.latest.gpus.length > 0 && (
        <Card className="p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold">GPU 设备与脱敏进程摘要 (按 UUID 标识)</h3>
            <span className="inline-flex items-center gap-1 text-[10px] text-emerald-500">
              <ShieldAlert className="h-3 w-3" />
              默认不采集 cmdline 与环境变量
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {node.latest.gpus.map((g) => (
              <div
                key={g.uuid}
                className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs space-y-2 dark:border-slate-800 dark:bg-slate-950/70"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{g.name}</span>
                  <span className="font-mono text-amber-500 tabular-nums">
                    {g.temp_c.toFixed(0)}°C
                  </span>
                </div>
                <div className="font-mono text-[10px] text-slate-500 break-all">{g.uuid}</div>
                <div className="flex justify-between font-mono text-[11px] tabular-nums">
                  <span>Util: {g.util_percent.toFixed(0)}%</span>
                  <span>
                    VRAM: {g.mem_used_mib}/{g.mem_total_mib} MiB
                  </span>
                  <span>
                    Power: {g.power_w.toFixed(0)}/{g.power_limit_w.toFixed(0)}W
                  </span>
                </div>
              </div>
            ))}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500 dark:border-slate-800">
                  <th className="py-1.5 pr-3">GPU UUID</th>
                  <th className="py-1.5 pr-3">PID</th>
                  <th className="py-1.5 pr-3">进程名</th>
                  <th className="py-1.5 pr-3">显存</th>
                  <th className="py-1.5 pr-3">运行时长</th>
                  <th className="py-1.5">可见性</th>
                </tr>
              </thead>
              <tbody className="font-mono tabular-nums">
                {node.latest.gpus.flatMap((g) =>
                  (g.processes ?? []).map((p) => (
                    <tr
                      key={`${g.uuid}-${p.pid}`}
                      className="border-b border-slate-100 dark:border-slate-800/60"
                    >
                      <td className="py-1.5 pr-3 text-[10px] text-slate-500">
                        {g.uuid.slice(0, 14)}…
                      </td>
                      <td className="py-1.5 pr-3">{p.pid}</td>
                      <td className="py-1.5 pr-3">{p.comm || '—'}</td>
                      <td className="py-1.5 pr-3">{p.used_mem_mib} MiB</td>
                      <td className="py-1.5 pr-3">{formatDuration(p.runtime_sec)}</td>
                      <td className="py-1.5">
                        <Badge tone={p.visibility === 'visible' ? 'online' : 'neutral'}>
                          {p.visibility}
                        </Badge>
                      </td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* Mounts */}
      {node.latest?.sys?.mounts && node.latest.sys.mounts.length > 0 && (
        <Card className="p-4 space-y-2">
          <div className="text-xs font-semibold">挂载点空间</div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500 dark:border-slate-800">
                  <th className="py-1.5 pr-3">挂载点</th>
                  <th className="py-1.5 pr-3">设备</th>
                  <th className="py-1.5 pr-3">类型</th>
                  <th className="py-1.5 pr-3">已用 / 总量</th>
                  <th className="py-1.5">使用率</th>
                </tr>
              </thead>
              <tbody className="font-mono tabular-nums">
                {node.latest.sys.mounts.map((m) => (
                  <tr
                    key={m.mountpoint}
                    className="border-b border-slate-100 dark:border-slate-800/60"
                  >
                    <td className="py-1.5 pr-3">{m.mountpoint}</td>
                    <td className="py-1.5 pr-3 text-slate-500">{m.device}</td>
                    <td className="py-1.5 pr-3 text-slate-500">{m.fstype}</td>
                    <td className="py-1.5 pr-3">
                      {formatBytes(m.used_bytes)} / {formatBytes(m.total_bytes)}
                    </td>
                    <td className="py-1.5">{m.used_percent.toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
