import { useMemo, useState } from 'react';
import { Server, Cpu, Plus, Network, HardDrive, Settings } from 'lucide-react';
import { formatBytes, formatRate, type NodeView } from '../lib/api';
import { Badge } from './ui/badge';
import { Button, ButtonLabel } from './ui/button';
import { Card } from './ui/card';

interface ClusterOverviewProps {
  nodes: NodeView[];
  onSelectNode: (nodeId: string) => void;
  onOpenSettings: (nodeId: string) => void;
  onOpenRegister: () => void;
}

function statusTone(status: NodeView['status']): 'online' | 'offline' | 'warn' | 'neutral' {
  switch (status) {
    case 'online':
      return 'online';
    case 'offline':
      return 'offline';
    case 'plugin_error':
    case 'stale':
      return 'warn';
    default:
      return 'neutral';
  }
}

export function ClusterOverview({
  nodes,
  onSelectNode,
  onOpenSettings,
  onOpenRegister,
}: ClusterOverviewProps) {
  const [groupFilter, setGroupFilter] = useState('all');

  const groups = useMemo(() => {
    const set = new Set<string>();
    for (const n of nodes) set.add(n.group_name || 'default');
    return ['all', ...Array.from(set).sort()];
  }, [nodes]);

  const filtered = useMemo(
    () =>
      groupFilter === 'all'
        ? nodes
        : nodes.filter((n) => (n.group_name || 'default') === groupFilter),
    [nodes, groupFilter],
  );

  const onlineCount = nodes.filter((n) => n.status === 'online').length;
  const gpuCount = nodes.reduce((acc, n) => acc + (n.latest?.gpus?.length ?? 0), 0);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2.5 md:gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs md:gap-3">
          <div className="rounded-xl border border-slate-200 bg-white px-3 py-2 dark:border-slate-800 dark:bg-slate-900">
            <span className="text-slate-500">节点在线</span>
            <span className="ml-2 font-mono font-semibold tabular-nums text-emerald-500">
              {onlineCount}/{nodes.length}
            </span>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white px-3 py-2 dark:border-slate-800 dark:bg-slate-900">
            <span className="text-slate-500">活跃 GPU</span>
            <span className="ml-2 font-mono font-semibold tabular-nums text-sky-400">
              {gpuCount}
            </span>
          </div>
        </div>

        <div className="order-3 flex w-full flex-wrap items-center gap-1 md:order-2 md:mr-auto md:w-auto">
          {groups.map((g) => (
            <button
              key={g}
              type="button"
              onClick={() => setGroupFilter(g)}
              className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                groupFilter === g
                  ? 'border-sky-500 bg-sky-500/15 text-sky-600 dark:text-sky-300'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400'
              }`}
            >
              {g === 'all' ? '全部分组' : g}
            </button>
          ))}
        </div>

        <Button
          iconOnMobile
          title="注册新节点"
          aria-label="注册新节点"
          className="order-2 md:order-3"
          onClick={onOpenRegister}
        >
          <Plus className="h-4 w-4 md:h-3.5 md:w-3.5" />
          <ButtonLabel>注册新节点</ButtonLabel>
        </Button>
      </div>

      {filtered.length === 0 ? (
        <Card className="p-10 text-center space-y-3">
          <Server className="mx-auto h-8 w-8 text-slate-400" />
          <div className="text-sm font-medium">暂无已注册节点</div>
          <p className="text-xs text-slate-500">
            点击右上角「注册新节点」获取 15 分钟一次性注册凭证。
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((n) => {
            const sys = n.latest?.sys;
            const totalRx = sys?.networks?.reduce((s, x) => s + x.rx_bytes_per_s, 0) ?? 0;
            const totalTx = sys?.networks?.reduce((s, x) => s + x.tx_bytes_per_s, 0) ?? 0;
            const rootMount = sys?.mounts?.find((m) => m.mountpoint === '/') ?? sys?.mounts?.[0];

            return (
              <Card
                key={n.id}
                onClick={() => onSelectNode(n.id)}
                className="cursor-pointer p-4 transition hover:border-sky-500/50 space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-semibold text-sm">{n.name}</span>
                      <Badge tone="neutral">{n.group_name}</Badge>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500">
                      {n.hostname || n.id} · {n.os}/{n.arch}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-start gap-1.5">
                    <div className="flex flex-col items-end gap-1">
                      <Badge tone={statusTone(n.status)}>{n.revoked_at ? 'revoked' : n.status}</Badge>
                      <Badge tone="info">SSH: {n.ssh_mode}</Badge>
                    </div>
                    <button
                      type="button"
                      title="节点设置"
                      aria-label={`设置 ${n.name}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpenSettings(n.id);
                      }}
                      className="rounded-lg border border-transparent p-1.5 text-slate-400 transition hover:border-slate-200 hover:bg-slate-100 hover:text-slate-700 dark:hover:border-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                    >
                      <Settings className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2 text-xs">
                  <div className="rounded-lg bg-slate-100/80 p-2 dark:bg-slate-950/70">
                    <div className="flex items-center gap-1 text-[10px] text-slate-500">
                      <Cpu className="h-3 w-3" /> CPU
                    </div>
                    <div className="mt-0.5 font-mono font-semibold tabular-nums">
                      {sys ? `${sys.cpu_percent.toFixed(1)}%` : '—'}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2 dark:bg-slate-950/70">
                    <div className="text-[10px] text-slate-500">内存</div>
                    <div className="mt-0.5 font-mono font-semibold tabular-nums">
                      {sys ? `${sys.mem_percent.toFixed(1)}%` : '—'}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2 dark:bg-slate-950/70">
                    <div className="flex items-center gap-1 text-[10px] text-slate-500">
                      <HardDrive className="h-3 w-3" /> 磁盘
                    </div>
                    <div className="mt-0.5 font-mono font-semibold tabular-nums">
                      {rootMount ? `${rootMount.used_percent.toFixed(0)}%` : '—'}
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between text-[11px] text-slate-500 font-mono tabular-nums">
                  <span className="inline-flex items-center gap-1">
                    <Network className="h-3 w-3" />↓ {formatRate(totalRx)}
                  </span>
                  <span>↑ {formatRate(totalTx)}</span>
                </div>

                {n.traffic?.enabled && (
                  <div className="space-y-1 border-t border-slate-200 pt-2 text-[11px] dark:border-slate-800">
                    <div className="flex items-center justify-between font-mono tabular-nums">
                      <span className="text-slate-500">本月流量</span>
                      <span
                        className={
                          n.traffic.quota_bytes > 0 && n.traffic.crit_percent > 0 && n.traffic.used_percent >= n.traffic.crit_percent
                            ? 'text-rose-500 font-semibold'
                            : n.traffic.quota_bytes > 0 && n.traffic.warn_percent > 0 && n.traffic.used_percent >= n.traffic.warn_percent
                              ? 'text-amber-500 font-semibold'
                              : 'text-emerald-500 font-semibold'
                        }
                      >
                        {formatBytes(n.traffic.billed_bytes)}
                        {n.traffic.quota_bytes > 0
                          ? ` / ${n.traffic.quota_gb} GB (${n.traffic.used_percent.toFixed(1)}%)`
                          : ''}
                      </span>
                    </div>
                    {n.traffic.quota_bytes > 0 && (
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                        <div
                          className={`h-full rounded-full transition-all ${
                            n.traffic.crit_percent > 0 && n.traffic.used_percent >= n.traffic.crit_percent
                              ? 'bg-rose-500'
                              : n.traffic.warn_percent > 0 && n.traffic.used_percent >= n.traffic.warn_percent
                                ? 'bg-amber-500'
                                : 'bg-emerald-500'
                          }`}
                          style={{ width: `${Math.min(100, Math.max(0, n.traffic.used_percent))}%` }}
                        />
                      </div>
                    )}
                  </div>
                )}

                {n.latest?.gpus && n.latest.gpus.length > 0 && (
                  <div className="space-y-1 border-t border-slate-200 pt-2 dark:border-slate-800">
                    {n.latest.gpus.map((g) => (
                      <div
                        key={g.uuid}
                        className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums"
                      >
                        <span className="truncate text-slate-400" title={g.uuid}>
                          {g.name} ({g.uuid.slice(0, 12)}…)
                        </span>
                        <span className="shrink-0">
                          {g.util_percent.toFixed(0)}%
                          {g.power_w > 0 ? ` · ${g.power_w.toFixed(0)}W` : ''} ·{' '}
                          {g.temp_c.toFixed(0)}°C
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
