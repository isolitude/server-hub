import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Server, Terminal, Activity, LayoutGrid } from 'lucide-react';
import {
  api,
  getOrderedVisiblePanels,
  NODE_PANEL_OPTIONS,
  type NodePanelKey,
  type NodeView,
  type PanelVisibility,
  type TrafficBillingMode,
} from '../lib/api';
import { Button } from './ui/button';
import { Dialog } from './ui/dialog';
import { Input } from './ui/input';

interface NodeSettingsModalProps {
  node: NodeView;
  onClose: () => void;
  onSaved: () => void;
}

const BYTES_PER_GB = 1024 * 1024 * 1024;

export function NodeSettingsModal({ node, onClose, onSaved }: NodeSettingsModalProps) {
  const [name, setName] = useState(node.name);
  const [groupName, setGroupName] = useState(node.group_name || 'default');

  const [sshMode, setSSHMode] = useState<'disabled' | 'direct_tcp' | 'agent_tunnel'>(node.ssh_mode);
  const [sshUsername, setSSHUsername] = useState(node.ssh_username ?? '');
  const [sshHost, setSSHHost] = useState(node.ssh_target_host ?? '');
  const [sshPort, setSSHPort] = useState(String(node.ssh_target_port || 22));

  const [trafficEnabled, setTrafficEnabled] = useState(Boolean(node.traffic_enabled));
  const [billingMode, setBillingMode] = useState<TrafficBillingMode>(
    node.traffic_billing_mode ?? 'both',
  );
  const [resetDay, setResetDay] = useState(String(node.traffic_reset_day || 1));
  const [quotaGB, setQuotaGB] = useState(
    node.traffic_quota_gb && node.traffic_quota_gb > 0 ? String(node.traffic_quota_gb) : '0',
  );

  const initialOffsetGB =
    node.traffic?.cycle_key &&
    node.traffic_offset_cycle === node.traffic.cycle_key &&
    node.traffic_offset_bytes
      ? Number((node.traffic_offset_bytes / BYTES_PER_GB).toFixed(3))
      : 0;
  const [offsetGB, setOffsetGB] = useState(String(initialOffsetGB));
  const [warnPercent, setWarnPercent] = useState(
    String(node.traffic_warn_percent ?? 80),
  );
  const [critPercent, setCritPercent] = useState(
    String(node.traffic_crit_percent ?? 95),
  );

  const initialIface = node.traffic_iface?.trim() || '';
  const isSpecialIface =
    initialIface === '' || initialIface === 'auto' || initialIface === '*';
  const [availableIfaces, setAvailableIfaces] = useState<string[]>(() => {
    const fromLatest = (node.latest?.sys?.networks ?? [])
      .map((n) => n.interface)
      .filter((x) => x && x !== 'lo');
    return Array.from(new Set(fromLatest)).sort();
  });
  const [ifaceSelect, setIfaceSelect] = useState<string>(() => {
    if (initialIface === '' || initialIface === 'auto') return 'auto';
    if (initialIface === '*') return '*';
    if (initialIface.includes(',')) return 'custom';
    return initialIface;
  });
  const [customIface, setCustomIface] = useState<string>(
    !isSpecialIface ? initialIface : '',
  );

  const [selectedPanels, setSelectedPanels] = useState<NodePanelKey[]>(() =>
    getOrderedVisiblePanels(node.panel_visibility, node.panel_order),
  );

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();

  useEffect(() => {
    let active = true;
    api
      .getNodeTraffic(node.id)
      .then((res) => {
        if (!active) return;
        const merged = new Set<string>(res.available_interfaces ?? []);
        for (const n of node.latest?.sys?.networks ?? []) {
          if (n.interface && n.interface !== 'lo') merged.add(n.interface);
        }
        const sorted = Array.from(merged).sort();
        setAvailableIfaces(sorted);
        if (
          initialIface &&
          initialIface !== 'auto' &&
          initialIface !== '*' &&
          !sorted.includes(initialIface)
        ) {
          setIfaceSelect('custom');
          setCustomIface(initialIface);
        }
      })
      .catch(() => {
        // Fallback to interfaces from live telemetry.
      });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [node.id]);

  const selectOptions = useMemo(() => {
    const opts = new Set(availableIfaces);
    if (!isSpecialIface && !initialIface.includes(',')) {
      opts.add(initialIface);
    }
    return Array.from(opts).sort();
  }, [availableIfaces, initialIface, isSpecialIface]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);

    const trimmedName = name.trim();
    if (!trimmedName) {
      setError('节点名称不能为空');
      return;
    }
    const portNum = Number(sshPort) || 22;
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setError('SSH 端口必须为 1–65535 的整数');
      return;
    }
    if (sshMode === 'direct_tcp' && !sshHost.trim()) {
      setError('direct_tcp 模式下必须填写目标主机或 IP');
      return;
    }

    const resetDayNum = Number(resetDay);
    if (!Number.isInteger(resetDayNum) || resetDayNum < 1 || resetDayNum > 28) {
      setError('账期重置日必须为 1–28 的整数');
      return;
    }
    const quotaNum = Number(quotaGB);
    if (!Number.isFinite(quotaNum) || quotaNum < 0) {
      setError('月流量配额必须为大于等于 0 的数字');
      return;
    }
    const offsetNum = Number(offsetGB);
    if (!Number.isFinite(offsetNum) || offsetNum < 0) {
      setError('当期校准偏移必须为大于等于 0 的数字');
      return;
    }
    const warnNum = Number(warnPercent);
    const critNum = Number(critPercent);
    if (
      !Number.isFinite(warnNum) ||
      warnNum < 0 ||
      warnNum > 100 ||
      !Number.isFinite(critNum) ||
      critNum < 0 ||
      critNum > 100
    ) {
      setError('告警阈值必须在 0–100 之间');
      return;
    }
    if (warnNum > 0 && critNum > 0 && critNum < warnNum) {
      setError('严重告警阈值必须大于或等于预警阈值');
      return;
    }

    let resolvedIface = '';
    if (ifaceSelect === 'auto') {
      resolvedIface = '';
    } else if (ifaceSelect === 'custom') {
      resolvedIface = customIface.trim();
    } else {
      resolvedIface = ifaceSelect;
    }

    const panelVis: PanelVisibility = {};
    for (const opt of NODE_PANEL_OPTIONS) {
      panelVis[opt.key] = selectedPanels.includes(opt.key);
    }

    setSaving(true);
    try {
      await api.updateNodeSettings(node.id, {
        name: trimmedName,
        group_name: groupName.trim() || 'default',
        ssh_mode: sshMode,
        ssh_username: sshUsername.trim(),
        ssh_target_host: sshHost.trim(),
        ssh_target_port: portNum,
        traffic_enabled: trafficEnabled,
        traffic_iface: resolvedIface,
        traffic_billing_mode: billingMode,
        traffic_reset_day: resetDayNum,
        traffic_quota_gb: quotaNum,
        traffic_offset_gb: offsetNum,
        traffic_warn_percent: warnNum,
        traffic_crit_percent: critNum,
        panel_visibility: panelVis,
        panel_order: selectedPanels,
      });
      onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : '保存设置失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog title={`节点设置 · ${node.name}`} onClose={onClose} maxWidthClass="max-w-2xl">
      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-5 text-xs">
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-500">
            {error}
          </div>
        )}

        {/* Section 1: Basic Info */}
        <section className="space-y-3">
          <div className="flex items-center gap-2 font-semibold text-slate-700 dark:text-slate-200">
            <Server className="h-3.5 w-3.5 text-sky-400" />
            基础信息
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">节点名称</label>
              <Input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如: ali-hk-01"
                required
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">分组</label>
              <Input
                value={groupName}
                onChange={(e) => setGroupName(e.target.value)}
                placeholder="default / cloud / nas / gpu"
              />
            </div>
          </div>
          <div className="font-mono text-[10px] text-slate-500">
            Node ID: {node.id}
          </div>
        </section>

        {/* Section 2: SSH Connection Settings */}
        <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <div className="flex items-center gap-2 font-semibold text-slate-700 dark:text-slate-200">
            <Terminal className="h-3.5 w-3.5 text-sky-400" />
            WebSSH 连接设置
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">SSH 模式</label>
              <select
                value={sshMode}
                onChange={(e) =>
                  setSSHMode(e.target.value as 'disabled' | 'direct_tcp' | 'agent_tunnel')
                }
                className="h-9 w-full rounded-lg border border-slate-300 bg-white px-2.5 text-xs dark:border-slate-700 dark:bg-slate-950"
              >
                <option value="disabled">disabled (默认关闭)</option>
                <option value="direct_tcp">direct_tcp (公网/FRP 盲转)</option>
                <option value="agent_tunnel">agent_tunnel (内网本地授权)</option>
              </select>
            </div>
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">SSH 用户名</label>
              <Input
                value={sshUsername}
                onChange={(e) => setSSHUsername(e.target.value)}
                disabled={sshMode === 'disabled'}
                placeholder="例如: ubuntu / iso"
                className="font-mono"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">目标主机 / IP（direct_tcp）</label>
              <Input
                value={sshHost}
                onChange={(e) => setSSHHost(e.target.value)}
                disabled={sshMode !== 'direct_tcp'}
                placeholder="203.0.113.10 或域名"
                className="font-mono"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">目标端口（direct_tcp）</label>
              <Input
                type="number"
                min={1}
                max={65535}
                value={sshPort}
                onChange={(e) => setSSHPort(e.target.value)}
                disabled={sshMode !== 'direct_tcp'}
                placeholder="22"
                className="font-mono"
              />
            </div>
          </div>
          {sshMode === 'agent_tunnel' && (
            <p className="text-[11px] text-amber-500/90">
              提示：agent_tunnel 仅在节点本地 agent.yaml 开启 enable_ssh_tunnel: true 且配置 authorized_devices.pub 后生效，Hub 无法远程越权开启。
            </p>
          )}
        </section>

        {/* Section 3: Monthly Traffic & Quota Settings */}
        <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-slate-700 dark:text-slate-200">
              <Activity className="h-3.5 w-3.5 text-sky-400" />
              月流量监控与计费告警
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 text-[11px] font-medium">
              <input
                type="checkbox"
                checked={trafficEnabled}
                onChange={(e) => setTrafficEnabled(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-400 accent-sky-500"
              />
              启用月流量统计与告警
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">统计网卡</label>
              <select
                value={ifaceSelect}
                onChange={(e) => setIfaceSelect(e.target.value)}
                className="h-9 w-full rounded-lg border border-slate-300 bg-white px-2.5 text-xs dark:border-slate-700 dark:bg-slate-950"
              >
                <option value="auto">自动（排除 docker/veth/wg 等虚拟网卡）</option>
                <option value="*">全部非回环网卡 (*)</option>
                {selectOptions.map((iface) => (
                  <option key={iface} value={iface}>
                    {iface}
                  </option>
                ))}
                <option value="custom">自定义（支持逗号分隔多网卡）</option>
              </select>
              {ifaceSelect === 'custom' && (
                <Input
                  value={customIface}
                  onChange={(e) => setCustomIface(e.target.value)}
                  placeholder="例如: eth0,ens3"
                  className="mt-1.5 font-mono"
                />
              )}
            </div>

            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">计费口径</label>
              <select
                value={billingMode}
                onChange={(e) => setBillingMode(e.target.value as TrafficBillingMode)}
                className="h-9 w-full rounded-lg border border-slate-300 bg-white px-2.5 text-xs dark:border-slate-700 dark:bg-slate-950"
              >
                <option value="tx_only">仅出站 TX（阿里云 CDT 等）</option>
                <option value="both">双向合计 RX+TX（多数 VPS / 轻量）</option>
                <option value="max">单向最大 max(RX, TX)</option>
                <option value="rx_only">仅入站 RX</option>
              </select>
            </div>

            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">每月重置日（1–28 号）</label>
              <Input
                type="number"
                min={1}
                max={28}
                value={resetDay}
                onChange={(e) => setResetDay(e.target.value)}
                className="font-mono"
              />
            </div>

            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">月流量配额（GB，0 表示不限额）</label>
              <Input
                type="number"
                min={0}
                step="any"
                value={quotaGB}
                onChange={(e) => setQuotaGB(e.target.value)}
                className="font-mono"
              />
            </div>

            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">
                当期已用校准偏移（GB，下期自动清零）
              </label>
              <Input
                type="number"
                min={0}
                step="any"
                value={offsetGB}
                onChange={(e) => setOffsetGB(e.target.value)}
                className="font-mono"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label className="text-[11px] text-slate-500">预警阈值 (%)</label>
                <Input
                  type="number"
                  min={0}
                  max={100}
                  step="any"
                  value={warnPercent}
                  onChange={(e) => setWarnPercent(e.target.value)}
                  className="font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[11px] text-slate-500">严重阈值 (%)</label>
                <Input
                  type="number"
                  min={0}
                  max={100}
                  step="any"
                  value={critPercent}
                  onChange={(e) => setCritPercent(e.target.value)}
                  className="font-mono"
                />
              </div>
            </div>
          </div>

          <p className="text-[11px] text-slate-500">
            按 Hub 本地时区自然日统计，基于网卡内核累计字节增量持久化，断线重连后（只要节点未重启）可精确补齐流量。1 GB = 1024 MiB。
          </p>
        </section>

        {/* Section 4: Detail Panel Visibility & Order */}
        <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-slate-700 dark:text-slate-200">
              <LayoutGrid className="h-3.5 w-3.5 text-sky-400" />
              详情页面板显示与排序
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => {
                  setSelectedPanels((prev) => {
                    const next = [...prev];
                    for (const opt of NODE_PANEL_OPTIONS) {
                      if (!next.includes(opt.key)) next.push(opt.key);
                    }
                    return next;
                  });
                }}
                className="text-[11px] font-medium text-sky-500 hover:text-sky-400"
              >
                全部显示
              </button>
              <button
                type="button"
                onClick={() =>
                  setSelectedPanels((prev) => {
                    if (prev.length === 0) {
                      return NODE_PANEL_OPTIONS.map((o) => o.key);
                    }
                    const selected = new Set(prev);
                    return NODE_PANEL_OPTIONS.map((o) => o.key).filter((k) => selected.has(k));
                  })
                }
                className="text-[11px] font-medium text-slate-500 hover:text-slate-300"
              >
                默认顺序
              </button>
              <button
                type="button"
                onClick={() => setSelectedPanels([])}
                className="text-[11px] font-medium text-slate-500 hover:text-slate-300"
              >
                全不选
              </button>
            </div>
          </div>
          <p className="text-[11px] text-slate-500">
            按勾选先后顺序排列（右侧角标为展示顺序）；可取消重勾，或先点「全不选」再依次勾选调整顺序。
          </p>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {NODE_PANEL_OPTIONS.map((opt) => {
              const orderIdx = selectedPanels.indexOf(opt.key);
              const checked = orderIdx !== -1;
              return (
                <label
                  key={opt.key}
                  className={`flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-[11px] transition ${
                    checked
                      ? 'border-sky-500/40 bg-sky-500/5 dark:border-sky-500/40 dark:bg-sky-500/10'
                      : 'border-slate-200 bg-slate-50 hover:border-sky-500/40 dark:border-slate-800 dark:bg-slate-950/60'
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setSelectedPanels((prev) =>
                          prev.includes(opt.key)
                            ? prev.filter((k) => k !== opt.key)
                            : [...prev, opt.key],
                        )
                      }
                      className="h-3.5 w-3.5 shrink-0 rounded border-slate-400 accent-sky-500"
                    />
                    <span className="truncate">{opt.label}</span>
                  </span>
                  {checked && (
                    <span className="inline-flex h-4 min-w-4 shrink-0 items-center justify-center rounded-full bg-sky-500/20 px-1 font-mono text-[10px] font-semibold text-sky-500 tabular-nums">
                      {orderIdx + 1}
                    </span>
                  )}
                </label>
              );
            })}
          </div>
        </section>

        <div className="flex justify-end gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
          <Button variant="secondary" type="button" onClick={onClose}>
            取消
          </Button>
          <Button type="submit" disabled={saving}>
            {saving ? '保存中…' : '保存设置'}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
