import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import * as echarts from 'echarts';
import {
  ArrowLeft,
  ExternalLink,
  Ban,
  Ticket,
  HardDrive,
  Container,
  Terminal,
  Copy,
  Check,
  Settings,
  Activity,
  Loader2,
  Pin,
  X,
} from 'lucide-react';
import {
  api,
  appendRawSeriesPoint,
  buildTrustedTerminalURL,
  formatBillingMode,
  formatBytes,
  formatDuration,
  formatRate,
  getOrderedVisiblePanels,
  isPanelVisible,
  mergeAggregatedSeries,
  mergeRawSeriesPoints,
  type GPUMetric,
  type HistoryRange,
  type NodePanelKey,
  type NodeTrafficResponse,
  type NodeView,
  type SeriesPoint,
} from '../lib/api';
import { Badge } from './ui/badge';
import { Button, ButtonLabel } from './ui/button';
import { Card } from './ui/card';

interface NodeDetailProps {
  node: NodeView;
  terminalBaseURL: string;
  dark: boolean;
  wsConnected: boolean;
  onBack: () => void;
  onOpenSettings: () => void;
  onRefresh: () => void;
}

const RANGES: HistoryRange[] = ['15m', '6h', '24h', '7d', '30d'];

function findSeriesIndexForDataIndex(option: echarts.EChartsOption, dataIndex: number): number {
  const list = Array.isArray(option.series) ? option.series : option.series ? [option.series] : [];
  for (let i = 0; i < list.length; i++) {
    const data = (list[i] as { data?: unknown[] }).data;
    if (Array.isArray(data) && data[dataIndex] != null) {
      return i;
    }
  }
  return 0;
}

function getXAxisLabel(option: echarts.EChartsOption, dataIndex: number): string | null {
  const xAxis = Array.isArray(option.xAxis) ? option.xAxis[0] : option.xAxis;
  const data = (xAxis as { data?: unknown[] } | undefined)?.data;
  if (Array.isArray(data) && data[dataIndex] != null) {
    return String(data[dataIndex]);
  }
  return null;
}

function withTooltipTriggerOn(
  option: echarts.EChartsOption,
  pinned: boolean,
): echarts.EChartsOption {
  const triggerOn: echarts.TooltipComponentOption['triggerOn'] = pinned
    ? 'none'
    : 'mousemove|click|mousewheel';
  const tip = option.tooltip;
  if (!tip) {
    return { ...option, tooltip: { triggerOn } };
  }
  if (Array.isArray(tip)) {
    return { ...option, tooltip: tip.map((t) => ({ ...t, triggerOn })) };
  }
  return { ...option, tooltip: { ...tip, triggerOn } };
}

function clearAxisPointerAndTip(chart: echarts.ECharts) {
  chart.dispatchAction({ type: 'updateAxisPointer', currTrigger: 'leave' });
  chart.dispatchAction({ type: 'hideTip' });
}

function LineChart({
  title,
  option,
  resetKey,
  pointKeys,
  embedded = false,
}: {
  title: string;
  option: echarts.EChartsOption;
  resetKey: string;
  pointKeys: ReadonlyArray<string | number>;
  embedded?: boolean;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const optionRef = useRef(option);
  optionRef.current = option;
  const pointKeysRef = useRef(pointKeys);
  pointKeysRef.current = pointKeys;

  const isPointerInsideRef = useRef(false);
  const lastMousePosRef = useRef<{ x: number; y: number } | null>(null);
  const hoveredKeyRef = useRef<string | number | null>(null);
  const pinnedKeyRef = useRef<string | number | null>(null);
  const syncingTipRef = useRef(false);
  const syncTimerRef = useRef<number | null>(null);
  const lastResetKeyRef = useRef<string>(resetKey);
  const [pinnedLabel, setPinnedLabel] = useState<string | null>(null);

  const clearSyncTimer = () => {
    if (syncTimerRef.current !== null) {
      window.clearTimeout(syncTimerRef.current);
      syncTimerRef.current = null;
    }
  };

  const syncTipToKey = (key: string | number) => {
    clearSyncTimer();
    syncingTipRef.current = true;
    syncTimerRef.current = window.setTimeout(() => {
      syncTimerRef.current = null;
      const chart = chartRef.current;
      if (!chart || chart.isDisposed()) {
        syncingTipRef.current = false;
        return;
      }
      const idx = pointKeysRef.current.indexOf(key);
      if (idx === -1) {
        if (hoveredKeyRef.current === key) hoveredKeyRef.current = null;
        if (pinnedKeyRef.current === key) {
          pinnedKeyRef.current = null;
          setPinnedLabel(null);
          chart.setOption({ tooltip: { triggerOn: 'mousemove|click|mousewheel' } });
        }
        clearAxisPointerAndTip(chart);
        syncingTipRef.current = false;
        return;
      }
      const seriesIndex = findSeriesIndexForDataIndex(optionRef.current, idx);
      chart.dispatchAction({ type: 'showTip', seriesIndex, dataIndex: idx });
      syncingTipRef.current = false;
    }, 0);
  };

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const chart = echarts.init(el);
    chartRef.current = chart;
    const obs = new ResizeObserver(() => chart.resize());
    obs.observe(el);

    const onUpdateAxisPointer = (ev: unknown) => {
      if (syncingTipRef.current) return;
      const axesInfo = (ev as { axesInfo?: Array<{ value?: number }> } | null)?.axesInfo;
      const idx = axesInfo?.[0]?.value;
      if (typeof idx === 'number' && idx >= 0 && idx < pointKeysRef.current.length) {
        hoveredKeyRef.current = pointKeysRef.current[idx];
      }
    };

    const zr = chart.getZr();
    const onZrClick = (ev: { offsetX: number; offsetY: number; target?: unknown }) => {
      if (chart.containPixel('grid', [ev.offsetX, ev.offsetY])) {
        const coord = chart.convertFromPixel({ seriesIndex: 0 }, [ev.offsetX, ev.offsetY]);
        const idx = Array.isArray(coord) ? Math.round(coord[0]) : -1;
        if (idx >= 0 && idx < pointKeysRef.current.length) {
          const key = pointKeysRef.current[idx];
          if (pinnedKeyRef.current === key) {
            pinnedKeyRef.current = null;
            setPinnedLabel(null);
            clearSyncTimer();
            syncingTipRef.current = false;
            chart.setOption({ tooltip: { triggerOn: 'mousemove|click|mousewheel' } });
            if (isPointerInsideRef.current) {
              hoveredKeyRef.current = key;
              syncTipToKey(key);
            } else {
              hoveredKeyRef.current = null;
              clearAxisPointerAndTip(chart);
            }
          } else {
            pinnedKeyRef.current = key;
            setPinnedLabel(getXAxisLabel(optionRef.current, idx) ?? String(key));
            chart.setOption({ tooltip: { triggerOn: 'none' } });
            syncTipToKey(key);
          }
          return;
        }
      }
      if (!ev.target && pinnedKeyRef.current !== null) {
        pinnedKeyRef.current = null;
        setPinnedLabel(null);
        clearSyncTimer();
        syncingTipRef.current = false;
        hoveredKeyRef.current = null;
        chart.setOption({ tooltip: { triggerOn: 'mousemove|click|mousewheel' } });
        clearAxisPointerAndTip(chart);
      }
    };

    const onPointerEnter = () => {
      isPointerInsideRef.current = true;
    };

    const onPointerMove = (e: PointerEvent) => {
      isPointerInsideRef.current = true;
      const prev = lastMousePosRef.current;
      if (!prev || Math.abs(e.clientX - prev.x) >= 1 || Math.abs(e.clientY - prev.y) >= 1) {
        lastMousePosRef.current = { x: e.clientX, y: e.clientY };
        if (pinnedKeyRef.current === null) {
          clearSyncTimer();
          syncingTipRef.current = false;
        }
      }
    };

    const handleLeave = () => {
      isPointerInsideRef.current = false;
      lastMousePosRef.current = null;
      hoveredKeyRef.current = null;
      if (pinnedKeyRef.current !== null) {
        syncTipToKey(pinnedKeyRef.current);
      } else {
        clearSyncTimer();
        syncingTipRef.current = false;
        if (!chart.isDisposed()) {
          clearAxisPointerAndTip(chart);
        }
      }
    };

    chart.on('updateAxisPointer', onUpdateAxisPointer);
    zr.on('click', onZrClick);
    zr.on('globalout', handleLeave);
    el.addEventListener('pointerenter', onPointerEnter);
    el.addEventListener('pointermove', onPointerMove);
    el.addEventListener('pointerleave', handleLeave);
    el.addEventListener('pointercancel', handleLeave);

    return () => {
      clearSyncTimer();
      chart.off('updateAxisPointer', onUpdateAxisPointer);
      zr.off('click', onZrClick);
      zr.off('globalout', handleLeave);
      el.removeEventListener('pointerenter', onPointerEnter);
      el.removeEventListener('pointermove', onPointerMove);
      el.removeEventListener('pointerleave', handleLeave);
      el.removeEventListener('pointercancel', handleLeave);
      obs.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    if (lastResetKeyRef.current !== resetKey) {
      lastResetKeyRef.current = resetKey;
      clearSyncTimer();
      syncingTipRef.current = false;
      hoveredKeyRef.current = null;
      pinnedKeyRef.current = null;
      setPinnedLabel(null);
      chart.setOption(withTooltipTriggerOn(option, false), { notMerge: true });
      return;
    }

    const isPinned = pinnedKeyRef.current !== null;
    const targetKey =
      pinnedKeyRef.current ?? (isPointerInsideRef.current ? hoveredKeyRef.current : null);
    if (targetKey !== null) {
      syncingTipRef.current = true;
    }
    chart.setOption(withTooltipTriggerOn(option, isPinned));
    if (targetKey !== null) {
      syncTipToKey(targetKey);
    }
  }, [option, resetKey]);

  const handleUnpin = () => {
    pinnedKeyRef.current = null;
    setPinnedLabel(null);
    clearSyncTimer();
    syncingTipRef.current = false;
    hoveredKeyRef.current = null;
    const chart = chartRef.current;
    if (chart && !chart.isDisposed()) {
      chart.setOption({ tooltip: { triggerOn: 'mousemove|click|mousewheel' } });
      clearAxisPointerAndTip(chart);
    }
  };

  const header = (
    <div className="flex items-center justify-between gap-2">
      <div className="text-xs font-semibold text-slate-600 dark:text-slate-300">{title}</div>
      {pinnedLabel && (
        <button
          type="button"
          onClick={handleUnpin}
          className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-500 hover:bg-sky-500/20"
          title="取消锁定"
        >
          <Pin className="h-2.5 w-2.5" />
          <span>{pinnedLabel}</span>
          <X className="h-2.5 w-2.5" />
        </button>
      )}
    </div>
  );

  if (embedded) {
    return (
      <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 space-y-2 dark:border-slate-800 dark:bg-slate-950/60">
        {header}
        <div ref={ref} className="h-44 w-full" />
      </div>
    );
  }

  return (
    <Card className="p-4 space-y-2">
      {header}
      <div ref={ref} className="h-48 w-full" />
    </Card>
  );
}

interface GPUDeviceSectionProps {
  gpu: { uuid: string; name: string };
  index: number;
  totalGPUs: number;
  latest?: GPUMetric;
  series: SeriesPoint[];
  times: string[];
  pointKeys: number[];
  range: HistoryRange;
  isAgg: boolean;
  seriesResetKey: string;
  textColor: string;
  gridLine: string;
  tooltipBase: echarts.TooltipComponentOption;
}

function GPUDeviceSection({
  gpu,
  index,
  totalGPUs,
  latest,
  series,
  times,
  pointKeys,
  range,
  isAgg,
  seriesResetKey,
  textColor,
  gridLine,
  tooltipBase,
}: GPUDeviceSectionProps) {
  const hasVRAM = useMemo(() => {
    if ((latest?.mem_total_mib ?? 0) > 0) return true;
    return series.some((p) => (p.gpus?.find((x) => x.uuid === gpu.uuid)?.mem_total_mib ?? 0) > 0);
  }, [latest?.mem_total_mib, series, gpu.uuid]);

  const gpuResetKey = `${seriesResetKey}:${gpu.uuid}:${hasVRAM ? 'vram' : 'novram'}`;

  const utilMemOption = useMemo<echarts.EChartsOption>(() => {
    const points = series.map((p) => p.gpus?.find((x) => x.uuid === gpu.uuid));
    const pick = (fn: (g: NonNullable<SeriesPoint['gpus']>[number]) => number | undefined) =>
      points.map((g) => {
        if (!g) return null;
        const v = fn(g);
        return v == null || !Number.isFinite(v) ? null : Number(v.toFixed(1));
      });
    const memPct = points.map((g) => {
      if (!g || !g.mem_total_mib || g.mem_total_mib <= 0) return null;
      const used = isAgg ? (g.mem_used_max ?? 0) : (g.mem_used_mib ?? 0);
      return Number(((used / g.mem_total_mib) * 100).toFixed(1));
    });

    const chartSeries: echarts.SeriesOption[] = isAgg
      ? [
          {
            id: 'gpu-util-avg',
            name: 'GPU 占用 avg',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#38bdf8' },
            areaStyle: { color: 'rgba(56, 189, 248, 0.12)' },
            data: pick((g) => g.util_avg),
          },
          {
            id: 'gpu-util-max',
            name: 'GPU 占用 max',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#7dd3fc' },
            lineStyle: { type: 'dashed', opacity: 0.7 },
            data: pick((g) => g.util_max),
          },
        ]
      : [
          {
            id: 'gpu-util',
            name: 'GPU 占用',
            type: 'line',
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#38bdf8' },
            areaStyle: { color: 'rgba(56, 189, 248, 0.12)' },
            data: pick((g) => g.util_percent),
          },
        ];

    if (hasVRAM) {
      chartSeries.push({
        id: 'gpu-vram',
        name: '显存占用',
        type: 'line',
        smooth: true,
        connectNulls: false,
        showSymbol: false,
        itemStyle: { color: '#a78bfa' },
        data: memPct,
      });
    }

    return {
      animationDurationUpdate: 0,
      tooltip: {
        ...tooltipBase,
        formatter: (params: unknown) => {
          const items = Array.isArray(params) ? params : params ? [params] : [];
          if (items.length === 0) return '';
          const first = items[0] as { axisValueLabel?: string; dataIndex?: number };
          const idx = typeof first.dataIndex === 'number' ? first.dataIndex : -1;
          const g = idx >= 0 ? points[idx] : undefined;
          const lines = [
            `<div style="margin-bottom:4px;font-family:monospace">${first.axisValueLabel ?? ''}</div>`,
          ];
          for (const rawItem of items) {
            const it = rawItem as {
              marker?: string;
              seriesName?: string;
              value?: number | null;
            };
            let valStr = it.value == null ? '—' : `${Number(it.value).toFixed(1)}%`;
            if (it.seriesName === '显存占用' && g && g.mem_total_mib && g.mem_total_mib > 0) {
              const used = isAgg ? (g.mem_used_max ?? 0) : (g.mem_used_mib ?? 0);
              valStr = `${valStr} (${used}/${g.mem_total_mib} MiB)`;
            }
            lines.push(
              `<div style="display:flex;justify-content:space-between;gap:12px"><span>${it.marker ?? ''}${it.seriesName ?? ''}</span><span style="font-family:monospace;font-weight:600">${valStr}</span></div>`,
            );
          }
          return lines.join('');
        },
      },
      legend: { show: hasVRAM || isAgg, textStyle: { color: textColor }, top: 0 },
      grid: { left: 42, right: 16, top: hasVRAM || isAgg ? 30 : 14, bottom: 22 },
      xAxis: { type: 'category', data: times, axisLabel: { color: textColor, fontSize: 10 } },
      yAxis: {
        type: 'value',
        min: 0,
        max: 100,
        axisLabel: { color: textColor, formatter: '{value}%' },
        splitLine: { lineStyle: { color: gridLine } },
      },
      series: chartSeries,
    };
  }, [series, times, gpu.uuid, isAgg, hasVRAM, textColor, gridLine, tooltipBase]);

  const powerTempOption = useMemo<echarts.EChartsOption>(() => {
    const points = series.map((p) => p.gpus?.find((x) => x.uuid === gpu.uuid));
    const pick = (fn: (g: NonNullable<SeriesPoint['gpus']>[number]) => number | undefined) =>
      points.map((g) => {
        if (!g) return null;
        const v = fn(g);
        return v == null || !Number.isFinite(v) ? null : Number(v.toFixed(1));
      });

    const chartSeries: echarts.SeriesOption[] = isAgg
      ? [
          {
            id: 'gpu-power-avg',
            name: '功耗 avg',
            type: 'line',
            yAxisIndex: 0,
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#10b981' },
            areaStyle: { color: 'rgba(16, 185, 129, 0.10)' },
            data: pick((g) => g.power_avg),
          },
          {
            id: 'gpu-power-max',
            name: '功耗 max',
            type: 'line',
            yAxisIndex: 0,
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#6ee7b7' },
            lineStyle: { type: 'dashed', opacity: 0.7 },
            data: pick((g) => g.power_max),
          },
          {
            id: 'gpu-temp-avg',
            name: '温度 avg',
            type: 'line',
            yAxisIndex: 1,
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#f59e0b' },
            data: pick((g) => g.temp_avg),
          },
          {
            id: 'gpu-temp-max',
            name: '温度 max',
            type: 'line',
            yAxisIndex: 1,
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#fcd34d' },
            lineStyle: { type: 'dashed', opacity: 0.7 },
            data: pick((g) => g.temp_max),
          },
        ]
      : [
          {
            id: 'gpu-power',
            name: '功耗',
            type: 'line',
            yAxisIndex: 0,
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#10b981' },
            areaStyle: { color: 'rgba(16, 185, 129, 0.10)' },
            data: pick((g) => g.power_w),
          },
          {
            id: 'gpu-temp',
            name: '温度',
            type: 'line',
            yAxisIndex: 1,
            smooth: true,
            connectNulls: false,
            showSymbol: false,
            itemStyle: { color: '#f59e0b' },
            data: pick((g) => g.temp_c),
          },
        ];

    return {
      animationDurationUpdate: 0,
      tooltip: {
        ...tooltipBase,
        formatter: (params: unknown) => {
          const items = Array.isArray(params) ? params : params ? [params] : [];
          if (items.length === 0) return '';
          const first = items[0] as { axisValueLabel?: string };
          const lines = [
            `<div style="margin-bottom:4px;font-family:monospace">${first.axisValueLabel ?? ''}</div>`,
          ];
          for (const rawItem of items) {
            const it = rawItem as {
              marker?: string;
              seriesName?: string;
              value?: number | null;
            };
            const unit = it.seriesName?.includes('温度') ? ' °C' : ' W';
            const valStr = it.value == null ? '—' : `${Number(it.value).toFixed(1)}${unit}`;
            lines.push(
              `<div style="display:flex;justify-content:space-between;gap:12px"><span>${it.marker ?? ''}${it.seriesName ?? ''}</span><span style="font-family:monospace;font-weight:600">${valStr}</span></div>`,
            );
          }
          return lines.join('');
        },
      },
      legend: { textStyle: { color: textColor }, top: 0 },
      grid: { left: 48, right: 44, top: 30, bottom: 22 },
      xAxis: { type: 'category', data: times, axisLabel: { color: textColor, fontSize: 10 } },
      yAxis: [
        {
          type: 'value',
          min: 0,
          axisLabel: { color: textColor, formatter: '{value} W' },
          splitLine: { lineStyle: { color: gridLine } },
        },
        {
          type: 'value',
          min: (v) => (Number.isFinite(v.min) ? Math.max(0, Math.floor((v.min - 5) / 5) * 5) : 0),
          max: (v) => (Number.isFinite(v.max) ? Math.ceil((v.max + 5) / 5) * 5 : 100),
          axisLabel: { color: textColor, formatter: '{value}°C' },
          splitLine: { show: false },
        },
      ],
      series: chartSeries,
    };
  }, [series, times, gpu.uuid, isAgg, textColor, gridLine, tooltipBase]);

  return (
    <div className="rounded-xl border border-slate-200/90 bg-slate-50/40 p-3 space-y-3 dark:border-slate-800 dark:bg-slate-950/40">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            {totalGPUs > 1 && <Badge tone="neutral">GPU {index}</Badge>}
            <span className="font-semibold">{latest?.name || gpu.name}</span>
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-500 break-all">{gpu.uuid}</div>
        </div>
        {latest && (
          <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums">
            <span>Util: {latest.util_percent.toFixed(0)}%</span>
            {(latest.mem_total_mib > 0 || latest.mem_used_mib > 0) && (
              <span>
                VRAM:{' '}
                {latest.mem_total_mib > 0
                  ? `${latest.mem_used_mib}/${latest.mem_total_mib} MiB`
                  : `${latest.mem_used_mib} MiB`}
              </span>
            )}
            <span>
              Power:{' '}
              {latest.power_limit_w > 0
                ? `${latest.power_w.toFixed(0)}/${latest.power_limit_w.toFixed(0)}W`
                : `${latest.power_w.toFixed(0)}W`}
            </span>
            <span className="font-semibold text-amber-500">{latest.temp_c.toFixed(0)}°C</span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <LineChart
          embedded
          title={hasVRAM ? `GPU 占用 & 显存 (${range})` : `GPU 占用 (${range})`}
          option={utilMemOption}
          resetKey={`${gpuResetKey}:util-mem`}
          pointKeys={pointKeys}
        />
        <LineChart
          embedded
          title={`GPU 功耗 & 温度 (${range})`}
          option={powerTempOption}
          resetKey={`${gpuResetKey}:power-temp`}
          pointKeys={pointKeys}
        />
      </div>
    </div>
  );
}

export function NodeDetail({
  node,
  terminalBaseURL,
  dark,
  wsConnected,
  onBack,
  onOpenSettings,
  onRefresh,
}: NodeDetailProps) {
  const [range, setRange] = useState<HistoryRange>('15m');
  const [loadedRange, setLoadedRange] = useState<HistoryRange>('15m');
  const [loadedNodeId, setLoadedNodeId] = useState<string>(node.id);
  const [granularity, setGranularity] = useState<'raw' | '1m' | '5m'>('raw');
  const [series, setSeries] = useState<SeriesPoint[]>([]);
  const [trafficDetail, setTrafficDetail] = useState<NodeTrafficResponse | null>(null);
  const [revoking, setRevoking] = useState(false);

  const latestReportRef = useRef(node.latest);
  latestReportRef.current = node.latest;
  const lastSeriesTsRef = useRef<number>(0);
  const hydratedRawRef = useRef<boolean>(false);
  const prevWsConnectedRef = useRef<boolean>(wsConnected);

  const [openingTerminal, setOpeningTerminal] = useState(false);
  const [sshMsg, setSSHMsg] = useState<string>();
  const [issuedTicket, setIssuedTicket] = useState<string>();
  const [fallbackLaunchURL, setFallbackLaunchURL] = useState<string | null>(null);
  const [copiedTicket, setCopiedTicket] = useState(false);

  useEffect(() => {
    setFallbackLaunchURL(null);
    setSSHMsg(undefined);
  }, [node.id, node.ssh_mode, node.ssh_username, node.ssh_target_host, node.ssh_target_port]);

  const orderedPanels = useMemo(
    () => getOrderedVisiblePanels(node.panel_visibility, node.panel_order),
    [node.panel_visibility, node.panel_order],
  );
  const showCPUMem = isPanelVisible(node.panel_visibility, 'cpu_mem');
  const showNetwork = isPanelVisible(node.panel_visibility, 'network');
  const showTraffic = isPanelVisible(node.panel_visibility, 'traffic');
  const showGPU = isPanelVisible(node.panel_visibility, 'gpu');
  const anyPanelVisible = orderedPanels.length > 0;

  useEffect(() => {
    if (!showTraffic) return;
    let active = true;
    const loadTraffic = () => {
      api
        .getNodeTraffic(node.id)
        .then((res) => {
          if (active) setTrafficDetail(res);
        })
        .catch(() => {});
    };
    loadTraffic();
    const t = window.setInterval(loadTraffic, 15000);
    return () => {
      active = false;
      window.clearInterval(t);
    };
  }, [
    showTraffic,
    node.id,
    node.traffic_enabled,
    node.traffic_iface,
    node.traffic_billing_mode,
    node.traffic_reset_day,
    node.traffic_quota_gb,
    node.traffic_offset_bytes,
    node.traffic_offset_cycle,
  ]);

  const showSeriesCharts = showCPUMem || showNetwork || showGPU;

  useEffect(() => {
    if (!showSeriesCharts) return;
    let active = true;
    lastSeriesTsRef.current = 0;
    hydratedRawRef.current = false;

    const loadInitial = () => {
      api
        .getNodeSeries(node.id, range)
        .then((res) => {
          if (!active) return;
          setLoadedNodeId(node.id);
          setLoadedRange(range);
          setGranularity(res.granularity);
          const pts = res.points ?? [];
          if (range === '15m') {
            const next = appendRawSeriesPoint(pts, latestReportRef.current);
            hydratedRawRef.current = true;
            lastSeriesTsRef.current = next.length > 0 ? next[next.length - 1].timestamp : 0;
            setSeries(next);
          } else {
            lastSeriesTsRef.current = pts.length > 0 ? pts[pts.length - 1].timestamp : 0;
            setSeries(pts);
          }
        })
        .catch(() => {
          if (!active) return;
          setLoadedNodeId(node.id);
          setLoadedRange(range);
          setGranularity(range === '15m' ? 'raw' : range === '30d' ? '5m' : '1m');
          setSeries([]);
        });
    };

    loadInitial();
    if (range === '15m') {
      return () => {
        active = false;
      };
    }

    const t = window.setInterval(() => {
      const since = lastSeriesTsRef.current > 0 ? lastSeriesTsRef.current : undefined;
      api
        .getNodeSeries(node.id, range, since)
        .then((res) => {
          if (!active) return;
          setGranularity(res.granularity);
          const incoming = res.points ?? [];
          setSeries((prev) => {
            const next = since
              ? mergeAggregatedSeries(prev, incoming, range)
              : incoming;
            lastSeriesTsRef.current = next.length > 0 ? next[next.length - 1].timestamp : 0;
            return next;
          });
        })
        .catch(() => {});
    }, 15000);
    return () => {
      active = false;
      window.clearInterval(t);
    };
  }, [node.id, range, showSeriesCharts]);

  useEffect(() => {
    if (!showSeriesCharts || range !== '15m' || !hydratedRawRef.current || !node.latest) {
      return;
    }
    setSeries((prev) => {
      const next = appendRawSeriesPoint(prev, node.latest);
      if (next !== prev && next.length > 0) {
        lastSeriesTsRef.current = next[next.length - 1].timestamp;
      }
      return next;
    });
  }, [node.id, node.latest, range, showSeriesCharts]);

  useEffect(() => {
    const wasConnected = prevWsConnectedRef.current;
    prevWsConnectedRef.current = wsConnected;
    if (!wasConnected && wsConnected && showSeriesCharts && range === '15m' && hydratedRawRef.current) {
      let active = true;
      const since = lastSeriesTsRef.current > 0 ? lastSeriesTsRef.current : undefined;
      api
        .getNodeSeries(node.id, '15m', since)
        .then((res) => {
          if (!active) return;
          const incoming = res.points ?? [];
          setSeries((prev) => {
            const next = since ? mergeRawSeriesPoints(prev, incoming) : incoming;
            lastSeriesTsRef.current = next.length > 0 ? next[next.length - 1].timestamp : 0;
            return next;
          });
        })
        .catch(() => {});
      return () => {
        active = false;
      };
    }
  }, [wsConnected, node.id, range, showSeriesCharts]);

  const activeSeries = useMemo(
    () => (loadedNodeId === node.id ? series : []),
    [loadedNodeId, node.id, series],
  );
  const displayRange = loadedNodeId === node.id ? loadedRange : range;
  const pointKeys = useMemo(() => activeSeries.map((p) => p.timestamp), [activeSeries]);
  const times = useMemo(
    () =>
      activeSeries.map((p) => {
        const d = new Date(p.timestamp * 1000);
        return displayRange === '7d' || displayRange === '30d'
          ? d.toLocaleString([], {
              month: '2-digit',
              day: '2-digit',
              hour: '2-digit',
              minute: '2-digit',
            })
          : d.toLocaleTimeString([], { hour12: false });
      }),
    [activeSeries, displayRange],
  );
  const textColor = dark ? '#94a3b8' : '#475569';
  const gridLine = dark ? '#1e293b' : '#e2e8f0';
  const tooltipBase = useMemo<echarts.TooltipComponentOption>(
    () => ({
      trigger: 'axis',
      confine: true,
      hideDelay: 0,
      backgroundColor: dark ? 'rgba(15, 23, 42, 0.94)' : 'rgba(255, 255, 255, 0.96)',
      borderColor: dark ? '#334155' : '#cbd5e1',
      textStyle: { color: dark ? '#f1f5f9' : '#0f172a', fontSize: 12 },
    }),
    [dark],
  );

  const isAgg = granularity !== 'raw';
  const seriesResetKey = `${node.id}:${displayRange}:${granularity}`;

  const cpuMemOption = useMemo<echarts.EChartsOption>(
    () => ({
      animationDurationUpdate: 0,
      tooltip: {
        ...tooltipBase,
        valueFormatter: (value) => (value == null ? '—' : `${Number(value).toFixed(1)}%`),
      },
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
              id: 'cpu-avg',
              name: 'CPU avg',
              type: 'line',
              smooth: true,
              connectNulls: false,
              showSymbol: false,
              data: activeSeries.map((p) => Number((p.cpu_avg ?? 0).toFixed(1))),
            },
            {
              id: 'cpu-max',
              name: 'CPU max',
              type: 'line',
              smooth: true,
              connectNulls: false,
              showSymbol: false,
              lineStyle: { type: 'dashed', opacity: 0.7 },
              data: activeSeries.map((p) => Number((p.cpu_max ?? 0).toFixed(1))),
            },
            {
              id: 'cpu-min',
              name: 'CPU min',
              type: 'line',
              smooth: true,
              connectNulls: false,
              showSymbol: false,
              lineStyle: { type: 'dotted', opacity: 0.6 },
              data: activeSeries.map((p) => Number((p.cpu_min ?? 0).toFixed(1))),
            },
            {
              id: 'mem-avg',
              name: '内存 avg',
              type: 'line',
              smooth: true,
              connectNulls: false,
              showSymbol: false,
              data: activeSeries.map((p) => Number((p.mem_avg ?? 0).toFixed(1))),
            },
          ]
        : [
            {
              id: 'cpu-raw',
              name: 'CPU %',
              type: 'line',
              smooth: true,
              connectNulls: false,
              showSymbol: false,
              data: activeSeries.map((p) => Number((p.cpu_percent ?? 0).toFixed(1))),
            },
            {
              id: 'mem-raw',
              name: '内存 %',
              type: 'line',
              smooth: true,
              connectNulls: false,
              showSymbol: false,
              data: activeSeries.map((p) => Number((p.mem_percent ?? 0).toFixed(1))),
            },
          ],
    }),
    [activeSeries, times, isAgg, textColor, gridLine, tooltipBase],
  );

  const netOption = useMemo<echarts.EChartsOption>(
    () => ({
      animationDurationUpdate: 0,
      tooltip: {
        ...tooltipBase,
        valueFormatter: (value) => formatRate(Number(value) || 0),
      },
      legend: { textStyle: { color: textColor }, top: 0 },
      grid: { left: 72, right: 16, top: 30, bottom: 24 },
      xAxis: { type: 'category', data: times, axisLabel: { color: textColor, fontSize: 10 } },
      yAxis: {
        type: 'value',
        axisLabel: { color: textColor, formatter: (v: number) => formatRate(v) },
        splitLine: { lineStyle: { color: gridLine } },
      },
      series: [
        {
          id: 'net-rx',
          name: 'RX',
          type: 'line',
          smooth: true,
          connectNulls: false,
          showSymbol: false,
          data: activeSeries.map((p) =>
            Math.round(isAgg ? (p.net_rx_avg ?? 0) : (p.net_rx_per_s ?? 0)),
          ),
        },
        {
          id: 'net-tx',
          name: 'TX',
          type: 'line',
          smooth: true,
          connectNulls: false,
          showSymbol: false,
          data: activeSeries.map((p) =>
            Math.round(isAgg ? (p.net_tx_avg ?? 0) : (p.net_tx_per_s ?? 0)),
          ),
        },
      ],
    }),
    [activeSeries, times, isAgg, textColor, gridLine, tooltipBase],
  );

  const latestGPUKey = (node.latest?.gpus ?? []).map((g) => `${g.uuid}=${g.name}`).join('|');
  const gpuList = useMemo(() => {
    const byUUID = new Map<string, { uuid: string; name: string }>();
    if (latestGPUKey) {
      for (const entry of latestGPUKey.split('|')) {
        const idx = entry.indexOf('=');
        if (idx > 0) {
          byUUID.set(entry.slice(0, idx), {
            uuid: entry.slice(0, idx),
            name: entry.slice(idx + 1),
          });
        }
      }
    }
    for (const pt of activeSeries) {
      for (const g of pt.gpus ?? []) {
        if (!byUUID.has(g.uuid)) {
          byUUID.set(g.uuid, { uuid: g.uuid, name: g.name || g.uuid.slice(0, 12) });
        }
      }
    }
    return Array.from(byUUID.values());
  }, [latestGPUKey, activeSeries]);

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
        sshUsername: node.ssh_username || '',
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
  const tSum = trafficDetail?.summary ?? node.traffic;
  const dailyTraffic = useMemo(() => trafficDetail?.daily ?? [], [trafficDetail?.daily]);
  const monthlyTraffic = trafficDetail?.monthly ?? [];

  const dailyTrafficKeys = useMemo(() => dailyTraffic.map((d) => d.day), [dailyTraffic]);
  const dailyTrafficOption = useMemo<echarts.EChartsOption>(
    () => ({
      animationDurationUpdate: 0,
      tooltip: {
        ...tooltipBase,
        valueFormatter: (value) => formatBytes(Number(value) || 0),
      },
      legend: { textStyle: { color: textColor }, top: 0 },
      grid: { left: 60, right: 16, top: 30, bottom: 24 },
      xAxis: {
        type: 'category',
        data: dailyTraffic.map((d) => d.day.slice(5)),
        axisLabel: { color: textColor, fontSize: 10 },
      },
      yAxis: {
        type: 'value',
        axisLabel: {
          color: textColor,
          formatter: (v: number) => formatBytes(v),
        },
        splitLine: { lineStyle: { color: gridLine } },
      },
      series: [
        {
          id: 'traffic-rx',
          name: 'RX',
          type: 'bar',
          data: dailyTraffic.map((d) => d.rx_bytes),
        },
        {
          id: 'traffic-tx',
          name: 'TX',
          type: 'bar',
          data: dailyTraffic.map((d) => d.tx_bytes),
        },
        {
          id: 'traffic-billed',
          name: '计费',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: dailyTraffic.map((d) => d.billed_bytes),
        },
      ],
    }),
    [dailyTraffic, textColor, gridLine, tooltipBase],
  );

  const renderPanel = (key: NodePanelKey): ReactNode => {
    switch (key) {
      case 'cpu_mem':
        return (
          <LineChart
            title={`CPU & 内存利用率 (${displayRange} · ${granularity})`}
            option={cpuMemOption}
            resetKey={seriesResetKey}
            pointKeys={pointKeys}
          />
        );
      case 'network':
        return (
          <LineChart
            title={`网络吞吐速率 (RX / TX · ${displayRange})`}
            option={netOption}
            resetKey={seriesResetKey}
            pointKeys={pointKeys}
          />
        );
      case 'traffic':
        return (
          <Card className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-xs font-semibold">
                <Activity className="h-4 w-4 text-sky-400" />
                月流量统计与配额监控
                {tSum && (
                  <span className="font-mono font-normal text-[11px] text-slate-500">
                    ({tSum.start_day} ~ {tSum.end_day} · {tSum.days_remaining} 天后重置)
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                <Badge tone={tSum?.enabled ? 'online' : 'neutral'}>
                  {tSum?.enabled ? formatBillingMode(tSum.billing_mode) : '未启用配额告警'}
                </Badge>
                <Button
                  variant="secondary"
                  size="sm"
                  iconOnMobile
                  title="流量设置"
                  aria-label="流量设置"
                  onClick={onOpenSettings}
                >
                  <Settings className="h-3.5 w-3.5" />
                  <ButtonLabel>流量设置</ButtonLabel>
                </Button>
              </div>
            </div>

            {tSum ? (
              <>
                <div className="grid grid-cols-2 gap-2 text-xs md:grid-cols-4">
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-950/70">
                    <div className="text-[10px] text-slate-500">本周期计费已用</div>
                    <div className="mt-0.5 font-mono font-semibold tabular-nums">
                      {formatBytes(tSum.billed_bytes)}
                    </div>
                    {tSum.offset_bytes > 0 && (
                      <div className="text-[10px] text-slate-500 font-mono">
                        含校准 +{formatBytes(tSum.offset_bytes)}
                      </div>
                    )}
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-950/70">
                    <div className="text-[10px] text-slate-500">配额 / 预计本月</div>
                    <div className="mt-0.5 font-mono font-semibold tabular-nums">
                      {tSum.quota_bytes > 0
                        ? `${tSum.quota_gb} GB (${tSum.used_percent.toFixed(1)}%)`
                        : '不限额'}
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono">
                      预计 {formatBytes(tSum.projected_bytes)}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-950/70">
                    <div className="text-[10px] text-slate-500">原始入站 (RX) / 出站 (TX)</div>
                    <div className="mt-0.5 font-mono font-semibold tabular-nums">
                      ↓ {formatBytes(tSum.rx_bytes)}
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono">
                      ↑ {formatBytes(tSum.tx_bytes)}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-950/70">
                    <div className="text-[10px] text-slate-500">匹配网卡</div>
                    <div className="mt-0.5 truncate font-mono text-[11px] font-semibold">
                      {tSum.matched_interfaces && tSum.matched_interfaces.length > 0
                        ? tSum.matched_interfaces.join(', ')
                        : tSum.iface_filter === 'auto'
                          ? '自动 (暂无样本)'
                          : tSum.iface_filter}
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono">
                      阈值: {tSum.warn_percent}% / {tSum.crit_percent}%
                    </div>
                  </div>
                </div>

                {tSum.quota_bytes > 0 && (
                  <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all ${
                        tSum.crit_percent > 0 && tSum.used_percent >= tSum.crit_percent
                          ? 'bg-rose-500'
                          : tSum.warn_percent > 0 && tSum.used_percent >= tSum.warn_percent
                            ? 'bg-amber-500'
                            : 'bg-emerald-500'
                      }`}
                      style={{ width: `${Math.min(100, Math.max(0, tSum.used_percent))}%` }}
                    />
                  </div>
                )}

                {dailyTraffic.length > 0 && (
                  <LineChart
                    title="当前账期每日流量 (RX / TX / 计费)"
                    option={dailyTrafficOption}
                    resetKey={`${node.id}:traffic`}
                    pointKeys={dailyTrafficKeys}
                  />
                )}

                {monthlyTraffic.some(
                  (m) => m.rx_bytes > 0 || m.tx_bytes > 0 || m.offset_bytes > 0,
                ) && (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500 dark:border-slate-800">
                          <th className="py-1.5 pr-3">账期</th>
                          <th className="py-1.5 pr-3">RX</th>
                          <th className="py-1.5 pr-3">TX</th>
                          <th className="py-1.5 pr-3">校准偏移</th>
                          <th className="py-1.5">计费合计</th>
                        </tr>
                      </thead>
                      <tbody className="font-mono tabular-nums">
                        {monthlyTraffic
                          .slice()
                          .reverse()
                          .filter(
                            (m) =>
                              m.cycle_key === tSum.cycle_key ||
                              m.rx_bytes > 0 ||
                              m.tx_bytes > 0 ||
                              m.offset_bytes > 0,
                          )
                          .map((m) => (
                            <tr
                              key={m.cycle_key}
                              className="border-b border-slate-100 dark:border-slate-800/60"
                            >
                              <td className="py-1.5 pr-3">
                                {m.start_day} ~ {m.end_day}
                              </td>
                              <td className="py-1.5 pr-3">{formatBytes(m.rx_bytes)}</td>
                              <td className="py-1.5 pr-3">{formatBytes(m.tx_bytes)}</td>
                              <td className="py-1.5 pr-3 text-slate-500">
                                {m.offset_bytes > 0 ? formatBytes(m.offset_bytes) : '—'}
                              </td>
                              <td className="py-1.5 font-semibold">
                                {formatBytes(m.billed_bytes)}
                              </td>
                            </tr>
                          ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            ) : (
              <div className="text-xs text-slate-500">
                暂无流量数据，可点击「流量设置」配置统计网卡、计费口径与月配额。
              </div>
            )}
          </Card>
        );
      case 'ssh':
        return (
          <Card className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold">
                <Terminal className="h-4 w-4 text-sky-400" />
                WebSSH 中继
              </div>
              <Badge tone={node.ssh_mode === 'disabled' ? 'neutral' : 'info'}>
                当前: {node.ssh_mode}
              </Badge>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-4 font-mono text-[11px] text-slate-500">
                <span>
                  用户名:{' '}
                  <strong className="text-slate-700 dark:text-slate-200">
                    {node.ssh_username || '—'}
                  </strong>
                </span>
                {node.ssh_mode === 'direct_tcp' && (
                  <span>
                    目标:{' '}
                    <strong className="text-slate-700 dark:text-slate-200">
                      {node.ssh_target_host || '—'}:{node.ssh_target_port || 22}
                    </strong>
                  </span>
                )}
                {node.ssh_mode === 'agent_tunnel' && <span>目标: 127.0.0.1:22</span>}
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  variant="secondary"
                  size="sm"
                  iconOnMobile
                  title="编辑 SSH 设置"
                  aria-label="编辑 SSH 设置"
                  onClick={onOpenSettings}
                >
                  <Settings className="h-3.5 w-3.5" />
                  <ButtonLabel>编辑设置</ButtonLabel>
                </Button>
                {node.ssh_mode !== 'disabled' && (
                  <Button
                    variant="secondary"
                    size="sm"
                    iconOnMobile
                    title="签发一次性票据"
                    aria-label="签发一次性票据"
                    onClick={() => void handleIssueTicket()}
                  >
                    <Ticket className="h-3.5 w-3.5" />
                    <ButtonLabel>票据</ButtonLabel>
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
                      title="打开终端"
                      aria-label="打开终端"
                      className="inline-flex h-7 w-7 shrink-0 items-center justify-center gap-1 whitespace-nowrap rounded border border-sky-500/40 bg-sky-500/20 text-[11px] text-sky-300 hover:bg-sky-500/30 md:h-auto md:w-auto md:px-2 md:py-1"
                    >
                      <ExternalLink className="h-3 w-3 shrink-0" />
                      <ButtonLabel>打开终端</ButtonLabel>
                    </a>
                  )}
                  <Button
                    variant="ghost"
                    size="sm"
                    iconOnMobile
                    title={copiedTicket ? '已复制' : '复制票据'}
                    aria-label={copiedTicket ? '已复制' : '复制票据'}
                    onClick={() => void handleCopyTicket()}
                  >
                    {copiedTicket ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    <ButtonLabel>复制</ButtonLabel>
                  </Button>
                </div>
              </div>
            )}
            {sshMsg && <p className="text-[11px] text-amber-400">{sshMsg}</p>}
          </Card>
        );
      case 'plugins':
        return (
          <Card className="p-4 space-y-2">
            <div className="text-xs font-semibold">采集插件状态</div>
            <div className="flex flex-wrap gap-2">
              {Object.entries(node.latest?.plugins ?? {})
                .sort(([a], [b]) => a.localeCompare(b))
                .map(([name, st]) => (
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
        );
      case 'nas':
        if (!nas) return null;
        return (
          <Card className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold">
                <HardDrive className="h-4 w-4 text-sky-400" />
                NAS 存储健康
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
                    ZFS {z.name}: {z.health} ({formatBytes(z.alloc_bytes)}/
                    {formatBytes(z.size_bytes)})
                  </Badge>
                ))}
              </div>
            )}
          </Card>
        );
      case 'docker':
        if (!docker?.containers || docker.containers.length === 0) return null;
        return (
          <Card className="p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold">
              <Container className="h-4 w-4 text-sky-400" />
              Docker 容器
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
        );
      case 'gpu': {
        if (gpuList.length === 0) return null;
        const latestGPUs = node.latest?.gpus ?? [];
        const latestByUUID = new Map(latestGPUs.map((g) => [g.uuid, g]));
        const gpuProcesses = latestGPUs.flatMap((g) =>
          (g.processes ?? []).map((p) => ({ gpuUUID: g.uuid, process: p })),
        );
        return (
          <Card className="p-4 space-y-4">
            <h3 className="text-xs font-semibold">GPU</h3>

            <div className="space-y-4">
              {gpuList.map((gpu, idx) => (
                <GPUDeviceSection
                  key={gpu.uuid}
                  gpu={gpu}
                  index={idx}
                  totalGPUs={gpuList.length}
                  latest={latestByUUID.get(gpu.uuid)}
                  series={activeSeries}
                  times={times}
                  pointKeys={pointKeys}
                  range={displayRange}
                  isAgg={isAgg}
                  seriesResetKey={seriesResetKey}
                  textColor={textColor}
                  gridLine={gridLine}
                  tooltipBase={tooltipBase}
                />
              ))}
            </div>

            {gpuProcesses.length > 0 && (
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
                    {gpuProcesses.map(({ gpuUUID, process: p }) => (
                      <tr
                        key={`${gpuUUID}-${p.pid}`}
                        className="border-b border-slate-100 dark:border-slate-800/60"
                      >
                        <td className="py-1.5 pr-3 text-[10px] text-slate-500">
                          {gpuUUID.slice(0, 14)}…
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
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        );
      }
      case 'mounts':
        if (!node.latest?.sys?.mounts || node.latest.sys.mounts.length === 0) return null;
        return (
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
        );
    }
  };

  const activePanels: Array<{ key: NodePanelKey; content: ReactNode }> = [];
  for (const key of orderedPanels) {
    const content = renderPanel(key);
    if (content !== null && content !== undefined && content !== false) {
      activePanels.push({ key, content });
    }
  }

  const renderedPanels: ReactNode[] = [];
  for (let i = 0; i < activePanels.length; i++) {
    const cur = activePanels[i];
    const next = activePanels[i + 1];
    if (
      next &&
      ((cur.key === 'cpu_mem' && next.key === 'network') ||
        (cur.key === 'network' && next.key === 'cpu_mem'))
    ) {
      renderedPanels.push(
        <div key={`${cur.key}+${next.key}`} className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {cur.content}
          {next.content}
        </div>,
      );
      i++;
      continue;
    }
    renderedPanels.push(<Fragment key={cur.key}>{cur.content}</Fragment>);
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3 md:items-center">
        <div className="flex min-w-0 flex-1 items-start gap-2.5 md:flex-initial md:items-center md:gap-3">
          <Button
            variant="secondary"
            size="sm"
            iconOnMobile
            title="返回集群"
            aria-label="返回集群"
            className="mt-0.5 md:mt-0"
            onClick={onBack}
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <ButtonLabel>返回集群</ButtonLabel>
          </Button>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5 md:gap-2">
              <h2 className="truncate text-base font-semibold">{node.name}</h2>
              <Badge tone={node.status === 'online' ? 'online' : 'offline'}>
                {node.revoked_at ? 'revoked' : node.status}
              </Badge>
              <Badge tone="neutral">{node.group_name}</Badge>
            </div>
            <div className="break-all font-mono text-[11px] text-slate-500 sm:break-normal">
              {node.id} · {node.latest?.sys?.os_pretty_name || node.os} ({node.arch}) · Agent{' '}
              {node.agent_version || '—'}
            </div>
          </div>
        </div>

        <div className="flex w-full flex-wrap items-center justify-between gap-2 md:w-auto md:justify-end">
          <div className="flex items-center gap-0.5 rounded-lg border border-slate-200 bg-white p-0.5 dark:border-slate-800 dark:bg-slate-900 md:gap-1">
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

          <div className="flex items-center gap-1.5">
            <Button
              variant="secondary"
              size="sm"
              iconOnMobile
              title="节点设置"
              aria-label="节点设置"
              onClick={onOpenSettings}
            >
              <Settings className="h-3.5 w-3.5" />
              <ButtonLabel>设置</ButtonLabel>
            </Button>
            {canOpenTerminal && (
              <Button
                size="sm"
                iconOnMobile
                disabled={openingTerminal}
                title={openingTerminal ? '签发票据中…' : '在独立终端打开'}
                aria-label={openingTerminal ? '签发票据中…' : '在独立终端打开'}
                onClick={() => void handleOpenInTerminal()}
                className="border border-sky-500/40 bg-sky-500/15 text-sky-400 hover:bg-sky-500/25"
              >
                {openingTerminal ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <ExternalLink className="h-3.5 w-3.5" />
                )}
                <ButtonLabel>{openingTerminal ? '签发票据中…' : '在独立终端打开'}</ButtonLabel>
              </Button>
            )}
            {!node.revoked_at && (
              <Button
                variant="danger"
                size="sm"
                iconOnMobile
                disabled={revoking}
                title="吊销节点"
                aria-label="吊销节点"
                onClick={handleRevoke}
              >
                {revoking ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Ban className="h-3.5 w-3.5" />
                )}
                <ButtonLabel>吊销节点</ButtonLabel>
              </Button>
            )}
          </div>
        </div>
      </div>

      {!anyPanelVisible ? (
        <Card className="p-8 text-center space-y-3">
          <div className="text-sm font-medium text-slate-600 dark:text-slate-300">
            已隐藏该节点的全部详情面板
          </div>
          <Button variant="secondary" size="sm" onClick={onOpenSettings}>
            <Settings className="h-3.5 w-3.5" />
            打开设置
          </Button>
        </Card>
      ) : renderedPanels.length === 0 ? (
        <Card className="p-8 text-center space-y-3">
          <div className="text-sm font-medium text-slate-600 dark:text-slate-300">
            当前已启用的详情面板在该节点暂无采集数据
          </div>
          <Button variant="secondary" size="sm" onClick={onOpenSettings}>
            <Settings className="h-3.5 w-3.5" />
            调整面板显示
          </Button>
        </Card>
      ) : null}

      {renderedPanels}
    </div>
  );
}
