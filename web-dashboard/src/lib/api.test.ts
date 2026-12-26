import { describe, expect, it } from 'vitest';
import {
  appendRawSeriesPoint,
  applyNodeUpdate,
  buildTerminalFlowURL,
  buildTrustedTerminalURL,
  formatBillingMode,
  formatBytes,
  formatDuration,
  formatRate,
  getOrderedVisiblePanels,
  isPanelVisible,
  mergeAggregatedSeries,
  mergeRawSeriesPoints,
  type NodeView,
  type SeriesPoint,
  type TelemetryReport,
} from './api';

describe('dashboard api helpers', () => {
  it('builds trusted terminal URL with ONLY node_id hint when hints omitted', () => {
    const url = buildTrustedTerminalURL(
      'https://ssh.example.com/?fingerprint=evil&cmd=id#frag',
      'gpu-node-01',
    );
    expect(url).toBe('https://ssh.example.com/?node_id=gpu-node-01');
  });

  it('places relay ticket and non-sensitive display hints strictly in URL fragment', () => {
    const url = buildTrustedTerminalURL('https://ssh.example.com/', 'gpu-node-01', {
      sshMode: 'direct_tcp',
      sshUsername: 'iso',
      sshHost: '203.0.113.10',
      sshPort: 2222,
      hubOrigin: 'https://monitor.example.com',
      relayTicket: 'rly_abcDEF123456',
      ticketExpiresAt: 1797685000,
      identityToken: 'idt_xyz789',
    });
    expect(url).not.toBeNull();
    const parsed = new URL(url!);
    expect(parsed.search).toBe('?node_id=gpu-node-01');
    const frag = new URLSearchParams(parsed.hash.slice(1));
    expect(frag.get('user')).toBe('iso');
    expect(frag.get('mode')).toBe('direct_tcp');
    expect(frag.get('host')).toBe('203.0.113.10');
    expect(frag.get('port')).toBe('2222');
    expect(frag.get('hub')).toBe('https://monitor.example.com');
    expect(frag.get('ticket')).toBe('rly_abcDEF123456');
    expect(frag.get('ticket_exp')).toBe('1797685000');
    expect(frag.get('id_token')).toBe('idt_xyz789');
  });

  it('builds Passkey flow URL with challenge strictly in fragment', () => {
    const url = buildTerminalFlowURL('https://ssh.example.com/', 'bootstrap', {
      pending_id: 'abcdef0123456789',
      challenge: 'challenge-123',
      user: 'admin',
      hub: 'https://monitor.example.com',
    });
    expect(url).not.toBeNull();
    const parsed = new URL(url!);
    expect(parsed.search).toBe('?flow=bootstrap');
    const frag = new URLSearchParams(parsed.hash.slice(1));
    expect(frag.get('pending_id')).toBe('abcdef0123456789');
    expect(frag.get('challenge')).toBe('challenge-123');
    expect(frag.get('user')).toBe('admin');
  });

  it('rejects blank or malformed terminal base URL', () => {
    expect(buildTrustedTerminalURL('', 'node-1')).toBeNull();
    expect(buildTrustedTerminalURL('not a url', 'node-1')).toBeNull();
  });

  it('formats byte sizes and durations cleanly', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1536)).toBe('1.50 KB');
    expect(formatRate(0)).toBe('0 B/s');
    expect(formatRate(1536)).toBe('1.50 KB/s');
    expect(formatRate(35_000_000)).toBe('33.4 MB/s');
    expect(formatRate(2 * 1024 ** 3)).toBe('2.00 GB/s');
    expect(formatRate(1024 ** 4)).toBe('1.00 TB/s');
    expect(formatDuration(90061)).toBe('1d 1h');
    expect(formatDuration(3720)).toBe('1h 2m');
    expect(formatBillingMode('tx_only')).toBe('仅出站 (TX)');
    expect(formatBillingMode('both')).toBe('双向合计 (RX+TX)');
    expect(formatBillingMode('max')).toBe('单向最大 (MAX)');
    expect(formatBillingMode('rx_only')).toBe('仅入站 (RX)');
    expect(isPanelVisible(undefined, 'nas')).toBe(true);
    expect(isPanelVisible({ nas: false }, 'nas')).toBe(false);
    expect(isPanelVisible({ nas: false }, 'gpu')).toBe(true);
    expect(
      getOrderedVisiblePanels(
        { gpu: true, cpu_mem: true, network: false, traffic: false, ssh: false, plugins: false, nas: false, docker: false, mounts: false },
        ['gpu', 'cpu_mem'],
      ),
    ).toEqual(['gpu', 'cpu_mem']);
    expect(
      getOrderedVisiblePanels(
        { gpu: false, cpu_mem: false, network: false, traffic: false, ssh: false, plugins: false, nas: false, docker: false, mounts: false },
        [],
      ),
    ).toEqual([]);
    expect(
      getOrderedVisiblePanels(
        { nas: false, plugins: false },
        ['gpu', 'gpu', 'nas', 'network'],
      ),
    ).toEqual(['gpu', 'network', 'cpu_mem', 'traffic', 'ssh', 'docker', 'mounts']);
  });

  it('applies incremental node_update frames in-place or appends new nodes', () => {
    const mkNode = (id: string, name: string): NodeView => ({
      id,
      name,
      group_name: 'default',
      public_key: 'ssh-ed25519 AAA',
      ssh_mode: 'disabled',
      hostname: name,
      os: 'linux',
      arch: 'amd64',
      agent_version: 'v0.2.5',
      created_at: 1,
      last_seen_at: 1,
      status: 'online',
    });

    const initial = [mkNode('n1', 'alpha'), mkNode('n2', 'beta')];
    const updated = applyNodeUpdate(initial, { ...mkNode('n1', 'alpha-v2'), status: 'stale' });
    expect(updated).toHaveLength(2);
    expect(updated[0].name).toBe('alpha-v2');
    expect(updated[0].status).toBe('stale');
    expect(updated[1].id).toBe('n2');

    const appended = applyNodeUpdate(updated, mkNode('n3', 'gamma'));
    expect(appended).toHaveLength(3);
    expect(appended[2].id).toBe('n3');
  });

  it('appends live 15m series points without duplicates and enforces cap', () => {
    const report = (timestamp: number, cpu: number, rx: number, tx: number): TelemetryReport => ({
      protocol_version: 1,
      node_id: 'n1',
      timestamp,
      sys: {
        cpu_percent: cpu,
        load1: 0,
        load5: 0,
        load15: 0,
        mem_total: 100,
        mem_used: 40,
        mem_percent: 40,
        swap_total: 0,
        swap_used: 0,
        uptime_sec: 10,
        networks: [
          { interface: 'eth0', rx_bytes: 0, tx_bytes: 0, rx_bytes_per_s: rx, tx_bytes_per_s: tx },
          { interface: 'eth1', rx_bytes: 0, tx_bytes: 0, rx_bytes_per_s: 5, tx_bytes_per_s: 10 },
        ],
      },
    });

    const s1 = appendRawSeriesPoint([], report(100, 12.5, 100, 200), 2);
    expect(s1).toEqual([
      { timestamp: 100, cpu_percent: 12.5, mem_percent: 40, net_rx_per_s: 105, net_tx_per_s: 210 },
    ]);

    // Stale or duplicate timestamp returns the exact same reference.
    expect(appendRawSeriesPoint(s1, report(100, 99, 0, 0), 2)).toBe(s1);
    expect(appendRawSeriesPoint(s1, report(98, 99, 0, 0), 2)).toBe(s1);

    const s2 = appendRawSeriesPoint(s1, report(102, 20, 10, 20), 2);
    const s3 = appendRawSeriesPoint(s2, report(104, 30, 10, 20), 2);
    expect(s3.map((p) => p.timestamp)).toEqual([102, 104]);

    const merged = mergeRawSeriesPoints(
      s3,
      [
        { timestamp: 104, cpu_percent: 99 },
        { timestamp: 106, cpu_percent: 40 },
      ],
      2,
    );
    expect(merged.map((p) => p.timestamp)).toEqual([104, 106]);
  });

  it('merges incremental aggregated series buckets and prunes expired points', () => {
    const existing: SeriesPoint[] = [
      { timestamp: 1000, cpu_avg: 10 },
      { timestamp: 21600, cpu_avg: 20 },
      { timestamp: 21660, cpu_avg: 30 },
    ];
    const incoming: SeriesPoint[] = [
      { timestamp: 21660, cpu_avg: 35 }, // updated active bucket
      { timestamp: 21720, cpu_avg: 40 }, // new bucket
    ];
    // For 6h range (21600s), at nowSec = 25000, cutoff = 3400 -> 1000 pruned.
    const merged = mergeAggregatedSeries(existing, incoming, '6h', 25000);
    expect(merged).toEqual([
      { timestamp: 21600, cpu_avg: 20 },
      { timestamp: 21660, cpu_avg: 35 },
      { timestamp: 21720, cpu_avg: 40 },
    ]);
  });

  it('maps GPU util, power, and temperature into raw 15m series points', () => {
    const report: TelemetryReport = {
      protocol_version: 1,
      node_id: 'spark-4',
      timestamp: 200,
      gpus: [
        {
          uuid: 'GPU-0468',
          name: 'NVIDIA GB10',
          util_percent: 95,
          mem_total_mib: 0,
          mem_used_mib: 0,
          temp_c: 57,
          power_w: 35,
          power_limit_w: 0,
        },
      ],
    };
    const next = appendRawSeriesPoint([], report);
    expect(next).toHaveLength(1);
    expect(next[0].gpus).toEqual([
      {
        uuid: 'GPU-0468',
        name: 'NVIDIA GB10',
        util_percent: 95,
        temp_c: 57,
        power_w: 35,
        power_limit_w: 0,
        mem_used_mib: 0,
        mem_total_mib: 0,
      },
    ]);
  });
});
