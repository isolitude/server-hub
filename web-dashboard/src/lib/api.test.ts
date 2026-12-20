import { describe, expect, it } from 'vitest';
import {
  buildTerminalFlowURL,
  buildTrustedTerminalURL,
  formatBillingMode,
  formatBytes,
  formatDuration,
  formatRate,
  isPanelVisible,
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
  });
});
