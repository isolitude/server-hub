import 'fake-indexeddb/auto';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  clearAllHostKeys,
  deleteHostKey,
  getHostKey,
  listHostKeys,
  saveHostKey,
} from './hostKeyStore';

describe('hostKeyStore', () => {
  beforeEach(async () => {
    await clearAllHostKeys();
  });

  it('returns null on first lookup for an unknown node_id', async () => {
    expect(await getHostKey('node-unknown')).toBeNull();
  });

  it('binds pinned keys strictly to immutable nodeId without collisions', async () => {
    await saveHostKey({
      nodeId: 'nas-home-01',
      keyType: 'ssh-ed25519',
      fingerprint: 'SHA256:AAAA1111',
      publicKeyBase64: 'AAAAC3NzaC1lZDI1NTE5AAAAIAAAA1111',
      verifiedAt: '2026-12-19T00:00:00.000Z',
      label: 'Home NAS',
    });
    await saveHostKey({
      nodeId: 'gpu-box-02',
      keyType: 'ssh-ed25519',
      fingerprint: 'SHA256:BBBB2222',
      publicKeyBase64: 'AAAAC3NzaC1lZDI1NTE5AAAAIBBBB2222',
      verifiedAt: '2026-12-19T00:05:00.000Z',
      label: 'Home NAS', // Identical label must never collide with nodeId binding
    });

    const nas = await getHostKey('nas-home-01');
    const gpu = await getHostKey('gpu-box-02');
    expect(nas?.fingerprint).toBe('SHA256:AAAA1111');
    expect(gpu?.fingerprint).toBe('SHA256:BBBB2222');

    const all = await listHostKeys();
    expect(all.map((r) => r.nodeId)).toEqual(['gpu-box-02', 'nas-home-01']);
  });

  it('forces re-verification after delete or clear', async () => {
    await saveHostKey({
      nodeId: 'cloud-a',
      keyType: 'ssh-ed25519',
      fingerprint: 'SHA256:CCCC3333',
      publicKeyBase64: 'AAAAC3NzaC1lZDI1NTE5AAAAICCCC3333',
      verifiedAt: '2026-12-19T00:10:00.000Z',
    });

    await deleteHostKey('cloud-a');
    expect(await getHostKey('cloud-a')).toBeNull();

    await saveHostKey({
      nodeId: 'cloud-b',
      keyType: 'ssh-ed25519',
      fingerprint: 'SHA256:DDDD4444',
      publicKeyBase64: 'AAAAC3NzaC1lZDI1NTE5AAAAIDDDD4444',
      verifiedAt: '2026-12-19T00:11:00.000Z',
    });
    await clearAllHostKeys();
    expect(await getHostKey('cloud-b')).toBeNull();
    expect(await listHostKeys()).toEqual([]);
  });
});
