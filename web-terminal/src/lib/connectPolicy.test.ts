import { describe, expect, it } from 'vitest';
import {
  isLocalKeyOnlyActive,
  isLocalKeyOnlyAllowed,
  requiresPasskeyPRFUnlock,
} from './connectPolicy';

describe('connectPolicy', () => {
  it('forbids local-key-only mode in agent_tunnel', () => {
    expect(isLocalKeyOnlyAllowed('agent_tunnel')).toBe(false);
    expect(isLocalKeyOnlyActive('agent_tunnel', false)).toBe(false);
    expect(isLocalKeyOnlyActive('agent_tunnel', true)).toBe(false);
  });

  it('allows local-key-only mode in direct_tcp and unknown node mode', () => {
    expect(isLocalKeyOnlyAllowed('direct_tcp')).toBe(true);
    expect(isLocalKeyOnlyActive('direct_tcp', false)).toBe(false);
    expect(isLocalKeyOnlyActive('direct_tcp', true)).toBe(true);

    expect(isLocalKeyOnlyAllowed(undefined)).toBe(true);
    expect(isLocalKeyOnlyActive(undefined, false)).toBe(false);
    expect(isLocalKeyOnlyActive(undefined, true)).toBe(true);
  });

  it('always requires Passkey PRF unlock for agent_tunnel', () => {
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: 'agent_tunnel',
        localKeyOnly: false,
        useCustomLoginKey: false,
      }),
    ).toBe(true);
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: 'agent_tunnel',
        localKeyOnly: false,
        useCustomLoginKey: true,
      }),
    ).toBe(true);
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: 'agent_tunnel',
        localKeyOnly: true,
        useCustomLoginKey: true,
      }),
    ).toBe(true);
  });

  it('skips Passkey PRF unlock for direct_tcp with local or custom key', () => {
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: 'direct_tcp',
        localKeyOnly: true,
        useCustomLoginKey: false,
      }),
    ).toBe(false);
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: 'direct_tcp',
        localKeyOnly: false,
        useCustomLoginKey: true,
      }),
    ).toBe(false);
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: 'direct_tcp',
        localKeyOnly: true,
        useCustomLoginKey: true,
      }),
    ).toBe(false);
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: 'direct_tcp',
        localKeyOnly: false,
        useCustomLoginKey: false,
      }),
    ).toBe(true);
  });

  it('handles unknown node mode conservatively', () => {
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: undefined,
        localKeyOnly: true,
        useCustomLoginKey: false,
      }),
    ).toBe(false);
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: undefined,
        localKeyOnly: false,
        useCustomLoginKey: false,
      }),
    ).toBe(true);
    expect(
      requiresPasskeyPRFUnlock({
        nodeMode: undefined,
        localKeyOnly: false,
        useCustomLoginKey: true,
      }),
    ).toBe(true);
  });
});
