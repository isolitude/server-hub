import { describe, expect, it } from 'vitest';
import { formatFallbackTitle, sanitizeTerminalTitle } from './terminalTitle';

describe('terminalTitle', () => {
  it('preserves standard shell OSC titles', () => {
    expect(sanitizeTerminalTitle('iso@iso-SER: ~/.ssh')).toBe('iso@iso-SER: ~/.ssh');
    expect(sanitizeTerminalTitle('nvidia@spark-425c: ~/agy-lite')).toBe(
      'nvidia@spark-425c: ~/agy-lite',
    );
  });

  it('strips control characters and collapses whitespace', () => {
    expect(sanitizeTerminalTitle('  iso@host:\t\x1b[31m~/.ssh\x07\n  ')).toBe(
      'iso@host: [31m~/.ssh',
    );
  });

  it('returns null for blank or control-only titles', () => {
    expect(sanitizeTerminalTitle('')).toBeNull();
    expect(sanitizeTerminalTitle('   \t\n  ')).toBeNull();
    expect(sanitizeTerminalTitle('\x07\x1b\x00')).toBeNull();
  });

  it('truncates overly long titles to 120 characters', () => {
    const long = `user@host: /${'a'.repeat(200)}`;
    const result = sanitizeTerminalTitle(long);
    expect(result).not.toBeNull();
    expect(result!.length).toBe(120);
    expect(result!.endsWith('…')).toBe(true);
  });

  it('formats fallback user@nodeId titles', () => {
    expect(formatFallbackTitle('iso', 'nas-01')).toBe('iso@nas-01');
    expect(formatFallbackTitle('  ', 'nas-01')).toBe('nas-01');
  });
});
