const MAX_TITLE_LENGTH = 120;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const WHITESPACE_RE = /\s+/g;

/**
 * Sanitizes terminal window titles emitted via XTerm OSC 0 / OSC 2 sequences
 * (for example `iso@iso-SER: ~/.ssh`). Strips control characters and caps length.
 */
export function sanitizeTerminalTitle(raw: string): string | null {
  const cleaned = raw
    .replace(CONTROL_CHARS_RE, ' ')
    .replace(WHITESPACE_RE, ' ')
    .trim();
  if (!cleaned) {
    return null;
  }
  if (cleaned.length > MAX_TITLE_LENGTH) {
    return `${cleaned.slice(0, MAX_TITLE_LENGTH - 1)}…`;
  }
  return cleaned;
}

export function formatFallbackTitle(username: string, nodeId: string): string {
  const user = username.trim();
  if (!user) {
    return nodeId;
  }
  return `${user}@${nodeId}`;
}
