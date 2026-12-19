const SAFE_NODE_ID_PATTERN = /^[a-zA-Z0-9._-]{1,128}$/;
const SAFE_USER_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
const SAFE_HOST_PATTERN = /^[a-zA-Z0-9.:_-]{1,253}$/;
const SAFE_TICKET_PATTERN = /^rly_[A-Za-z0-9_-]{8,128}$/;
const SAFE_ID_TOKEN_PATTERN = /^idt_[A-Za-z0-9_-]{8,128}$/;
const SAFE_HEX_ID_PATTERN = /^[a-fA-F0-9]{16,128}$/;
const SAFE_B64URL_PATTERN = /^[A-Za-z0-9_-]{16,512}$/;

export type PasskeyFlowType = 'bootstrap' | 'login' | 'recovery_reset';

export interface UntrustedUrlHints {
  flow?: PasskeyFlowType;
  nodeId?: string;
  sshUsername?: string;
  sshMode?: 'direct_tcp' | 'agent_tunnel';
  sshHost?: string;
  sshPort?: number;
  relayTicket?: string;
  ticketExpiresAt?: number;
  identityToken?: string;
  pendingId?: string;
  loginId?: string;
  resetId?: string;
  challenge?: string;
  allowCredentialIds?: string[];
  loopbackHubOrigin?: string;
}

export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

export function normalizeHttpOrigin(raw: string | undefined | null): string {
  if (!raw) return '';
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    return u.origin;
  } catch {
    return '';
  }
}

/**
 * Parses URL hints strictly according to Route B (§3.1):
 * - Query string (`?`) accepts ONLY the untrusted `node_id` or `flow` hint.
 * - Fragment (`#`, never sent to HTTP servers and wiped immediately via replaceState)
 *   accepts non-sensitive display hints (`user`, `mode`, `host`, `port`), short-lived
 *   single-use `ticket` / `id_token`, Passkey flow challenge fields, and a loopback-only
 *   `hub` override when the terminal itself is served on a loopback dev host.
 * - Host fingerprints, scripts, auto-run commands, ws_url, keys, and passphrases are
 *   strictly ignored in both query and fragment.
 */
export function parseUntrustedUrlHints(
  search: string,
  hash = '',
  currentHostname = '',
): UntrustedUrlHints {
  const hints: UntrustedUrlHints = {};

  const query = new URLSearchParams(search);
  const rawNodeId = query.get('node_id');
  if (rawNodeId) {
    const trimmed = rawNodeId.trim();
    if (trimmed !== '.' && trimmed !== '..' && SAFE_NODE_ID_PATTERN.test(trimmed)) {
      hints.nodeId = trimmed;
    }
  }

  const rawFlow = query.get('flow')?.trim();
  if (rawFlow === 'bootstrap' || rawFlow === 'login' || rawFlow === 'recovery_reset') {
    hints.flow = rawFlow;
  }

  const rawHash = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!rawHash) {
    return hints;
  }

  const frag = new URLSearchParams(rawHash);

  const rawUser = frag.get('user')?.trim();
  if (rawUser && SAFE_USER_PATTERN.test(rawUser)) {
    hints.sshUsername = rawUser;
  }

  const rawMode = frag.get('mode')?.trim();
  if (rawMode === 'direct_tcp' || rawMode === 'agent_tunnel') {
    hints.sshMode = rawMode;
  }

  const rawHost = frag.get('host')?.trim();
  if (rawHost && SAFE_HOST_PATTERN.test(rawHost)) {
    hints.sshHost = rawHost;
  }

  const rawPort = frag.get('port')?.trim();
  if (rawPort && /^\d{1,5}$/.test(rawPort)) {
    const port = Number(rawPort);
    if (Number.isInteger(port) && port >= 1 && port <= 65535) {
      hints.sshPort = port;
    }
  }

  const rawTicket = frag.get('ticket')?.trim();
  if (rawTicket && SAFE_TICKET_PATTERN.test(rawTicket)) {
    hints.relayTicket = rawTicket;
  }

  const rawTicketExp = frag.get('ticket_exp')?.trim();
  if (rawTicketExp && /^\d{1,12}$/.test(rawTicketExp)) {
    const exp = Number(rawTicketExp);
    if (Number.isInteger(exp) && exp > 0) {
      hints.ticketExpiresAt = exp;
    }
  }

  const rawIdToken = frag.get('id_token')?.trim();
  if (rawIdToken && SAFE_ID_TOKEN_PATTERN.test(rawIdToken)) {
    hints.identityToken = rawIdToken;
  }

  const rawPendingId = frag.get('pending_id')?.trim();
  if (rawPendingId && SAFE_HEX_ID_PATTERN.test(rawPendingId)) {
    hints.pendingId = rawPendingId;
  }

  const rawLoginId = frag.get('login_id')?.trim();
  if (rawLoginId && SAFE_HEX_ID_PATTERN.test(rawLoginId)) {
    hints.loginId = rawLoginId;
  }

  const rawResetId = frag.get('reset_id')?.trim();
  if (rawResetId && SAFE_HEX_ID_PATTERN.test(rawResetId)) {
    hints.resetId = rawResetId;
  }

  const rawChallenge = frag.get('challenge')?.trim();
  if (rawChallenge && SAFE_B64URL_PATTERN.test(rawChallenge)) {
    hints.challenge = rawChallenge;
  }

  const rawCreds = frag.get('creds')?.trim();
  if (rawCreds) {
    const parsedCreds = rawCreds
      .split(',')
      .map((s) => s.trim())
      .filter((s) => SAFE_B64URL_PATTERN.test(s));
    if (parsedCreds.length > 0) {
      hints.allowCredentialIds = parsedCreds;
    }
  }

  if (isLoopbackHost(currentHostname)) {
    const rawHub = frag.get('hub')?.trim();
    if (rawHub) {
      try {
        const parsed = new URL(rawHub);
        if (
          (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
          isLoopbackHost(parsed.hostname)
        ) {
          hints.loopbackHubOrigin = parsed.origin;
        }
      } catch {
        // Ignore malformed hub URL.
      }
    }
  }

  return hints;
}
