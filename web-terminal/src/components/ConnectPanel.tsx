import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  ChevronDown,
  ChevronUp,
  Upload,
  Terminal,
  AlertTriangle,
  Ticket,
  Fingerprint,
} from 'lucide-react';
import { hubApi, type IdentityBundleDTO } from '../lib/hubApi';
import { b64urlDecode, decryptSSHPrivateKey, unwrapDEK, zeroBytes } from '../lib/passkeyCrypto';
import type { UntrustedUrlHints } from '../lib/urlHints';
import { assertPasskeyForAuth, unlockPasskeyWithPRF } from '../lib/webauthn';
import type { PinnedHostKeyRecord, ServerHubSSHAPI } from '../types/wasm';
import { IdentityManagerModal } from './IdentityManagerModal';

export interface ConnectFormValues {
  nodeId: string;
  wsUrl: string;
  username: string;
  privateKeyPem: string | Uint8Array;
  passphrase: string;
  relayTicket?: string;
  expectedMode?: 'direct_tcp' | 'agent_tunnel';
  devicePrivateKeyPem?: string | Uint8Array;
  devicePassphrase?: string;
  allowLoginKeyAsGate?: boolean;
}

interface ConnectPanelProps {
  initialNodeId: string;
  prefillNonce?: number;
  nodeIdFromUrlHint: boolean;
  initialHints?: UntrustedUrlHints;
  trustedHubOrigin?: string;
  hubOriginLocked?: boolean;
  wasmApi: ServerHubSSHAPI | null;
  wasmStatus: 'loading' | 'ready' | 'error';
  wasmVersion?: string;
  wasmError?: string;
  connecting: boolean;
  connectError?: string;
  pinnedKeys: PinnedHostKeyRecord[];
  sessionCount?: number;
  onToggleSidebar?: () => void;
  onConnect: (values: ConnectFormValues) => void;
  onDeleteHostKey: (nodeId: string) => void;
  onClearAllHostKeys: () => void;
}

function buildRelayWSURL(hubURL: string): string {
  const trimmed = hubURL.trim().replace(/\/+$/, '');
  if (trimmed.startsWith('https://')) {
    return `wss://${trimmed.slice('https://'.length)}/api/relay/ws`;
  }
  if (trimmed.startsWith('http://')) {
    return `ws://${trimmed.slice('http://'.length)}/api/relay/ws`;
  }
  return trimmed;
}

function formatHubHost(hubOrigin: string): string {
  const trimmed = hubOrigin.trim();
  if (!trimmed) return 'not configured';
  try {
    return new URL(trimmed).host;
  } catch {
    return trimmed;
  }
}

export function ConnectPanel({
  initialNodeId,
  prefillNonce,
  nodeIdFromUrlHint,
  initialHints,
  trustedHubOrigin = '',
  hubOriginLocked = false,
  wasmApi,
  wasmStatus,
  wasmVersion,
  wasmError,
  connecting,
  connectError,
  pinnedKeys,
  sessionCount = 0,
  onToggleSidebar,
  onConnect,
  onDeleteHostKey,
  onClearAllHostKeys,
}: ConnectPanelProps) {
  const [connMode, setConnMode] = useState<'hub_relay' | 'direct_ws'>('hub_relay');
  const [nodeId, setNodeId] = useState(initialNodeId || 'local-poc-01');
  const [hubUrl, setHubUrl] = useState(trustedHubOrigin);
  const [hubUrlEdited, setHubUrlEdited] = useState(false);
  const [wsUrl, setWsUrl] = useState('ws://127.0.0.1:18080/ws');
  const [username, setUsername] = useState(initialHints?.sshUsername || 'ubuntu');

  // Relay ticket & optional read/full Bearer tokens (strictly memory-only)
  const [relayTicket, setRelayTicket] = useState(initialHints?.relayTicket || '');
  const [expectedMode, setExpectedMode] = useState<'direct_tcp' | 'agent_tunnel' | undefined>(
    initialHints?.sshMode,
  );
  const [ticketExpiresAt, setTicketExpiresAt] = useState<number | null>(
    initialHints?.ticketExpiresAt ?? null,
  );
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [relayExpandedOverride, setRelayExpandedOverride] = useState<boolean | null>(null);
  const [identityToken, setIdentityToken] = useState<string | null>(
    initialHints?.identityToken ?? null,
  );
  const [terminalToken, setTerminalToken] = useState<string | null>(null);
  const [tokenHubOrigin, setTokenHubOrigin] = useState<string>(() =>
    initialHints?.identityToken ? trustedHubOrigin.trim().replace(/\/+$/, '') : '',
  );
  const [bundle, setBundle] = useState<IdentityBundleDTO | null>(null);
  const [issuingTicket, setIssuingTicket] = useState(false);
  const [ticketMsg, setTicketMsg] = useState<string>();
  const [showIdentityModal, setShowIdentityModal] = useState(false);
  const [unlockingPasskey, setUnlockingPasskey] = useState(false);
  const [localActionError, setLocalActionError] = useState<string>();

  // Optional custom SSH login key (strict separation while Gate Key stays Passkey-enforced)
  const [useCustomLoginKey, setUseCustomLoginKey] = useState(false);
  const [customLoginPem, setCustomLoginPem] = useState('');
  const [customLoginName, setCustomLoginName] = useState('');
  const [customLoginPass, setCustomLoginPass] = useState('');
  const [showCustomPaste, setShowCustomPaste] = useState(false);

  // Collapsible emergency local key mode (direct_tcp only per policy)
  const [emergencyMode, setEmergencyMode] = useState(false);
  const [privateKeyPem, setPrivateKeyPem] = useState('');
  const [keyFileName, setKeyFileName] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [showKeyPaste, setShowKeyPaste] = useState(false);

  const [showTrustList, setShowTrustList] = useState(false);

  const trimmedNodeId = nodeId.trim();
  const pinnedForNode = pinnedKeys.find((k) => k.nodeId === trimmedNodeId) ?? null;

  useEffect(() => {
    if (initialNodeId) {
      setNodeId(initialNodeId);
    }
  }, [initialNodeId, prefillNonce]);

  const effectiveHubUrl = hubOriginLocked ? trustedHubOrigin : hubUrl;
  const effectiveHubBase = effectiveHubUrl.trim().replace(/\/+$/, '');

  useEffect(() => {
    if (hubOriginLocked || (!hubUrlEdited && trustedHubOrigin)) {
      setHubUrl(trustedHubOrigin);
    }
  }, [hubOriginLocked, hubUrlEdited, trustedHubOrigin]);

  useEffect(() => {
    if (initialHints?.identityToken && !tokenHubOrigin && effectiveHubBase) {
      setTokenHubOrigin(effectiveHubBase);
    }
  }, [effectiveHubBase, initialHints?.identityToken, tokenHubOrigin]);

  useEffect(() => {
    if (!ticketExpiresAt || !relayTicket.trim()) return;
    const current = Math.floor(Date.now() / 1000);
    setNowSec(current);
    if (current >= ticketExpiresAt) return;
    const timer = window.setInterval(() => {
      const next = Math.floor(Date.now() / 1000);
      setNowSec(next);
      if (next >= ticketExpiresAt) {
        window.clearInterval(timer);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [ticketExpiresAt, relayTicket]);

  // Pre-fetch encrypted identity bundle (ciphertext only!) when Dashboard provided an identityToken
  // strictly matching the pinned/bound Hub Origin.
  useEffect(() => {
    const bearer = terminalToken || identityToken;
    if (
      connMode !== 'hub_relay' ||
      !bearer ||
      !effectiveHubBase ||
      !tokenHubOrigin ||
      tokenHubOrigin !== effectiveHubBase
    ) {
      return;
    }
    let cancelled = false;
    hubApi
      .getIdentityBundle(effectiveHubBase, bearer)
      .then((b) => {
        if (!cancelled) setBundle(b);
      })
      .catch(() => {
        // Silent best-effort prefetch; user will re-auth on connect.
      });
    return () => {
      cancelled = true;
    };
  }, [connMode, effectiveHubBase, identityToken, terminalToken, tokenHubOrigin]);

  useEffect(() => {
    const clearSecrets = () => {
      setPrivateKeyPem('');
      setPassphrase('');
      setCustomLoginPem('');
      setCustomLoginPass('');
      setRelayTicket('');
      setIdentityToken(null);
      setTerminalToken(null);
      setTokenHubOrigin('');
      setBundle(null);
    };
    window.addEventListener('beforeunload', clearSecrets);
    return () => window.removeEventListener('beforeunload', clearSecrets);
  }, []);

  const ticketRemainingSec = ticketExpiresAt ? ticketExpiresAt - nowSec : null;
  const ticketExpired = Boolean(
    relayTicket.trim() && ticketRemainingSec !== null && ticketRemainingSec <= 0,
  );
  const isRelayReady = Boolean(effectiveHubBase && relayTicket.trim() && !ticketExpired);
  const relayExpanded = relayExpandedOverride ?? !isRelayReady;

  const handleHubUrlChange = (nextUrl: string) => {
    if (hubOriginLocked) return;
    setHubUrl(nextUrl);
    setHubUrlEdited(true);
    // Never reuse any memory Bearer token, bundle, or relay ticket across different Hub origins.
    setTerminalToken(null);
    setIdentityToken(null);
    setTokenHubOrigin('');
    setBundle(null);
    setRelayTicket('');
    setTicketExpiresAt(null);
    setExpectedMode(undefined);
    setTicketMsg(undefined);
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>, target: 'local' | 'custom') => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    if (target === 'local') {
      setPrivateKeyPem(text);
      setKeyFileName(file.name);
    } else {
      setCustomLoginPem(text);
      setCustomLoginName(file.name);
    }
    e.target.value = '';
  };

  const ensureFullTerminalToken = async (hubBase: string): Promise<string> => {
    if (terminalToken && tokenHubOrigin === hubBase) return terminalToken;
    const begin = await hubApi.terminalAuthBegin(hubBase);
    const assertion = await assertPasskeyForAuth({ challenge: begin.challenge });
    const res = await hubApi.terminalAuthComplete(hubBase, {
      challenge_id: begin.challenge_id,
      assertion,
    });
    setTerminalToken(res.terminal_token);
    setTokenHubOrigin(hubBase);
    return res.terminal_token;
  };

  const handleIssueTicketWithPasskey = async () => {
    setTicketMsg(undefined);
    setLocalActionError(undefined);
    const hubBase = effectiveHubBase;
    if (!hubBase || !trimmedNodeId) {
      setTicketMsg('请先配置可信 Hub Origin URL 与 Node ID');
      return;
    }
    setIssuingTicket(true);
    try {
      const fullTok = await ensureFullTerminalToken(hubBase);
      const res = await hubApi.issueRelayTicketWithBearer(hubBase, fullTok, trimmedNodeId);
      setRelayTicket(res.ticket);
      if (res.mode === 'direct_tcp' || res.mode === 'agent_tunnel') {
        setExpectedMode(res.mode);
      }
      setTicketExpiresAt(res.expires_at ?? Math.floor(Date.now() / 1000) + 60);
      setNowSec(Math.floor(Date.now() / 1000));
      setTicketMsg(`Ticket issued via Passkey (mode: ${res.mode}, valid 60s)`);
    } catch (err) {
      setTicketMsg(`Ticket error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIssuingTicket(false);
    }
  };

  const handlePasskeyConnect = async (e: FormEvent) => {
    e.preventDefault();
    setLocalActionError(undefined);
    const hubBase = effectiveHubBase;
    if (!hubBase || !trimmedNodeId || !username.trim()) return;
    if (useCustomLoginKey && !customLoginPem.trim()) {
      setLocalActionError('请选择自定义 SSH 登录私钥，或取消勾选以复用 Passkey 身份密钥。');
      return;
    }

    setUnlockingPasskey(true);
    let prfOutput: Uint8Array | null = null;
    let dek: Uint8Array | null = null;
    let identityPem: Uint8Array | null = null;
    try {
      let activeTicket = !ticketExpired ? relayTicket.trim() : '';
      let activeMode: 'direct_tcp' | 'agent_tunnel' | undefined = expectedMode;
      let activeBearer = tokenHubOrigin === hubBase ? terminalToken || identityToken : null;

      if (!activeTicket || !activeBearer) {
        const fullTok = await ensureFullTerminalToken(hubBase);
        activeBearer = fullTok;
        if (!activeTicket) {
          const tk = await hubApi.issueRelayTicketWithBearer(hubBase, fullTok, trimmedNodeId);
          activeTicket = tk.ticket;
          if (tk.mode === 'direct_tcp' || tk.mode === 'agent_tunnel') {
            activeMode = tk.mode;
            setExpectedMode(tk.mode);
          }
        }
      }

      const activeBundle =
        bundle && tokenHubOrigin === hubBase
          ? bundle
          : await hubApi.getIdentityBundle(hubBase, activeBearer!);
      setBundle(activeBundle);

      const unlock = await unlockPasskeyWithPRF({ wrappers: activeBundle.wrappers });
      prfOutput = unlock.prfOutput;
      const wrapper = activeBundle.wrappers.find((w) => w.credential_id === unlock.credentialId);
      if (!wrapper) {
        throw new Error('Matching wrapper not found for selected Passkey.');
      }
      dek = await unwrapDEK(
        b64urlDecode(wrapper.wrapped_dek),
        b64urlDecode(wrapper.wrap_nonce),
        prfOutput,
        b64urlDecode(wrapper.prf_salt),
        activeBundle.identity.id,
        wrapper.credential_id,
      );
      identityPem = await decryptSSHPrivateKey(
        activeBundle.identity.id,
        b64urlDecode(activeBundle.identity.ciphertext),
        b64urlDecode(activeBundle.identity.nonce),
        dek,
      );

      // Gate Key is mandatorily the Passkey-unlocked identity; SSH Login Key is optional override.
      const loginKey: string | Uint8Array =
        useCustomLoginKey && customLoginPem.trim() ? customLoginPem : new Uint8Array(identityPem);
      const loginPass = useCustomLoginKey && customLoginPem.trim() ? customLoginPass : '';
      const gateKey = new Uint8Array(identityPem);

      setCustomLoginPem('');
      setCustomLoginName('');
      setCustomLoginPass('');
      setRelayTicket('');
      setTicketExpiresAt(null);
      setRelayExpandedOverride(null);
      setTicketMsg(undefined);

      onConnect({
        nodeId: trimmedNodeId,
        wsUrl: buildRelayWSURL(hubBase),
        username: username.trim(),
        privateKeyPem: loginKey,
        passphrase: loginPass,
        relayTicket: activeTicket,
        expectedMode: activeMode,
        devicePrivateKeyPem: gateKey,
        allowLoginKeyAsGate: false,
      });
    } catch (err) {
      setLocalActionError(err instanceof Error ? err.message : String(err));
    } finally {
      zeroBytes(prfOutput, dek, identityPem);
      setUnlockingPasskey(false);
    }
  };

  const handleLocalSubmit = (e: FormEvent) => {
    e.preventDefault();
    setLocalActionError(undefined);
    const targetWS = connMode === 'hub_relay' ? buildRelayWSURL(effectiveHubBase) : wsUrl.trim();
    if (!trimmedNodeId || !targetWS || !username.trim() || !privateKeyPem.trim()) {
      return;
    }
    if (connMode === 'hub_relay' && !relayTicket.trim()) {
      setLocalActionError('应急模式需先提供 60s Relay Ticket（可展开上方中继配置粘贴）。');
      return;
    }
    if (connMode === 'hub_relay' && expectedMode === 'agent_tunnel') {
      setLocalActionError('agent_tunnel 强制要求 Passkey 身份密钥作为门禁，应急本地私钥模式仅限 direct_tcp。');
      return;
    }
    const payload: ConnectFormValues = {
      nodeId: trimmedNodeId,
      wsUrl: targetWS,
      username: username.trim(),
      privateKeyPem,
      passphrase,
      relayTicket: connMode === 'hub_relay' ? relayTicket.trim() : undefined,
      expectedMode: connMode === 'hub_relay' ? 'direct_tcp' : undefined,
      // Emergency direct_tcp mode NEVER reuses local login key as an agent_tunnel gate key.
      allowLoginKeyAsGate: false,
    };
    setPrivateKeyPem('');
    setPassphrase('');
    setKeyFileName('');
    setRelayTicket('');
    setTicketExpiresAt(null);
    setRelayExpandedOverride(null);
    setTicketMsg(undefined);
    onConnect(payload);
  };

  const isEmergencyActive = connMode === 'direct_ws' || emergencyMode;
  const canSubmitPasskey =
    wasmStatus === 'ready' &&
    !connecting &&
    !unlockingPasskey &&
    trimmedNodeId.length > 0 &&
    username.trim().length > 0 &&
    effectiveHubBase.length > 0 &&
    (!useCustomLoginKey || customLoginPem.trim().length > 0);
  const canSubmitLocal =
    wasmStatus === 'ready' &&
    !connecting &&
    trimmedNodeId.length > 0 &&
    username.trim().length > 0 &&
    privateKeyPem.trim().length > 0 &&
    (connMode === 'direct_ws'
      ? wsUrl.trim().length > 0
      : effectiveHubBase.length > 0 && relayTicket.trim().length > 0 && !ticketExpired);

  return (
    <div className="min-h-full w-full flex flex-col items-center justify-center px-4 py-8">
      <div className="w-full max-w-2xl space-y-5">
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            {sessionCount > 0 && onToggleSidebar && (
              <button
                type="button"
                onClick={onToggleSidebar}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:border-sky-500/50"
              >
                Terminals ({sessionCount})
              </button>
            )}
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-400/30 bg-sky-500/10 text-sky-400">
              <Terminal className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-slate-100">
                server-hub Trusted WebSSH
              </h1>
              <p className="text-xs text-slate-400">
                Route B standalone client · Passkey 2FA &amp; encrypted SSH identity
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowIdentityModal(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:border-sky-500/50"
            >
              <Fingerprint className="h-3.5 w-3.5 text-sky-400" />
              我的 SSH 身份
            </button>
            <div
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
                wasmStatus === 'ready'
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : wasmStatus === 'error'
                    ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                    : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  wasmStatus === 'ready'
                    ? 'bg-emerald-400'
                    : wasmStatus === 'error'
                      ? 'bg-rose-400'
                      : 'bg-amber-400 animate-pulse'
                }`}
              />
              {wasmStatus === 'ready' && `WASM ready (${wasmVersion ?? 'ok'})`}
              {wasmStatus === 'loading' && 'Loading Go WASM…'}
              {wasmStatus === 'error' && 'WASM load failed'}
            </div>
          </div>
        </header>

        <div className="flex items-start gap-2.5 rounded-xl border border-sky-500/25 bg-sky-950/30 px-3.5 py-2.5 text-xs text-sky-200/90">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
          <p className="leading-relaxed">
            Private keys, PRF outputs, DEKs, tickets, and passphrases stay strictly in memory —
            never stored in <code className="font-mono text-sky-300">localStorage</code>,{' '}
            <code className="font-mono text-sky-300">sessionStorage</code>, or IndexedDB.{' '}
            <code className="font-mono text-sky-300">agent_tunnel</code> enforces your
            Passkey-unlocked SSH identity as the Gate Key; SSHv2 keepalive runs every 60s (max 3).
          </p>
        </div>

        {(wasmError || connectError || localActionError) && (
          <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-950/40 px-3.5 py-3 text-xs text-rose-200 break-words">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{wasmError || localActionError || connectError}</span>
          </div>
        )}

        <form
          onSubmit={isEmergencyActive ? handleLocalSubmit : (e) => void handlePasskeyConnect(e)}
          autoComplete="off"
          className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl shadow-black/30 space-y-4"
        >
          {/* Connection Mode Switcher */}
          <div className="grid grid-cols-2 gap-1.5 rounded-xl border border-slate-800 bg-slate-950 p-1 text-xs">
            <button
              type="button"
              onClick={() => setConnMode('hub_relay')}
              className={`rounded-lg px-3 py-1.5 font-medium transition ${
                connMode === 'hub_relay'
                  ? 'bg-sky-500/20 text-sky-200 border border-sky-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Hub Relay (Route B)
            </button>
            <button
              type="button"
              onClick={() => setConnMode('direct_ws')}
              className={`rounded-lg px-3 py-1.5 font-medium transition ${
                connMode === 'direct_ws'
                  ? 'bg-sky-500/20 text-sky-200 border border-sky-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Direct WS (Local PoC)
            </button>
          </div>

          {connMode === 'hub_relay' && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="rounded border border-sky-500/35 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                  {initialHints?.sshMode === 'direct_tcp'
                    ? 'direct_tcp'
                    : initialHints?.sshMode === 'agent_tunnel'
                      ? 'agent_tunnel'
                      : 'Hub Node Policy'}
                </span>
                <span className="font-mono text-slate-200 truncate">
                  {initialHints?.sshMode === 'agent_tunnel'
                    ? '127.0.0.1:22 (via Agent local gate)'
                    : initialHints?.sshMode === 'direct_tcp' && initialHints?.sshHost
                      ? `${initialHints.sshHost}:${initialHints.sshPort ?? 22}`
                      : 'target resolved by Hub node config'}
                </span>
              </div>
              {initialHints?.sshMode === 'direct_tcp' && initialHints?.sshHost && (
                <span className="text-[10px] text-slate-500">pre-registered target</span>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="node-id" className="text-xs font-medium text-slate-300">
                  Node ID (immutable trust key)
                </label>
                {nodeIdFromUrlHint && (
                  <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                    untrusted URL hint
                  </span>
                )}
              </div>
              <input
                id="node-id"
                type="text"
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                spellCheck={false}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="username" className="text-xs font-medium text-slate-300">
                SSH Username
              </label>
              <input
                id="username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                spellCheck={false}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>
          </div>

          {/* Host Key pinning preview */}
          <div
            className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
              pinnedForNode
                ? 'border-emerald-500/25 bg-emerald-950/25 text-emerald-200'
                : 'border-amber-500/25 bg-amber-950/20 text-amber-200'
            }`}
          >
            {pinnedForNode ? (
              <>
                <div className="flex items-center gap-2 min-w-0">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                  <div className="min-w-0">
                    <span className="font-medium">Pinned ({pinnedForNode.keyType}): </span>
                    <code className="font-mono break-all text-emerald-300">
                      {pinnedForNode.fingerprint}
                    </code>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onDeleteHostKey(pinnedForNode.nodeId)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:border-rose-500/50 hover:text-rose-300"
                >
                  <Trash2 className="h-3 w-3" />
                  Delete Pin
                </button>
              </>
            ) : (
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                <span>Unverified node — first connection requires manual fingerprint approval.</span>
              </div>
            )}
          </div>

          {connMode === 'hub_relay' ? (
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden">
              <button
                type="button"
                onClick={() => setRelayExpandedOverride(!relayExpanded)}
                className="flex w-full flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs hover:bg-slate-800/40"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <Ticket className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                  <span className="font-medium text-slate-200">Hub Relay &amp; Ticket</span>
                  <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 truncate">
                    Hub: {formatHubHost(effectiveHubUrl)}
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                      !relayTicket.trim()
                        ? 'bg-amber-500/15 text-amber-300'
                        : ticketExpired
                          ? 'bg-rose-500/15 text-rose-300'
                          : 'bg-emerald-500/15 text-emerald-300'
                    }`}
                  >
                    {!relayTicket.trim()
                      ? 'Ticket auto-fetched via Passkey'
                      : ticketExpired
                        ? 'Ticket expired'
                        : ticketRemainingSec !== null
                          ? `Ticket ready · ${ticketRemainingSec}s`
                          : 'Ticket ready'}
                  </span>
                </div>
                {relayExpanded ? (
                  <ChevronUp className="h-4 w-4 shrink-0 text-slate-400" />
                ) : (
                  <ChevronDown className="h-4 w-4 shrink-0 text-slate-400" />
                )}
              </button>

              {relayExpanded && (
                <div className="border-t border-slate-800 p-3.5 space-y-3">
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <label className="text-xs font-medium text-slate-300">Hub Origin URL</label>
                      {hubOriginLocked && (
                        <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                          Locked by /config.yaml
                        </span>
                      )}
                    </div>
                    <input
                      type="text"
                      value={effectiveHubUrl}
                      readOnly={hubOriginLocked}
                      onChange={(e) => handleHubUrlChange(e.target.value)}
                      placeholder="https://monitor.example.com"
                      spellCheck={false}
                      className={`w-full rounded-lg border px-3 py-2 font-mono text-xs focus:outline-none ${
                        hubOriginLocked
                          ? 'border-slate-800 bg-slate-900/80 text-slate-400 cursor-not-allowed'
                          : 'border-slate-700 bg-slate-950 text-slate-100 focus:border-sky-500'
                      }`}
                    />
                    {hubOriginLocked && !effectiveHubBase && (
                      <p className="text-[11px] text-rose-300">
                        生产模式未配置固定 Hub Origin，请在服务器 B 部署 /config.yaml（设置
                        hub_origin）或构建时注入 VITE_HUB_ORIGIN。
                      </p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="flex items-center gap-1.5 font-medium text-slate-300">
                      <Ticket className="h-3.5 w-3.5 text-sky-400" />
                      60s Single-Use Relay Ticket
                    </span>
                    <button
                      type="button"
                      disabled={issuingTicket}
                      onClick={() => void handleIssueTicketWithPasskey()}
                      className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-[11px] font-medium text-sky-200 hover:bg-sky-500/25 disabled:opacity-50"
                    >
                      {issuingTicket ? '验证中…' : '用 Passkey 签发 60s 票据'}
                    </button>
                  </div>

                  <input
                    type="password"
                    value={relayTicket}
                    onChange={(e) => {
                      setRelayTicket(e.target.value);
                      setTicketExpiresAt(null);
                    }}
                    placeholder="rly_...（留空则连接时通过 Passkey 自动签发）"
                    autoComplete="off"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                  {ticketMsg && <p className="font-mono text-[11px] text-amber-300">{ticketMsg}</p>}
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="ws-url" className="text-xs font-medium text-slate-300">
                  Relay WebSocket URL
                </label>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setWsUrl('ws://127.0.0.1:18080/ws')}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[10px] text-slate-300 hover:border-sky-500/50"
                  >
                    /ws
                  </button>
                  <button
                    type="button"
                    onClick={() => setWsUrl('ws://127.0.0.1:18080/ws-tamper')}
                    className="rounded border border-amber-500/30 bg-amber-950/30 px-2 py-0.5 font-mono text-[10px] text-amber-300"
                  >
                    /ws-tamper (PoC)
                  </button>
                </div>
              </div>
              <input
                id="ws-url"
                type="text"
                value={wsUrl}
                onChange={(e) => setWsUrl(e.target.value)}
                spellCheck={false}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>
          )}

          {/* Primary Passkey Identity Mode (Hub Relay default) */}
          {connMode === 'hub_relay' && !emergencyMode && (
            <div className="space-y-3 rounded-xl border border-sky-500/25 bg-slate-950/60 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Fingerprint className="h-4 w-4 text-sky-400" />
                  <span className="font-medium text-slate-100">Passkey SSH 身份（自动解锁）</span>
                </div>
                <span className="rounded bg-sky-500/15 px-2 py-0.5 text-[10px] text-sky-300">
                  {bundle
                    ? `加密身份已就绪 · ${bundle.wrappers.length} 把凭据`
                    : '连接时验证 Passkey 并拉取'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                <strong>Gate Key（门禁）</strong>强制使用 Passkey 解锁的 SSH 身份私钥；
                <strong>SSH 登录私钥</strong>默认复用同一把密钥，也可下方自定义独立本地私钥实现严格双钥分离。
              </p>

              <label className="flex items-center gap-2 cursor-pointer text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={useCustomLoginKey}
                  onChange={(e) => setUseCustomLoginKey(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-900"
                />
                <span>自定义 SSH 登录私钥（留空则使用 Passkey 身份私钥）</span>
              </label>

              {useCustomLoginKey && (
                <div className="space-y-2 border-t border-slate-800 pt-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] text-slate-300">SSH Private Key (memory-only)</span>
                    <button
                      type="button"
                      onClick={() => setShowCustomPaste((v) => !v)}
                      className="text-[11px] text-sky-400 hover:text-sky-300"
                    >
                      {showCustomPaste ? 'Hide paste box' : 'Paste PEM instead'}
                    </button>
                  </div>
                  <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-dashed border-slate-700 bg-slate-950/80 px-3 py-2 text-xs hover:border-sky-500/60">
                    <span className="flex items-center gap-2 text-slate-300 truncate">
                      <Upload className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                      {customLoginName
                        ? `Loaded: ${customLoginName}`
                        : customLoginPem
                          ? 'Custom login key loaded'
                          : 'Choose local SSH private key file'}
                    </span>
                    <input
                      type="file"
                      onChange={(e) => void handleFileChange(e, 'custom')}
                      className="sr-only"
                    />
                  </label>
                  {showCustomPaste && (
                    <textarea
                      rows={3}
                      value={customLoginPem}
                      onChange={(e) => {
                        setCustomLoginPem(e.target.value);
                        setCustomLoginName('');
                      }}
                      placeholder="-----BEGIN ... PRIVATE KEY-----"
                      autoComplete="off"
                      spellCheck={false}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                    />
                  )}
                  <input
                    type="password"
                    value={customLoginPass}
                    onChange={(e) => setCustomLoginPass(e.target.value)}
                    placeholder="SSH Key Passphrase (optional)"
                    autoComplete="new-password"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                  />
                </div>
              )}
            </div>
          )}

          {/* Local Private Key fields (Direct WS or Emergency direct_tcp fallback) */}
          {isEmergencyActive && (
            <div className="space-y-3">
              {connMode === 'hub_relay' && (
                <div className="rounded-lg border border-amber-500/35 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                  应急本地私钥模式：仅限 <code className="font-mono">direct_tcp</code>（无 PRF 设备或 Passkey 全部丢失时使用）。
                  <code className="font-mono">agent_tunnel</code> 仍强制要求 Passkey 身份私钥作为门禁。
                </div>
              )}
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-300">
                    SSH Private Key (memory-only)
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowKeyPaste((v) => !v)}
                    className="text-[11px] text-sky-400 hover:text-sky-300"
                  >
                    {showKeyPaste ? 'Hide paste box' : 'Paste PEM instead'}
                  </button>
                </div>

                <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-dashed border-slate-700 bg-slate-950/80 px-3.5 py-2.5 text-xs hover:border-sky-500/60">
                  <span className="flex items-center gap-2 text-slate-300 truncate">
                    <Upload className="h-4 w-4 shrink-0 text-sky-400" />
                    {keyFileName
                      ? `Loaded in memory: ${keyFileName}`
                      : privateKeyPem
                        ? 'Private key loaded in memory'
                        : 'Choose local SSH private key file'}
                  </span>
                  <input
                    type="file"
                    onChange={(e) => void handleFileChange(e, 'local')}
                    className="sr-only"
                  />
                  <span className="shrink-0 rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200">
                    Browse
                  </span>
                </label>

                {showKeyPaste && (
                  <textarea
                    rows={4}
                    value={privateKeyPem}
                    onChange={(e) => {
                      setPrivateKeyPem(e.target.value);
                      setKeyFileName('');
                    }}
                    placeholder="-----BEGIN ... PRIVATE KEY-----"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                  />
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="passphrase" className="text-xs font-medium text-slate-300">
                  SSH Key Passphrase (optional if unencrypted)
                </label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                  <input
                    id="passphrase"
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Cleared immediately after connect"
                    autoComplete="new-password"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-slate-100"
                  />
                </div>
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={isEmergencyActive ? !canSubmitLocal : !canSubmitPasskey}
            className="w-full rounded-xl bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
          >
            {connecting || unlockingPasskey
              ? unlockingPasskey
                ? '等待 Passkey 解锁身份…'
                : 'Connecting & Verifying Host Key…'
              : isEmergencyActive
                ? 'Connect End-to-End Encrypted SSH'
                : '使用 Passkey 解锁并连接'}
          </button>

          {connMode === 'hub_relay' && (
            <div className="flex justify-center pt-1">
              <button
                type="button"
                onClick={() => {
                  setLocalActionError(undefined);
                  setEmergencyMode((v) => !v);
                }}
                className="text-[11px] text-slate-400 hover:text-slate-200 underline-offset-2 hover:underline"
              >
                {emergencyMode
                  ? '返回 Passkey 自动解锁模式'
                  : '应急本地私钥模式（仅限 direct_tcp，无 PRF / Passkey 全丢）'}
              </button>
            </div>
          )}
        </form>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/50 overflow-hidden">
          <button
            type="button"
            onClick={() => setShowTrustList((v) => !v)}
            className="flex w-full items-center justify-between px-4 py-3 text-left text-xs font-medium text-slate-300 hover:bg-slate-800/40"
          >
            <span className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-slate-400" />
              Trusted Host Keys (IndexedDB)
              <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300 tabular-nums">
                {pinnedKeys.length}
              </span>
            </span>
            {showTrustList ? (
              <ChevronUp className="h-4 w-4 text-slate-400" />
            ) : (
              <ChevronDown className="h-4 w-4 text-slate-400" />
            )}
          </button>

          {showTrustList && (
            <div className="border-t border-slate-800 px-4 py-3 space-y-3">
              {pinnedKeys.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No pinned host keys yet. Every node requires manual fingerprint verification.
                </p>
              ) : (
                <>
                  <ul className="space-y-2">
                    {pinnedKeys.map((rec) => (
                      <li
                        key={rec.nodeId}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-medium text-slate-100">
                              {rec.nodeId}
                            </span>
                            <span className="text-[10px] text-slate-500">{rec.keyType}</span>
                          </div>
                          <div className="font-mono text-[11px] text-slate-400 break-all">
                            {rec.fingerprint}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => onDeleteHostKey(rec.nodeId)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:border-rose-500/50 hover:text-rose-300"
                        >
                          <Trash2 className="h-3 w-3" />
                          Revoke
                        </button>
                      </li>
                    ))}
                  </ul>
                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={onClearAllHostKeys}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-950/30 px-2.5 py-1.5 text-[11px] font-medium text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Clear All Pinned Keys
                    </button>
                  </div>
                </>
              )}
            </div>
          )}
        </section>
      </div>

      {showIdentityModal && (
        <IdentityManagerModal
          hubOrigin={effectiveHubBase}
          wasmApi={wasmApi}
          initialTerminalToken={tokenHubOrigin === effectiveHubBase ? terminalToken : null}
          onTerminalTokenIssued={(tok) => {
            setTerminalToken(tok);
            setTokenHubOrigin(effectiveHubBase);
          }}
          onClose={() => setShowIdentityModal(false)}
        />
      )}
    </div>
  );
}
