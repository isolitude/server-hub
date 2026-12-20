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
import {
  isLocalKeyOnlyActive,
  requiresPasskeyPRFUnlock,
  type NodeSSHMode,
} from '../lib/connectPolicy';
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
  if (!trimmed) return '未配置';
  try {
    return new URL(trimmed).host;
  } catch {
    return trimmed;
  }
}

export function ConnectPanel({
  initialNodeId,
  prefillNonce,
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
  const [nodeId, setNodeId] = useState(initialNodeId || 'local-poc-01');
  const [hubUrl, setHubUrl] = useState(trustedHubOrigin);
  const [hubUrlEdited, setHubUrlEdited] = useState(false);
  const [username, setUsername] = useState(initialHints?.sshUsername || 'ubuntu');

  // Relay ticket & optional read/full Bearer tokens (strictly memory-only)
  const [relayTicket, setRelayTicket] = useState(initialHints?.relayTicket || '');
  const [expectedMode, setExpectedMode] = useState<NodeSSHMode>(initialHints?.sshMode);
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

  // Local private key mode without Passkey (direct_tcp only per policy)
  const [localKeyOnlyMode, setLocalKeyOnlyMode] = useState(false);
  const [privateKeyPem, setPrivateKeyPem] = useState('');
  const [keyFileName, setKeyFileName] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [showKeyPaste, setShowKeyPaste] = useState(false);

  const [showTrustList, setShowTrustList] = useState(false);

  const trimmedNodeId = nodeId.trim();
  const pinnedForNode = pinnedKeys.find((k) => k.nodeId === trimmedNodeId) ?? null;

  const isAgentTunnel = expectedMode === 'agent_tunnel';
  const isDirectTCP = expectedMode === 'direct_tcp';
  const isLocalKeyOnly = isLocalKeyOnlyActive(expectedMode, localKeyOnlyMode);

  useEffect(() => {
    if (isAgentTunnel) {
      setLocalKeyOnlyMode(false);
    }
  }, [isAgentTunnel]);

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
    if (!bearer || !effectiveHubBase || !tokenHubOrigin || tokenHubOrigin !== effectiveHubBase) {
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
  }, [effectiveHubBase, identityToken, terminalToken, tokenHubOrigin]);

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
  const relayExpanded = relayExpandedOverride ?? (!effectiveHubBase || (isLocalKeyOnly && !isRelayReady));

  const handleNodeIdChange = (nextVal: string) => {
    setNodeId(nextVal);
    if (nextVal.trim() !== trimmedNodeId) {
      setExpectedMode(undefined);
      setRelayTicket('');
      setTicketExpiresAt(null);
      setTicketMsg(undefined);
    }
  };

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
      setTicketMsg('请先配置 Hub Origin URL 与 Node ID');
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
      setTicketMsg(`已签发 60s 票据（模式：${res.mode}）`);
    } catch (err) {
      setTicketMsg(`签发失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIssuingTicket(false);
    }
  };

  const handlePasskeyConnect = async (e: FormEvent) => {
    e.preventDefault();
    setLocalActionError(undefined);
    const hubBase = effectiveHubBase;
    if (!hubBase || !trimmedNodeId || !username.trim()) return;
    if (!isDirectTCP && useCustomLoginKey && !customLoginPem.trim()) {
      setLocalActionError('请选择自定义 SSH 登录私钥，或取消勾选以复用 Passkey 身份密钥。');
      return;
    }

    const hasCustomKey = Boolean(useCustomLoginKey && customLoginPem.trim());
    setUnlockingPasskey(true);
    let prfOutput: Uint8Array | null = null;
    let dek: Uint8Array | null = null;
    let identityPem: Uint8Array | null = null;
    try {
      let activeTicket = !ticketExpired ? relayTicket.trim() : '';
      let activeMode: NodeSSHMode = expectedMode;
      let activeBearer = tokenHubOrigin === hubBase ? terminalToken || identityToken : null;

      const skipInitialBearer =
        Boolean(activeTicket) &&
        !requiresPasskeyPRFUnlock({
          nodeMode: activeMode,
          localKeyOnly: false,
          useCustomLoginKey: hasCustomKey,
        });

      if (!activeTicket || (!activeBearer && !skipInitialBearer)) {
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

      if (
        !requiresPasskeyPRFUnlock({
          nodeMode: activeMode,
          localKeyOnly: false,
          useCustomLoginKey: hasCustomKey,
        })
      ) {
        const loginKey = customLoginPem;
        const loginPass = customLoginPass;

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
          expectedMode: 'direct_tcp',
          allowLoginKeyAsGate: false,
        });
        return;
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
        throw new Error('未找到与当前 Passkey 匹配的密钥包装记录。');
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

      // Gate Key is mandatorily the Passkey-unlocked identity for agent_tunnel; SSH Login Key is optional override.
      const loginKey: string | Uint8Array = hasCustomKey
        ? customLoginPem
        : new Uint8Array(identityPem);
      const loginPass = hasCustomKey ? customLoginPass : '';
      const gateKey = activeMode === 'direct_tcp' ? undefined : new Uint8Array(identityPem);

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
    const targetWS = buildRelayWSURL(effectiveHubBase);
    if (!trimmedNodeId || !targetWS || !username.trim() || !privateKeyPem.trim()) {
      return;
    }
    if (expectedMode === 'agent_tunnel') {
      setLocalActionError('agent_tunnel 强制要求 Passkey 身份密钥作为门禁，不能使用本地私钥模式。');
      return;
    }
    if (!relayTicket.trim() || ticketExpired) {
      setLocalActionError('免 Passkey 模式需要有效的 60s 中继票据，请在上方展开并粘贴大盘签发的票据。');
      return;
    }
    const payload: ConnectFormValues = {
      nodeId: trimmedNodeId,
      wsUrl: targetWS,
      username: username.trim(),
      privateKeyPem,
      passphrase,
      relayTicket: relayTicket.trim(),
      expectedMode: 'direct_tcp',
      // Local direct_tcp mode NEVER reuses local login key as an agent_tunnel gate key.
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

  const customKeyMissing = !isDirectTCP && useCustomLoginKey && !customLoginPem.trim();
  const canSubmitPasskey =
    wasmStatus === 'ready' &&
    !connecting &&
    !unlockingPasskey &&
    trimmedNodeId.length > 0 &&
    username.trim().length > 0 &&
    effectiveHubBase.length > 0 &&
    !customKeyMissing;
  const canSubmitLocal =
    wasmStatus === 'ready' &&
    !connecting &&
    !isAgentTunnel &&
    trimmedNodeId.length > 0 &&
    username.trim().length > 0 &&
    privateKeyPem.trim().length > 0 &&
    effectiveHubBase.length > 0 &&
    relayTicket.trim().length > 0 &&
    !ticketExpired;

  const nodeHintsMatch = Boolean(initialHints?.nodeId && trimmedNodeId === initialHints.nodeId);
  const modeSummary = isAgentTunnel
    ? '127.0.0.1:22（节点本地门禁）'
    : isDirectTCP && nodeHintsMatch && initialHints?.sshHost
      ? `${initialHints.sshHost}:${initialHints.sshPort ?? 22}`
      : '目标地址由 Hub 节点配置决定';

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
                终端 ({sessionCount})
              </button>
            )}
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-400/30 bg-sky-500/10 text-sky-400">
              <Terminal className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-slate-100">
                server-hub WebSSH
              </h1>
              <p className="text-xs text-slate-400">端到端加密独立终端</p>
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
              title={wasmVersion ? `WASM ${wasmVersion}` : 'WASM ready'}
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
              {wasmStatus === 'ready' && 'WASM 就绪'}
              {wasmStatus === 'loading' && '加载 WASM…'}
              {wasmStatus === 'error' && 'WASM 加载失败'}
            </div>
          </div>
        </header>

        <div className="flex items-center gap-2 rounded-xl border border-sky-500/25 bg-sky-950/30 px-3.5 py-2 text-xs text-sky-200/90">
          <ShieldCheck className="h-4 w-4 shrink-0 text-sky-400" />
          <span>密钥与票据仅驻留内存，不写入本地存储；SSHv2 端到端加密。</span>
        </div>

        {(wasmError || connectError || localActionError) && (
          <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-950/40 px-3.5 py-3 text-xs text-rose-200 break-words">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{wasmError || localActionError || connectError}</span>
          </div>
        )}

        <form
          onSubmit={isLocalKeyOnly ? handleLocalSubmit : (e) => void handlePasskeyConnect(e)}
          autoComplete="off"
          className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl shadow-black/30 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="rounded border border-sky-500/35 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                {expectedMode ?? 'Hub 中继'}
              </span>
              <span className="font-mono text-slate-200 truncate">{modeSummary}</span>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="node-id" className="text-xs font-medium text-slate-300">
                Node ID
              </label>
              <input
                id="node-id"
                type="text"
                value={nodeId}
                onChange={(e) => handleNodeIdChange(e.target.value)}
                spellCheck={false}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="username" className="text-xs font-medium text-slate-300">
                SSH 用户名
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
                    <span className="font-medium">已固定指纹 ({pinnedForNode.keyType})：</span>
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
                  移除
                </button>
              </>
            ) : (
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                <span>首次连接需手动核验主机指纹</span>
              </div>
            )}
          </div>

          {/* Relay & Ticket collapsible section */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden">
            <button
              type="button"
              onClick={() => setRelayExpandedOverride(!relayExpanded)}
              className="flex w-full flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs hover:bg-slate-800/40"
            >
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <Ticket className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                <span className="font-medium text-slate-200">Hub 中继与票据</span>
                <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 truncate">
                  {formatHubHost(effectiveHubUrl)}
                </span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                    !relayTicket.trim()
                      ? isLocalKeyOnly
                        ? 'bg-amber-500/15 text-amber-300'
                        : 'bg-sky-500/15 text-sky-300'
                      : ticketExpired
                        ? 'bg-rose-500/15 text-rose-300'
                        : 'bg-emerald-500/15 text-emerald-300'
                  }`}
                >
                  {!relayTicket.trim()
                    ? isLocalKeyOnly
                      ? '需粘贴 60s 票据'
                      : '连接时自动签发'
                    : ticketExpired
                      ? '票据已过期'
                      : ticketRemainingSec !== null
                        ? `票据有效 · ${ticketRemainingSec}s`
                        : '票据就绪'}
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
                        已由配置锁定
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
                      未配置 Hub Origin，请在服务器部署 /config.yaml（设置 hub_origin）或注入
                      VITE_HUB_ORIGIN。
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="flex items-center gap-1.5 font-medium text-slate-300">
                    <Ticket className="h-3.5 w-3.5 text-sky-400" />
                    60s 单次中继票据
                  </span>
                  <button
                    type="button"
                    disabled={issuingTicket}
                    onClick={() => void handleIssueTicketWithPasskey()}
                    className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-[11px] font-medium text-sky-200 hover:bg-sky-500/25 disabled:opacity-50"
                  >
                    {issuingTicket ? '验证中…' : '用 Passkey 签发票据'}
                  </button>
                </div>

                <input
                  type="password"
                  value={relayTicket}
                  onChange={(e) => {
                    setRelayTicket(e.target.value);
                    setTicketExpiresAt(null);
                  }}
                  placeholder={
                    isLocalKeyOnly
                      ? '请粘贴从监控大盘签发的 rly_... 票据'
                      : 'rly_...（留空则连接时通过 Passkey 自动签发）'
                  }
                  autoComplete="off"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                />
                {ticketMsg && <p className="font-mono text-[11px] text-amber-300">{ticketMsg}</p>}
              </div>
            )}
          </div>

          {/* Auth section */}
          {isDirectTCP ? (
            <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 text-xs">
              <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-slate-800 bg-slate-950 p-1">
                <button
                  type="button"
                  onClick={() => {
                    setLocalActionError(undefined);
                    setLocalKeyOnlyMode(false);
                  }}
                  className={`rounded-md px-2.5 py-1.5 font-medium transition ${
                    !isLocalKeyOnly
                      ? 'border border-sky-500/40 bg-sky-500/20 text-sky-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Passkey 身份（自动解锁）
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setLocalActionError(undefined);
                    setLocalKeyOnlyMode(true);
                  }}
                  className={`rounded-md px-2.5 py-1.5 font-medium transition ${
                    isLocalKeyOnly
                      ? 'border border-sky-500/40 bg-sky-500/20 text-sky-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  本地私钥（免 Passkey）
                </button>
              </div>

              {!isLocalKeyOnly ? (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                  <div className="flex items-center gap-2 text-slate-200">
                    <Fingerprint className="h-4 w-4 text-sky-400" />
                    <span>使用 Passkey 解锁并登录目标主机</span>
                  </div>
                  <span className="rounded bg-sky-500/15 px-2 py-0.5 text-[10px] text-sky-300">
                    {bundle ? `已就绪 · ${bundle.wrappers.length} 把凭据` : '连接时自动解锁'}
                  </span>
                </div>
              ) : (
                <div className="space-y-3 pt-0.5">
                  {!isRelayReady && (
                    <div className="rounded-lg border border-amber-500/35 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                      免 Passkey 连接需要有效 60s 中继票据，请在上方粘贴大盘签发的票据。
                    </div>
                  )}

                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-300">
                        SSH 私钥（仅驻留内存）
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowKeyPaste((v) => !v)}
                        className="text-[11px] text-sky-400 hover:text-sky-300"
                      >
                        {showKeyPaste ? '收起输入框' : '粘贴 PEM'}
                      </button>
                    </div>

                    <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-dashed border-slate-700 bg-slate-950/80 px-3.5 py-2.5 text-xs hover:border-sky-500/60">
                      <span className="flex items-center gap-2 text-slate-300 truncate">
                        <Upload className="h-4 w-4 shrink-0 text-sky-400" />
                        {keyFileName
                          ? `已载入：${keyFileName}`
                          : privateKeyPem
                            ? '已载入私钥'
                            : '选择本地 SSH 私钥文件'}
                      </span>
                      <input
                        type="file"
                        onChange={(e) => void handleFileChange(e, 'local')}
                        className="sr-only"
                      />
                      <span className="shrink-0 rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200">
                        浏览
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
                      私钥口令（可选）
                    </label>
                    <div className="relative">
                      <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                      <input
                        id="passphrase"
                        type="password"
                        value={passphrase}
                        onChange={(e) => setPassphrase(e.target.value)}
                        placeholder="连接后立即清空"
                        autoComplete="new-password"
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-slate-100"
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>
          ) : !isLocalKeyOnly ? (
            <div className="space-y-3 rounded-xl border border-sky-500/25 bg-slate-950/60 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Fingerprint className="h-4 w-4 text-sky-400" />
                  <span className="font-medium text-slate-100">Passkey SSH 身份（自动解锁）</span>
                </div>
                <span className="rounded bg-sky-500/15 px-2 py-0.5 text-[10px] text-sky-300">
                  {bundle ? `已就绪 · ${bundle.wrappers.length} 把凭据` : '连接时自动解锁'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                门禁强制使用 Passkey 身份；SSH 登录默认复用，也可自定义独立私钥。
              </p>

              <label className="flex items-center gap-2 cursor-pointer text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={useCustomLoginKey}
                  onChange={(e) => setUseCustomLoginKey(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-900"
                />
                <span>自定义 SSH 登录私钥（双钥分离）</span>
              </label>

              {useCustomLoginKey && (
                <div className="space-y-2 border-t border-slate-800 pt-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] text-slate-300">SSH 私钥（仅驻留内存）</span>
                    <button
                      type="button"
                      onClick={() => setShowCustomPaste((v) => !v)}
                      className="text-[11px] text-sky-400 hover:text-sky-300"
                    >
                      {showCustomPaste ? '收起输入框' : '粘贴 PEM'}
                    </button>
                  </div>
                  <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-dashed border-slate-700 bg-slate-950/80 px-3 py-2 text-xs hover:border-sky-500/60">
                    <span className="flex items-center gap-2 text-slate-300 truncate">
                      <Upload className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                      {customLoginName
                        ? `已载入：${customLoginName}`
                        : customLoginPem
                          ? '已载入自定义私钥'
                          : '选择本地 SSH 私钥文件'}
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
                    placeholder="私钥口令（可选）"
                    autoComplete="new-password"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                  />
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-3">
              <div className="rounded-lg border border-amber-500/35 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                应急本地私钥模式：仅限 <code className="font-mono">direct_tcp</code>，跳过
                Passkey 验证，需提供有效 60s 中继票据。
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-300">SSH 私钥（仅驻留内存）</span>
                  <button
                    type="button"
                    onClick={() => setShowKeyPaste((v) => !v)}
                    className="text-[11px] text-sky-400 hover:text-sky-300"
                  >
                    {showKeyPaste ? '收起输入框' : '粘贴 PEM'}
                  </button>
                </div>

                <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-dashed border-slate-700 bg-slate-950/80 px-3.5 py-2.5 text-xs hover:border-sky-500/60">
                  <span className="flex items-center gap-2 text-slate-300 truncate">
                    <Upload className="h-4 w-4 shrink-0 text-sky-400" />
                    {keyFileName
                      ? `已载入：${keyFileName}`
                      : privateKeyPem
                        ? '已载入私钥'
                        : '选择本地 SSH 私钥文件'}
                  </span>
                  <input
                    type="file"
                    onChange={(e) => void handleFileChange(e, 'local')}
                    className="sr-only"
                  />
                  <span className="shrink-0 rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200">
                    浏览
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
                  私钥口令（可选）
                </label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                  <input
                    id="passphrase"
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="连接后立即清空"
                    autoComplete="new-password"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-slate-100"
                  />
                </div>
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={isLocalKeyOnly ? !canSubmitLocal : !canSubmitPasskey}
            className="w-full rounded-xl bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
          >
            {connecting || unlockingPasskey
              ? unlockingPasskey
                ? '等待 Passkey 验证…'
                : '连接并核验主机指纹…'
              : isLocalKeyOnly
                ? '使用本地私钥连接'
                : '使用 Passkey 解锁并连接'}
          </button>

          {!isDirectTCP && (
            <div className="flex justify-center pt-1">
              {isAgentTunnel ? (
                <button
                  type="button"
                  disabled
                  title="agent_tunnel 强制要求 Passkey 身份密钥作为门禁，不能切换至本地私钥模式"
                  className="cursor-not-allowed text-[11px] text-slate-500"
                >
                  应急本地私钥模式（当前为 agent_tunnel，不可切换）
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setLocalActionError(undefined);
                    setLocalKeyOnlyMode((v) => !v);
                  }}
                  className="text-[11px] text-slate-400 hover:text-slate-200 underline-offset-2 hover:underline"
                >
                  {localKeyOnlyMode ? '返回 Passkey 自动解锁模式' : '应急本地私钥模式（仅限 direct_tcp）'}
                </button>
              )}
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
              受信任主机指纹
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
                <p className="text-xs text-slate-500">暂无已固定指纹，首次连接时需手动核验。</p>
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
                          移除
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
                      清空全部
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
