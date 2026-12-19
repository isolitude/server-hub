import { useState, type FormEvent } from 'react';
import { ShieldCheck, KeyRound, Copy, Check, Download, AlertTriangle, ArrowRight } from 'lucide-react';
import { hubApi } from '../lib/hubApi';
import {
  b64urlDecode,
  b64urlEncode,
  decryptSSHPrivateKey,
  encryptSSHPrivateKey,
  randomBytes,
  unwrapDEK,
  wrapDEK,
  zeroBytes,
} from '../lib/passkeyCrypto';
import type { UntrustedUrlHints } from '../lib/urlHints';
import { assertPasskeyForAuth, createPasskeyWithPRF } from '../lib/webauthn';
import type { ServerHubSSHAPI } from '../types/wasm';

interface PasskeyFlowViewProps {
  hints: UntrustedUrlHints;
  hubOrigin: string;
  wasmApi: ServerHubSSHAPI | null;
  wasmStatus: 'loading' | 'ready' | 'error';
  wasmError?: string;
}

function formatHost(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin || 'not configured';
  }
}

export function PasskeyFlowView({
  hints,
  hubOrigin,
  wasmApi,
  wasmStatus,
  wasmError,
}: PasskeyFlowViewProps) {
  const [label, setLabel] = useState('Primary Passkey');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [copiedPub, setCopiedPub] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [completed, setCompleted] = useState<{
    publicKey: string;
    fingerprint: string;
    recoveryCodes?: string[];
    exchangeCode?: string;
  } | null>(null);

  const flow = hints.flow;
  const hubBase = hubOrigin.trim().replace(/\/+$/, '');

  const handleDownloadPub = (pubKey: string) => {
    const blob = new Blob([pubKey.trim() + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'server-hub-identity.pub';
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyText = async (text: string, which: 'pub' | 'codes') => {
    try {
      await navigator.clipboard.writeText(text);
      if (which === 'pub') {
        setCopiedPub(true);
        window.setTimeout(() => setCopiedPub(false), 1500);
      } else {
        setCopiedCodes(true);
        window.setTimeout(() => setCopiedCodes(false), 1500);
      }
    } catch {
      // ignore clipboard errors
    }
  };

  const handleLogin = async () => {
    setError(undefined);
    if (!hubBase) {
      setError('Trusted Hub Origin is not configured in /config.json.');
      return;
    }
    if (!hints.loginId || !hints.challenge) {
      setError('Missing login challenge parameters. Return to Hub and sign in again.');
      return;
    }
    setBusy(true);
    try {
      const assertion = await assertPasskeyForAuth({
        challenge: hints.challenge,
        allowCredentialIds: hints.allowCredentialIds,
      });
      const res = await hubApi.loginCompletePasskey(hubBase, {
        login_id: hints.loginId,
        assertion,
      });
      window.location.assign(`${hubBase}/#auth_code=${encodeURIComponent(res.exchange_code)}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const handleCreateOrReset = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    if (!hubBase) {
      setError('Trusted Hub Origin is not configured in /config.json.');
      return;
    }
    if (!wasmApi || wasmStatus !== 'ready') {
      setError('Go WASM engine is not ready yet.');
      return;
    }
    if (!hints.challenge) {
      setError('Missing WebAuthn challenge. Please restart this flow from Hub.');
      return;
    }
    if (flow === 'bootstrap' && !hints.pendingId) {
      setError('Missing pending bootstrap ID.');
      return;
    }
    if (flow === 'recovery_reset' && !hints.resetId) {
      setError('Missing recovery reset ID.');
      return;
    }

    setBusy(true);
    let genPem: Uint8Array | null = null;
    let dek: Uint8Array | null = null;
    let prfOutput: Uint8Array | null = null;
    let verifyDek: Uint8Array | null = null;
    let verifyPem: Uint8Array | null = null;
    try {
      const username = hints.sshUsername || 'admin';
      const prfSalt = randomBytes(32);
      const created = await createPasskeyWithPRF({
        challenge: hints.challenge,
        username,
        label: label.trim() || (flow === 'bootstrap' ? 'Primary Passkey' : 'Reset Passkey'),
        prfSalt,
      });
      prfOutput = created.prfOutput;

      const gen = await wasmApi.generateIdentityKey();
      genPem = gen.privateKeyPem;
      const identityId = crypto.randomUUID();
      const enc = await encryptSSHPrivateKey(identityId, genPem);
      dek = enc.dek;
      const wrapped = await wrapDEK(
        dek,
        prfOutput,
        created.prfSalt,
        identityId,
        created.attestation.credential_id,
      );

      const identityPayload = {
        id: identityId,
        version: 1,
        key_type: gen.keyType,
        ciphertext: b64urlEncode(enc.ciphertext),
        nonce: b64urlEncode(enc.nonce),
      };
      const wrapperPayload = {
        credential_id: created.attestation.credential_id,
        prf_salt: b64urlEncode(created.prfSalt),
        wrapped_dek: b64urlEncode(wrapped.wrappedDek),
        wrap_nonce: b64urlEncode(wrapped.wrapNonce),
        kdf_params: wrapped.kdfParams,
      };

      let recoveryCodes: string[] | undefined;
      let exchangeCode: string | undefined;
      let termToken: string;

      if (flow === 'bootstrap') {
        const res = await hubApi.bootstrapCompletePasskey(hubBase, {
          pending_id: hints.pendingId!,
          attestation: created.attestation,
          identity: identityPayload,
          wrapper: wrapperPayload,
        });
        recoveryCodes = res.recovery_codes;
        exchangeCode = res.exchange_code;
        termToken = res.terminal_token;
      } else {
        const res = await hubApi.recoveryResetComplete(hubBase, {
          reset_id: hints.resetId!,
          attestation: created.attestation,
          identity: identityPayload,
          wrapper: wrapperPayload,
        });
        termToken = res.terminal_token;
      }

      // Mandatory read-back verification before showing public key to user.
      const bundle = await hubApi.getIdentityBundle(hubBase, termToken);
      const storedWrapper = bundle.wrappers.find(
        (w) => w.credential_id === created.attestation.credential_id,
      );
      if (!storedWrapper) {
        throw new Error('Read-back verification failed: wrapper missing on Hub.');
      }
      verifyDek = await unwrapDEK(
        b64urlDecode(storedWrapper.wrapped_dek),
        b64urlDecode(storedWrapper.wrap_nonce),
        prfOutput,
        b64urlDecode(storedWrapper.prf_salt),
        bundle.identity.id,
        storedWrapper.credential_id,
      );
      verifyPem = await decryptSSHPrivateKey(
        bundle.identity.id,
        b64urlDecode(bundle.identity.ciphertext),
        b64urlDecode(bundle.identity.nonce),
        verifyDek,
      );
      const derived = await wasmApi.derivePublicKey(verifyPem);
      if (derived.fingerprint !== gen.fingerprint || derived.publicKey !== gen.publicKey) {
        throw new Error('Read-back verification failed: derived public key mismatch!');
      }

      setCompleted({
        publicKey: derived.publicKey,
        fingerprint: derived.fingerprint,
        recoveryCodes,
        exchangeCode,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      zeroBytes(genPem, dek, prfOutput, verifyDek, verifyPem);
      setBusy(false);
    }
  };

  return (
    <div className="min-h-full w-full flex flex-col items-center justify-center px-4 py-8">
      <div className="w-full max-w-xl space-y-5 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-xl shadow-black/30">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-500/30 bg-sky-500/15 text-sky-400">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-slate-100">
              {flow === 'bootstrap'
                ? '配置 Passkey 与 SSH 身份'
                : flow === 'recovery_reset'
                  ? '重置 Passkey 与 SSH 身份'
                  : 'Passkey 登录验证'}
            </h1>
            <p className="text-xs text-slate-400">
              目标 Hub：<code className="font-mono text-sky-300">{formatHost(hubBase)}</code> · RP ID：
              <code className="font-mono text-slate-300">{window.location.hostname}</code>
            </p>
          </div>
        </div>

        {(error || wasmError) && (
          <div className="flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-200 break-words">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{error || wasmError}</span>
          </div>
        )}

        {flow === 'login' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-sky-500/25 bg-sky-950/30 p-3.5 text-xs text-sky-100/90 leading-relaxed">
              本次仅进行 WebAuthn 身份断言以登录监控大盘，<strong>不会请求 PRF 扩展</strong>，也不会解密你的 SSH 私钥。
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleLogin()}
              className="w-full rounded-xl bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              {busy ? '等待 Passkey 验证…' : '使用 Passkey 验证登录'}
            </button>
          </div>
        )}

        {(flow === 'bootstrap' || flow === 'recovery_reset') && !completed && (
          <form onSubmit={handleCreateOrReset} className="space-y-4">
            <div className="rounded-xl border border-sky-500/25 bg-sky-950/30 p-3.5 text-xs text-sky-100/90 space-y-1 leading-relaxed">
              <div className="flex items-center gap-1.5 font-medium text-sky-300">
                <ShieldCheck className="h-4 w-4" />
                浏览器本地生成与双层加密
              </div>
              <p>
                将在此可信终端创建绑定当前域名的 Passkey（须支持 WebAuthn PRF），在 WASM 内存中生成 Ed25519 SSH 密钥并使用 HKDF-SHA-256 + AES-256-GCM 加密后上传至 Hub。私钥明文与 PRF 输出绝不离开本机内存。
              </p>
              {flow === 'recovery_reset' && (
                <p className="text-amber-300">
                  注意：重置将移除所有旧 Passkey 与旧 SSH 身份密文；完成后请更新各服务器的公钥配置。
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Passkey 备注名称</label>
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="例如：MacBook TouchID / iPhone"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>

            <button
              type="submit"
              disabled={busy || wasmStatus !== 'ready'}
              className="w-full rounded-xl bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              {wasmStatus === 'loading'
                ? '正在加载 Go WASM…'
                : busy
                  ? '等待 Passkey 创建与加密自检…'
                  : flow === 'bootstrap'
                    ? '创建 Passkey 并生成 SSH 身份'
                    : '创建新 Passkey 并重置 SSH 身份'}
            </button>
          </form>
        )}

        {completed && (
          <div className="space-y-4">
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/30 p-3 text-xs text-emerald-200">
              已通过本地回读解密自检！指纹：<code className="font-mono break-all">{completed.fingerprint}</code>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs font-medium text-slate-300">
                <span>SSH 公钥（按需写入 authorized_devices.pub / authorized_keys）</span>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => void copyText(completed.publicKey, 'pub')}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] hover:border-sky-500/50"
                  >
                    {copiedPub ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    {copiedPub ? '已复制' : '复制'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadPub(completed.publicKey)}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] hover:border-sky-500/50"
                  >
                    <Download className="h-3 w-3" />
                    下载 .pub
                  </button>
                </div>
              </div>
              <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
                {completed.publicKey}
              </pre>
            </div>

            {completed.recoveryCodes && completed.recoveryCodes.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs font-medium text-amber-300">
                  <span>8 个离线一次性恢复码（请立即离线保存，仅展示一次）</span>
                  <button
                    type="button"
                    onClick={() => void copyText(completed.recoveryCodes!.join('\n'), 'codes')}
                    className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-950/30 px-2 py-1 text-[11px]"
                  >
                    {copiedCodes ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    {copiedCodes ? '已复制' : '复制全部'}
                  </button>
                </div>
                <div className="grid grid-cols-2 gap-2 rounded-xl border border-amber-500/30 bg-slate-950 p-3 font-mono text-xs text-slate-100">
                  {completed.recoveryCodes.map((code) => (
                    <div key={code} className="rounded bg-slate-900 px-2 py-1 text-center">
                      {code}
                    </div>
                  ))}
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={() => {
                if (completed.exchangeCode) {
                  window.location.assign(
                    `${hubBase}/#auth_code=${encodeURIComponent(completed.exchangeCode)}`,
                  );
                } else {
                  window.location.assign(hubBase || '/');
                }
              }}
              className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400"
            >
              {completed.exchangeCode ? '已保存，进入监控大盘' : '返回监控大盘'}
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
