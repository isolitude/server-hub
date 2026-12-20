import { useCallback, useEffect, useRef, useState, type ChangeEvent } from 'react';
import {
  X,
  KeyRound,
  Copy,
  Check,
  Download,
  Upload,
  Plus,
  Trash2,
  RefreshCw,
  ShieldCheck,
  AlertTriangle,
} from 'lucide-react';
import { hubApi, type IdentityBundleDTO } from '../lib/hubApi';
import {
  b64urlDecode,
  b64urlEncode,
  decryptSSHPrivateKey,
  encryptSSHPrivateKey,
  parseEncryptedBackup,
  randomBytes,
  serializeEncryptedBackup,
  unwrapDEK,
  wrapDEK,
  zeroBytes,
  type EncryptedIdentityBackupV1,
} from '../lib/passkeyCrypto';
import { assertPasskeyForAuth, createPasskeyWithPRF, unlockPasskeyWithPRF } from '../lib/webauthn';
import type { ServerHubSSHAPI } from '../types/wasm';

interface IdentityManagerModalProps {
  hubOrigin: string;
  wasmApi: ServerHubSSHAPI | null;
  initialTerminalToken: string | null;
  onTerminalTokenIssued: (token: string) => void;
  onClose: () => void;
}

interface UnlockedState {
  credentialId: string;
  keyType: string;
  publicKey: string;
  fingerprint: string;
}

interface PendingRestoreState {
  backup: EncryptedIdentityBackupV1;
  verifiedKeyType: string;
  verifiedFingerprint: string;
  matchedWrapperCount: number;
}

export function IdentityManagerModal({
  hubOrigin,
  wasmApi,
  initialTerminalToken,
  onTerminalTokenIssued,
  onClose,
}: IdentityManagerModalProps) {
  const dekRef = useRef<Uint8Array | null>(null);
  const [token, setToken] = useState<string | null>(initialTerminalToken);
  const [bundle, setBundle] = useState<IdentityBundleDTO | null>(null);
  const [unlocked, setUnlocked] = useState<UnlockedState | null>(null);
  const [newLabel, setNewLabel] = useState('');
  const [pendingRestore, setPendingRestore] = useState<PendingRestoreState | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [msg, setMsg] = useState<string>();
  const [copiedPub, setCopiedPub] = useState(false);

  const hubBase = hubOrigin.trim().replace(/\/+$/, '');

  const wipeDEK = useCallback(() => {
    zeroBytes(dekRef.current);
    dekRef.current = null;
    setUnlocked(null);
  }, []);

  useEffect(() => {
    const onUnload = () => wipeDEK();
    window.addEventListener('beforeunload', onUnload);
    return () => {
      window.removeEventListener('beforeunload', onUnload);
      wipeDEK();
    };
  }, [wipeDEK]);

  const loadBundle = useCallback(
    async (bearer: string) => {
      const data = await hubApi.getIdentityBundle(hubBase, bearer);
      setBundle(data);
    },
    [hubBase],
  );

  useEffect(() => {
    if (!token || !hubBase) return;
    loadBundle(token).catch((err) => {
      setError(err instanceof Error ? err.message : String(err));
      setToken(null);
    });
  }, [token, hubBase, loadBundle]);

  const handleAuth = async () => {
    setError(undefined);
    setMsg(undefined);
    if (!hubBase) {
      setError('请先在主界面配置 Hub Origin URL。');
      return;
    }
    setBusy(true);
    try {
      const begin = await hubApi.terminalAuthBegin(hubBase);
      const assertion = await assertPasskeyForAuth({ challenge: begin.challenge });
      const res = await hubApi.terminalAuthComplete(hubBase, {
        challenge_id: begin.challenge_id,
        assertion,
      });
      setToken(res.terminal_token);
      onTerminalTokenIssued(res.terminal_token);
      await loadBundle(res.terminal_token);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async () => {
    if (!bundle || !wasmApi) return;
    setError(undefined);
    setMsg(undefined);
    setBusy(true);
    let prfOutput: Uint8Array | null = null;
    let pemBytes: Uint8Array | null = null;
    try {
      const res = await unlockPasskeyWithPRF({ wrappers: bundle.wrappers });
      prfOutput = res.prfOutput;
      const wrapper = bundle.wrappers.find((w) => w.credential_id === res.credentialId);
      if (!wrapper) {
        throw new Error('Matching wrapper not found for selected Passkey.');
      }
      const dek = await unwrapDEK(
        b64urlDecode(wrapper.wrapped_dek),
        b64urlDecode(wrapper.wrap_nonce),
        prfOutput,
        b64urlDecode(wrapper.prf_salt),
        bundle.identity.id,
        wrapper.credential_id,
      );
      pemBytes = await decryptSSHPrivateKey(
        bundle.identity.id,
        b64urlDecode(bundle.identity.ciphertext),
        b64urlDecode(bundle.identity.nonce),
        dek,
      );
      const derived = await wasmApi.derivePublicKey(pemBytes);
      zeroBytes(dekRef.current);
      dekRef.current = dek;
      setUnlocked({
        credentialId: res.credentialId,
        keyType: derived.keyType,
        publicKey: derived.publicKey,
        fingerprint: derived.fingerprint,
      });
      setMsg('已解锁身份并在 WASM 中现场重算公钥（无明文私钥导出）。');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      zeroBytes(prfOutput, pemBytes);
      setBusy(false);
    }
  };

  const handleAddBackupPasskey = async () => {
    if (!token || !bundle || !dekRef.current) return;
    setError(undefined);
    setMsg(undefined);
    setBusy(true);
    let prfOutput: Uint8Array | null = null;
    let testDek: Uint8Array | null = null;
    try {
      const begin = await hubApi.addPasskeyBegin(hubBase, token);
      const prfSalt = randomBytes(32);
      const created = await createPasskeyWithPRF({
        challenge: begin.challenge,
        username: begin.username,
        label: newLabel.trim() || 'Backup Passkey',
        prfSalt,
        excludeCredentialIds: begin.exclude_credentials,
      });
      prfOutput = created.prfOutput;
      const wrapped = await wrapDEK(
        dekRef.current,
        prfOutput,
        created.prfSalt,
        bundle.identity.id,
        created.attestation.credential_id,
      );
      // Round-trip self-check before uploading.
      testDek = await unwrapDEK(
        wrapped.wrappedDek,
        wrapped.wrapNonce,
        prfOutput,
        created.prfSalt,
        bundle.identity.id,
        created.attestation.credential_id,
      );
      if (b64urlEncode(testDek) !== b64urlEncode(dekRef.current)) {
        throw new Error('New Passkey wrapper round-trip verification failed.');
      }

      await hubApi.addPasskeyComplete(hubBase, token, {
        challenge_id: begin.challenge_id,
        attestation: created.attestation,
        wrapper: {
          credential_id: created.attestation.credential_id,
          prf_salt: b64urlEncode(created.prfSalt),
          wrapped_dek: b64urlEncode(wrapped.wrappedDek),
          wrap_nonce: b64urlEncode(wrapped.wrapNonce),
          kdf_params: wrapped.kdfParams,
        },
      });
      setNewLabel('');
      await loadBundle(token);
      setMsg('已绑定新的备用 Passkey（无需更新服务器公钥）。');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      zeroBytes(prfOutput, testDek);
      setBusy(false);
    }
  };

  const handleRemovePasskey = async (credId: string) => {
    if (!token || !bundle) return;
    setError(undefined);
    setMsg(undefined);

    const targetHasWrapper = bundle.wrappers.some((w) => w.credential_id === credId);
    const otherWrappers = bundle.wrappers.filter((w) => w.credential_id !== credId);
    if (bundle.credentials.length <= 1) {
      setError('至少需要保留 1 把 Passkey 凭据。');
      return;
    }
    if (otherWrappers.length === 0) {
      setError('此 Passkey 是唯一可解锁当前 SSH 身份的凭据，请先添加并绑定新的备用 Passkey。');
      return;
    }
    if (targetHasWrapper && !wasmApi) {
      setError('WASM 模块尚未就绪，无法校验其余 Passkey 的解锁能力。');
      return;
    }

    setBusy(true);
    let prfOutput: Uint8Array | null = null;
    let testDek: Uint8Array | null = null;
    let testPem: Uint8Array | null = null;
    try {
      if (targetHasWrapper && wasmApi) {
        // Live verification: prove another remaining Passkey can decrypt the current SSH identity before deleting this one.
        const check = await unlockPasskeyWithPRF({ wrappers: otherWrappers });
        prfOutput = check.prfOutput;
        const wrapper = otherWrappers.find((w) => w.credential_id === check.credentialId);
        if (!wrapper) {
          throw new Error('Selected remaining Passkey has no wrapper for current SSH identity.');
        }
        testDek = await unwrapDEK(
          b64urlDecode(wrapper.wrapped_dek),
          b64urlDecode(wrapper.wrap_nonce),
          prfOutput,
          b64urlDecode(wrapper.prf_salt),
          bundle.identity.id,
          wrapper.credential_id,
        );
        testPem = await decryptSSHPrivateKey(
          bundle.identity.id,
          b64urlDecode(bundle.identity.ciphertext),
          b64urlDecode(bundle.identity.nonce),
          testDek,
        );
        const derived = await wasmApi.derivePublicKey(testPem);
        if (unlocked && derived.fingerprint !== unlocked.fingerprint) {
          throw new Error('Remaining Passkey decrypted a mismatched SSH identity fingerprint.');
        }
      }

      await hubApi.removePasskey(hubBase, token, credId);
      if (unlocked?.credentialId === credId) {
        wipeDEK();
      }
      await loadBundle(token);
      setMsg('已验证其余 Passkey 可正常解锁当前身份，并移除目标凭据及其包装记录。');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      zeroBytes(prfOutput, testDek, testPem);
      setBusy(false);
    }
  };

  const handleDownloadBackup = () => {
    if (!bundle) return;
    const json = serializeEncryptedBackup(
      window.location.hostname,
      bundle.identity,
      bundle.wrappers,
    );
    const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `server-hub-ssh-identity-backup-${bundle.identity.id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRestoreBackup = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !token || !bundle) return;
    setError(undefined);
    setMsg(undefined);
    setPendingRestore(null);
    if (!wasmApi) {
      setError('WASM 模块尚未就绪，无法在本地解密校验备份。');
      return;
    }
    setBusy(true);
    let prfOutput: Uint8Array | null = null;
    let testDek: Uint8Array | null = null;
    let testPem: Uint8Array | null = null;
    try {
      const backup = parseEncryptedBackup(await file.text());
      if (backup.rp_id && backup.rp_id !== window.location.hostname) {
        throw new Error(
          `备份 RP ID (${backup.rp_id}) 与当前域名 (${window.location.hostname}) 不匹配，无法用当前 Passkey 解锁。`,
        );
      }
      const boundCredIds = new Set(bundle.credentials.map((c) => c.id));
      const matchingWrappers = backup.wrappers.filter((w) => boundCredIds.has(w.credential_id));
      if (matchingWrappers.length === 0) {
        throw new Error('该备份不包含任何与当前账户已绑定 Passkey 匹配的包装记录，已中止恢复。');
      }

      // Live local decryption & WASM public key re-derivation BEFORE asking user to overwrite Hub state.
      const verifyUnlock = await unlockPasskeyWithPRF({ wrappers: matchingWrappers });
      prfOutput = verifyUnlock.prfOutput;
      const matchedWrapper = matchingWrappers.find(
        (w) => w.credential_id === verifyUnlock.credentialId,
      );
      if (!matchedWrapper) {
        throw new Error('Matching backup wrapper not found for selected Passkey.');
      }
      testDek = await unwrapDEK(
        b64urlDecode(matchedWrapper.wrapped_dek),
        b64urlDecode(matchedWrapper.wrap_nonce),
        prfOutput,
        b64urlDecode(matchedWrapper.prf_salt),
        backup.identity.id,
        matchedWrapper.credential_id,
      );
      testPem = await decryptSSHPrivateKey(
        backup.identity.id,
        b64urlDecode(backup.identity.ciphertext),
        b64urlDecode(backup.identity.nonce),
        testDek,
      );
      const derived = await wasmApi.derivePublicKey(testPem);

      setPendingRestore({
        backup,
        verifiedKeyType: derived.keyType,
        verifiedFingerprint: derived.fingerprint,
        matchedWrapperCount: matchingWrappers.length,
      });
      setMsg('备份已在本地成功解密并校验公钥，请核对下方指纹后确认是否覆盖当前身份。');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      zeroBytes(prfOutput, testDek, testPem);
      setBusy(false);
    }
  };

  const handleConfirmRestoreBackup = async () => {
    if (!token || !pendingRestore) return;
    setError(undefined);
    setMsg(undefined);
    setBusy(true);
    try {
      await hubApi.restoreIdentityBackup(hubBase, token, {
        identity: pendingRestore.backup.identity,
        wrappers: pendingRestore.backup.wrappers,
      });
      setPendingRestore(null);
      wipeDEK();
      await loadBundle(token);
      setMsg('已覆盖并恢复通过本地校验的加密备份记录，请重新点击「解锁并查看公钥」使用。');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRotate = async () => {
    if (!token || !bundle || !wasmApi) return;
    setError(undefined);
    setMsg(undefined);
    setBusy(true);
    let prfOutput: Uint8Array | null = null;
    let newPem: Uint8Array | null = null;
    let newDek: Uint8Array | null = null;
    let verifyDek: Uint8Array | null = null;
    let verifyPem: Uint8Array | null = null;
    try {
      const begin = await hubApi.rotateIdentityBegin(hubBase, token);
      const auth = await unlockPasskeyWithPRF({
        wrappers: bundle.wrappers,
        challenge: begin.challenge,
      });
      prfOutput = auth.prfOutput;
      const oldWrapper = bundle.wrappers.find((w) => w.credential_id === auth.credentialId);
      if (!oldWrapper) {
        throw new Error('Selected Passkey has no wrapper for current identity.');
      }

      const gen = await wasmApi.generateIdentityKey();
      newPem = gen.privateKeyPem;
      const newIdentityId = crypto.randomUUID();
      const enc = await encryptSSHPrivateKey(newIdentityId, newPem);
      newDek = enc.dek;
      const newSalt = randomBytes(32);
      const wrapped = await wrapDEK(newDek, prfOutput, newSalt, newIdentityId, auth.credentialId);

      await hubApi.rotateIdentity(hubBase, token, {
        challenge_id: begin.challenge_id,
        assertion: auth.assertion,
        identity: {
          id: newIdentityId,
          version: 1,
          key_type: gen.keyType,
          ciphertext: b64urlEncode(enc.ciphertext),
          nonce: b64urlEncode(enc.nonce),
        },
        wrapper: {
          credential_id: auth.credentialId,
          prf_salt: b64urlEncode(newSalt),
          wrapped_dek: b64urlEncode(wrapped.wrappedDek),
          wrap_nonce: b64urlEncode(wrapped.wrapNonce),
          kdf_params: wrapped.kdfParams,
        },
      });

      const refreshed = await hubApi.getIdentityBundle(hubBase, token);
      const storedWrapper = refreshed.wrappers.find((w) => w.credential_id === auth.credentialId);
      if (!storedWrapper) {
        throw new Error('Rotation read-back failed: wrapper missing.');
      }
      verifyDek = await unwrapDEK(
        b64urlDecode(storedWrapper.wrapped_dek),
        b64urlDecode(storedWrapper.wrap_nonce),
        prfOutput,
        b64urlDecode(storedWrapper.prf_salt),
        refreshed.identity.id,
        storedWrapper.credential_id,
      );
      verifyPem = await decryptSSHPrivateKey(
        refreshed.identity.id,
        b64urlDecode(refreshed.identity.ciphertext),
        b64urlDecode(refreshed.identity.nonce),
        verifyDek,
      );
      const derived = await wasmApi.derivePublicKey(verifyPem);
      if (derived.fingerprint !== gen.fingerprint) {
        throw new Error('Rotation read-back verification failed: fingerprint mismatch.');
      }

      zeroBytes(dekRef.current);
      dekRef.current = newDek;
      newDek = null; // transferred to dekRef
      setBundle(refreshed);
      setUnlocked({
        credentialId: auth.credentialId,
        keyType: derived.keyType,
        publicKey: derived.publicKey,
        fingerprint: derived.fingerprint,
      });
      setMsg('SSH 密钥已轮换！请将新公钥部署到目标服务器并移除旧公钥，同时重新绑定其他备用 Passkey。');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      zeroBytes(prfOutput, newPem, newDek, verifyDek, verifyPem);
      setBusy(false);
    }
  };

  const handleCopyPub = async () => {
    if (!unlocked) return;
    try {
      await navigator.clipboard.writeText(unlocked.publicKey);
      setCopiedPub(true);
      window.setTimeout(() => setCopiedPub(false), 1500);
    } catch {
      // ignore
    }
  };

  const handleDownloadPub = () => {
    if (!unlocked) return;
    const blob = new Blob([unlocked.publicKey.trim() + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'server-hub-identity.pub';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-5 shadow-2xl space-y-4 text-xs">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-5 w-5 text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">我的 SSH 身份</h2>
              <p className="text-[11px] text-slate-400">
                RP ID: <code className="font-mono">{window.location.hostname}</code> · 不提供明文私钥导出
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              wipeDEK();
              onClose();
            }}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {error && (
          <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-rose-200 break-words">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}
        {msg && (
          <div className="flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-950/30 px-3 py-2 text-emerald-200">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
            <span>{msg}</span>
          </div>
        )}

        {!token ? (
          <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-center">
            <p className="text-slate-300">
              管理 Passkey、导出加密备份或查看可信公钥前，需先完成一次 Passkey 身份验证。
            </p>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAuth()}
              className="rounded-xl bg-sky-500 px-4 py-2 font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              {busy ? '验证中…' : '使用 Passkey 验证进入'}
            </button>
          </div>
        ) : !bundle ? (
          <div className="py-6 text-center text-slate-400">正在加载加密身份记录…</div>
        ) : (
          <div className="space-y-4">
            {/* Public key section (only derived locally after Passkey unlock!) */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-medium text-slate-200">身份公钥 ({bundle.identity.key_type})</span>
                  {unlocked ? (
                    <div className="font-mono text-[10px] text-emerald-300 break-all">
                      {unlocked.fingerprint}
                    </div>
                  ) : (
                    <div className="text-[11px] text-slate-400">
                      解锁后可在本地重算公钥，并添加备用 Passkey。
                    </div>
                  )}
                </div>
                {!unlocked ? (
                  <button
                    type="button"
                    disabled={busy || !wasmApi}
                    onClick={() => void handleUnlock()}
                    className="rounded-lg bg-sky-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                  >
                    {busy ? '解锁中…' : '解锁身份'}
                  </button>
                ) : (
                  <div className="flex gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleCopyPub()}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 hover:border-sky-500/50"
                    >
                      {copiedPub ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      复制公钥
                    </button>
                    <button
                      type="button"
                      onClick={handleDownloadPub}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 hover:border-sky-500/50"
                    >
                      <Download className="h-3 w-3" />
                      下载 .pub
                    </button>
                  </div>
                )}
              </div>
              {unlocked && (
                <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-900 p-2 font-mono text-[10px] text-slate-200">
                  {unlocked.publicKey}
                </pre>
              )}
            </div>

            {/* Passkey credentials list */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 space-y-2.5">
              <div className="flex items-center justify-between font-medium text-slate-200">
                <span>已绑定 Passkey ({bundle.credentials.length})</span>
              </div>
              <ul className="space-y-2">
                {bundle.credentials.map((c) => {
                  const otherWrapperCount = bundle.wrappers.filter(
                    (w) => w.credential_id !== c.id,
                  ).length;
                  const removeBlockedReason =
                    bundle.credentials.length <= 1
                      ? '至少保留 1 把 Passkey'
                      : otherWrapperCount === 0
                        ? '此 Passkey 是唯一可解锁当前 SSH 身份的凭据，请先添加新的备用 Passkey'
                        : '移除前需用其余 Passkey 实测解锁当前身份';
                  return (
                  <li
                    key={c.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-slate-100">{c.label}</span>
                        {c.has_wrapper ? (
                          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-300">
                            可解锁 SSH 身份
                          </span>
                        ) : (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                            需重新绑定包装
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-[10px] text-slate-500">
                        创建 {new Date(c.created_at * 1000).toLocaleDateString()} · 最近使用{' '}
                        {new Date(c.last_used_at * 1000).toLocaleString()}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={busy || bundle.credentials.length <= 1 || otherWrapperCount === 0}
                      onClick={() => void handleRemovePasskey(c.id)}
                      title={removeBlockedReason}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 hover:border-rose-500/50 hover:text-rose-300 disabled:opacity-40"
                    >
                      <Trash2 className="h-3 w-3" />
                      移除
                    </button>
                  </li>
                  );
                })}
              </ul>

              <div className="flex flex-wrap items-center gap-2 border-t border-slate-800 pt-2.5">
                <input
                  type="text"
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder="备用 Passkey 备注（如 YubiKey / 手机）"
                  className="flex-1 min-w-[180px] rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
                <button
                  type="button"
                  disabled={busy || !unlocked}
                  onClick={() => void handleAddBackupPasskey()}
                  title={!unlocked ? '请先解锁身份' : '添加备用 Passkey'}
                  className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25 disabled:opacity-40"
                >
                  <Plus className="h-3.5 w-3.5" />
                  添加备用 Passkey
                </button>
              </div>
              {!unlocked && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                  <span>
                    添加备用 Passkey 前需先用现有 Passkey 解锁身份（解密密钥后才能为新凭据生成包装）。
                  </span>
                  <button
                    type="button"
                    disabled={busy || !wasmApi}
                    onClick={() => void handleUnlock()}
                    className="shrink-0 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-medium text-amber-100 hover:bg-amber-500/25 disabled:opacity-40"
                  >
                    立即解锁
                  </button>
                </div>
              )}
            </div>

            {/* Encrypted backup / restore & key rotation */}
            {pendingRestore && (
              <div className="rounded-xl border border-amber-500/40 bg-amber-950/25 p-3.5 space-y-2.5">
                <div className="flex items-center gap-2 font-medium text-amber-200">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
                  <span>确认使用已验证的备份覆盖当前 SSH 身份？</span>
                </div>
                <div className="space-y-1 font-mono text-[11px] text-slate-200 break-all">
                  <div>身份 ID: {pendingRestore.backup.identity.id}</div>
                  <div>
                    算法: {pendingRestore.verifiedKeyType} · 匹配 Passkey 包装数:{' '}
                    {pendingRestore.matchedWrapperCount}
                  </div>
                  <div className="text-emerald-300">
                    公钥指纹: {pendingRestore.verifiedFingerprint}
                  </div>
                </div>
                <div className="flex flex-wrap justify-end gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setPendingRestore(null)}
                    className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleConfirmRestoreBackup()}
                    className="rounded-lg bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-40"
                  >
                    确认覆盖当前身份
                  </button>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleDownloadBackup}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 hover:border-sky-500/50"
                >
                  <Download className="h-3.5 w-3.5 text-sky-400" />
                  下载加密备份
                </button>
                <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 hover:border-sky-500/50">
                  <Upload className="h-3.5 w-3.5 text-sky-400" />
                  恢复加密备份
                  <input
                    type="file"
                    accept="application/json,.json"
                    onChange={(e) => void handleRestoreBackup(e)}
                    className="sr-only"
                  />
                </label>
              </div>
              <button
                type="button"
                disabled={busy || !wasmApi}
                onClick={() => void handleRotate()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 font-medium text-amber-200 hover:bg-amber-500/25 disabled:opacity-40"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                轮换 SSH 密钥
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
