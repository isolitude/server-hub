import { ShieldAlert, ShieldX, Copy, Check } from 'lucide-react';
import { useState } from 'react';
import type { HostKeyInfo, HostKeyMismatchDetails } from '../types/wasm';

export type HostKeyModalState =
  | {
      mode: 'verify';
      info: HostKeyInfo;
      onDecision: (approved: boolean) => void;
    }
  | {
      mode: 'mismatch';
      details: HostKeyMismatchDetails;
      onClose: () => void;
      onRemovePin: () => void;
    };

interface HostKeyModalProps {
  state: HostKeyModalState;
}

export function HostKeyModal({ state }: HostKeyModalProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable outside HTTPS/localhost.
    }
  };

  if (state.mode === 'verify') {
    const { info, onDecision } = state;
    return (
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="hk-verify-title"
        className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      >
        <div className="w-full max-w-lg rounded-2xl border border-amber-500/40 bg-slate-900 p-5 shadow-2xl space-y-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-amber-500/15 text-amber-400">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h2 id="hk-verify-title" className="text-base font-semibold text-amber-200">
                First-Connect Host Key Verification
              </h2>
              <p className="mt-0.5 text-xs text-slate-300">
                No pinned host key exists in this browser for{' '}
                <code className="font-mono text-amber-300">{info.nodeId}</code>. Authentication has
                not started yet.
              </p>
            </div>
          </div>

          <div className="rounded-xl border border-slate-700 bg-slate-950 p-3.5 space-y-2 text-xs">
            <div className="flex items-center justify-between gap-2 text-slate-400">
              <span>Node ID</span>
              <code className="font-mono text-slate-100">{info.nodeId}</code>
            </div>
            <div className="flex items-center justify-between gap-2 text-slate-400">
              <span>Key Algorithm</span>
              <code className="font-mono text-slate-100">{info.keyType}</code>
            </div>
            <div className="pt-1 space-y-1">
              <div className="flex items-center justify-between text-slate-400">
                <span>SHA-256 Fingerprint</span>
                <button
                  type="button"
                  onClick={() => handleCopy(info.fingerprint)}
                  className="inline-flex items-center gap-1 text-[11px] text-sky-400 hover:text-sky-300"
                >
                  {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="rounded-lg border border-amber-500/25 bg-amber-950/20 px-2.5 py-2 font-mono text-[13px] text-amber-200 break-all">
                {info.fingerprint}
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5 text-xs text-slate-300 space-y-1">
            <p className="font-medium text-slate-200">
              Verify via an independent channel (e.g. cloud console) before trusting:
            </p>
            <code className="block font-mono text-[11px] text-sky-300 break-all">
              ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
            </code>
          </div>

          <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
            <button
              type="button"
              onClick={() => onDecision(false)}
              autoFocus
              className="rounded-xl border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700"
            >
              Reject &amp; Disconnect
            </button>
            <button
              type="button"
              onClick={() => onDecision(true)}
              className="rounded-xl bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
            >
              Trust Fingerprint &amp; Connect
            </button>
          </div>
        </div>
      </div>
    );
  }

  const { details, onClose, onRemovePin } = state;
  return (
    <div
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="hk-mismatch-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-xl rounded-2xl border-2 border-rose-500 bg-slate-950 p-5 shadow-2xl shadow-rose-950/50 space-y-4">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-rose-500/20 text-rose-400">
            <ShieldX className="h-6 w-6" />
          </div>
          <div>
            <h2 id="hk-mismatch-title" className="text-base font-bold text-rose-300 tracking-wide">
              HOST KEY MISMATCH — CONNECTION ABORTED BEFORE AUTH
            </h2>
            <p className="mt-1 text-xs text-rose-100/85 leading-relaxed">
              The remote host key presented for{' '}
              <code className="font-mono text-white">{details.nodeId}</code> does NOT match the
              key pinned in this browser. Your SSH credentials were{' '}
              <strong className="text-white">never sent</strong>. This could indicate a
              man-in-the-middle attack, a Hub relay swap, or a legitimate server reinstall.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-3 space-y-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
              Expected (Pinned)
            </div>
            <div className="font-mono text-[11px] text-emerald-200/80">
              {details.expectedKeyType}
            </div>
            <div className="font-mono text-xs text-emerald-200 break-all">
              {details.expectedFingerprint}
            </div>
          </div>

          <div className="rounded-xl border border-rose-500/50 bg-rose-950/35 p-3 space-y-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-rose-300">
              Received (Remote)
            </div>
            <div className="font-mono text-[11px] text-rose-200/80">
              {details.actualKeyType}
            </div>
            <div className="font-mono text-xs text-rose-200 break-all">
              {details.actualFingerprint}
            </div>
          </div>
        </div>

        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:items-center sm:justify-between pt-1">
          <button
            type="button"
            onClick={onRemovePin}
            className="rounded-xl border border-rose-500/40 bg-transparent px-3 py-2 text-[11px] font-medium text-rose-300 hover:bg-rose-950/60"
          >
            Remove Pinned Key for Re-verification
          </button>
          <button
            type="button"
            onClick={onClose}
            autoFocus
            className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500"
          >
            Close (Keep Blocked)
          </button>
        </div>
      </div>
    </div>
  );
}
