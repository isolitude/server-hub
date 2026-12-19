import { useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import {
  ShieldCheck,
  Power,
  Keyboard,
  Minus,
  Plus,
  PanelLeft,
  SquarePlus,
  X,
} from 'lucide-react';
import type { HostKeyInfo } from '../types/wasm';
import { MobileKeyBar } from './MobileKeyBar';

interface TerminalViewProps {
  isActive: boolean;
  nodeId: string;
  title: string;
  tabNumber: number;
  sessionCount: number;
  sidebarOpen: boolean;
  openingSibling: boolean;
  hostKey: HostKeyInfo;
  closedReason: string | null;
  onBindDataReceiver: (cb: ((chunk: Uint8Array) => void) | null) => void;
  onTitleChange: (rawTitle: string) => void;
  onWrite: (bytes: Uint8Array) => void;
  onResize: (cols: number, rows: number) => void;
  onToggleSidebar: () => void;
  onNewSibling: () => void;
  onDisconnect: () => void;
  onCloseTab: () => void;
  onNewConnection: () => void;
}

const textEncoder = new TextEncoder();

function applyCtrlModifier(ch: string): number | null {
  const upper = ch.toUpperCase();
  const code = upper.charCodeAt(0);
  if (code >= 64 && code <= 95) {
    return code - 64;
  }
  if (ch === '?') {
    return 0x7f;
  }
  return null;
}

export function TerminalView({
  isActive,
  nodeId,
  title,
  tabNumber,
  sessionCount,
  sidebarOpen,
  openingSibling,
  hostKey,
  closedReason,
  onBindDataReceiver,
  onTitleChange,
  onWrite,
  onResize,
  onToggleSidebar,
  onNewSibling,
  onDisconnect,
  onCloseTab,
  onNewConnection,
}: TerminalViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const ctrlRef = useRef(false);
  const altRef = useRef(false);
  const isActiveRef = useRef(isActive);
  const lastSentDimsRef = useRef<{ cols: number; rows: number } | null>(null);
  const fontSizeMountedRef = useRef(false);
  const onWriteRef = useRef(onWrite);
  const onResizeRef = useRef(onResize);
  const onTitleChangeRef = useRef(onTitleChange);
  const syncFitRef = useRef<() => void>(() => {});

  const [dims, setDims] = useState({ cols: 80, rows: 24 });
  const [fontSize, setFontSize] = useState(14);
  const [ctrlActive, setCtrlActive] = useState(false);
  const [altActive, setAltActive] = useState(false);
  const [showKeyBar, setShowKeyBar] = useState(() =>
    typeof window !== 'undefined' ? window.matchMedia('(pointer: coarse)').matches : false,
  );

  isActiveRef.current = isActive;
  onWriteRef.current = onWrite;
  onResizeRef.current = onResize;
  onTitleChangeRef.current = onTitleChange;
  ctrlRef.current = ctrlActive;
  altRef.current = altActive;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize,
      scrollback: 5000,
      fontFamily:
        '"JetBrains Mono", "Fira Code", "Cascadia Mono", "Noto Sans Mono CJK SC", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: '#070b14',
        foreground: '#e2e8f0',
        cursor: '#38bdf8',
        selectionBackground: '#1e3a5f',
        black: '#0f172a',
        red: '#f87171',
        green: '#4ade80',
        yellow: '#facc15',
        blue: '#60a5fa',
        magenta: '#c084fc',
        cyan: '#22d3ee',
        white: '#e2e8f0',
        brightBlack: '#475569',
        brightRed: '#fca5a5',
        brightGreen: '#86efac',
        brightYellow: '#fde047',
        brightBlue: '#93c5fd',
        brightMagenta: '#d8b4fe',
        brightCyan: '#67e8f9',
        brightWhite: '#f8fafc',
      },
    });

    const fitAddon = new FitAddon();
    const webLinksAddon = new WebLinksAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(webLinksAddon);
    term.open(container);
    termRef.current = term;
    fitRef.current = fitAddon;

    const syncFitAndResize = () => {
      if (!isActiveRef.current) return;
      try {
        fitAddon.fit();
        const cols = term.cols;
        const rows = term.rows;
        if (cols <= 0 || rows <= 0) return;
        setDims({ cols, rows });
        const prev = lastSentDimsRef.current;
        if (!prev || prev.cols !== cols || prev.rows !== rows) {
          lastSentDimsRef.current = { cols, rows };
          onResizeRef.current(cols, rows);
        }
      } catch {
        // Ignore transient zero-size layout ticks.
      }
    };
    syncFitRef.current = syncFitAndResize;

    syncFitAndResize();
    if (isActiveRef.current) {
      term.focus();
    }

    // Stream raw Uint8Array bytes straight into xterm.js to preserve multi-byte UTF-8 / CJK IME.
    onBindDataReceiver((chunk) => {
      term.write(chunk);
    });

    const titleDisposable = term.onTitleChange((rawTitle) => {
      onTitleChangeRef.current(rawTitle);
    });

    const dataDisposable = term.onData((data) => {
      // Only intercept sticky mobile modifiers for single ASCII chars so IME composition is untouched.
      if (data.length === 1 && data.charCodeAt(0) < 128 && (ctrlRef.current || altRef.current)) {
        const bytes: number[] = [];
        if (altRef.current) {
          bytes.push(0x1b);
          setAltActive(false);
        }
        if (ctrlRef.current) {
          const ctrlByte = applyCtrlModifier(data);
          setCtrlActive(false);
          if (ctrlByte !== null) {
            bytes.push(ctrlByte);
            onWriteRef.current(new Uint8Array(bytes));
            return;
          }
        }
        const encoded = textEncoder.encode(data);
        for (const b of encoded) {
          bytes.push(b);
        }
        onWriteRef.current(new Uint8Array(bytes));
        return;
      }

      onWriteRef.current(textEncoder.encode(data));
    });

    let resizeTimer: number | null = null;
    const scheduleResize = () => {
      if (!isActiveRef.current) return;
      if (resizeTimer !== null) {
        window.clearTimeout(resizeTimer);
      }
      resizeTimer = window.setTimeout(() => {
        resizeTimer = null;
        syncFitAndResize();
      }, 80);
    };

    const observer = new ResizeObserver(scheduleResize);
    observer.observe(container);
    window.addEventListener('resize', scheduleResize);

    return () => {
      if (resizeTimer !== null) {
        window.clearTimeout(resizeTimer);
      }
      window.removeEventListener('resize', scheduleResize);
      observer.disconnect();
      onBindDataReceiver(null);
      titleDisposable.dispose();
      dataDisposable.dispose();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
    // Intentionally initialize terminal once per session mount; fontSize updates in separate effect.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!isActive) return;
    const raf = window.requestAnimationFrame(() => {
      syncFitRef.current();
      termRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(raf);
  }, [isActive]);

  useEffect(() => {
    if (!fontSizeMountedRef.current) {
      fontSizeMountedRef.current = true;
      return;
    }
    const term = termRef.current;
    if (!term) return;
    term.options.fontSize = fontSize;
    if (isActiveRef.current) {
      syncFitRef.current();
    }
  }, [fontSize]);

  const handleSendSequence = (seq: string) => {
    onWrite(textEncoder.encode(seq));
    termRef.current?.focus();
  };

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        onWrite(textEncoder.encode(text));
      }
    } catch {
      // Ignore denied clipboard permissions.
    }
    termRef.current?.focus();
  };

  const shortFp =
    hostKey.fingerprint.length > 22
      ? `${hostKey.fingerprint.slice(0, 18)}…${hostKey.fingerprint.slice(-6)}`
      : hostKey.fingerprint;

  return (
    <div className="flex h-full w-full flex-col bg-[#070b14]">
      <header className="flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/95 px-2.5 py-1.5 text-xs">
        <div className="flex items-center gap-1.5 min-w-0">
          <button
            type="button"
            title={sidebarOpen ? 'Hide sidebar' : 'Show sidebar'}
            onClick={onToggleSidebar}
            className={`inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-1 text-[11px] ${
              sidebarOpen
                ? 'border-sky-500/40 bg-sky-500/15 text-sky-300'
                : 'border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <PanelLeft className="h-3.5 w-3.5" />
            <span className="tabular-nums">{sessionCount}</span>
          </button>

          <span
            className={`h-2 w-2 shrink-0 rounded-full ${
              closedReason ? 'bg-rose-400' : 'bg-emerald-400'
            }`}
            title={closedReason ? 'Disconnected' : 'Encrypted'}
          />

          <span title={title} className="font-mono font-medium text-slate-100 truncate">
            {title}
          </span>
          <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 tabular-nums">
            #{tabNumber}
          </span>

          <span
            title={`${hostKey.keyType} ${hostKey.fingerprint}`}
            className="hidden sm:inline-flex shrink-0 items-center gap-1 rounded border border-emerald-500/25 bg-emerald-950/30 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300"
          >
            <ShieldCheck className="h-3 w-3" />
            {shortFp}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <span className="hidden lg:inline font-mono text-[11px] text-slate-400 tabular-nums mr-1">
            {dims.cols}×{dims.rows}
          </span>
          <button
            type="button"
            disabled={openingSibling || Boolean(closedReason)}
            title={`Open another terminal on ${nodeId}`}
            onClick={onNewSibling}
            className="inline-flex items-center justify-center rounded border border-slate-700 bg-slate-800 p-1 text-slate-200 hover:border-sky-500/50 hover:bg-sky-500/15 hover:text-sky-200 disabled:opacity-40"
          >
            <SquarePlus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            title="Decrease font size"
            onClick={() => setFontSize((s) => Math.max(11, s - 1))}
            className="rounded border border-slate-700 bg-slate-800 p-1 text-slate-300 hover:bg-slate-700"
          >
            <Minus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            title="Increase font size"
            onClick={() => setFontSize((s) => Math.min(22, s + 1))}
            className="rounded border border-slate-700 bg-slate-800 p-1 text-slate-300 hover:bg-slate-700"
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            title="Toggle mobile key bar"
            onClick={() => setShowKeyBar((v) => !v)}
            className={`rounded border p-1 ${
              showKeyBar
                ? 'border-sky-500/50 bg-sky-500/15 text-sky-300'
                : 'border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <Keyboard className="h-3.5 w-3.5" />
          </button>
          {closedReason ? (
            <button
              type="button"
              title="Close tab"
              onClick={onCloseTab}
              className="inline-flex items-center gap-1 rounded-md border border-slate-600 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-100 hover:bg-slate-700"
            >
              <X className="h-3 w-3" />
              <span className="hidden sm:inline">Close</span>
            </button>
          ) : (
            <button
              type="button"
              title="Disconnect"
              onClick={onDisconnect}
              className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-950/40 px-2 py-1 text-[11px] font-medium text-rose-200 hover:bg-rose-900/50"
            >
              <Power className="h-3 w-3" />
              <span className="hidden sm:inline">Disconnect</span>
            </button>
          )}
        </div>
      </header>

      <div className="relative flex-1 min-h-0 w-full" onClick={() => termRef.current?.focus()}>
        <div ref={containerRef} className="h-full w-full p-1" />

        {closedReason && (
          <div className="absolute inset-x-4 bottom-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-slate-950/95 px-4 py-3 text-xs shadow-2xl">
            <div className="space-y-0.5 min-w-0">
              <div className="font-semibold text-rose-300">SSH session closed</div>
              <div className="font-mono text-[11px] text-slate-300 break-all">{closedReason}</div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onCloseTab}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                <X className="h-3.5 w-3.5" />
                Close Tab
              </button>
              <button
                type="button"
                onClick={onNewConnection}
                className="inline-flex items-center gap-1 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
              >
                <Plus className="h-3.5 w-3.5" />
                New Connection
              </button>
            </div>
          </div>
        )}
      </div>

      {showKeyBar && !closedReason && (
        <MobileKeyBar
          ctrlActive={ctrlActive}
          altActive={altActive}
          onToggleCtrl={() => setCtrlActive((v) => !v)}
          onToggleAlt={() => setAltActive((v) => !v)}
          onSendSequence={handleSendSequence}
          onPaste={handlePaste}
        />
      )}
    </div>
  );
}
