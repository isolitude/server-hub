import { ClipboardPaste } from 'lucide-react';
import type { MouseEvent } from 'react';

interface MobileKeyBarProps {
  ctrlActive: boolean;
  altActive: boolean;
  onToggleCtrl: () => void;
  onToggleAlt: () => void;
  onSendSequence: (seq: string) => void;
  onPaste: () => void;
}

const KEYS: Array<{ label: string; seq: string; title?: string }> = [
  { label: 'Esc', seq: '\x1b' },
  { label: 'Tab', seq: '\t' },
  { label: '↑', seq: '\x1b[A', title: 'Arrow Up' },
  { label: '↓', seq: '\x1b[B', title: 'Arrow Down' },
  { label: '←', seq: '\x1b[D', title: 'Arrow Left' },
  { label: '→', seq: '\x1b[C', title: 'Arrow Right' },
  { label: 'Home', seq: '\x1b[H' },
  { label: 'End', seq: '\x1b[F' },
  { label: 'PgUp', seq: '\x1b[5~' },
  { label: 'PgDn', seq: '\x1b[6~' },
];

function keepFocus(e: MouseEvent<HTMLButtonElement>) {
  e.preventDefault();
}

export function MobileKeyBar({
  ctrlActive,
  altActive,
  onToggleCtrl,
  onToggleAlt,
  onSendSequence,
  onPaste,
}: MobileKeyBarProps) {
  return (
    <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-800 bg-slate-900/95 px-2 py-2 pb-[max(0.5rem,env(safe-area-inset-bottom))]">
      {KEYS.slice(0, 2).map((k) => (
        <button
          key={k.label}
          type="button"
          onMouseDown={keepFocus}
          onClick={() => onSendSequence(k.seq)}
          className="select-none min-w-[2.25rem] rounded-md border border-slate-700 bg-slate-800 px-2 py-1.5 font-mono text-xs text-slate-100 active:bg-slate-700"
        >
          {k.label}
        </button>
      ))}

      <button
        type="button"
        aria-pressed={ctrlActive}
        onMouseDown={keepFocus}
        onClick={onToggleCtrl}
        className={`select-none min-w-[2.25rem] rounded-md border px-2 py-1.5 font-mono text-xs font-medium ${
          ctrlActive
            ? 'border-sky-400 bg-sky-500/25 text-sky-200'
            : 'border-slate-700 bg-slate-800 text-slate-100 active:bg-slate-700'
        }`}
      >
        Ctrl
      </button>

      <button
        type="button"
        aria-pressed={altActive}
        onMouseDown={keepFocus}
        onClick={onToggleAlt}
        className={`select-none min-w-[2.25rem] rounded-md border px-2 py-1.5 font-mono text-xs font-medium ${
          altActive
            ? 'border-sky-400 bg-sky-500/25 text-sky-200'
            : 'border-slate-700 bg-slate-800 text-slate-100 active:bg-slate-700'
        }`}
      >
        Alt
      </button>

      {KEYS.slice(2).map((k) => (
        <button
          key={k.label}
          type="button"
          title={k.title}
          onMouseDown={keepFocus}
          onClick={() => onSendSequence(k.seq)}
          className="select-none min-w-[2.25rem] rounded-md border border-slate-700 bg-slate-800 px-2 py-1.5 font-mono text-xs text-slate-100 active:bg-slate-700"
        >
          {k.label}
        </button>
      ))}

      <button
        type="button"
        onMouseDown={keepFocus}
        onClick={onPaste}
        className="select-none inline-flex min-w-[2.25rem] items-center justify-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2 py-1.5 text-xs text-slate-100 active:bg-slate-700"
      >
        <ClipboardPaste className="h-3.5 w-3.5" />
        Paste
      </button>
    </div>
  );
}
