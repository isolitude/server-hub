import { ClipboardPaste } from 'lucide-react';
import { useEffect, useRef, type ReactNode } from 'react';

interface MobileKeyBarProps {
  ctrlActive: boolean;
  altActive: boolean;
  onToggleCtrl: () => void;
  onToggleAlt: () => void;
  onSendSequence: (seq: string) => void;
  onPaste: () => void;
}

const KEYS: Array<{ label: string; seq: string; title?: string; repeat?: boolean }> = [
  { label: 'Esc', seq: '\x1b' },
  { label: 'Tab', seq: '\t' },
  { label: '↑', seq: '\x1b[A', title: 'Arrow Up', repeat: true },
  { label: '↓', seq: '\x1b[B', title: 'Arrow Down', repeat: true },
  { label: '←', seq: '\x1b[D', title: 'Arrow Left', repeat: true },
  { label: '→', seq: '\x1b[C', title: 'Arrow Right', repeat: true },
  { label: 'Home', seq: '\x1b[H' },
  { label: 'End', seq: '\x1b[F' },
  { label: 'PgUp', seq: '\x1b[5~', repeat: true },
  { label: 'PgDn', seq: '\x1b[6~', repeat: true },
];

const REPEAT_DELAY_MS = 400;
const REPEAT_INTERVAL_MS = 60;

interface KeyButtonProps {
  onPress: () => void;
  /** Keep firing while held down. */
  repeat?: boolean;
  /**
   * Fire on release instead of press. Needed for actions that require user activation
   * (clipboard read), because touchstart does not count as activation but touchend does.
   */
  fireOnRelease?: boolean;
  title?: string;
  pressed?: boolean;
  className: string;
  children: ReactNode;
}

/**
 * A key bar button that never moves focus. Touch and mouse presses are cancelled natively
 * (React registers touchstart as passive, so preventDefault must be done on a native listener),
 * which keeps the soft keyboard in whatever state it was: open stays open, closed stays closed.
 */
function KeyButton({ onPress, repeat, fireOnRelease, title, pressed, className, children }: KeyButtonProps) {
  const ref = useRef<HTMLButtonElement | null>(null);
  const onPressRef = useRef(onPress);
  onPressRef.current = onPress;

  useEffect(() => {
    const el = ref.current;
    if (!el) return;

    let delayTimer: number | null = null;
    let repeatTimer: number | null = null;
    let active = false;

    const stopRepeat = () => {
      if (delayTimer !== null) window.clearTimeout(delayTimer);
      if (repeatTimer !== null) window.clearInterval(repeatTimer);
      delayTimer = null;
      repeatTimer = null;
    };

    const begin = () => {
      active = true;
      if (fireOnRelease) return;
      onPressRef.current();
      if (repeat) {
        stopRepeat();
        delayTimer = window.setTimeout(() => {
          delayTimer = null;
          repeatTimer = window.setInterval(() => onPressRef.current(), REPEAT_INTERVAL_MS);
        }, REPEAT_DELAY_MS);
      }
    };

    const end = (fire: boolean) => {
      if (!active) return;
      active = false;
      stopRepeat();
      if (fire && fireOnRelease) onPressRef.current();
    };

    const onTouchStart = (e: TouchEvent) => {
      // Blocks focus change, the emulated mouse events and the click that follows.
      e.preventDefault();
      begin();
    };
    const onTouchEnd = (e: TouchEvent) => {
      e.preventDefault();
      end(true);
    };
    const onTouchCancel = () => end(false);

    const onMouseUp = () => {
      document.removeEventListener('mouseup', onMouseUp);
      end(true);
    };
    const onMouseDown = (e: MouseEvent) => {
      if (e.button !== 0) return;
      e.preventDefault();
      begin();
      document.addEventListener('mouseup', onMouseUp);
    };

    const onContextMenu = (e: Event) => e.preventDefault();
    const onWindowBlur = () => end(false);

    el.addEventListener('touchstart', onTouchStart, { passive: false });
    el.addEventListener('touchend', onTouchEnd, { passive: false });
    el.addEventListener('touchcancel', onTouchCancel);
    el.addEventListener('mousedown', onMouseDown);
    el.addEventListener('contextmenu', onContextMenu);
    window.addEventListener('blur', onWindowBlur);

    return () => {
      stopRepeat();
      el.removeEventListener('touchstart', onTouchStart);
      el.removeEventListener('touchend', onTouchEnd);
      el.removeEventListener('touchcancel', onTouchCancel);
      el.removeEventListener('mousedown', onMouseDown);
      el.removeEventListener('contextmenu', onContextMenu);
      document.removeEventListener('mouseup', onMouseUp);
      window.removeEventListener('blur', onWindowBlur);
    };
  }, [repeat, fireOnRelease]);

  return (
    <button
      ref={ref}
      type="button"
      title={title}
      aria-pressed={pressed}
      // Pointer presses are handled natively above; only keyboard activation (detail === 0) lands here.
      onClick={(e) => {
        if (e.detail === 0) onPressRef.current();
      }}
      className={`select-none touch-manipulation [-webkit-touch-callout:none] ${className}`}
    >
      {children}
    </button>
  );
}

const plainKeyClass =
  'min-w-[2.25rem] rounded-md border border-slate-700 bg-slate-800 px-2 py-1.5 font-mono text-xs text-slate-100 active:bg-slate-700';

function modifierClass(active: boolean) {
  return `min-w-[2.25rem] rounded-md border px-2 py-1.5 font-mono text-xs font-medium ${
    active
      ? 'border-sky-400 bg-sky-500/25 text-sky-200'
      : 'border-slate-700 bg-slate-800 text-slate-100 active:bg-slate-700'
  }`;
}

export function MobileKeyBar({
  ctrlActive,
  altActive,
  onToggleCtrl,
  onToggleAlt,
  onSendSequence,
  onPaste,
}: MobileKeyBarProps) {
  const renderKey = (k: (typeof KEYS)[number]) => (
    <KeyButton
      key={k.label}
      title={k.title}
      repeat={k.repeat}
      onPress={() => onSendSequence(k.seq)}
      className={plainKeyClass}
    >
      {k.label}
    </KeyButton>
  );

  return (
    <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-800 bg-slate-900/95 px-2 py-2 pb-[max(0.5rem,env(safe-area-inset-bottom))]">
      {KEYS.slice(0, 2).map(renderKey)}

      <KeyButton pressed={ctrlActive} onPress={onToggleCtrl} className={modifierClass(ctrlActive)}>
        Ctrl
      </KeyButton>

      <KeyButton pressed={altActive} onPress={onToggleAlt} className={modifierClass(altActive)}>
        Alt
      </KeyButton>

      {KEYS.slice(2).map(renderKey)}

      <KeyButton
        fireOnRelease
        onPress={onPaste}
        className="inline-flex min-w-[2.25rem] items-center justify-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2 py-1.5 text-xs text-slate-100 active:bg-slate-700"
      >
        <ClipboardPaste className="h-3.5 w-3.5" />
        Paste
      </KeyButton>
    </div>
  );
}
