import { Plus, Server, Terminal, X } from 'lucide-react';

export interface TerminalSessionSummary {
  sessionId: string;
  nodeId: string;
  title: string;
  tabNumber: number;
  closedReason: string | null;
}

export type ActiveView =
  | { kind: 'connect'; prefillNodeId?: string; prefillNonce?: number }
  | { kind: 'terminal'; sessionId: string };

interface SessionSidebarProps {
  open: boolean;
  sessions: TerminalSessionSummary[];
  activeView: ActiveView;
  openingSiblingForNode: string | null;
  onCloseDrawer: () => void;
  onSelectSession: (sessionId: string) => void;
  onNewSiblingForNode: (nodeId: string) => void;
  onCloseSession: (sessionId: string) => void;
  onNewConnection: () => void;
}

export function SessionSidebar({
  open,
  sessions,
  activeView,
  openingSiblingForNode,
  onCloseDrawer,
  onSelectSession,
  onNewSiblingForNode,
  onCloseSession,
  onNewConnection,
}: SessionSidebarProps) {
  // Group sessions by nodeId while preserving insertion order.
  const groups: Array<{ nodeId: string; items: TerminalSessionSummary[] }> = [];
  const indexByNode = new Map<string, number>();
  for (const s of sessions) {
    const existing = indexByNode.get(s.nodeId);
    if (existing === undefined) {
      indexByNode.set(s.nodeId, groups.length);
      groups.push({ nodeId: s.nodeId, items: [s] });
    } else {
      groups[existing].items.push(s);
    }
  }

  return (
    <>
      {open && (
        <div
          aria-hidden="true"
          onClick={onCloseDrawer}
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-[1px] md:hidden"
        />
      )}

      <aside
        aria-label="Terminal sessions"
        className={`${
          open ? 'flex translate-x-0' : 'hidden -translate-x-full'
        } fixed inset-y-0 left-0 z-40 w-72 shrink-0 flex-col border-r border-slate-800 bg-slate-950 shadow-2xl transition-transform md:static md:z-auto md:w-64 md:shadow-none`}
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
            <Terminal className="h-4 w-4 text-sky-400" />
            <span>Terminals</span>
            <span className="rounded-full bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-300 tabular-nums">
              {sessions.length}
            </span>
          </div>
          <button
            type="button"
            title="Close sidebar"
            onClick={onCloseDrawer}
            className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200 md:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-2 py-2 space-y-3">
          {groups.map((group) => {
            const isOpening = openingSiblingForNode === group.nodeId;
            return (
              <div key={group.nodeId} className="space-y-1">
                <div className="flex items-center justify-between gap-2 px-1.5 py-1">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <Server className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                    <span
                      title={group.nodeId}
                      className="truncate font-mono text-[11px] font-medium text-slate-300"
                    >
                      {group.nodeId}
                    </span>
                    <span className="text-[10px] text-slate-500 tabular-nums">
                      {group.items.length}
                    </span>
                  </div>
                  <button
                    type="button"
                    disabled={isOpening}
                    title={`Open another terminal on ${group.nodeId}`}
                    onClick={() => onNewSiblingForNode(group.nodeId)}
                    className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded border border-slate-700 bg-slate-900 text-slate-300 hover:border-sky-500/60 hover:bg-sky-500/15 hover:text-sky-300 disabled:opacity-50"
                  >
                    <Plus className="h-3 w-3" />
                  </button>
                </div>

                <ul className="space-y-1">
                  {group.items.map((item) => {
                    const isActive =
                      activeView.kind === 'terminal' && activeView.sessionId === item.sessionId;
                    const isClosed = item.closedReason !== null;
                    return (
                      <li key={item.sessionId}>
                        <div
                          role="button"
                          tabIndex={0}
                          onClick={() => onSelectSession(item.sessionId)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              onSelectSession(item.sessionId);
                            }
                          }}
                          className={`group flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition ${
                            isActive
                              ? 'border-sky-500/40 bg-sky-500/15 text-sky-100'
                              : 'border-transparent bg-transparent text-slate-300 hover:bg-slate-900 hover:text-slate-100'
                          }`}
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                isClosed ? 'bg-rose-400' : 'bg-emerald-400'
                              }`}
                            />
                            <span title={item.title} className="truncate font-mono">
                              {item.title}
                            </span>
                          </div>
                          <div className="flex shrink-0 items-center gap-1">
                            <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                              #{item.tabNumber}
                            </span>
                            <button
                              type="button"
                              title={`Close ${item.title}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                onCloseSession(item.sessionId);
                              }}
                              className="rounded p-0.5 text-slate-500 opacity-80 hover:bg-slate-800 hover:text-rose-300 group-hover:opacity-100"
                            >
                              <X className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </div>

        <div className="border-t border-slate-800 p-2 pb-[max(0.5rem,env(safe-area-inset-bottom))]">
          <button
            type="button"
            onClick={onNewConnection}
            className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/50 hover:bg-slate-800 hover:text-sky-200"
          >
            <Plus className="h-3.5 w-3.5" />
            New Connection
          </button>
        </div>
      </aside>
    </>
  );
}
