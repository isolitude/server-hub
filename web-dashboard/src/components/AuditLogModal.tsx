import { useEffect, useState } from 'react';
import { api, type AuditLogEntry } from '../lib/api';
import { Dialog } from './ui/dialog';

interface AuditLogModalProps {
  onClose: () => void;
}

export function AuditLogModal({ onClose }: AuditLogModalProps) {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);

  useEffect(() => {
    api
      .listAudit()
      .then((res) => setLogs(res.logs ?? []))
      .catch(() => {});
  }, []);

  return (
    <Dialog title="安全审计日志 (最近 100 条)" onClose={onClose}>
      <div className="max-h-96 overflow-y-auto space-y-2 text-xs">
        {logs.length === 0 ? (
          <p className="text-slate-500">暂无审计记录。</p>
        ) : (
          logs.map((entry) => (
            <div
              key={entry.id}
              className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950"
            >
              <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                <span className="font-semibold text-sky-500">{entry.action}</span>
                <span className="text-slate-500 tabular-nums">
                  {new Date(entry.timestamp * 1000).toLocaleString()}
                </span>
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                actor={entry.actor} target={entry.target}
              </div>
              {entry.detail && (
                <div className="mt-0.5 text-[11px] text-slate-500 break-all">{entry.detail}</div>
              )}
            </div>
          ))
        )}
      </div>
    </Dialog>
  );
}
