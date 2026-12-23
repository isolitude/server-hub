import { useEffect, useState, type FormEvent } from 'react';
import { Trash2 } from 'lucide-react';
import { api, type NodeView, type SilenceWindow } from '../lib/api';
import { Button } from './ui/button';
import { Dialog } from './ui/dialog';
import { Input } from './ui/input';

interface SilenceModalProps {
  nodes: NodeView[];
  onClose: () => void;
}

export function SilenceModal({ nodes, onClose }: SilenceModalProps) {
  const [silences, setSilences] = useState<SilenceWindow[]>([]);
  const [nodeId, setNodeId] = useState('');
  const [reason, setReason] = useState('');
  const [durationMin, setDurationMin] = useState(60);
  const [busy, setBusy] = useState(false);

  const load = () => {
    api
      .listSilences()
      .then((res) => setSilences(res.silences ?? []))
      .catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.createSilence({
        node_id: nodeId,
        reason: reason.trim() || 'maintenance',
        duration_min: durationMin,
      });
      setReason('');
      load();
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: number) => {
    await api.deleteSilence(id).catch(() => {});
    load();
  };

  return (
    <Dialog title="告警维护静默窗口" onClose={onClose}>
      <div className="space-y-4 text-xs">
        <form onSubmit={handleCreate} className="space-y-2.5">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <select
              value={nodeId}
              onChange={(e) => setNodeId(e.target.value)}
              className="h-9 rounded-lg border border-slate-300 bg-white px-2.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            >
              <option value="">全部节点 (全局静默)</option>
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.name} ({n.group_name})
                </option>
              ))}
            </select>
            <Input
              type="number"
              min={5}
              max={10080}
              value={durationMin}
              onChange={(e) => setDurationMin(Number(e.target.value))}
              placeholder="持续分钟数"
            />
          </div>
          <Input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="维护原因 (如: NAS 换盘 / 内核升级)"
          />
          <Button type="submit" disabled={busy} className="w-full">
            {busy ? '创建中…' : '创建静默窗口'}
          </Button>
        </form>

        <div className="max-h-56 space-y-2 overflow-y-auto border-t border-slate-200 pt-3 dark:border-slate-800">
          {silences.length === 0 ? (
            <p className="text-slate-500">当前无静默窗口。</p>
          ) : (
            silences.map((w) => (
              <div
                key={w.id}
                className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950"
              >
                <div className="min-w-0">
                  <div className="font-medium">
                    {w.node_id ? `节点: ${w.node_id}` : '全局静默'} · {w.reason}
                  </div>
                  <div className="font-mono text-[10px] text-slate-500 tabular-nums">
                    {new Date(w.start_at * 1000).toLocaleString()} ~{' '}
                    {new Date(w.end_at * 1000).toLocaleString()}
                  </div>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  iconOnMobile
                  title="删除静默窗口"
                  aria-label="删除静默窗口"
                  onClick={() => void handleDelete(w.id)}
                >
                  <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                </Button>
              </div>
            ))
          )}
        </div>
      </div>
    </Dialog>
  );
}
