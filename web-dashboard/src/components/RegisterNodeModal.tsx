import { useState, type FormEvent } from 'react';
import { Copy, Check } from 'lucide-react';
import { api, type RegTokenResponse } from '../lib/api';
import { Button, ButtonLabel } from './ui/button';
import { Dialog } from './ui/dialog';
import { Input } from './ui/input';

interface RegisterNodeModalProps {
  onClose: () => void;
}

export function RegisterNodeModal({ onClose }: RegisterNodeModalProps) {
  const [name, setName] = useState('');
  const [group, setGroup] = useState('default');
  const [result, setResult] = useState<RegTokenResponse | null>(null);
  const [copied, setCopied] = useState<'token' | 'install' | 'cmd' | null>(null);
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    setBusy(true);
    try {
      const res = await api.createRegToken(name.trim(), group.trim() || 'default');
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : '签发注册凭证失败');
    } finally {
      setBusy(false);
    }
  };

  const interactiveInstallCmd = `curl -fsSL https://github.com/isolitude/server-hub/releases/latest/download/install-client.sh | bash`;
  const registerCmd = `printf '%s' "$REG_TOKEN" | sudo -u sysmon server-hub-agent register --hub ${window.location.origin} --plugins sys,gpu --token-stdin`;

  const copyText = async (text: string, which: 'token' | 'install' | 'cmd') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(which);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      // Ignore clipboard failures.
    }
  };

  return (
    <Dialog title="注册新节点 (安装与注册解耦)" onClose={onClose}>
      {!result ? (
        <form onSubmit={handleSubmit} className="space-y-4">
          <p className="text-xs text-slate-500 leading-relaxed">
            Hub 仅签发 15 分钟有效的一次性注册凭证，绝不下发安装脚本或覆盖节点本地安全策略。
          </p>
          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-500">
              {error}
            </div>
          )}
          <div className="space-y-1">
            <label className="text-xs font-medium">节点名称</label>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="例如: nas-home / gpu-4090"
              required
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium">分组</label>
            <Input value={group} onChange={(e) => setGroup(e.target.value)} placeholder="nas / cloud / gpu" />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" type="button" onClick={onClose}>
              取消
            </Button>
            <Button type="submit" disabled={busy}>
              {busy ? '签发中…' : '生成一次性凭证'}
            </Button>
          </div>
        </form>
      ) : (
        <div className="space-y-4 text-xs">
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-emerald-700 dark:text-emerald-200">
            凭证已签发，有效期至{' '}
            <span className="font-mono">
              {new Date(result.expires_at * 1000).toLocaleTimeString()}
            </span>
            （仅通过 stdin 传入，切勿放在 URL 或命令行参数中）。
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2 font-medium">
              <span>一次性注册凭证 (reg_token)</span>
              <Button
                variant="ghost"
                size="sm"
                iconOnMobile
                title={copied === 'token' ? '已复制' : '复制'}
                aria-label="复制"
                onClick={() => copyText(result.token, 'token')}
              >
                {copied === 'token' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                <ButtonLabel>复制</ButtonLabel>
              </Button>
            </div>
            <code className="block break-all rounded-lg bg-slate-100 p-2.5 font-mono text-[11px] dark:bg-slate-950">
              {result.token}
            </code>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2 font-medium">
              <span>方式一：统一交互式客户端安装器（推荐，自动检测 GPU / SMART / Docker）</span>
              <Button
                variant="ghost"
                size="sm"
                iconOnMobile
                title={copied === 'install' ? '已复制' : '复制'}
                aria-label="复制"
                onClick={() => copyText(interactiveInstallCmd, 'install')}
              >
                {copied === 'install' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                <ButtonLabel>复制</ButtonLabel>
              </Button>
            </div>
            <pre className="overflow-x-auto rounded-lg bg-slate-100 p-2.5 font-mono text-[11px] dark:bg-slate-950">
              {interactiveInstallCmd}
            </pre>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2 font-medium">
              <span>方式二：已安装 Agent 后手动注册（stdin 传入凭证）</span>
              <Button
                variant="ghost"
                size="sm"
                iconOnMobile
                title={copied === 'cmd' ? '已复制' : '复制'}
                aria-label="复制"
                onClick={() => copyText(registerCmd, 'cmd')}
              >
                {copied === 'cmd' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                <ButtonLabel>复制</ButtonLabel>
              </Button>
            </div>
            <pre className="overflow-x-auto rounded-lg bg-slate-100 p-2.5 font-mono text-[11px] dark:bg-slate-950">
              {registerCmd}
            </pre>
          </div>

          <div className="flex justify-end">
            <Button onClick={onClose}>完成</Button>
          </div>
        </div>
      )}
    </Dialog>
  );
}
