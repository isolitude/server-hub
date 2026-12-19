import { useState, type FormEvent } from 'react';
import { ShieldCheck, ExternalLink } from 'lucide-react';
import { api, buildTerminalFlowURL } from '../lib/api';
import { Button } from './ui/button';
import { Card } from './ui/card';
import { Input } from './ui/input';

export function BootstrapView() {
  const [bootstrapSecret, setBootstrapSecret] = useState('');
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [redirectURL, setRedirectURL] = useState<string | null>(null);
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  const handleBegin = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    setBusy(true);
    try {
      const res = await api.bootstrapBegin({
        bootstrap_secret: bootstrapSecret.trim(),
        username: username.trim(),
        password,
      });
      setPassword('');
      setBootstrapSecret('');
      const targetURL = buildTerminalFlowURL(res.terminal_url, 'bootstrap', {
        pending_id: res.pending_id,
        challenge: res.challenge,
        user: res.username,
        hub: window.location.origin,
      });
      if (!targetURL) {
        setError('独立终端地址 (--terminal-url) 未配置或无效');
        return;
      }
      setRedirectURL(targetURL);
      window.location.assign(targetURL);
    } catch (err) {
      setError(err instanceof Error ? err.message : '初始化失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-full items-center justify-center p-4">
      <Card className="w-full max-w-md p-6 space-y-5">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/15 text-sky-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold">初始化 server-hub 管理员</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              验证本地引导码后跳转可信终端绑定 Passkey 与生成加密 SSH 身份
            </p>
          </div>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-200">
            {error}
          </div>
        )}

        {redirectURL ? (
          <div className="space-y-3 text-xs">
            <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-sky-700 dark:text-sky-200">
              正在跳转至可信终端完成 Passkey 创建与 SSH 身份生成… 若未自动跳转，请点击下方按钮。
            </div>
            <a
              href={redirectURL}
              className="inline-flex h-9 w-full items-center justify-center gap-1.5 rounded-lg bg-sky-500 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              前往可信终端配置 Passkey
            </a>
          </div>
        ) : (
          <form onSubmit={handleBegin} className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium">本地引导码 (bootstrap.secret)</label>
              <Input
                type="password"
                value={bootstrapSecret}
                onChange={(e) => setBootstrapSecret(e.target.value)}
                placeholder="从 /var/lib/server-hub-hub/bootstrap.secret 读取"
                autoComplete="off"
                required
              />
            </div>
            <div className="space-y-1">
              <label className="text-xs font-medium">管理员用户名</label>
              <Input value={username} onChange={(e) => setUsername(e.target.value)} required />
            </div>
            <div className="space-y-1">
              <label className="text-xs font-medium">管理员密码 (至少 12 位)</label>
              <Input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                minLength={12}
                autoComplete="new-password"
                required
              />
            </div>
            <Button type="submit" disabled={busy} className="w-full">
              {busy ? '验证中…' : '下一步：前往可信终端配置 Passkey'}
            </Button>
          </form>
        )}
      </Card>
    </div>
  );
}
