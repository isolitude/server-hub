import { useState, type FormEvent } from 'react';
import { Lock, ExternalLink } from 'lucide-react';
import { api, buildTerminalFlowURL } from '../lib/api';
import { Button } from './ui/button';
import { Card } from './ui/card';
import { Input } from './ui/input';

interface LoginViewProps {
  onSuccess: () => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [redirectURL, setRedirectURL] = useState<string | null>(null);
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    setBusy(true);
    try {
      if (useRecovery) {
        await api.loginRecovery({
          username: username.trim(),
          password,
          recovery_code: recoveryCode.trim(),
        });
        setPassword('');
        setRecoveryCode('');
        onSuccess();
      } else {
        const res = await api.loginBegin({
          username: username.trim(),
          password,
        });
        setPassword('');
        const targetURL = buildTerminalFlowURL(res.terminal_url, 'login', {
          login_id: res.login_id,
          challenge: res.challenge,
          creds: res.allow_credentials.join(','),
          hub: window.location.origin,
        });
        if (!targetURL) {
          setError('独立终端地址 (--terminal-url) 未配置或无效');
          return;
        }
        setRedirectURL(targetURL);
        window.location.assign(targetURL);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '登录失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-full items-center justify-center p-4">
      <Card className="w-full max-w-sm p-6 space-y-5">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/15 text-sky-400">
            <Lock className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold">server-hub 监控大盘</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              密码 + Passkey 强验证登录（支持离线恢复码）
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
              正在跳转至可信终端验证 Passkey… 若未自动跳转，请点击下方按钮。
            </div>
            <a
              href={redirectURL}
              className="inline-flex h-9 w-full items-center justify-center gap-1.5 rounded-lg bg-sky-500 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              前往可信终端验证 Passkey
            </a>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium">用户名</label>
              <Input value={username} onChange={(e) => setUsername(e.target.value)} required />
            </div>
            <div className="space-y-1">
              <label className="text-xs font-medium">密码</label>
              <Input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </div>

            {useRecovery && (
              <div className="space-y-1">
                <label className="text-xs font-medium">一次性恢复码</label>
                <Input
                  value={recoveryCode}
                  onChange={(e) => setRecoveryCode(e.target.value)}
                  placeholder="XXXX-XXXX-XXXX"
                  className="font-mono"
                  required
                />
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setUseRecovery((v) => !v)}
                className="text-[11px] text-sky-600 hover:underline dark:text-sky-400"
              >
                {useRecovery ? '改用 Passkey 验证' : '使用一次性恢复码'}
              </button>
            </div>

            <Button type="submit" disabled={busy} className="w-full">
              {busy
                ? '验证中…'
                : useRecovery
                  ? '用恢复码登录'
                  : '下一步：验证 Passkey'}
            </Button>
          </form>
        )}
      </Card>
    </div>
  );
}
