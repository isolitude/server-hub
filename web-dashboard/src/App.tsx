import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Activity, LogOut, ShieldOff, ScrollText, Sun, Moon, BellOff, KeyRound, Lock } from 'lucide-react';
import {
  api,
  applyNodeUpdate,
  buildTerminalFlowURL,
  connectDashboardWS,
  type NodeView,
} from './lib/api';
import { BootstrapView } from './components/BootstrapView';
import { LoginView } from './components/LoginView';
import { ClusterOverview } from './components/ClusterOverview';
import { NodeDetail } from './components/NodeDetail';
import { NodeSettingsModal } from './components/NodeSettingsModal';
import { RegisterNodeModal } from './components/RegisterNodeModal';
import { AuditLogModal } from './components/AuditLogModal';
import { SilenceModal } from './components/SilenceModal';
import { Badge } from './components/ui/badge';
import { Button, ButtonLabel } from './components/ui/button';
import { Dialog } from './components/ui/dialog';
import { Input } from './components/ui/input';

export function App() {
  const [dark, setDark] = useState(true);
  const [initialized, setInitialized] = useState<boolean | null>(null);
  const [authenticated, setAuthenticated] = useState(false);
  const [nodes, setNodes] = useState<NodeView[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [settingsNodeId, setSettingsNodeId] = useState<string | null>(null);
  const [wsState, setWsState] = useState<'connected' | 'reconnecting' | 'closed'>('closed');
  const [terminalURL, setTerminalURL] = useState('');
  const [showRegister, setShowRegister] = useState(false);
  const [showAudit, setShowAudit] = useState(false);
  const [showSilence, setShowSilence] = useState(false);
  const [showResetPasskey, setShowResetPasskey] = useState(false);
  const [resetPassword, setResetPassword] = useState('');
  const [resetError, setResetError] = useState<string>();
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changePwdError, setChangePwdError] = useState<string>();
  const [changingPwd, setChangingPwd] = useState(false);
  const [authExchangeError, setAuthExchangeError] = useState<string>();

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
  }, [dark]);

  const refreshStatus = useCallback(async () => {
    try {
      const st = await api.authStatus();
      setInitialized(st.initialized);
      setAuthenticated(st.authenticated);
    } catch {
      setInitialized(false);
      setAuthenticated(false);
    }
  }, []);

  const refreshNodes = useCallback(() => {
    api
      .listNodes()
      .then((r) => setNodes(r.nodes ?? []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    // Handle cross-origin Passkey return (#auth_code=...). Wipe fragment immediately.
    const rawHash = window.location.hash.startsWith('#')
      ? window.location.hash.slice(1)
      : window.location.hash;
    if (rawHash) {
      const frag = new URLSearchParams(rawHash);
      const authCode = frag.get('auth_code')?.trim();
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
      if (authCode) {
        api
          .exchangeAuthCode(authCode)
          .then(() => {
            setInitialized(true);
            setAuthenticated(true);
          })
          .catch((err) => {
            setAuthExchangeError(err instanceof Error ? err.message : 'Passkey 会话换取失败');
            void refreshStatus();
          });
        return;
      }
    }
    void refreshStatus();
  }, [refreshStatus]);

  const handleResetPasskeySubmit = async (e: FormEvent) => {
    e.preventDefault();
    setResetError(undefined);
    try {
      const res = await api.recoveryResetBegin(resetPassword);
      setResetPassword('');
      const targetURL = buildTerminalFlowURL(res.terminal_url, 'recovery_reset', {
        reset_id: res.reset_id,
        challenge: res.challenge,
        user: res.username,
        hub: window.location.origin,
      });
      if (!targetURL) {
        setResetError('独立终端地址 (--terminal-url) 未配置或无效');
        return;
      }
      window.location.assign(targetURL);
    } catch (err) {
      setResetError(err instanceof Error ? err.message : '密码校验失败');
    }
  };

  useEffect(() => {
    if (!authenticated) {
      setNodes([]);
      setWsState('closed');
      return;
    }
    api
      .uiConfig()
      .then((c) => setTerminalURL(c.terminal_url))
      .catch(() => {});
    api
      .listNodes()
      .then((r) => setNodes(r.nodes ?? []))
      .catch(() => {});

    return connectDashboardWS(
      (nextNodes) => setNodes(nextNodes),
      (state) => setWsState(state),
      (nextNode) => setNodes((prev) => applyNodeUpdate(prev, nextNode)),
    );
  }, [authenticated]);

  const handleChangePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setChangePwdError(undefined);
    if (newPassword.length < 12) {
      setChangePwdError('新密码长度至少为 12 位');
      return;
    }
    if (newPassword !== confirmPassword) {
      setChangePwdError('两次输入的新密码不一致');
      return;
    }
    setChangingPwd(true);
    try {
      await api.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setShowChangePassword(false);
      setAuthenticated(false);
      setSelectedNodeId(null);
    } catch (err) {
      setChangePwdError(err instanceof Error ? err.message : '修改密码失败');
    } finally {
      setChangingPwd(false);
    }
  };

  const handleLogout = async () => {
    await api.logout().catch(() => {});
    setAuthenticated(false);
    setSelectedNodeId(null);
  };

  const handleRevokeAll = async () => {
    await api.revokeAllSessions().catch(() => {});
    setAuthenticated(false);
    setSelectedNodeId(null);
  };

  if (initialized === null) {
    return (
      <div className="flex h-full items-center justify-center bg-slate-50 text-xs text-slate-500 dark:bg-slate-950">
        正在加载 server-hub…
      </div>
    );
  }

  if (!initialized) {
    return (
      <div className="min-h-full bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
        {authExchangeError && (
          <div className="mx-auto max-w-md px-4 pt-4">
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-400">
              {authExchangeError}
            </div>
          </div>
        )}
        <BootstrapView />
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="min-h-full bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
        {authExchangeError && (
          <div className="mx-auto max-w-sm px-4 pt-4">
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-400">
              {authExchangeError}
            </div>
          </div>
        )}
        <LoginView
          onSuccess={() => {
            setAuthExchangeError(undefined);
            setAuthenticated(true);
          }}
        />
      </div>
    );
  }

  const selectedNode = selectedNodeId ? nodes.find((n) => n.id === selectedNodeId) ?? null : null;
  const settingsNode = settingsNodeId ? nodes.find((n) => n.id === settingsNodeId) ?? null : null;
  const wsLabel =
    wsState === 'connected' ? '实时流在线' : wsState === 'reconnecting' ? '重连中' : '未连接';

  return (
    <div className="min-h-full bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/90 backdrop-blur dark:border-slate-800 dark:bg-slate-950/90">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-1 gap-y-2 px-3 py-2 md:gap-2 md:px-4 md:py-2.5">
          <div className="flex min-w-0 items-center gap-1.5 md:gap-2.5">
            <Activity className="h-5 w-5 shrink-0 text-sky-500" />
            <span className="truncate text-sm font-semibold tracking-tight">server-hub</span>
            <Badge
              tone={
                wsState === 'connected' ? 'online' : wsState === 'reconnecting' ? 'warn' : 'neutral'
              }
              title={wsLabel}
              aria-label={wsLabel}
              className="px-1.5 py-1 md:px-2 md:py-0.5"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  wsState === 'connected'
                    ? 'bg-emerald-500'
                    : wsState === 'reconnecting'
                      ? 'animate-pulse bg-amber-500'
                      : 'bg-slate-400'
                }`}
              />
              <span className="hidden md:inline">{wsLabel}</span>
            </Badge>
          </div>

          <div className="flex items-center gap-0.5 sm:gap-1 md:gap-1.5">
            <Button
              variant="ghost"
              size="sm"
              iconOnMobile
              onClick={() => {
                setChangePwdError(undefined);
                setCurrentPassword('');
                setNewPassword('');
                setConfirmPassword('');
                setShowChangePassword(true);
              }}
              title="修改管理员密码并撤销全部会话"
              aria-label="修改管理员密码并撤销全部会话"
            >
              <Lock className="h-3.5 w-3.5" />
              <ButtonLabel>改密</ButtonLabel>
            </Button>
            <Button
              variant="ghost"
              size="sm"
              iconOnMobile
              onClick={() => {
                setResetError(undefined);
                setResetPassword('');
                setShowResetPasskey(true);
              }}
              title="恢复后重置 Passkey 与 SSH 身份"
              aria-label="重置 Passkey 与 SSH 身份"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <ButtonLabel>重置 Passkey</ButtonLabel>
            </Button>
            <Button
              variant="ghost"
              size="sm"
              iconOnMobile
              onClick={() => setShowSilence(true)}
              title="告警维护静默"
              aria-label="告警维护静默"
            >
              <BellOff className="h-3.5 w-3.5" />
              <ButtonLabel>静默</ButtonLabel>
            </Button>
            <Button
              variant="ghost"
              size="sm"
              iconOnMobile
              onClick={() => setShowAudit(true)}
              title="安全审计日志"
              aria-label="安全审计日志"
            >
              <ScrollText className="h-3.5 w-3.5" />
              <ButtonLabel>审计</ButtonLabel>
            </Button>
            <Button
              variant="ghost"
              size="sm"
              iconOnMobile
              title={dark ? '切换浅色主题' : '切换深色主题'}
              aria-label={dark ? '切换浅色主题' : '切换深色主题'}
              onClick={() => setDark((d) => !d)}
            >
              {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              iconOnMobile
              onClick={handleRevokeAll}
              title="踢下线所有会话"
              aria-label="踢下线所有会话"
            >
              <ShieldOff className="h-3.5 w-3.5" />
              <ButtonLabel>踢全端</ButtonLabel>
            </Button>
            <Button
              variant="secondary"
              size="sm"
              iconOnMobile
              onClick={handleLogout}
              title="注销登录"
              aria-label="注销登录"
            >
              <LogOut className="h-3.5 w-3.5" />
              <ButtonLabel>注销</ButtonLabel>
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-3 py-4 md:px-4 md:py-5">
        {selectedNode ? (
          <NodeDetail
            node={selectedNode}
            terminalBaseURL={terminalURL}
            dark={dark}
            wsConnected={wsState === 'connected'}
            onBack={() => setSelectedNodeId(null)}
            onOpenSettings={() => setSettingsNodeId(selectedNode.id)}
            onRefresh={refreshNodes}
          />
        ) : (
          <ClusterOverview
            nodes={nodes}
            onSelectNode={setSelectedNodeId}
            onOpenSettings={setSettingsNodeId}
            onOpenRegister={() => setShowRegister(true)}
          />
        )}
      </main>

      {settingsNode && (
        <NodeSettingsModal
          node={settingsNode}
          onClose={() => setSettingsNodeId(null)}
          onSaved={refreshNodes}
        />
      )}
      {showRegister && <RegisterNodeModal onClose={() => setShowRegister(false)} />}
      {showAudit && <AuditLogModal onClose={() => setShowAudit(false)} />}
      {showSilence && <SilenceModal nodes={nodes} onClose={() => setShowSilence(false)} />}
      {showChangePassword && (
        <Dialog title="修改管理员密码" onClose={() => setShowChangePassword(false)}>
          <form onSubmit={handleChangePasswordSubmit} className="space-y-3 text-xs">
            <p className="text-slate-500 leading-relaxed">
              修改密码后将立即撤销所有已登录会话、终端授权令牌与活跃中继连接，需使用新密码重新登录。
            </p>
            {changePwdError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-400">
                {changePwdError}
              </div>
            )}
            <Input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              placeholder="当前密码"
              autoComplete="current-password"
              required
            />
            <Input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="新密码（至少 12 位）"
              autoComplete="new-password"
              required
            />
            <Input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="确认新密码"
              autoComplete="new-password"
              required
            />
            <div className="flex justify-end gap-2">
              <Button variant="secondary" type="button" onClick={() => setShowChangePassword(false)}>
                取消
              </Button>
              <Button type="submit" disabled={changingPwd}>
                {changingPwd ? '提交中…' : '确认修改并重新登录'}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
      {showResetPasskey && (
        <Dialog title="重置 Passkey 与 SSH 身份" onClose={() => setShowResetPasskey(false)}>
          <form onSubmit={handleResetPasskeySubmit} className="space-y-4 text-xs">
            <p className="text-slate-500 leading-relaxed">
              确认当前管理员密码后，将跳转至可信终端创建新的 Passkey 与全新的加密 SSH 身份，并移除所有旧凭据。完成后请在各节点更新公钥。
            </p>
            {resetError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-400">
                {resetError}
              </div>
            )}
            <Input
              type="password"
              value={resetPassword}
              onChange={(e) => setResetPassword(e.target.value)}
              placeholder="当前管理员密码"
              autoComplete="current-password"
              required
            />
            <div className="flex justify-end gap-2">
              <Button variant="secondary" type="button" onClick={() => setShowResetPasskey(false)}>
                取消
              </Button>
              <Button type="submit">验证并前往重置</Button>
            </div>
          </form>
        </Dialog>
      )}
    </div>
  );
}

export default App;
