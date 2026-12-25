import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ConnectPanel, type ConnectFormValues } from './components/ConnectPanel';
import { HostKeyModal, type HostKeyModalState } from './components/HostKeyModal';
import { PasskeyFlowView } from './components/PasskeyFlowView';
import { SessionSidebar, type ActiveView } from './components/SessionSidebar';
import { TerminalView } from './components/TerminalView';
import {
  clearAllHostKeys,
  deleteHostKey,
  getHostKey,
  listHostKeys,
  saveHostKey,
} from './lib/hostKeyStore';
import { parseConfigYAML } from './lib/configYaml';
import { isLoopbackHost, normalizeHttpOrigin, parseUntrustedUrlHints } from './lib/urlHints';
import { formatFallbackTitle, sanitizeTerminalTitle } from './lib/terminalTitle';
import { loadServerHubSSH } from './lib/wasmLoader';
import type {
  HostKeyInfo,
  PinnedHostKeyRecord,
  SSHError,
  ServerHubSSHAPI,
} from './types/wasm';

interface TerminalSessionItem {
  sessionId: string;
  nodeId: string;
  username: string;
  oscTitle: string | null;
  tabNumber: number;
  hostKey: HostKeyInfo;
  closedReason: string | null;
}

function isDesktopViewport(): boolean {
  return typeof window !== 'undefined' && window.matchMedia('(min-width: 768px)').matches;
}

export function App() {
  const urlHints = useMemo(
    () =>
      parseUntrustedUrlHints(
        window.location.search,
        window.location.hash,
        window.location.hostname,
      ),
    [],
  );

  const [staticHubOrigin, setStaticHubOrigin] = useState<string>('');
  const envHubOrigin = useMemo(
    () =>
      normalizeHttpOrigin(
        (import.meta.env as Record<string, string | undefined>).VITE_HUB_ORIGIN,
      ),
    [],
  );
  const trustedHubOrigin = useMemo(() => {
    if (staticHubOrigin) return staticHubOrigin;
    if (envHubOrigin) return envHubOrigin;
    if (urlHints.loopbackHubOrigin) return urlHints.loopbackHubOrigin;
    if (isLoopbackHost(window.location.hostname)) return 'http://127.0.0.1:18080';
    return '';
  }, [envHubOrigin, staticHubOrigin, urlHints.loopbackHubOrigin]);
  const hubOriginLocked =
    Boolean(staticHubOrigin || envHubOrigin) || !isLoopbackHost(window.location.hostname);

  // Immediately clear URL fragment after reading hints/ticket into memory.
  useEffect(() => {
    if (window.location.hash) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
  }, []);

  // Load read-only static /config.yaml hosted on Cloud Server B (if configured).
  useEffect(() => {
    let cancelled = false;
    fetch('/config.yaml', { cache: 'no-store' })
      .then((res) => (res.ok ? res.text() : null))
      .then((raw) => {
        if (cancelled || raw === null) return;
        const cfg = parseConfigYAML(raw);
        const norm = normalizeHttpOrigin(cfg.hubOrigin);
        if (norm) {
          setStaticHubOrigin(norm);
        }
      })
      .catch(() => {
        // Optional static config; ignore if absent.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const apiRef = useRef<ServerHubSSHAPI | null>(null);
  const dataReceiversRef = useRef(new Map<string, (chunk: Uint8Array) => void>());
  const pendingOutputsRef = useRef(new Map<string, Uint8Array[]>());
  const sessionsRef = useRef<TerminalSessionItem[]>([]);
  const nextTabByNodeRef = useRef(new Map<string, number>());

  const [wasmStatus, setWasmStatus] = useState<'loading' | 'ready' | 'error'>('loading');
  const [wasmVersion, setWasmVersion] = useState<string>();
  const [wasmError, setWasmError] = useState<string>();
  const [pinnedKeys, setPinnedKeys] = useState<PinnedHostKeyRecord[]>([]);
  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState<string>();
  const [modalState, setModalState] = useState<HostKeyModalState | null>(null);
  const [sessions, setSessions] = useState<TerminalSessionItem[]>([]);
  const [activeView, setActiveView] = useState<ActiveView>({
    kind: 'connect',
    prefillNodeId: urlHints.nodeId,
  });
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [openingSiblingForNode, setOpeningSiblingForNode] = useState<string | null>(null);

  sessionsRef.current = sessions;

  const allocTabNumber = useCallback((nodeId: string) => {
    const next = (nextTabByNodeRef.current.get(nodeId) ?? 0) + 1;
    nextTabByNodeRef.current.set(nodeId, next);
    return next;
  }, []);

  const refreshPinnedKeys = useCallback(async () => {
    try {
      const records = await listHostKeys();
      setPinnedKeys(records);
    } catch {
      // IndexedDB unavailable or blocked; keep empty state.
    }
  }, []);

  useEffect(() => {
    void refreshPinnedKeys();

    let cancelled = false;
    loadServerHubSSH()
      .then((api) => {
        if (cancelled) return;
        apiRef.current = api;
        setWasmVersion(api.version);
        setWasmStatus('ready');
      })
      .catch((err) => {
        if (cancelled) return;
        setWasmError(err instanceof Error ? err.message : String(err));
        setWasmStatus('error');
      });

    return () => {
      cancelled = true;
    };
  }, [refreshPinnedKeys]);

  // Close all active SSH sessions when the page unloads.
  useEffect(() => {
    const handleUnload = () => {
      const api = apiRef.current;
      if (!api) return;
      for (const s of sessionsRef.current) {
        if (s.closedReason === null) {
          void api.close(s.sessionId);
        }
      }
    };
    window.addEventListener('beforeunload', handleUnload);
    return () => window.removeEventListener('beforeunload', handleUnload);
  }, []);

  const bindDataReceiver = useCallback(
    (sessionId: string, cb: ((chunk: Uint8Array) => void) | null) => {
      if (!cb) {
        dataReceiversRef.current.delete(sessionId);
        return;
      }
      dataReceiversRef.current.set(sessionId, cb);
      const queued = pendingOutputsRef.current.get(sessionId);
      if (queued && queued.length > 0) {
        pendingOutputsRef.current.delete(sessionId);
        for (const chunk of queued) {
          cb(chunk);
        }
      }
    },
    [],
  );

  const pushSessionData = useCallback((sessionId: string, chunk: Uint8Array) => {
    const receiver = dataReceiversRef.current.get(sessionId);
    if (receiver) {
      receiver(chunk);
      return;
    }
    const existing = pendingOutputsRef.current.get(sessionId);
    if (existing) {
      existing.push(chunk);
    } else {
      pendingOutputsRef.current.set(sessionId, [chunk]);
    }
  }, []);

  const markSessionClosed = useCallback((sessionId: string, reason: string) => {
    setSessions((prev) =>
      prev.map((s) =>
        s.sessionId === sessionId && s.closedReason === null ? { ...s, closedReason: reason } : s,
      ),
    );
  }, []);

  const handleTitleChange = useCallback((sessionId: string, rawTitle: string) => {
    const cleaned = sanitizeTerminalTitle(rawTitle);
    if (!cleaned) return;
    setSessions((prev) =>
      prev.map((s) =>
        s.sessionId === sessionId && s.oscTitle !== cleaned ? { ...s, oscTitle: cleaned } : s,
      ),
    );
  }, []);

  // Sync browser tab title with the active terminal's live OSC title.
  useEffect(() => {
    if (activeView.kind === 'terminal') {
      const current = sessions.find((s) => s.sessionId === activeView.sessionId);
      if (current) {
        const displayTitle = current.oscTitle ?? formatFallbackTitle(current.username, current.nodeId);
        document.title = `${displayTitle} · server-hub`;
        return;
      }
    }
    document.title = 'server-hub WebSSH';
  }, [activeView, sessions]);

  const handleDeleteHostKey = useCallback(
    async (nodeId: string) => {
      await deleteHostKey(nodeId);
      await refreshPinnedKeys();
    },
    [refreshPinnedKeys],
  );

  const handleClearAllHostKeys = useCallback(async () => {
    await clearAllHostKeys();
    await refreshPinnedKeys();
  }, [refreshPinnedKeys]);

  const handleConnect = useCallback(
    async (values: ConnectFormValues) => {
      const api = apiRef.current;
      if (!api) return;

      setConnectError(undefined);
      setConnecting(true);

      let newlyVerified: HostKeyInfo | null = null;
      const tempQueue: Uint8Array[] = [];
      let assignedSessionId: string | null = null;
      const pinned = await getHostKey(values.nodeId);

      try {
        const result = await api.connect({
          wsUrl: values.wsUrl,
          nodeId: values.nodeId,
          username: values.username,
          privateKeyPem: values.privateKeyPem,
          passphrase: values.passphrase,
          relayTicket: values.relayTicket,
          expectedMode: values.expectedMode,
          devicePrivateKeyPem: values.devicePrivateKeyPem,
          devicePassphrase: values.devicePassphrase,
          allowLoginKeyAsGate: values.allowLoginKeyAsGate ?? false,
          cols: 80,
          rows: 24,
          pinnedHostKey: pinned
            ? {
                nodeId: pinned.nodeId,
                keyType: pinned.keyType,
                fingerprint: pinned.fingerprint,
                publicKeyBase64: pinned.publicKeyBase64,
              }
            : null,
          onVerifyHostKey: (info) =>
            new Promise<boolean>((resolve) => {
              setModalState({
                mode: 'verify',
                info,
                onDecision: (approved) => {
                  setModalState(null);
                  if (approved) {
                    newlyVerified = info;
                  }
                  resolve(approved);
                },
              });
            }),
          onData: (chunk) => {
            if (assignedSessionId) {
              pushSessionData(assignedSessionId, chunk);
            } else {
              tempQueue.push(chunk);
            }
          },
          onClose: (reason) => {
            if (assignedSessionId) {
              markSessionClosed(assignedSessionId, reason || 'Connection closed');
            }
          },
        });

        assignedSessionId = result.sessionId;
        if (tempQueue.length > 0) {
          pendingOutputsRef.current.set(assignedSessionId, tempQueue);
        }

        if (newlyVerified) {
          const verified: HostKeyInfo = newlyVerified;
          await saveHostKey({
            nodeId: verified.nodeId,
            keyType: verified.keyType,
            fingerprint: verified.fingerprint,
            publicKeyBase64: verified.publicKeyBase64,
            verifiedAt: new Date().toISOString(),
          });
          await refreshPinnedKeys();
        }

        const wasEmpty = sessionsRef.current.length === 0;
        const item: TerminalSessionItem = {
          sessionId: result.sessionId,
          nodeId: values.nodeId,
          username: values.username,
          oscTitle: null,
          tabNumber: allocTabNumber(values.nodeId),
          hostKey: result.hostKey,
          closedReason: null,
        };
        setSessions((prev) => [...prev, item]);
        setActiveView({ kind: 'terminal', sessionId: result.sessionId });
        if (wasEmpty && isDesktopViewport()) {
          setSidebarOpen(true);
        } else if (!isDesktopViewport()) {
          setSidebarOpen(false);
        }
      } catch (rawErr) {
        const err = rawErr as SSHError;
        if (err.code === 'HOST_KEY_MISMATCH' && err.details) {
          const details = err.details;
          setModalState({
            mode: 'mismatch',
            details,
            onClose: () => {
              setModalState(null);
              setConnectError(
                `Connection blocked: host key mismatch for ${details.nodeId}. Pinned key kept intact.`,
              );
            },
            onRemovePin: () => {
              void (async () => {
                await deleteHostKey(details.nodeId);
                await refreshPinnedKeys();
                setModalState(null);
                setConnectError(
                  `Pinned key removed for ${details.nodeId}. Verify the new fingerprint before reconnecting.`,
                );
              })();
            },
          });
        } else if (err.code === 'HOST_KEY_REJECTED') {
          setConnectError('Host key rejected. Disconnected before authentication.');
        } else if (err.code === 'PASSPHRASE_REQUIRED') {
          setConnectError('This private key is encrypted. Please provide its passphrase.');
        } else if (err.code === 'DEVICE_KEY_REQUIRED') {
          setConnectError(
            'This node uses agent_tunnel mode, which strictly requires your Passkey-unlocked SSH identity as the Gate Key.',
          );
        } else if (err.code === 'TUNNEL_AUTH_DENIED') {
          setConnectError(
            `agent_tunnel authorization denied by node: ${err.message}. Add your Passkey SSH identity .pub to authorized_devices.pub on the node.`,
          );
        } else if (err.code === 'RELAY_ERROR') {
          setConnectError(err.message || 'Hub relay rejected connection.');
        } else {
          setConnectError(err.message || 'SSH connection failed.');
        }
      } finally {
        if (values.privateKeyPem instanceof Uint8Array) {
          values.privateKeyPem.fill(0);
        }
        if (values.devicePrivateKeyPem instanceof Uint8Array) {
          values.devicePrivateKeyPem.fill(0);
        }
        setConnecting(false);
      }
    },
    [allocTabNumber, markSessionClosed, pushSessionData, refreshPinnedKeys],
  );

  const handleNewSiblingForNode = useCallback(
    async (nodeId: string) => {
      const api = apiRef.current;
      const source = sessionsRef.current.find((s) => s.nodeId === nodeId && s.closedReason === null);
      if (!api || !source) {
        setConnectError(undefined);
        setActiveView({ kind: 'connect', prefillNodeId: nodeId, prefillNonce: Date.now() });
        if (!isDesktopViewport()) {
          setSidebarOpen(false);
        }
        return;
      }

      setOpeningSiblingForNode(nodeId);
      const tempQueue: Uint8Array[] = [];
      let assignedSessionId: string | null = null;

      try {
        const result = await api.openSibling(source.sessionId, {
          cols: 80,
          rows: 24,
          onData: (chunk) => {
            if (assignedSessionId) {
              pushSessionData(assignedSessionId, chunk);
            } else {
              tempQueue.push(chunk);
            }
          },
          onClose: (reason) => {
            if (assignedSessionId) {
              markSessionClosed(assignedSessionId, reason || 'Connection closed');
            }
          },
        });

        assignedSessionId = result.sessionId;
        if (tempQueue.length > 0) {
          pendingOutputsRef.current.set(assignedSessionId, tempQueue);
        }

        const item: TerminalSessionItem = {
          sessionId: result.sessionId,
          nodeId,
          username: source.username,
          oscTitle: null,
          tabNumber: allocTabNumber(nodeId),
          hostKey: result.hostKey,
          closedReason: null,
        };
        setSessions((prev) => [...prev, item]);
        setActiveView({ kind: 'terminal', sessionId: result.sessionId });
        if (!isDesktopViewport()) {
          setSidebarOpen(false);
        }
      } catch (err) {
        setConnectError(
          err instanceof Error
            ? `Failed to open sibling terminal on ${nodeId}: ${err.message}`
            : `Failed to open sibling terminal on ${nodeId}`,
        );
        setActiveView({ kind: 'connect', prefillNodeId: nodeId, prefillNonce: Date.now() });
      } finally {
        setOpeningSiblingForNode(null);
      }
    },
    [allocTabNumber, markSessionClosed, pushSessionData],
  );

  const handleWriteSession = useCallback((sessionId: string, bytes: Uint8Array) => {
    const api = apiRef.current;
    if (!api) return;
    void api.write(sessionId, bytes).catch(() => {
      // Ignore write errors on closing session.
    });
  }, []);

  const handleResizeSession = useCallback((sessionId: string, cols: number, rows: number) => {
    const api = apiRef.current;
    if (!api) return;
    void api.resize(sessionId, cols, rows).catch(() => {
      // Ignore resize errors on closing session.
    });
  }, []);

  const handleDisconnectSession = useCallback(
    (sessionId: string) => {
      const api = apiRef.current;
      if (api) {
        void api.close(sessionId);
      }
      markSessionClosed(sessionId, 'Disconnected by user');
    },
    [markSessionClosed],
  );

  const handleCloseTab = useCallback((sessionId: string) => {
    const api = apiRef.current;
    const target = sessionsRef.current.find((s) => s.sessionId === sessionId);
    if (api && target && target.closedReason === null) {
      void api.close(sessionId);
    }
    dataReceiversRef.current.delete(sessionId);
    pendingOutputsRef.current.delete(sessionId);

    const remaining = sessionsRef.current.filter((s) => s.sessionId !== sessionId);
    setSessions(remaining);
    setActiveView((prev) => {
      if (prev.kind === 'terminal' && prev.sessionId === sessionId) {
        if (remaining.length > 0) {
          return { kind: 'terminal', sessionId: remaining[remaining.length - 1].sessionId };
        }
        return { kind: 'connect', prefillNodeId: target?.nodeId, prefillNonce: Date.now() };
      }
      return prev;
    });
    if (remaining.length === 0) {
      setSidebarOpen(false);
    }
  }, []);

  const handleSelectSession = useCallback((sessionId: string) => {
    setActiveView({ kind: 'terminal', sessionId });
    if (!isDesktopViewport()) {
      setSidebarOpen(false);
    }
  }, []);

  const handleNewConnection = useCallback(() => {
    setConnectError(undefined);
    setActiveView({ kind: 'connect', prefillNonce: Date.now() });
    if (!isDesktopViewport()) {
      setSidebarOpen(false);
    }
  }, []);

  const sidebarSummaries = useMemo(
    () =>
      sessions.map((s) => ({
        sessionId: s.sessionId,
        nodeId: s.nodeId,
        title: s.oscTitle ?? formatFallbackTitle(s.username, s.nodeId),
        tabNumber: s.tabNumber,
        closedReason: s.closedReason,
      })),
    [sessions],
  );

  if (urlHints.flow) {
    return (
      <div className="h-full w-full overflow-y-auto bg-[#0b1020] text-slate-100">
        <PasskeyFlowView
          hints={urlHints}
          hubOrigin={trustedHubOrigin}
          wasmApi={apiRef.current}
          wasmStatus={wasmStatus}
          wasmError={wasmError}
        />
      </div>
    );
  }

  return (
    <div className="flex h-full w-full overflow-hidden bg-[#0b1020] text-slate-100">
      {sessions.length > 0 && (
        <SessionSidebar
          open={sidebarOpen}
          sessions={sidebarSummaries}
          activeView={activeView}
          openingSiblingForNode={openingSiblingForNode}
          onCloseDrawer={() => setSidebarOpen(false)}
          onSelectSession={handleSelectSession}
          onNewSiblingForNode={(nodeId) => void handleNewSiblingForNode(nodeId)}
          onCloseSession={handleCloseTab}
          onNewConnection={handleNewConnection}
        />
      )}

      <main className="relative flex-1 min-w-0 h-full overflow-hidden">
        {sessions.map((s) => {
          const isActive = activeView.kind === 'terminal' && activeView.sessionId === s.sessionId;
          const displayTitle = s.oscTitle ?? formatFallbackTitle(s.username, s.nodeId);
          return (
            <div key={s.sessionId} className={isActive ? 'h-full w-full overflow-hidden' : 'hidden'}>
              <TerminalView
                isActive={isActive}
                nodeId={s.nodeId}
                title={displayTitle}
                tabNumber={s.tabNumber}
                sessionCount={sessions.length}
                sidebarOpen={sidebarOpen}
                openingSibling={openingSiblingForNode === s.nodeId}
                hostKey={s.hostKey}
                closedReason={s.closedReason}
                onBindDataReceiver={(cb) => bindDataReceiver(s.sessionId, cb)}
                onTitleChange={(rawTitle) => handleTitleChange(s.sessionId, rawTitle)}
                onWrite={(bytes) => handleWriteSession(s.sessionId, bytes)}
                onResize={(cols, rows) => handleResizeSession(s.sessionId, cols, rows)}
                onToggleSidebar={() => setSidebarOpen((v) => !v)}
                onNewSibling={() => void handleNewSiblingForNode(s.nodeId)}
                onDisconnect={() => handleDisconnectSession(s.sessionId)}
                onCloseTab={() => handleCloseTab(s.sessionId)}
                onNewConnection={handleNewConnection}
              />
            </div>
          );
        })}

        {activeView.kind === 'connect' && (
          <div className="h-full w-full overflow-y-auto">
            <ConnectPanel
              initialNodeId={activeView.prefillNodeId ?? urlHints.nodeId ?? ''}
              prefillNonce={activeView.prefillNonce}
              initialHints={urlHints}
              trustedHubOrigin={trustedHubOrigin}
              hubOriginLocked={hubOriginLocked}
              wasmApi={apiRef.current}
              wasmStatus={wasmStatus}
              wasmVersion={wasmVersion}
              wasmError={wasmError}
              connecting={connecting}
              connectError={connectError}
              pinnedKeys={pinnedKeys}
              sessionCount={sessions.length}
              onToggleSidebar={() => setSidebarOpen((v) => !v)}
              onConnect={handleConnect}
              onDeleteHostKey={handleDeleteHostKey}
              onClearAllHostKeys={handleClearAllHostKeys}
            />
          </div>
        )}
      </main>

      {modalState && <HostKeyModal state={modalState} />}
    </div>
  );
}

export default App;
