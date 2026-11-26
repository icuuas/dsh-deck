import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  DiagnosticLogEntry,
  DownloadProgress,
  FullOverviewPayload,
  StateTickPayload,
  ThemeMode,
} from '@shared/types';
import { DiagnosticsTab } from './components/DiagnosticsTab';
import { InstancesTab } from './components/InstancesTab';
import { PluginsSyncTab } from './components/PluginsSyncTab';
import { ProvidersKeysTab } from './components/ProvidersKeysTab';
import { SettingsTab } from './components/SettingsTab';
import { VpnChannelsTab } from './components/VpnChannelsTab';
import { invokeIpc, type ToastItem, type ToastKind } from './lib/ipc-client';
import './styles/theme.css';

type TabId = 'instances' | 'vpn' | 'providers' | 'plugins' | 'diagnostics' | 'settings';

const NAV_ITEMS: Array<{ id: TabId; label: string }> = [
  { id: 'instances', label: '实例总控台' },
  { id: 'vpn', label: 'VPN 通道池' },
  { id: 'providers', label: '供应商与 Key' },
  { id: 'plugins', label: '插件技能同步' },
  { id: 'diagnostics', label: '用量与诊断' },
  { id: 'settings', label: '系统设置' },
];

const THEME_LABELS: Record<ThemeMode, string> = {
  dark: '暗色',
  light: '亮色',
  system: '跟随系统',
};

function isFormControlFocused(): boolean {
  const el = document.activeElement;
  if (!el) return false;
  const tag = el.tagName;
  if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') {
    return true;
  }
  return el.getAttribute('contenteditable') === 'true';
}

function mergeTickIntoOverview(
  base: FullOverviewPayload,
  tick: StateTickPayload,
): FullOverviewPayload {
  return {
    ...base,
    instanceRuntimes: tick.instanceRuntimes,
    channelRuntimes: tick.channelRuntimes,
    mihomo: tick.mihomo,
    ipCollision: tick.ipCollision,
    timestamp: tick.timestamp,
    keys: base.keys.map((k) => {
      const nextRt = tick.keyRuntimes[k.id];
      return nextRt ? { ...k, runtime: nextRt } : k;
    }),
  };
}

function NavIcon({ id }: { id: TabId }) {
  switch (id) {
    case 'instances':
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
          <rect x="2" y="2.5" width="5" height="5" rx="1" />
          <rect x="9" y="2.5" width="5" height="5" rx="1" />
          <rect x="2" y="9" width="5" height="5" rx="1" />
          <rect x="9" y="9" width="5" height="5" rx="1" />
        </svg>
      );
    case 'vpn':
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
          <circle cx="8" cy="8" r="5.5" />
          <path d="M2.8 8h10.4M8 2.5c1.8 2 1.8 9 0 11M8 2.5c-1.8 2-1.8 9 0 11" />
        </svg>
      );
    case 'providers':
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
          <circle cx="5.5" cy="8" r="2.8" />
          <path d="M8.3 8H14M11.5 8v2.2M13.5 8v1.5" />
        </svg>
      );
    case 'plugins':
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
          <path d="M3 5h8M9 2.5L11.5 5 9 7.5M13 11H5M7 8.5L4.5 11 7 13.5" />
        </svg>
      );
    case 'diagnostics':
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
          <path d="M2 12.5h12M3 10l3-3.5 2.5 2 4.5-5" />
        </svg>
      );
    case 'settings':
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
          <circle cx="8" cy="8" r="2.3" />
          <path d="M8 2v1.6M8 12.4V14M2 8h1.6M12.4 8H14M3.8 3.8l1.1 1.1M11.1 11.1l1.1 1.1M12.2 3.8l-1.1 1.1M4.9 11.1l-1.1 1.1" />
        </svg>
      );
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('instances');
  const [overview, setOverview] = useState<FullOverviewPayload | null>(null);
  const [liveLogs, setLiveLogs] = useState<DiagnosticLogEntry[]>([]);
  const [downloadProgress, setDownloadProgress] = useState<DownloadProgress | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  // 防打断与不可见暂停缓冲区
  const latestOverviewRef = useRef<FullOverviewPayload | null>(null);
  const pendingFullRef = useRef<FullOverviewPayload | null>(null);
  const pendingTickRef = useRef<StateTickPayload | null>(null);
  const pendingLogsRef = useRef<DiagnosticLogEntry[]>([]);
  const pendingClearLogsRef = useRef(false);
  const pendingDownloadRef = useRef<DownloadProgress | null | undefined>(undefined);
  const pendingRenderRef = useRef(false);
  const focusOutTimerRef = useRef<number | null>(null);

  const clearLiveLogs = useCallback(() => {
    pendingLogsRef.current = [];
    pendingClearLogsRef.current = false;
    setLiveLogs([]);
  }, []);

  const notify = useCallback((kind: ToastKind, message: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-4), { id, kind, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3800);
  }, []);

  const flushPendingState = useCallback(() => {
    let nextOverview = pendingFullRef.current ?? latestOverviewRef.current;
    pendingFullRef.current = null;

    if (pendingTickRef.current && nextOverview) {
      nextOverview = mergeTickIntoOverview(nextOverview, pendingTickRef.current);
    }
    pendingTickRef.current = null;

    if (nextOverview && nextOverview !== latestOverviewRef.current) {
      latestOverviewRef.current = nextOverview;
      setOverview(nextOverview);
    }

    if (pendingClearLogsRef.current) {
      pendingClearLogsRef.current = false;
      setLiveLogs([]);
    }

    if (pendingLogsRef.current.length > 0) {
      const batch = pendingLogsRef.current.splice(0);
      setLiveLogs((prev) => [...prev, ...batch].slice(-500));
    }

    if (pendingDownloadRef.current !== undefined) {
      const prog = pendingDownloadRef.current;
      pendingDownloadRef.current = undefined;
      setDownloadProgress(prog);
    }

    pendingRenderRef.current = false;
  }, []);

  const scheduleOrFlush = useCallback(() => {
    if (document.hidden || isFormControlFocused()) {
      pendingRenderRef.current = true;
      return;
    }
    flushPendingState();
  }, [flushPendingState]);

  const refreshOverview = useCallback(async () => {
    try {
      const data = await invokeIpc('app:getOverview');
      setLoadError(null);
      latestOverviewRef.current = data;
      pendingFullRef.current = null;
      pendingTickRef.current = null;
      setOverview(data);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLoadError(msg);
      notify('danger', `加载控制台数据失败：${msg}`);
    }
  }, [notify]);

  // 主题同步（支持 dark / light / system）
  const configuredTheme: ThemeMode = overview?.general.theme ?? 'dark';
  useEffect(() => {
    const applyTheme = (): void => {
      if (configuredTheme === 'system') {
        const dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
        document.documentElement.dataset.theme = dark ? 'dark' : 'light';
      } else {
        document.documentElement.dataset.theme = configuredTheme;
      }
    };
    applyTheme();
    if (configuredTheme !== 'system') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (): void => applyTheme();
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [configuredTheme]);

  // 初始化拉取 + 订阅 4 条推送事件流 + 可见性与聚焦保护监听
  useEffect(() => {
    void refreshOverview();

    const bridge = window.dshDeck;
    const unsubs: Array<() => void> = [];
    if (bridge) {
      unsubs.push(
        bridge.onFullState((payload) => {
          pendingFullRef.current = payload;
          pendingTickRef.current = null;
          if (payload.recentLogs.length === 0) {
            pendingLogsRef.current = [];
            pendingClearLogsRef.current = true;
          }
          scheduleOrFlush();
        }),
      );
      unsubs.push(
        bridge.onStateTick((tick) => {
          pendingTickRef.current = tick;
          scheduleOrFlush();
        }),
      );
      unsubs.push(
        bridge.onLogBatch((entries) => {
          if (entries.length === 0) return;
          pendingLogsRef.current.push(...entries);
          if (pendingLogsRef.current.length > 500) {
            pendingLogsRef.current.splice(0, pendingLogsRef.current.length - 500);
          }
          scheduleOrFlush();
        }),
      );
      unsubs.push(
        bridge.onDownloadProgress((prog) => {
          pendingDownloadRef.current = prog;
          scheduleOrFlush();
        }),
      );
    }

    const onVisibilityChange = (): void => {
      if (!document.hidden && pendingRenderRef.current && !isFormControlFocused()) {
        flushPendingState();
      }
    };
    const onFocusIn = (): void => {
      if (focusOutTimerRef.current !== null) {
        window.clearTimeout(focusOutTimerRef.current);
        focusOutTimerRef.current = null;
      }
    };
    const onFocusOut = (): void => {
      if (focusOutTimerRef.current !== null) {
        window.clearTimeout(focusOutTimerRef.current);
      }
      focusOutTimerRef.current = window.setTimeout(() => {
        focusOutTimerRef.current = null;
        if (!document.hidden && !isFormControlFocused() && pendingRenderRef.current) {
          flushPendingState();
        }
      }, 80);
    };

    document.addEventListener('visibilitychange', onVisibilityChange);
    document.addEventListener('focusin', onFocusIn, true);
    document.addEventListener('focusout', onFocusOut, true);

    return () => {
      for (const unsub of unsubs) {
        unsub();
      }
      document.removeEventListener('visibilitychange', onVisibilityChange);
      document.removeEventListener('focusin', onFocusIn, true);
      document.removeEventListener('focusout', onFocusOut, true);
      if (focusOutTimerRef.current !== null) {
        window.clearTimeout(focusOutTimerRef.current);
      }
    };
  }, [refreshOverview, scheduleOrFlush, flushPendingState]);

  const handleCycleTheme = async (): Promise<void> => {
    if (!overview) return;
    const order: ThemeMode[] = ['dark', 'light', 'system'];
    const next = order[(order.indexOf(overview.general.theme) + 1) % order.length];
    try {
      await invokeIpc('app:updateSettings', { general: { theme: next } });
      await refreshOverview();
      notify('info', `已切换主题：${THEME_LABELS[next]}`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  const runningCount = useMemo(() => {
    if (!overview) return 0;
    return overview.instances.filter((i) => overview.instanceRuntimes[i.id]?.running).length;
  }, [overview]);

  return (
    <div className="deck-shell">
      {/* 顶栏全局状态胶囊 */}
      <header className="deck-topbar">
        <div className="topbar-brand">
          <span className="topbar-mark">DSH</span>
          <span>DSH Deck</span>
        </div>

        <div className="topbar-capsules">
          <button
            type="button"
            className="status-capsule"
            onClick={() => setActiveTab('vpn')}
            title="点击前往 VPN 通道与 Mihomo 内核控制"
          >
            <span
              className={`status-dot ${
                overview?.mihomo.running ? 'ok' : overview?.mihomo.error ? 'danger' : 'neutral'
              }`}
            />
            <span className="mono-num">
              Mihomo{' '}
              {overview?.mihomo.running
                ? `运行中${overview.mihomo.version ? ` ${overview.mihomo.version}` : ''}`
                : '未启动'}
            </span>
          </button>

          <button
            type="button"
            className="status-capsule"
            onClick={() => setActiveTab('vpn')}
          >
            <span
              className={`status-dot ${
                overview?.ipCollision.hasConflict
                  ? overview.ipCollision.guardMode === 'strict'
                    ? 'danger'
                    : 'warn'
                  : 'ok'
              }`}
            />
            <span>
              护栏：{overview?.network.ipCollisionGuard === 'strict' ? '严格' : '警告'} ·{' '}
              {overview?.ipCollision.hasConflict
                ? `碰撞 ${overview.ipCollision.collisions.length} 处`
                : '无碰撞'}
            </span>
          </button>

          <button
            type="button"
            className="status-capsule"
            onClick={() => setActiveTab('instances')}
          >
            <span className={`status-dot ${runningCount > 0 ? 'ok' : 'neutral'}`} />
            <span className="mono-num">
              实例 {runningCount} / {overview?.instances.length ?? 0}
            </span>
          </button>

          <span className="status-capsule">
            <span
              className={`status-dot ${overview?.dshDetect.primaryTakenOver ? 'ok' : 'neutral'}`}
            />
            <span>
              {overview?.dshDetect.primaryTakenOver ? '主端已接管' : '主端未接管'}
            </span>
          </span>

          <button
            type="button"
            className="status-capsule"
            onClick={() => void handleCycleTheme()}
            title="循环切换 暗色 / 亮色 / 跟随系统"
          >
            主题：{THEME_LABELS[configuredTheme]}
          </button>
        </div>
      </header>

      {/* 主体：紧凑左侧边栏 + 惰性页签内容区 */}
      <div className="deck-body">
        <aside className="deck-sidebar">
          <nav className="sidebar-nav" aria-label="主功能导航">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                onClick={() => setActiveTab(item.id)}
              >
                <NavIcon id={item.id} />
                <span>{item.label}</span>
              </button>
            ))}
          </nav>

          <div className="sidebar-footer mono-num">
            <div>
              API {overview?.network.mihomoApiHost ?? '127.0.0.1'}:
              {overview?.network.mihomoApiPort ?? 19098}
            </div>
            <div>
              通道 {overview?.vpnChannels.filter((c) => c.enabled).length ?? 0} · Key{' '}
              {overview?.keys.length ?? 0}
            </div>
          </div>
        </aside>

        <main className="deck-main">
          {!overview ? (
            <div className="panel">
              {loadError ? (
                <div>
                  <p className="text-danger" style={{ marginTop: 0 }}>
                    无法加载控制面板状态：{loadError}
                  </p>
                  <button type="button" className="btn btn-primary" onClick={() => void refreshOverview()}>
                    重试加载
                  </button>
                </div>
              ) : (
                <div className="text-secondary">正在初始化 DSH Deck 控制台...</div>
              )}
            </div>
          ) : (
            <>
              {activeTab === 'instances' && (
                <InstancesTab
                  overview={overview}
                  onRefresh={refreshOverview}
                  onNavigateTab={(tab) => setActiveTab(tab)}
                  notify={notify}
                />
              )}
              {activeTab === 'vpn' && (
                <VpnChannelsTab
                  overview={overview}
                  downloadProgress={downloadProgress}
                  onRefresh={refreshOverview}
                  notify={notify}
                />
              )}
              {activeTab === 'providers' && (
                <ProvidersKeysTab
                  overview={overview}
                  onRefresh={refreshOverview}
                  notify={notify}
                />
              )}
              {activeTab === 'plugins' && (
                <PluginsSyncTab overview={overview} notify={notify} />
              )}
              {activeTab === 'diagnostics' && (
                <DiagnosticsTab
                  overview={overview}
                  liveLogs={liveLogs}
                  onClearLiveLogs={clearLiveLogs}
                  notify={notify}
                />
              )}
              {activeTab === 'settings' && (
                <SettingsTab overview={overview} onRefresh={refreshOverview} notify={notify} />
              )}
            </>
          )}
        </main>
      </div>

      {/* 全局 Toast 提示 */}
      {toasts.length > 0 && (
        <div className="toast-stack" aria-live="polite">
          {toasts.map((t) => (
            <div key={t.id} className={`toast-item ${t.kind}`}>
              <span>{t.message}</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setToasts((prev) => prev.filter((item) => item.id !== t.id))}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
