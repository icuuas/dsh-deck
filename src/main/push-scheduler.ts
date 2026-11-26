/**
 * DSH Deck 主进程节流推流调度器（M5）
 *
 * 职责：
 * - stateTick：550ms 尾随节流，仅推送轻量高频运行态切片
 * - fullState：80ms 合并防抖，配置结构变更或日志清空时推送全量脱敏视图
 * - logBatch：300ms 批量推送（环形缓冲上限 200 条）
 * - downloadProgress：120ms 节流 + 终态（done/error）直通
 * - 托盘重建：800ms 防抖且独立于主窗口生命周期，带签名去重
 * - 窗口不可见/最小化/已销毁时暂停推流；恢复可见或加载完成时自动补推最新状态
 */
import type { EventEmitter } from 'node:events';
import {
  PUSH_LOG_BATCH_THROTTLE_MS,
  PUSH_STATE_TICK_THROTTLE_MS,
  TRAY_REFRESH_DEBOUNCE_MS,
} from '../shared/constants';
import type { IpcEventChannel, IpcEventMap } from '../shared/ipc';
import type {
  DiagnosticLogEntry,
  DownloadProgress,
  DshInstanceRuntime,
  FullOverviewPayload,
  StateTickPayload,
} from '../shared/types';

export interface PushWebContentsLike {
  isDestroyed(): boolean;
  send(channel: string, payload: unknown): void;
  on(event: 'did-finish-load', listener: () => void): unknown;
  removeListener?(event: 'did-finish-load', listener: () => void): unknown;
}

export interface PushTargetWindow {
  isDestroyed(): boolean;
  isVisible(): boolean;
  isMinimized(): boolean;
  webContents: PushWebContentsLike;
  on(
    event: 'show' | 'restore' | 'focus' | 'hide' | 'minimize' | 'closed',
    listener: () => void,
  ): unknown;
  removeListener?(
    event: 'show' | 'restore' | 'focus' | 'hide' | 'minimize' | 'closed',
    listener: () => void,
  ): unknown;
}

export interface PushSchedulerDeps {
  configStore: EventEmitter & {
    getConfig(): { instances: Array<{ id: string; name: string }> };
  };
  mihomoManager: EventEmitter;
  dshManager: EventEmitter & {
    getInstanceRuntimes(): Record<string, DshInstanceRuntime>;
    refreshInstanceProcesses?(forceTasklist?: boolean): Promise<void>;
  };
  buildOverview: () => FullOverviewPayload | Promise<FullOverviewPayload>;
  buildStateTick: () => StateTickPayload;
  onRefreshTray?: () => void;
  headlessMode?: boolean;
  timing?: {
    tickThrottleMs?: number;
    fullStateDebounceMs?: number;
    logBatchThrottleMs?: number;
    downloadThrottleMs?: number;
    trayDebounceMs?: number;
    processProbeIntervalMs?: number;
  };
}

const MAX_PENDING_LOG_BUFFER = 200;
const MAX_PENDING_DOWNLOAD_BUFFER = 50;
const DEFAULT_FULL_STATE_DEBOUNCE_MS = 80;
const DEFAULT_DOWNLOAD_THROTTLE_MS = 120;
const DEFAULT_PROCESS_PROBE_INTERVAL_MS = 2500;

export class PushScheduler {
  private readonly deps: PushSchedulerDeps;
  private readonly headlessMode: boolean;
  private readonly tickThrottleMs: number;
  private readonly fullStateDebounceMs: number;
  private readonly logBatchThrottleMs: number;
  private readonly downloadThrottleMs: number;
  private readonly trayDebounceMs: number;
  private readonly processProbeIntervalMs: number;

  private windowRef: PushTargetWindow | null = null;
  private pageLoaded = false;
  private windowHiddenByEvent = false;
  private disposed = false;

  private tickTimer: ReturnType<typeof setTimeout> | null = null;
  private fullStateTimer: ReturnType<typeof setTimeout> | null = null;
  private logBatchTimer: ReturnType<typeof setTimeout> | null = null;
  private downloadTimer: ReturnType<typeof setTimeout> | null = null;
  private trayTimer: ReturnType<typeof setTimeout> | null = null;
  private processProbeTimer: ReturnType<typeof setInterval> | null = null;

  private dirtyStateTick = false;
  private dirtyFullState = false;
  private pendingLogs: DiagnosticLogEntry[] = [];
  private pendingDownloads: DownloadProgress[] = [];
  private lastTraySignature = '';
  private overviewSeq = 0;

  private readonly windowCleanups: Array<() => void> = [];
  private readonly sourceCleanups: Array<() => void> = [];

  constructor(deps: PushSchedulerDeps) {
    this.deps = deps;
    this.headlessMode = Boolean(deps.headlessMode);
    this.tickThrottleMs = deps.timing?.tickThrottleMs ?? PUSH_STATE_TICK_THROTTLE_MS;
    this.fullStateDebounceMs = deps.timing?.fullStateDebounceMs ?? DEFAULT_FULL_STATE_DEBOUNCE_MS;
    this.logBatchThrottleMs = deps.timing?.logBatchThrottleMs ?? PUSH_LOG_BATCH_THROTTLE_MS;
    this.downloadThrottleMs = deps.timing?.downloadThrottleMs ?? DEFAULT_DOWNLOAD_THROTTLE_MS;
    this.trayDebounceMs = deps.timing?.trayDebounceMs ?? TRAY_REFRESH_DEBOUNCE_MS;
    this.processProbeIntervalMs =
      deps.timing?.processProbeIntervalMs ?? DEFAULT_PROCESS_PROBE_INTERVAL_MS;

    this.bindSourceListeners();
  }

  private bindSourceListeners(): void {
    const onStateChanged = (): void => {
      this.scheduleStateTick();
    };
    const onConfigChanged = (): void => {
      this.scheduleFullState();
      this.scheduleTrayRefresh();
    };
    const onLogsCleared = (): void => {
      this.pendingLogs = [];
      if (this.logBatchTimer) {
        clearTimeout(this.logBatchTimer);
        this.logBatchTimer = null;
      }
      this.scheduleFullState();
    };
    const onLog = (entry: DiagnosticLogEntry): void => {
      this.enqueueLog(entry);
      if (entry.source === 'gateway' || entry.source === 'probe') {
        this.scheduleStateTick();
      }
    };
    const onDshRuntimeChanged = (): void => {
      this.scheduleStateTick();
      this.scheduleTrayRefresh();
    };
    const onMihomoRuntimeChanged = (): void => {
      this.scheduleStateTick();
    };
    const onDownloadProgress = (progress: DownloadProgress): void => {
      this.handleDownloadProgress(progress);
    };

    const { configStore, mihomoManager, dshManager } = this.deps;

    configStore.on('state-changed', onStateChanged);
    configStore.on('config-changed', onConfigChanged);
    configStore.on('logs-cleared', onLogsCleared);
    configStore.on('log', onLog);
    mihomoManager.on('runtime-changed', onMihomoRuntimeChanged);
    mihomoManager.on('status-changed', onMihomoRuntimeChanged);
    mihomoManager.on('collision-changed', onMihomoRuntimeChanged);
    mihomoManager.on('download-progress', onDownloadProgress);
    dshManager.on('runtime-changed', onDshRuntimeChanged);

    this.sourceCleanups.push(
      () => configStore.removeListener('state-changed', onStateChanged),
      () => configStore.removeListener('config-changed', onConfigChanged),
      () => configStore.removeListener('logs-cleared', onLogsCleared),
      () => configStore.removeListener('log', onLog),
      () => mihomoManager.removeListener('runtime-changed', onMihomoRuntimeChanged),
      () => mihomoManager.removeListener('status-changed', onMihomoRuntimeChanged),
      () => mihomoManager.removeListener('collision-changed', onMihomoRuntimeChanged),
      () => mihomoManager.removeListener('download-progress', onDownloadProgress),
      () => dshManager.removeListener('runtime-changed', onDshRuntimeChanged),
    );
  }

  public attachWindow(win: PushTargetWindow, opts?: { initialPageLoaded?: boolean }): void {
    if (this.disposed) {
      return;
    }
    this.detachWindow();
    this.windowRef = win;
    this.pageLoaded = Boolean(opts?.initialPageLoaded);
    this.windowHiddenByEvent = false;

    const onVisibleResume = (): void => {
      this.windowHiddenByEvent = false;
      this.flushPendingOnVisible();
      this.ensureProcessProbeTimer();
    };
    const onFocusResume = (): void => {
      this.flushPendingOnVisible();
      this.ensureProcessProbeTimer();
    };
    const onHiddenPause = (): void => {
      this.windowHiddenByEvent = true;
      this.pauseWindowPushTimers();
      this.stopProcessProbeTimer();
    };
    const onClosed = (): void => {
      this.detachWindow();
    };
    const onDidFinishLoad = (): void => {
      if (this.windowRef !== win || this.disposed) return;
      this.pageLoaded = true;
      this.dirtyFullState = true;
      this.flushPendingOnVisible();
      this.ensureProcessProbeTimer();
    };

    win.on('show', onVisibleResume);
    win.on('restore', onVisibleResume);
    win.on('focus', onFocusResume);
    win.on('hide', onHiddenPause);
    win.on('minimize', onHiddenPause);
    win.on('closed', onClosed);
    win.webContents.on('did-finish-load', onDidFinishLoad);

    this.windowCleanups.push(
      () => win.removeListener?.('show', onVisibleResume),
      () => win.removeListener?.('restore', onVisibleResume),
      () => win.removeListener?.('focus', onFocusResume),
      () => win.removeListener?.('hide', onHiddenPause),
      () => win.removeListener?.('minimize', onHiddenPause),
      () => win.removeListener?.('closed', onClosed),
      () => win.webContents.removeListener?.('did-finish-load', onDidFinishLoad),
    );

    if (this.canPush()) {
      this.ensureProcessProbeTimer();
    }
  }

  public detachWindow(): void {
    for (const cleanup of this.windowCleanups.splice(0)) {
      try {
        cleanup();
      } catch {
        // 窗口或 webContents 已销毁时忽略监听卸载异常
      }
    }
    this.windowRef = null;
    this.pageLoaded = false;
    this.windowHiddenByEvent = false;
    this.pauseWindowPushTimers();
    this.stopProcessProbeTimer();
  }

  public canPush(): boolean {
    if (this.disposed || !this.windowRef) {
      return false;
    }
    if (this.windowRef.isDestroyed() || this.windowRef.webContents.isDestroyed()) {
      return false;
    }
    if (!this.pageLoaded) {
      return false;
    }
    if (this.headlessMode) {
      return !this.windowHiddenByEvent && !this.windowRef.isMinimized();
    }
    return this.windowRef.isVisible() && !this.windowRef.isMinimized();
  }

  private sendToWindow<K extends IpcEventChannel>(channel: K, payload: IpcEventMap[K]): boolean {
    if (!this.canPush() || !this.windowRef) {
      return false;
    }
    try {
      this.windowRef.webContents.send(channel, payload);
      return true;
    } catch {
      return false;
    }
  }

  private pauseWindowPushTimers(): void {
    if (this.tickTimer) {
      clearTimeout(this.tickTimer);
      this.tickTimer = null;
      this.dirtyStateTick = true;
    }
    if (this.fullStateTimer) {
      clearTimeout(this.fullStateTimer);
      this.fullStateTimer = null;
      this.dirtyFullState = true;
    }
    if (this.logBatchTimer) {
      clearTimeout(this.logBatchTimer);
      this.logBatchTimer = null;
    }
    if (this.downloadTimer) {
      clearTimeout(this.downloadTimer);
      this.downloadTimer = null;
    }
  }

  private ensureProcessProbeTimer(): void {
    if (this.disposed || this.processProbeTimer || this.processProbeIntervalMs <= 0) {
      return;
    }
    if (!this.canPush() || !this.deps.dshManager.refreshInstanceProcesses) {
      return;
    }
    this.processProbeTimer = setInterval(() => {
      if (!this.canPush()) {
        this.stopProcessProbeTimer();
        return;
      }
      void this.deps.dshManager.refreshInstanceProcesses?.(false).catch(() => undefined);
    }, this.processProbeIntervalMs);
  }

  private stopProcessProbeTimer(): void {
    if (this.processProbeTimer) {
      clearInterval(this.processProbeTimer);
      this.processProbeTimer = null;
    }
  }

  public scheduleStateTick(): void {
    if (this.disposed) return;
    if (!this.canPush()) {
      this.dirtyStateTick = true;
      return;
    }
    if (this.tickTimer) {
      this.dirtyStateTick = true;
      return;
    }
    this.dirtyStateTick = false;
    this.tickTimer = setTimeout(() => {
      this.tickTimer = null;
      if (!this.canPush()) {
        this.dirtyStateTick = true;
        return;
      }
      this.dirtyStateTick = false;
      try {
        this.sendToWindow('event:stateTick', this.deps.buildStateTick());
      } catch {
        // 忽略瞬时状态构建异常
      }
    }, this.tickThrottleMs);
  }

  public scheduleFullState(): void {
    if (this.disposed) return;
    if (!this.canPush()) {
      this.dirtyFullState = true;
      return;
    }
    if (this.fullStateTimer) {
      clearTimeout(this.fullStateTimer);
    }
    this.dirtyFullState = false;
    this.fullStateTimer = setTimeout(() => {
      this.fullStateTimer = null;
      void this.pushFullStateNow();
    }, this.fullStateDebounceMs);
  }

  private async pushFullStateNow(): Promise<void> {
    if (!this.canPush()) {
      this.dirtyFullState = true;
      return;
    }
    const seq = ++this.overviewSeq;
    try {
      const overview = await this.deps.buildOverview();
      if (this.disposed || seq !== this.overviewSeq) {
        return;
      }
      if (!this.canPush()) {
        this.dirtyFullState = true;
        return;
      }
      this.dirtyFullState = false;
      this.dirtyStateTick = false;
      this.sendToWindow('event:fullState', overview);
      if (overview.recentLogs.length > 0 && this.pendingLogs.length > 0) {
        const coveredIds = new Set(overview.recentLogs.map((l) => l.id));
        const maxRecentTs = overview.recentLogs.reduce((m, l) => Math.max(m, l.timestamp), 0);
        this.pendingLogs = this.pendingLogs.filter(
          (entry) => !coveredIds.has(entry.id) && entry.timestamp >= maxRecentTs,
        );
      }
    } catch {
      // 忽略构造快照期间瞬时异常，等待下一次刷新
    }
  }

  private enqueueLog(entry: DiagnosticLogEntry): void {
    if (this.disposed) return;
    this.pendingLogs.push(entry);
    if (this.pendingLogs.length > MAX_PENDING_LOG_BUFFER) {
      this.pendingLogs.splice(0, this.pendingLogs.length - MAX_PENDING_LOG_BUFFER);
    }

    if (!this.canPush()) {
      return;
    }
    if (!this.logBatchTimer) {
      this.logBatchTimer = setTimeout(() => {
        this.logBatchTimer = null;
        this.flushLogBatch();
      }, this.logBatchThrottleMs);
    }
  }

  private flushLogBatch(): void {
    if (this.pendingLogs.length === 0 || !this.canPush()) {
      return;
    }
    const batch = this.pendingLogs.splice(0);
    this.sendToWindow('event:logBatch', batch);
  }

  private enqueuePendingDownload(progress: DownloadProgress): void {
    const isTerminal = progress.stage === 'done' || progress.stage === 'error';
    if (!isTerminal) {
      for (let i = this.pendingDownloads.length - 1; i >= 0; i -= 1) {
        const item = this.pendingDownloads[i];
        if (item.taskId === progress.taskId && item.stage === progress.stage) {
          // 倒序查找同任务同非终态阶段原地更新，保留多任务交错合并与阶段顺序
          this.pendingDownloads[i] = progress;
          return;
        }
      }
    }
    this.pendingDownloads.push(progress);
    while (this.pendingDownloads.length > MAX_PENDING_DOWNLOAD_BUFFER) {
      // 超出缓冲上限时优先淘汰最早的非终态条目，保护 done/error 终态事件不被挤出
      const nonTerminalIdx = this.pendingDownloads.findIndex(
        (item) => item.stage !== 'done' && item.stage !== 'error',
      );
      if (nonTerminalIdx >= 0) {
        this.pendingDownloads.splice(nonTerminalIdx, 1);
      } else {
        this.pendingDownloads.shift();
      }
    }
  }

  private flushPendingDownloads(): void {
    if (this.pendingDownloads.length === 0 || !this.canPush()) {
      return;
    }
    const queued = this.pendingDownloads.splice(0);
    for (const item of queued) {
      this.sendToWindow('event:downloadProgress', item);
    }
  }

  private handleDownloadProgress(progress: DownloadProgress): void {
    if (this.disposed) return;

    const isTerminal = progress.stage === 'done' || progress.stage === 'error';
    if (isTerminal) {
      if (this.downloadTimer) {
        clearTimeout(this.downloadTimer);
        this.downloadTimer = null;
      }
      if (this.canPush()) {
        // 终态直通前先按序冲刷尚未发出的前置阶段，防止短耗时下载丢失中间阶段
        this.flushPendingDownloads();
        this.sendToWindow('event:downloadProgress', progress);
      } else {
        this.enqueuePendingDownload(progress);
      }
      return;
    }

    this.enqueuePendingDownload(progress);
    if (!this.canPush()) {
      return;
    }
    if (!this.downloadTimer) {
      this.downloadTimer = setTimeout(() => {
        this.downloadTimer = null;
        this.flushPendingDownloads();
      }, this.downloadThrottleMs);
    }
  }

  public flushPendingOnVisible(): void {
    if (!this.canPush()) {
      return;
    }
    if (this.dirtyFullState) {
      if (this.tickTimer) {
        clearTimeout(this.tickTimer);
        this.tickTimer = null;
      }
      this.dirtyStateTick = false;
      void this.pushFullStateNow().then(() => {
        if (this.pendingLogs.length > 0 && this.canPush()) {
          this.flushLogBatch();
        }
      });
    } else {
      if (this.dirtyStateTick) {
        this.dirtyStateTick = false;
        try {
          this.sendToWindow('event:stateTick', this.deps.buildStateTick());
        } catch {
          // 忽略瞬时状态构建异常，防止阻断后续日志与下载终态补推
        }
      }

      if (this.pendingLogs.length > 0) {
        this.flushLogBatch();
      }
    }

    if (this.pendingDownloads.length > 0) {
      if (this.downloadTimer) {
        clearTimeout(this.downloadTimer);
        this.downloadTimer = null;
      }
      this.flushPendingDownloads();
    }
  }

  private computeTraySignature(): string {
    const instances = this.deps.configStore.getConfig().instances;
    const runtimes = this.deps.dshManager.getInstanceRuntimes();
    return instances
      .map((inst) => `${inst.id}:${inst.name}:${runtimes[inst.id]?.running ? 1 : 0}`)
      .join('|');
  }

  public scheduleTrayRefresh(force = false): void {
    if (this.disposed || !this.deps.onRefreshTray) {
      return;
    }
    if (this.trayTimer) {
      clearTimeout(this.trayTimer);
    }
    this.trayTimer = setTimeout(() => {
      this.trayTimer = null;
      if (this.disposed) return;
      const sig = this.computeTraySignature();
      if (!force && sig === this.lastTraySignature) {
        return;
      }
      this.lastTraySignature = sig;
      this.deps.onRefreshTray?.();
    }, this.trayDebounceMs);
  }

  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.detachWindow();
    for (const cleanup of this.sourceCleanups.splice(0)) {
      cleanup();
    }
    if (this.trayTimer) {
      clearTimeout(this.trayTimer);
      this.trayTimer = null;
    }
    this.pendingLogs = [];
    this.pendingDownloads = [];
  }
}
