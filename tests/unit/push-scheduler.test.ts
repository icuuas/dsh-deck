import { EventEmitter } from 'node:events';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PushScheduler, type PushTargetWindow } from '../../src/main/push-scheduler';
import type {
  DiagnosticLogEntry,
  DownloadProgress,
  FullOverviewPayload,
  StateTickPayload,
} from '../../src/shared/types';

class MockWindow extends EventEmitter implements PushTargetWindow {
  public visible = true;
  public minimized = false;
  public destroyed = false;
  public sent: Array<{ channel: string; payload: unknown }> = [];
  public webContents = new (class extends EventEmitter {
    constructor(private readonly owner: MockWindow) {
      super();
    }
    public isDestroyed(): boolean {
      return this.owner.destroyed;
    }
    public send(channel: string, payload: unknown): void {
      this.owner.sent.push({ channel, payload });
    }
  })(this);

  public isDestroyed(): boolean {
    return this.destroyed;
  }
  public isVisible(): boolean {
    return this.visible;
  }
  public isMinimized(): boolean {
    return this.minimized;
  }
}

function makeDummyTick(ts = 1000): StateTickPayload {
  return {
    instanceRuntimes: {},
    channelRuntimes: {},
    keyRuntimes: {},
    mihomo: { running: false },
    ipCollision: {
      checkedAt: ts,
      guardMode: 'warn',
      hasConflict: false,
      collisions: [],
      ipOwnersMap: {},
    },
    timestamp: ts,
  };
}

function makeDummyOverview(ts = 1000): FullOverviewPayload {
  return {
    general: {
      theme: 'dark',
      closeToTray: true,
      launchAtStartup: false,
      language: 'zh-CN',
      autoStartInstancesOnLaunch: false,
      maxLogEntries: 500,
    },
    paths: {
      dshExe: '',
      primaryDshHome: '',
      primaryUserDataDir: '',
      mihomoExe: '',
      autoDetectDsh: true,
      autoDetectMihomo: true,
    },
    network: {
      mihomoApiHost: '127.0.0.1',
      mihomoApiPort: 19098,
      mihomoIsolationMode: 'single_core',
      githubMirrorPrefix: '',
      subscriptionProxyChannelId: '',
      ipCollisionGuard: 'warn',
      allowSharedDirectIp: true,
      autoProbeEgressOnStart: true,
      periodicEgressProbeSec: 0,
      delayTestUrl: 'http://www.gstatic.com/generate_204',
      delayTestTimeoutMs: 5000,
      gatewayRetryOnBusySse: true,
      gatewayRetryOnHttpTransient: false,
      gatewayRetryMaxAttempts: 15,
      gatewayRetryInitialDelayMs: 300,
      gatewayRetryMaxDelayMs: 2000,
      dshRetryMaxRetries: 30,
      dshRetryInitialDelayMs: 300,
      dshRetryMaxDelayMs: 2500,
      dshRetryIncludePiAiError: true,
    },
    instances: [],
    vpnChannels: [],
    subscriptions: [],
    clashProxies: [],
    residentialProxies: [],
    providers: [],
    keys: [],
    instanceRuntimes: {},
    channelRuntimes: {},
    mihomo: { running: false },
    dshDetect: {
      found: false,
      exePath: '',
      primaryDshHome: '',
      primaryDshHomeExists: false,
      primaryUserDataDir: '',
      primaryBackedUp: false,
      primaryTakenOver: false,
    },
    ipCollision: makeDummyTick(ts).ipCollision,
    recentLogs: [],
    timestamp: ts,
  };
}

describe('PushScheduler 节流推流与窗口可见性调度', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('550ms 尾随节流 stateTick，80ms 防抖 fullState，300ms 批量日志与 120ms/终态直通下载进度', async () => {
    const configStore = Object.assign(new EventEmitter(), {
      instances: [{ id: 'i1', name: '分身1' }],
      getConfig() {
        return { instances: this.instances };
      },
    });
    const mihomoManager = new EventEmitter();
    let runningState = false;
    const dshManager = Object.assign(new EventEmitter(), {
      getInstanceRuntimes: () => ({
        i1: {
          instanceId: 'i1',
          running: runningState,
          pids: [],
          gatewayListening: false,
          gatewayBaseUrl: 'http://127.0.0.1:19100/v1',
          ipDuplicate: false,
          ipDuplicateWith: [],
        },
      }),
    });

    const onRefreshTray = vi.fn();
    let tickCounter = 0;
    const scheduler = new PushScheduler({
      configStore,
      mihomoManager,
      dshManager,
      buildOverview: () => makeDummyOverview(++tickCounter),
      buildStateTick: () => makeDummyTick(++tickCounter),
      onRefreshTray,
    });

    const win = new MockWindow();
    scheduler.attachWindow(win, { initialPageLoaded: true });

    // 1. 连续触发 4 次 state-changed -> 550ms 内仅发送 1 次 event:stateTick
    configStore.emit('state-changed');
    mihomoManager.emit('runtime-changed');
    dshManager.emit('runtime-changed');
    configStore.emit('state-changed');
    expect(win.sent.filter((s) => s.channel === 'event:stateTick')).toHaveLength(0);

    await vi.advanceTimersByTimeAsync(550);
    expect(win.sent.filter((s) => s.channel === 'event:stateTick')).toHaveLength(1);

    // 2. 连续触发 2 次 config-changed -> 80ms 防抖合并为 1 次 event:fullState
    configStore.emit('config-changed');
    await vi.advanceTimersByTimeAsync(40);
    configStore.emit('config-changed');
    await vi.advanceTimersByTimeAsync(85);
    expect(win.sent.filter((s) => s.channel === 'event:fullState')).toHaveLength(1);

    // 3. 300ms 批量推送 logBatch
    const log1: DiagnosticLogEntry = { id: 'l1', timestamp: 1, level: 'info', source: 'system', message: 'a' };
    const log2: DiagnosticLogEntry = { id: 'l2', timestamp: 2, level: 'warn', source: 'gateway', message: 'b' };
    configStore.emit('log', log1);
    configStore.emit('log', log2);
    await vi.advanceTimersByTimeAsync(300);
    const batches = win.sent.filter((s) => s.channel === 'event:logBatch');
    expect(batches).toHaveLength(1);
    expect((batches[0].payload as DiagnosticLogEntry[]).map((x) => x.id)).toEqual(['l1', 'l2']);

    // 4. downloadProgress 120ms 节流与 done 终态直通
    const dl1: DownloadProgress = {
      taskId: 't1',
      stage: 'downloading',
      percent: 20,
      receivedBytes: 20,
      totalBytes: 100,
    };
    const dl2: DownloadProgress = {
      taskId: 't1',
      stage: 'downloading',
      percent: 60,
      receivedBytes: 60,
      totalBytes: 100,
    };
    mihomoManager.emit('download-progress', dl1);
    mihomoManager.emit('download-progress', dl2);
    await vi.advanceTimersByTimeAsync(120);
    const dlEvents = win.sent.filter((s) => s.channel === 'event:downloadProgress');
    expect(dlEvents).toHaveLength(1);
    expect((dlEvents[0].payload as DownloadProgress).percent).toBe(60);

    const dlDone: DownloadProgress = {
      taskId: 't1',
      stage: 'done',
      percent: 100,
      receivedBytes: 100,
      totalBytes: 100,
    };
    mihomoManager.emit('download-progress', dlDone);
    expect(win.sent.filter((s) => s.channel === 'event:downloadProgress')).toHaveLength(2);

    // 5. 托盘防抖 800ms 且签名去重（无窗态同样生效）
    win.destroyed = true;
    win.emit('closed');
    runningState = true;
    dshManager.emit('runtime-changed');
    await vi.advanceTimersByTimeAsync(800);
    expect(onRefreshTray).toHaveBeenCalledTimes(1);

    // 再次相同签名触发不应重复刷新托盘
    dshManager.emit('runtime-changed');
    await vi.advanceTimersByTimeAsync(800);
    expect(onRefreshTray).toHaveBeenCalledTimes(1);

    scheduler.dispose();
  });

  it('窗口隐藏或最小化期间暂停推流并在恢复可见时优先补推 fullState 与累积日志', async () => {
    const configStore = Object.assign(new EventEmitter(), {
      getConfig: () => ({ instances: [] }),
    });
    const mihomoManager = new EventEmitter();
    const dshManager = Object.assign(new EventEmitter(), {
      getInstanceRuntimes: () => ({}),
    });

    const scheduler = new PushScheduler({
      configStore,
      mihomoManager,
      dshManager,
      buildOverview: () => makeDummyOverview(999),
      buildStateTick: () => makeDummyTick(999),
    });

    const win = new MockWindow();
    scheduler.attachWindow(win);

    // 未 did-finish-load 前不推流
    configStore.emit('state-changed');
    await vi.advanceTimersByTimeAsync(600);
    expect(win.sent).toHaveLength(0);

    // did-finish-load 立即触发一次 fullState
    win.webContents.emit('did-finish-load');
    await vi.advanceTimersByTimeAsync(10);
    expect(win.sent.some((s) => s.channel === 'event:fullState')).toBe(true);
    win.sent = [];

    // 最小化暂停推流
    win.minimized = true;
    win.emit('minimize');
    configStore.emit('state-changed');
    configStore.emit('config-changed');
    configStore.emit('log', { id: 'm1', timestamp: 10, level: 'error', source: 'dsh', message: 'err' });
    await vi.advanceTimersByTimeAsync(1000);
    expect(win.sent).toHaveLength(0);

    // 恢复可见立即补推 fullState + logBatch（合并抑制重复 stateTick）
    win.minimized = false;
    win.emit('restore');
    await vi.advanceTimersByTimeAsync(10);
    expect(win.sent.filter((s) => s.channel === 'event:fullState')).toHaveLength(1);
    expect(win.sent.filter((s) => s.channel === 'event:logBatch')).toHaveLength(1);
    expect(win.sent.filter((s) => s.channel === 'event:stateTick')).toHaveLength(0);

    // 模拟 Electron closed 触发时 webContents 已被销毁抛出异常，detachWindow 必须安全容错
    win.webContents.removeListener = () => {
      throw new Error('Object has been destroyed');
    };
    win.destroyed = true;
    expect(() => win.emit('closed')).not.toThrow();
    expect(scheduler.canPush()).toBe(false);

    scheduler.dispose();
  });

  it('gateway/probe 日志联动 stateTick，全量快照去重 pendingLogs 且 buildStateTick 异常不阻断日志与下载终态', async () => {
    const configStore = Object.assign(new EventEmitter(), {
      getConfig: () => ({ instances: [] }),
    });
    const mihomoManager = new EventEmitter();
    const dshManager = Object.assign(new EventEmitter(), {
      getInstanceRuntimes: () => ({}),
    });

    const recentInOverview: DiagnosticLogEntry[] = [
      { id: 'hist-1', timestamp: 100, level: 'info', source: 'system', message: '历史1' },
    ];
    let shouldThrowTick = false;

    const scheduler = new PushScheduler({
      configStore,
      mihomoManager,
      dshManager,
      buildOverview: () => ({
        ...makeDummyOverview(200),
        recentLogs: recentInOverview,
      }),
      buildStateTick: () => {
        if (shouldThrowTick) {
          throw new Error('瞬时构建异常');
        }
        return makeDummyTick(200);
      },
    });

    const win = new MockWindow();
    scheduler.attachWindow(win);

    // 1. 无窗/未加载期间收到已涵盖在 recentLogs 中的历史日志与一条新日志
    configStore.emit('log', recentInOverview[0]);
    const newLog: DiagnosticLogEntry = {
      id: 'new-2',
      timestamp: 150,
      level: 'info',
      source: 'gateway',
      message: '网关请求完成',
    };
    configStore.emit('log', newLog);

    // did-finish-load 推送 fullState（含 hist-1）后，不应再重复推送 hist-1，仅推送未覆盖的 new-2
    win.webContents.emit('did-finish-load');
    await vi.advanceTimersByTimeAsync(10);
    expect(win.sent.filter((s) => s.channel === 'event:fullState')).toHaveLength(1);
    const logBatches = win.sent.filter((s) => s.channel === 'event:logBatch');
    expect(logBatches).toHaveLength(1);
    expect((logBatches[0].payload as DiagnosticLogEntry[]).map((x) => x.id)).toEqual(['new-2']);

    // 2. probe / gateway 来源日志触发 550ms stateTick
    win.sent = [];
    configStore.emit('log', {
      id: 'probe-1',
      timestamp: 210,
      level: 'info',
      source: 'probe',
      message: '出口探测完成',
    });
    await vi.advanceTimersByTimeAsync(550);
    expect(win.sent.filter((s) => s.channel === 'event:stateTick')).toHaveLength(1);

    // 3. 隐藏期 buildStateTick 抛错时恢复可见，不得阻断累积日志和下载终态补推
    win.sent = [];
    win.visible = false;
    win.emit('hide');
    shouldThrowTick = true;
    configStore.emit('state-changed');
    configStore.emit('log', {
      id: 'after-err-1',
      timestamp: 220,
      level: 'warn',
      source: 'dsh',
      message: '补推日志',
    });
    mihomoManager.emit('download-progress', {
      taskId: 'dl-err',
      stage: 'error',
      percent: 50,
      receivedBytes: 50,
      totalBytes: 100,
      error: '网络中断',
    });

    win.visible = true;
    expect(() => win.emit('show')).not.toThrow();
    expect(win.sent.filter((s) => s.channel === 'event:logBatch')).toHaveLength(1);
    expect(win.sent.filter((s) => s.channel === 'event:downloadProgress')).toHaveLength(1);

    scheduler.dispose();
  });

  it('120ms 节流窗口内快速切换下载阶段及终态时应按序冲刷所有阶段而不丢失', async () => {
    const configStore = Object.assign(new EventEmitter(), {
      getConfig: () => ({ instances: [] }),
    });
    const mihomoManager = new EventEmitter();
    const dshManager = Object.assign(new EventEmitter(), {
      getInstanceRuntimes: () => ({}),
    });

    const scheduler = new PushScheduler({
      configStore,
      mihomoManager,
      dshManager,
      buildOverview: () => makeDummyOverview(100),
      buildStateTick: () => makeDummyTick(100),
    });

    const win = new MockWindow();
    scheduler.attachWindow(win, { initialPageLoaded: true });

    // 同一 120ms 窗口内快速连跳多阶段并合并同阶段下载进度
    mihomoManager.emit('download-progress', {
      taskId: 'fast-1',
      stage: 'resolving',
      percent: 0,
      receivedBytes: 0,
      totalBytes: 0,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'fast-1',
      stage: 'downloading',
      percent: 20,
      receivedBytes: 20,
      totalBytes: 100,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'fast-1',
      stage: 'downloading',
      percent: 60,
      receivedBytes: 60,
      totalBytes: 100,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'fast-1',
      stage: 'verifying',
      percent: 100,
      receivedBytes: 100,
      totalBytes: 100,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'fast-1',
      stage: 'extracting',
      percent: 100,
      receivedBytes: 100,
      totalBytes: 100,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'fast-1',
      stage: 'done',
      percent: 100,
      receivedBytes: 100,
      totalBytes: 100,
    });

    const dlEvents = win.sent
      .filter((s) => s.channel === 'event:downloadProgress')
      .map((s) => s.payload as DownloadProgress);
    expect(dlEvents).toHaveLength(5);
    expect(dlEvents.map((e) => e.stage)).toEqual([
      'resolving',
      'downloading',
      'verifying',
      'extracting',
      'done',
    ]);
    expect(dlEvents[1].percent).toBe(60);

    scheduler.dispose();
  });

  it('verifying 后快速失败触发 error 终态时不得覆盖丢失 verifying', async () => {
    const configStore = Object.assign(new EventEmitter(), {
      getConfig: () => ({ instances: [] }),
    });
    const mihomoManager = new EventEmitter();
    const dshManager = Object.assign(new EventEmitter(), {
      getInstanceRuntimes: () => ({}),
    });

    const scheduler = new PushScheduler({
      configStore,
      mihomoManager,
      dshManager,
      buildOverview: () => makeDummyOverview(100),
      buildStateTick: () => makeDummyTick(100),
    });

    const win = new MockWindow();
    scheduler.attachWindow(win, { initialPageLoaded: true });

    mihomoManager.emit('download-progress', {
      taskId: 'err-1',
      stage: 'resolving',
      percent: 0,
      receivedBytes: 0,
      totalBytes: 0,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'err-1',
      stage: 'downloading',
      percent: 100,
      receivedBytes: 100,
      totalBytes: 100,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'err-1',
      stage: 'verifying',
      percent: 100,
      receivedBytes: 100,
      totalBytes: 100,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'err-1',
      stage: 'error',
      percent: 0,
      receivedBytes: 0,
      totalBytes: 0,
      message: 'SHA256 校验失败',
    });

    const dlEvents = win.sent
      .filter((s) => s.channel === 'event:downloadProgress')
      .map((s) => s.payload as DownloadProgress);
    expect(dlEvents.map((e) => e.stage)).toEqual([
      'resolving',
      'downloading',
      'verifying',
      'error',
    ]);

    scheduler.dispose();
  });

  it('headlessMode 模式下忽略平台 isVisible() 限制但严格保持未加载拦截、hide/minimize 暂停与关窗零推流开销', async () => {
    const configStore = Object.assign(new EventEmitter(), {
      getConfig: () => ({ instances: [] }),
    });
    const mihomoManager = new EventEmitter();
    const dshManager = Object.assign(new EventEmitter(), {
      getInstanceRuntimes: () => ({}),
    });

    const scheduler = new PushScheduler({
      configStore,
      mihomoManager,
      dshManager,
      headlessMode: true,
      buildOverview: () => makeDummyOverview(300),
      buildStateTick: () => makeDummyTick(300),
    });

    const win = new MockWindow();
    // 模拟无头平台 isVisible() 始终返回 false
    win.visible = false;
    scheduler.attachWindow(win);

    // 1. did-finish-load 前严格拦截
    expect(scheduler.canPush()).toBe(false);
    configStore.emit('state-changed');
    await vi.advanceTimersByTimeAsync(600);
    expect(win.sent).toHaveLength(0);

    // 2. did-finish-load 后即使 win.visible=false 也允许正常推流
    win.webContents.emit('did-finish-load');
    await vi.advanceTimersByTimeAsync(10);
    expect(scheduler.canPush()).toBe(true);
    expect(win.sent.some((s) => s.channel === 'event:fullState')).toBe(true);
    win.sent = [];

    mihomoManager.emit('download-progress', {
      taskId: 'hl-1',
      stage: 'resolving',
      percent: 0,
      receivedBytes: 0,
      totalBytes: 0,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'hl-1',
      stage: 'done',
      percent: 100,
      receivedBytes: 10,
      totalBytes: 10,
    });
    expect(
      win.sent
        .filter((s) => s.channel === 'event:downloadProgress')
        .map((s) => (s.payload as DownloadProgress).stage),
    ).toEqual(['resolving', 'done']);

    // 3. hide / minimize 事件暂停推流并缓冲，show 后补推
    win.sent = [];
    win.emit('hide');
    expect(scheduler.canPush()).toBe(false);
    mihomoManager.emit('download-progress', {
      taskId: 'hl-2',
      stage: 'verifying',
      percent: 100,
      receivedBytes: 10,
      totalBytes: 10,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'hl-2',
      stage: 'error',
      percent: 0,
      receivedBytes: 0,
      totalBytes: 0,
      message: '校验失败',
    });
    expect(win.sent).toHaveLength(0);

    win.emit('show');
    expect(scheduler.canPush()).toBe(true);
    expect(
      win.sent
        .filter((s) => s.channel === 'event:downloadProgress')
        .map((s) => (s.payload as DownloadProgress).stage),
    ).toEqual(['verifying', 'error']);

    // 4. 关窗销毁后零推流开销
    win.sent = [];
    win.destroyed = true;
    win.emit('closed');
    expect(scheduler.canPush()).toBe(false);
    configStore.emit('state-changed');
    mihomoManager.emit('download-progress', {
      taskId: 'hl-3',
      stage: 'done',
      percent: 100,
      receivedBytes: 1,
      totalBytes: 1,
    });
    await vi.advanceTimersByTimeAsync(700);
    expect(win.sent).toHaveLength(0);

    scheduler.dispose();
  });

  it('窗口不可见期间多 taskId 交错发送超 50 条进度事件时，不挤出早期任务的 done/error 终态且可合并同任务非终态', () => {
    const configStore = Object.assign(new EventEmitter(), {
      getConfig: () => ({ instances: [] }),
    });
    const mihomoManager = new EventEmitter();
    const dshManager = Object.assign(new EventEmitter(), {
      getInstanceRuntimes: () => ({}),
    });

    const scheduler = new PushScheduler({
      configStore,
      mihomoManager,
      dshManager,
      buildOverview: () => makeDummyOverview(100),
      buildStateTick: () => makeDummyTick(100),
    });

    const win = new MockWindow();
    win.visible = false;
    scheduler.attachWindow(win, { initialPageLoaded: true });

    // 1. 早期任务 A 发送 resolving 与 done，任务 E 发送 error
    mihomoManager.emit('download-progress', {
      taskId: 'task-a',
      stage: 'resolving',
      percent: 0,
      receivedBytes: 0,
      totalBytes: 0,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'task-a',
      stage: 'done',
      percent: 100,
      receivedBytes: 100,
      totalBytes: 100,
    });
    mihomoManager.emit('download-progress', {
      taskId: 'task-e',
      stage: 'error',
      percent: 0,
      receivedBytes: 0,
      totalBytes: 0,
      message: 'err',
    });

    // 2. 交错发送 task-b 与 task-c 各 20 次 downloading（应按 taskId+stage 合并为各 1 条）
    for (let i = 1; i <= 20; i += 1) {
      mihomoManager.emit('download-progress', {
        taskId: 'task-b',
        stage: 'downloading',
        percent: i * 4,
        receivedBytes: i * 4,
        totalBytes: 100,
      });
      mihomoManager.emit('download-progress', {
        taskId: 'task-c',
        stage: 'downloading',
        percent: i * 4,
        receivedBytes: i * 4,
        totalBytes: 100,
      });
    }

    // 3. 再发送 55 个独立任务的非终态进度以真正触发 >50 上限淘汰
    for (let k = 1; k <= 55; k += 1) {
      mihomoManager.emit('download-progress', {
        taskId: `extra-${k}`,
        stage: 'downloading',
        percent: 50,
        receivedBytes: 50,
        totalBytes: 100,
      });
    }

    expect(win.sent).toHaveLength(0);

    // 恢复可见后验证补推内容
    win.visible = true;
    win.emit('show');

    const pushed = win.sent
      .filter((s) => s.channel === 'event:downloadProgress')
      .map((s) => s.payload as DownloadProgress);
    expect(pushed.length).toBeLessThanOrEqual(50);
    expect(pushed.some((p) => p.taskId === 'task-a' && p.stage === 'done')).toBe(true);
    expect(pushed.some((p) => p.taskId === 'task-e' && p.stage === 'error')).toBe(true);

    scheduler.dispose();
  });
});
