import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import { DshManager } from '../../src/main/dsh-manager';
import { GatewayManager } from '../../src/main/gateway-manager';
import {
  createGatewayBridge,
  createNetworkBridge,
  isAllowedNavigation,
  isSafeExternalHttpUrl,
  isTrustedIpcSender,
  parseCliArgs,
  resolveMihomoDepsFromEnv,
} from '../../src/main/index';
import { buildStateTickPayload, registerIpcHandlers } from '../../src/main/ipc-handlers';
import { MihomoManager } from '../../src/main/mihomo-manager';
import { PushScheduler, type PushTargetWindow } from '../../src/main/push-scheduler';

const PROJECT_ROOT = path.resolve(__dirname, '../..');
const createdDirs: string[] = [];

function createSandboxDir(prefix: string): string {
  const base = path.join(PROJECT_ROOT, '.tmp-int-tests');
  fs.mkdirSync(base, { recursive: true });
  const dir = fs.mkdtempSync(path.join(base, prefix));
  createdDirs.push(dir);
  return dir;
}

class FakeWindow extends EventEmitter implements PushTargetWindow {
  public visible = true;
  public minimized = false;
  public destroyed = false;
  public pushed: Array<{ channel: string; payload: unknown }> = [];
  public webContents = new (class extends EventEmitter {
    constructor(private readonly owner: FakeWindow) {
      super();
    }
    public isDestroyed(): boolean {
      return this.owner.destroyed;
    }
    public send(channel: string, payload: unknown): void {
      this.owner.pushed.push({ channel, payload });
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

afterEach(() => {
  for (const dir of createdDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const base = path.join(PROJECT_ROOT, '.tmp-int-tests');
  if (fs.existsSync(base) && fs.readdirSync(base).length === 0) {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

describe('M5 主进程适配器装配、环境变量解析与全链路生命周期集成', () => {
  it('parseCliArgs / URL 导航白名单 / 外链协议安全解析正确', () => {
    expect(parseCliArgs(['app.exe', '--launch-instance=inst-abc', '--headless'])).toEqual({
      launchInstanceId: 'inst-abc',
      headless: true,
      showWindow: false,
    });
    expect(parseCliArgs(['app.exe', '--launch-instance', 'inst-2', '--show-window'])).toEqual({
      launchInstanceId: 'inst-2',
      headless: false,
      showWindow: true,
    });
    expect(parseCliArgs(['app.exe', '--launch-instance=bad\x00id']).launchInstanceId).toBeUndefined();

    const rendererRoot = path.resolve(PROJECT_ROOT, 'dist-renderer');
    const validFileUrl = `file:///${path.join(rendererRoot, 'index.html').replace(/\\/g, '/')}`;
    expect(isAllowedNavigation(validFileUrl, undefined, rendererRoot)).toBe(true);
    expect(isAllowedNavigation('file:///C:/Windows/System32/cmd.exe', undefined, rendererRoot)).toBe(false);
    expect(isAllowedNavigation('http://127.0.0.1:5173/index.html', 'http://127.0.0.1:5173', rendererRoot)).toBe(
      true,
    );
    expect(isAllowedNavigation('https://evil.example.com', 'http://127.0.0.1:5173', rendererRoot)).toBe(false);

    expect(isSafeExternalHttpUrl('https://github.com/MetaCubeX/mihomo')).toBe(true);
    expect(isSafeExternalHttpUrl('http://127.0.0.1:8080')).toBe(true);
    expect(isSafeExternalHttpUrl('file:///C:/Windows/win.ini')).toBe(false);
    expect(isSafeExternalHttpUrl('javascript:alert(1)')).toBe(false);
  });

  it('resolveMihomoDepsFromEnv 支持合法 JSON 注入并对非法 JSON/结构安全降级记录 warn 日志', () => {
    const warnings: string[] = [];
    const validEnv: NodeJS.ProcessEnv = {
      DSH_DECK_MIHOMO_RELEASE_URLS: JSON.stringify({
        apiUrl: 'http://127.0.0.1:18080/releases/latest',
        latestUrl: 'http://127.0.0.1:18080/latest',
      }),
      DSH_DECK_EGRESS_PROBE_SOURCES: JSON.stringify([
        { id: 'local-mock', url: 'http://127.0.0.1:18081/ip', timeoutMs: 2000 },
      ]),
      DSH_DECK_FAILOVER_TIMING: JSON.stringify({
        nodeCooldownMs: 5000,
        minSwitchIntervalMs: 1000,
      }),
    };

    const parsedValid = resolveMihomoDepsFromEnv(validEnv, (m) => warnings.push(m));
    expect(warnings).toHaveLength(0);
    expect(parsedValid.releaseUrls).toEqual({
      apiUrl: 'http://127.0.0.1:18080/releases/latest',
      latestUrl: 'http://127.0.0.1:18080/latest',
    });
    expect(parsedValid.egressSources).toEqual([
      { id: 'local-mock', url: 'http://127.0.0.1:18081/ip', timeoutMs: 2000 },
    ]);
    expect(parsedValid.failoverTiming).toEqual({
      nodeCooldownMs: 5000,
      minSwitchIntervalMs: 1000,
    });

    const invalidWarnings: string[] = [];
    const invalidEnv: NodeJS.ProcessEnv = {
      DSH_DECK_MIHOMO_RELEASE_URLS: '{not-valid-json',
      DSH_DECK_EGRESS_PROBE_SOURCES: JSON.stringify([{ id: '', url: 'ftp://bad', timeoutMs: -1 }]),
      DSH_DECK_FAILOVER_TIMING: JSON.stringify({ nodeCooldownMs: -50 }),
    };

    const parsedInvalid = resolveMihomoDepsFromEnv(invalidEnv, (m) => invalidWarnings.push(m));
    expect(parsedInvalid).toEqual({});
    expect(invalidWarnings.length).toBeGreaterThanOrEqual(3);
  });

  it('完整装配 ConfigStore + MihomoManager + GatewayManager + DshManager + PushScheduler + IPC 生命周期', async () => {
    const dataDir = createSandboxDir('lifecycle-');
    const store = new ConfigStore(dataDir);
    const mihomo = new MihomoManager(store);
    const gateway = new GatewayManager({
      configStore: store,
      getChannelProxyUrl: (id) => mihomo.getChannelProxyUrl(id),
      onChannelNetworkFailure: async (id, err) => {
        await mihomo.reportChannelNetworkFailure(id, err);
      },
      onChannelSuccess: (id) => mihomo.reportChannelSuccess(id),
    });

    const gatewayBridge = createGatewayBridge(gateway);
    const networkBridge = createNetworkBridge(mihomo, store);
    const dsh = new DshManager({
      store,
      gatewayBridge,
      networkBridge,
    });

    const handlers = new Map<string, (ev: IpcMainInvokeEvent, ...args: unknown[]) => Promise<unknown>>();
    const reg = registerIpcHandlers({
      ipcMain: {
        handle: (c, fn) => handlers.set(c, fn),
        removeHandler: (c) => handlers.delete(c),
      },
      configStore: store,
      mihomoManager: mihomo,
      gatewayManager: gateway,
      dshManager: dsh,
      selectFileOrDirectory: async () => ({ canceled: true, paths: [] }),
      copyText: () => ({ copied: true }),
      getAppInfo: () => ({ version: '0.1.0', electron: '45.5.0', node: '24.0.0', dataDir }),
    });

    const scheduler = new PushScheduler({
      configStore: store,
      mihomoManager: mihomo,
      dshManager: dsh,
      buildOverview: () =>
        (handlers.get('app:getOverview')!({} as IpcMainInvokeEvent) as Promise<{ data: any }>).then(
          (r) => r.data,
        ),
      buildStateTick: () =>
        buildStateTickPayload({
          configStore: store,
          mihomoManager: mihomo,
          gatewayManager: gateway,
          dshManager: dsh,
        }),
      timing: {
        tickThrottleMs: 30,
        fullStateDebounceMs: 20,
        logBatchThrottleMs: 20,
        trayDebounceMs: 30,
        processProbeIntervalMs: 0,
      },
    });

    const fakeWin = new FakeWindow();
    scheduler.attachWindow(fakeWin, { initialPageLoaded: true });

    // 验证 DshNetworkBridge.ensureStarted 捕获 Mihomo 未找到内核异常并返回 { running: false }
    const startCheck = await networkBridge.ensureStarted!();
    expect(startCheck.running).toBe(false);
    expect(startCheck.reason).toBeTruthy();

    // 验证通过配置创建供应商与动态端口 0 网关并映射 DshGatewayBridge.getListenerStatus
    const ev = {} as IpcMainInvokeEvent;
    const provRes = (await handlers.get('provider:upsert')!(ev, {
      name: 'TestProvider',
      baseUrl: 'https://api.example.com/v1',
      models: [{ id: 'gpt-4o', name: 'gpt-4o' }],
      enabled: true,
    })) as { ok: boolean; data: { id: string } };
    expect(provRes.ok).toBe(true);

    await store.updateConfig((draft) => {
      draft.instances.push({
        id: 'inst-gw-test',
        index: 1,
        name: '网关测试分身',
        isPrimary: false,
        dshHome: path.join(dataDir, 'dsh-1'),
        userDataDir: path.join(dataDir, 'ud-1'),
        createMode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 0,
        proxyMode: 'direct',
        autoBypassSystemProxy: true,
        providerId: provRes.data.id,
        keyScheduleMode: 'exclusive',
        keyPoolIds: [],
        syncPrimaryProfile: false,
        colorBadge: '#2EA8E6',
        createdAt: Date.now(),
      });
    });

    const gwInfo = await gatewayBridge.ensureInstanceGateway('inst-gw-test');
    expect(gwInfo.port).toBeGreaterThan(0);

    const listenerStatus = gatewayBridge.getListenerStatus!('inst-gw-test');
    expect(listenerStatus.listening).toBe(true);
    expect(listenerStatus.port).toBe(gwInfo.port);

    // 验证 StateTick 合并了实例网关监听状态
    const tick = buildStateTickPayload({
      configStore: store,
      mihomoManager: mihomo,
      gatewayManager: gateway,
      dshManager: dsh,
    });
    expect(tick.instanceRuntimes['inst-gw-test']?.gatewayListening).toBe(true);
    expect(tick.instanceRuntimes['inst-gw-test']?.gatewayBaseUrl).toBe(gwInfo.baseUrl);
    expect(tick.instanceRuntimes['inst-gw-test']?.gatewayBaseUrl).toContain(`:${gwInfo.port}`);

    // 验证关窗销毁渲染窗口不会销毁底层服务，仅 detatch 推流
    fakeWin.destroyed = true;
    fakeWin.emit('closed');
    expect(gatewayBridge.getListenerStatus!('inst-gw-test').listening).toBe(true);

    // 等待防抖收尾并安全释放全部服务
    await new Promise((r) => setTimeout(r, 60));
    reg.dispose();
    scheduler.dispose();
    await gateway.dispose();
    await mihomo.dispose();
    await dsh.dispose();
    await store.dispose();
  });

  it('isTrustedIpcSender 严格拦截空 senderFrame/空 URL，且 direct 模式防撞 IP 不受无关 VPN 通道碰撞误杀', async () => {
    const rendererRoot = path.resolve(PROJECT_ROOT, 'dist-renderer');
    const validFileUrl = `file:///${path.join(rendererRoot, 'index.html').replace(/\\/g, '/')}`;
    const fakeWebContents = {};
    const fakeMainWindow = { isDestroyed: () => false, webContents: fakeWebContents };

    expect(
      isTrustedIpcSender(
        { sender: fakeWebContents, senderFrame: { url: validFileUrl } },
        fakeMainWindow,
        undefined,
        rendererRoot,
      ),
    ).toBe(true);
    expect(
      isTrustedIpcSender(
        { sender: fakeWebContents, senderFrame: null },
        fakeMainWindow,
        undefined,
        rendererRoot,
      ),
    ).toBe(false);
    expect(
      isTrustedIpcSender(
        { sender: fakeWebContents, senderFrame: { url: '' } },
        fakeMainWindow,
        undefined,
        rendererRoot,
      ),
    ).toBe(false);
    expect(
      isTrustedIpcSender(
        { sender: {}, senderFrame: { url: validFileUrl } },
        fakeMainWindow,
        undefined,
        rendererRoot,
      ),
    ).toBe(false);

    const dataDir = createSandboxDir('collision-direct-');
    const store = new ConfigStore(dataDir);
    const mihomo = new MihomoManager(store);
    const gateway = new GatewayManager({ configStore: store });

    await store.updateConfig((draft) => {
      draft.network.ipCollisionGuard = 'strict';
      draft.network.allowSharedDirectIp = true;
      draft.network.autoProbeEgressOnStart = false;
      draft.vpnChannels.push(
        {
          id: 'ch-a',
          index: 1,
          name: '通道A',
          enabled: true,
          listenHost: '127.0.0.2',
          listenPort: 27901,
          selectedNodeName: 'N1',
          fallbackNodeNames: [],
          autoRegionFallback: true,
          autoFailoverEnabled: true,
          failoverThreshold: 3,
        },
        {
          id: 'ch-b',
          index: 2,
          name: '通道B',
          enabled: true,
          listenHost: '127.0.0.3',
          listenPort: 27902,
          selectedNodeName: 'N2',
          fallbackNodeNames: [],
          autoRegionFallback: true,
          autoFailoverEnabled: true,
          failoverThreshold: 3,
        },
      );
      draft.instances.push({
        id: 'inst-direct-safe',
        index: 1,
        name: '直连分身',
        isPrimary: false,
        dshHome: path.join(dataDir, 'dsh-direct'),
        userDataDir: path.join(dataDir, 'ud-direct'),
        createMode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 0,
        proxyMode: 'direct',
        autoBypassSystemProxy: true,
        providerId: '',
        keyScheduleMode: 'exclusive',
        keyPoolIds: [],
        syncPrimaryProfile: false,
        colorBadge: '#2EA8E6',
        createdAt: Date.now(),
      });
    });

    // 场景 A：ch-a 与 ch-b 撞 IP (203.0.113.88)，而直连出口是完全不同的 203.0.113.10
    store.setChannelEgress('ch-a', {
      ok: true,
      ip: '203.0.113.88',
      source: 'mock',
      latencyMs: 10,
      via: 'proxy',
      probedAt: Date.now(),
    });
    store.setChannelEgress('ch-b', {
      ok: true,
      ip: '203.0.113.88',
      source: 'mock',
      latencyMs: 10,
      via: 'proxy',
      probedAt: Date.now(),
    });
    store.setDirectEgress({
      ok: true,
      ip: '203.0.113.10',
      source: 'mock',
      latencyMs: 10,
      via: 'direct',
      probedAt: Date.now(),
    });

    const networkBridge = createNetworkBridge(mihomo, store);
    const directRes = await networkBridge.checkIpCollision!(undefined, 'direct');
    expect(directRes.hasConflict).toBe(false);
    expect(directRes.conflicts).toEqual([]);

    // 场景 B：直连出口探测为 203.0.113.88（真正与 VPN 通道撞 IP），此时应准确检出冲突
    store.setDirectEgress({
      ok: true,
      ip: '203.0.113.88',
      source: 'mock',
      latencyMs: 10,
      via: 'direct',
      probedAt: Date.now(),
    });
    const collidedRes = await networkBridge.checkIpCollision!(undefined, 'direct');
    expect(collidedRes.hasConflict).toBe(true);
    expect(collidedRes.conflicts[0]?.ip).toBe('203.0.113.88');

    // 场景 C：无有效直连 IP 时（探测失败）不误报冲突
    store.setDirectEgress({
      ok: false,
      ip: '',
      source: 'mock',
      latencyMs: 10,
      via: 'direct',
      probedAt: Date.now(),
      error: 'offline',
    });
    vi.spyOn(mihomo, 'probeDirectEgress').mockResolvedValueOnce({
      ok: false,
      ip: '',
      source: 'mock',
      latencyMs: 10,
      via: 'direct',
      probedAt: Date.now(),
      error: 'offline',
    });
    const noDirectRes = await networkBridge.checkIpCollision!(undefined, 'direct');
    expect(noDirectRes.hasConflict).toBe(false);

    await gateway.dispose();
    await mihomo.dispose();
    await store.dispose();
  });
});
