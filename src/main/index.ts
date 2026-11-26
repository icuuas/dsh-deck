/**
 * DSH Deck 主进程入口（M5）
 *
 * 职责：
 * - 单实例锁与 CLI 参数解析（--launch-instance=<id> 托盘静默拉起实例 / 无参数唤起或重建主窗口）
 * - 严格兼容 DSH_DECK_DATA_DIR 沙箱数据目录隔离
 * - 装配 ConfigStore、MihomoManager、GatewayManager、WinNative 与 DshManager 跨模块适配器
 * - BrowserWindow 安全加固（contextIsolation/sandbox/CSP/外链白名单拦截/权限拒绝）
 * - 系统托盘常驻与关窗销毁 BrowserWindow 零渲染开销
 * - 安全退出（仅释放本进程服务及本次自启的非主端沙箱实例，绝不触碰外部进程或真实 .dsh）
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  app,
  BrowserWindow,
  clipboard,
  dialog,
  Menu,
  nativeImage,
  session,
  shell,
  Tray,
  type MenuItemConstructorOptions,
  type NativeImage,
} from 'electron';
import type { AppConfig, DshInstance, EgressProbeResult } from '../shared/types';
import { ConfigStore } from './config-store';
import {
  DshManager,
  type DshGatewayBridge,
  type DshNetworkBridge,
} from './dsh-manager';
import { GatewayManager } from './gateway-manager';
import {
  buildFullOverviewPayload,
  buildStateTickPayload,
  registerIpcHandlers,
} from './ipc-handlers';
import {
  type EgressSourceDef,
  MihomoManager,
  type MihomoManagerDeps,
} from './mihomo-manager';
import { PushScheduler } from './push-scheduler';
import { createWinNative } from './win-native';

export interface ParsedCliArgs {
  launchInstanceId?: string;
  headless: boolean;
  showWindow: boolean;
}

const CTRL_CHARS_RE = /[\x00-\x1f\x7f]/;

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  let launchInstanceId: string | undefined;
  let headless = false;
  let showWindow = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (typeof arg !== 'string') continue;

    if (arg === '--headless') {
      headless = true;
      continue;
    }
    if (arg === '--show-window') {
      showWindow = true;
      continue;
    }
    if (arg.startsWith('--launch-instance=')) {
      const val = arg.slice('--launch-instance='.length).trim();
      if (val && val.length <= 128 && !CTRL_CHARS_RE.test(val)) {
        launchInstanceId = val;
      }
      continue;
    }
    if (arg === '--launch-instance' && i + 1 < argv.length) {
      const next = argv[i + 1]?.trim();
      if (next && !next.startsWith('-') && next.length <= 128 && !CTRL_CHARS_RE.test(next)) {
        launchInstanceId = next;
        i += 1;
      }
    }
  }

  return { launchInstanceId, headless, showWindow };
}

export function isAllowedNavigation(
  targetUrl: string,
  devUrl: string | undefined,
  rendererRoot = path.resolve(__dirname, '../dist-renderer'),
): boolean {
  try {
    const parsed = new URL(targetUrl);
    if (devUrl) {
      const devOrigin = new URL(devUrl).origin;
      if (parsed.origin === devOrigin) {
        return true;
      }
    }
    if (parsed.protocol === 'file:') {
      const resolvedRoot = path.resolve(rendererRoot);
      const targetPath = path.resolve(fileURLToPath(parsed));
      const normalizedRoot =
        process.platform === 'win32' ? resolvedRoot.toLowerCase() : resolvedRoot;
      const normalizedTarget =
        process.platform === 'win32' ? targetPath.toLowerCase() : targetPath;
      const rel = path.relative(normalizedRoot, normalizedTarget);
      return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
    }
    return false;
  } catch {
    return false;
  }
}

export function isSafeExternalHttpUrl(targetUrl: string): boolean {
  try {
    const parsed = new URL(targetUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function isTrustedIpcSender(
  event: { sender?: unknown; senderFrame?: { url?: string } | null },
  mainWindow: { isDestroyed(): boolean; webContents: unknown } | null,
  devUrl?: string,
  rendererRoot?: string,
): boolean {
  if (!mainWindow || mainWindow.isDestroyed()) return false;
  if (event.sender !== mainWindow.webContents) return false;
  if (!event.senderFrame || !event.senderFrame.url) return false;
  return isAllowedNavigation(event.senderFrame.url, devUrl, rendererRoot);
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

export function resolveMihomoDepsFromEnv(
  env: NodeJS.ProcessEnv,
  logWarn?: (msg: string) => void,
): Pick<MihomoManagerDeps, 'releaseUrls' | 'egressSources' | 'failoverTiming'> {
  const out: Pick<MihomoManagerDeps, 'releaseUrls' | 'egressSources' | 'failoverTiming'> = {};

  const rawReleaseUrls = env.DSH_DECK_MIHOMO_RELEASE_URLS?.trim();
  if (rawReleaseUrls) {
    try {
      const parsed: unknown = JSON.parse(rawReleaseUrls);
      if (!isPlainRecord(parsed)) {
        logWarn?.('环境变量 DSH_DECK_MIHOMO_RELEASE_URLS 必须是 JSON 对象，已忽略');
      } else {
        const releaseUrls: NonNullable<MihomoManagerDeps['releaseUrls']> = {};
        let valid = false;
        for (const key of ['apiUrl', 'latestUrl', 'expandedAssetsBaseUrl'] as const) {
          const val = parsed[key];
          if (val === undefined) continue;
          if (typeof val === 'string' && val.trim() && isSafeExternalHttpUrl(val.trim())) {
            releaseUrls[key] = val.trim();
            valid = true;
          } else {
            logWarn?.(`DSH_DECK_MIHOMO_RELEASE_URLS.${key} 不是合法 HTTP(S) URL，已忽略该字段`);
          }
        }
        if (valid) {
          out.releaseUrls = releaseUrls;
        }
      }
    } catch (err) {
      logWarn?.(
        `解析 DSH_DECK_MIHOMO_RELEASE_URLS 失败，已安全忽略：${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const rawEgressSources = env.DSH_DECK_EGRESS_PROBE_SOURCES?.trim();
  if (rawEgressSources) {
    try {
      const parsed: unknown = JSON.parse(rawEgressSources);
      if (!Array.isArray(parsed)) {
        logWarn?.('环境变量 DSH_DECK_EGRESS_PROBE_SOURCES 必须是 JSON 数组，已忽略');
      } else {
        const sources: EgressSourceDef[] = [];
        for (const item of parsed) {
          if (!isPlainRecord(item)) continue;
          const id = typeof item.id === 'string' ? item.id.trim() : '';
          const url = typeof item.url === 'string' ? item.url.trim() : '';
          const timeoutMs = item.timeoutMs;
          if (
            id &&
            url &&
            isSafeExternalHttpUrl(url) &&
            typeof timeoutMs === 'number' &&
            Number.isFinite(timeoutMs) &&
            timeoutMs > 0
          ) {
            sources.push({ id, url, timeoutMs: Math.floor(timeoutMs) });
          }
        }
        if (sources.length > 0) {
          out.egressSources = sources;
        } else {
          logWarn?.('环境变量 DSH_DECK_EGRESS_PROBE_SOURCES 无有效探测源条目，已忽略');
        }
      }
    } catch (err) {
      logWarn?.(
        `解析 DSH_DECK_EGRESS_PROBE_SOURCES 失败，已安全忽略：${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const rawFailoverTiming = env.DSH_DECK_FAILOVER_TIMING?.trim();
  if (rawFailoverTiming) {
    try {
      const parsed: unknown = JSON.parse(rawFailoverTiming);
      if (!isPlainRecord(parsed)) {
        logWarn?.('环境变量 DSH_DECK_FAILOVER_TIMING 必须是 JSON 对象，已忽略');
      } else {
        const timing: NonNullable<MihomoManagerDeps['failoverTiming']> = {};
        let valid = false;
        for (const key of [
          'nodeCooldownMs',
          'minSwitchIntervalMs',
          'degradedBackoffMs',
          'delayThresholdMs',
        ] as const) {
          const val = parsed[key];
          if (val === undefined) continue;
          if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
            timing[key] = Math.floor(val);
            valid = true;
          } else {
            logWarn?.(`DSH_DECK_FAILOVER_TIMING.${key} 必须是非负数字，已忽略该字段`);
          }
        }
        if (valid) {
          out.failoverTiming = timing;
        }
      }
    } catch (err) {
      logWarn?.(
        `解析 DSH_DECK_FAILOVER_TIMING 失败，已安全忽略：${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return out;
}

export function createGatewayBridge(gatewayManager: GatewayManager): DshGatewayBridge {
  return {
    ensureInstanceGateway: (instanceId) => gatewayManager.ensureInstanceGateway(instanceId),
    stopInstanceGateway: (instanceId) => gatewayManager.stopInstanceGateway(instanceId),
    getListenerStatus: (instanceId) => {
      const st = gatewayManager.getInstanceGatewayStatus(instanceId);
      return {
        listening: st.gatewayListening,
        host: st.host,
        port: st.port,
        error: st.gatewayError,
      };
    },
  };
}

export function createNetworkBridge(
  mihomoManager: MihomoManager,
  configStore: ConfigStore,
): DshNetworkBridge {
  return {
    ensureStarted: async () => {
      try {
        const status = await mihomoManager.ensureStarted();
        return { running: status.running, reason: status.error };
      } catch (err) {
        return {
          running: false,
          reason: err instanceof Error ? err.message : String(err),
        };
      }
    },
    getChannelProxyUrl: (channelId) => mihomoManager.getChannelProxyUrl(channelId),
    checkIpCollision: async (channelId, proxyMode) => {
      if (proxyMode === 'custom') {
        return { hasConflict: false, conflicts: [] };
      }

      const cfg = configStore.getConfig();
      const rt = configStore.getRuntimeState();

      if (proxyMode === 'vpn_channel' && channelId) {
        const cached = rt.channelEgress[channelId];
        if (cfg.network.autoProbeEgressOnStart || !cached?.ok) {
          await mihomoManager.probeChannelEgress(channelId).catch(() => undefined);
        }
        const state = mihomoManager.checkIpCollision(channelId);
        const conflicts = state.collisions.filter(
          (c) => c.severity === 'conflict' && c.ownerIds.includes(channelId),
        );
        return {
          hasConflict: conflicts.length > 0,
          conflicts: conflicts.map((c) => ({ ip: c.ip, ownerNames: c.ownerNames })),
        };
      }

      if (proxyMode === 'direct') {
        const cachedDirect = rt.directEgress;
        if (cfg.network.autoProbeEgressOnStart || !cachedDirect?.ok) {
          await mihomoManager.probeDirectEgress().catch(() => undefined);
        }
        const directEgress = configStore.getRuntimeState().directEgress;
        const directIp = directEgress?.ok ? directEgress.ip : '';
        if (!directIp) {
          return { hasConflict: false, conflicts: [] };
        }
        const state = mihomoManager.checkIpCollision();
        const conflicts = state.collisions.filter(
          (c) => c.severity === 'conflict' && c.ip === directIp,
        );
        return {
          hasConflict: conflicts.length > 0,
          conflicts: conflicts.map((c) => ({ ip: c.ip, ownerNames: c.ownerNames })),
        };
      }

      return { hasConflict: false, conflicts: [] };
    },
    probeInstanceEgress: async (instance: DshInstance): Promise<EgressProbeResult | undefined> => {
      if (instance.proxyMode === 'vpn_channel' && instance.vpnChannelId) {
        return mihomoManager.probeChannelEgress(instance.vpnChannelId);
      }
      if (instance.proxyMode === 'direct') {
        return mihomoManager.probeDirectEgress();
      }
      return undefined;
    },
    probeChannelEgress: (channelId) => mihomoManager.probeChannelEgress(channelId),
  };
}

function createFallbackTrayImage(): NativeImage {
  const size = 16;
  const buf = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const idx = (y * size + x) * 4;
      const border = x === 0 || y === 0 || x === size - 1 || y === size - 1;
      if (border) {
        buf[idx] = 0x1e;
        buf[idx + 1] = 0x3a;
        buf[idx + 2] = 0x5f;
        buf[idx + 3] = 0xff;
      } else {
        buf[idx] = 0x2e;
        buf[idx + 1] = 0xa8;
        buf[idx + 2] = 0xe6;
        buf[idx + 3] = 0xff;
      }
    }
  }
  return nativeImage.createFromBuffer(buf, { width: size, height: size });
}

function resolveTrayIcon(): NativeImage {
  const candidates = [
    process.resourcesPath ? path.join(process.resourcesPath, 'tray.ico') : '',
    path.resolve(__dirname, '../build/tray.ico'),
    path.resolve(app.getAppPath(), 'build/tray.ico'),
    path.resolve(__dirname, '../build/icon.ico'),
  ].filter(Boolean);

  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        const img = nativeImage.createFromPath(candidate);
        if (!img.isEmpty()) {
          return img;
        }
      }
    } catch {
      // 忽略单路径加载失败并尝试下一个候选
    }
  }

  return createFallbackTrayImage();
}

function bootstrapElectronMain(): void {
  const singleInstanceLock = app.requestSingleInstanceLock();
  if (!singleInstanceLock) {
    app.quit();
    return;
  }

  const initialArgs = parseCliArgs(process.argv);
  const isHeadless = initialArgs.headless || process.argv.includes('--headless');

  let mainWindow: BrowserWindow | null = null;
  let tray: Tray | null = null;
  let trayAvailable = false;
  let isQuitting = false;
  let shutdownPromise: Promise<void> | null = null;

  let configStore: ConfigStore | null = null;
  let mihomoManager: MihomoManager | null = null;
  let gatewayManager: GatewayManager | null = null;
  let dshManager: DshManager | null = null;
  let pushScheduler: PushScheduler | null = null;
  let ipcHandle: ReturnType<typeof registerIpcHandlers> | null = null;

  // 仅记录由本次 Deck 会话亲自启动的非主端分身实例 ID，用于「退出全部」时安全清理
  const selfStartedInstanceIds = new Set<string>();

  const recordSelfStartedInstance = (instanceId: string): void => {
    const inst = configStore?.getConfig().instances.find((i) => i.id === instanceId);
    if (inst && !inst.isPrimary) {
      selfStartedInstanceIds.add(instanceId);
    }
  };

  const removeSelfStartedInstance = (instanceId: string): void => {
    selfStartedInstanceIds.delete(instanceId);
  };

  const applyLoginStartupSetting = (cfg: AppConfig): void => {
    if (!app.isPackaged) {
      return;
    }
    try {
      app.setLoginItemSettings({
        openAtLogin: cfg.general.launchAtStartup,
      });
    } catch {
      // 忽略无权限写开机自启时的异常
    }
  };

  const buildMainWindow = (): BrowserWindow => {
    const devUrl = process.env.DSH_DECK_DEV_URL?.trim();
    const preloadPath = path.join(__dirname, 'preload.cjs');

    const win = new BrowserWindow({
      width: 1180,
      height: 760,
      minWidth: 900,
      minHeight: 600,
      show: false,
      title: 'DSH Deck',
      backgroundColor: '#0b1117',
      icon: resolveTrayIcon(),
      webPreferences: {
        preload: preloadPath,
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        webSecurity: true,
        allowRunningInsecureContent: false,
        nodeIntegrationInWorker: false,
        nodeIntegrationInSubFrames: false,
        webviewTag: false,
      },
    });

    win.webContents.setWindowOpenHandler(({ url }) => {
      if (isSafeExternalHttpUrl(url)) {
        void shell.openExternal(url);
      }
      return { action: 'deny' };
    });

    win.webContents.on('will-navigate', (event, url) => {
      if (!isAllowedNavigation(url, devUrl)) {
        event.preventDefault();
      }
    });

    win.webContents.on('will-attach-webview', (event) => {
      event.preventDefault();
    });

    let shown = false;
    const ensureShown = (): void => {
      if (shown || win.isDestroyed()) return;
      shown = true;
      win.show();
    };

    win.once('ready-to-show', () => {
      ensureShown();
    });

    // 无头模式下在 did-finish-load 时立即执行 ensureShown，避免人为延迟阻断早期推流
    if (isHeadless) {
      win.webContents.once('did-finish-load', ensureShown);
    }

    win.on('closed', () => {
      if (mainWindow === win) {
        mainWindow = null;
      }
      pushScheduler?.detachWindow();
    });

    pushScheduler?.attachWindow(win);

    if (devUrl) {
      void win.loadURL(devUrl);
    } else {
      void win.loadFile(path.join(__dirname, '../dist-renderer/index.html'));
    }

    return win;
  };

  const showOrCreateMainWindow = (): void => {
    if (isQuitting) return;
    if (mainWindow && !mainWindow.isDestroyed()) {
      if (mainWindow.isMinimized()) {
        mainWindow.restore();
      }
      if (!mainWindow.isVisible()) {
        mainWindow.show();
      }
      mainWindow.focus();
      pushScheduler?.flushPendingOnVisible();
      return;
    }
    mainWindow = buildMainWindow();
  };

  const buildTrayMenu = (): void => {
    if (!tray || !configStore || !dshManager) return;

    const cfg = configStore.getConfig();
    const runtimes = dshManager.getInstanceRuntimes();

    const instanceSubmenu: MenuItemConstructorOptions[] =
      cfg.instances.length > 0
        ? cfg.instances.map((inst) => {
            const running = Boolean(runtimes[inst.id]?.running);
            return {
              label: `${running ? '● 运行中' : '○ 已停止'}  ${inst.name}`,
              click: () => {
                if (!dshManager) return;
                if (running) {
                  void dshManager
                    .stopInstance(inst.id)
                    .then(() => {
                      removeSelfStartedInstance(inst.id);
                    })
                    .catch(() => undefined);
                } else {
                  void dshManager
                    .startInstance(inst.id)
                    .then(() => {
                      recordSelfStartedInstance(inst.id);
                    })
                    .catch(() => undefined);
                }
              },
            };
          })
        : [{ label: '暂无实例', enabled: false }];

    const menu = Menu.buildFromTemplate([
      {
        label: '打开 DSH Deck',
        click: () => showOrCreateMainWindow(),
      },
      { type: 'separator' },
      {
        label: '实例快速启停',
        submenu: instanceSubmenu,
      },
      {
        label: '一键全部启动',
        click: () => {
          if (!dshManager) return;
          void dshManager
            .startAllInstances()
            .then((results) => {
              for (const item of results) {
                if (item.ok) recordSelfStartedInstance(item.id);
              }
            })
            .catch(() => undefined);
        },
      },
      {
        label: '一键全部停止',
        click: () => {
          if (!dshManager) return;
          void dshManager
            .stopAllInstances()
            .then((results) => {
              for (const item of results) {
                if (item.ok) removeSelfStartedInstance(item.id);
              }
            })
            .catch(() => undefined);
        },
      },
      { type: 'separator' },
      {
        label: '退出全部',
        click: () => {
          void requestSafeQuit({ stopSelfLaunchedInstances: true });
        },
      },
    ]);

    tray.setContextMenu(menu);
  };

  const setupTray = (): void => {
    try {
      const icon = resolveTrayIcon();
      tray = new Tray(icon);
      tray.setToolTip('DSH Deck');
      tray.on('click', () => {
        showOrCreateMainWindow();
      });
      tray.on('double-click', () => {
        showOrCreateMainWindow();
      });
      buildTrayMenu();
      trayAvailable = true;
    } catch {
      tray = null;
      trayAvailable = false;
    }
  };

  const shutdownServices = async (opts?: {
    stopSelfLaunchedInstances?: boolean;
  }): Promise<void> => {
    if (shutdownPromise) {
      return shutdownPromise;
    }
    shutdownPromise = (async () => {
      try {
        ipcHandle?.dispose();
        ipcHandle = null;

        pushScheduler?.dispose();
        pushScheduler = null;

        if (opts?.stopSelfLaunchedInstances && dshManager) {
          for (const instId of Array.from(selfStartedInstanceIds)) {
            const inst = configStore?.getConfig().instances.find((i) => i.id === instId);
            if (!inst || inst.isPrimary) continue;
            await dshManager.stopInstance(instId).catch(() => undefined);
          }
          selfStartedInstanceIds.clear();
        }

        if (gatewayManager) {
          await gatewayManager.dispose().catch(() => undefined);
          gatewayManager = null;
        }
        if (mihomoManager) {
          await mihomoManager.dispose().catch(() => undefined);
          mihomoManager = null;
        }
        if (dshManager) {
          await dshManager.dispose().catch(() => undefined);
          dshManager = null;
        }
        if (configStore) {
          await configStore.dispose().catch(() => undefined);
          configStore = null;
        }
        if (tray) {
          tray.destroy();
          tray = null;
          trayAvailable = false;
        }
      } catch {
        // 确保退出释放阶段异常不阻塞主进程结束
      }
    })();

    return Promise.race([
      shutdownPromise,
      new Promise<void>((resolve) => {
        setTimeout(resolve, 4000);
      }),
    ]);
  };

  const requestSafeQuit = async (opts?: {
    stopSelfLaunchedInstances?: boolean;
  }): Promise<void> => {
    if (isQuitting) return;
    isQuitting = true;
    await shutdownServices(opts);
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.destroy();
      mainWindow = null;
    }
    app.quit();
  };

  const startInstanceFromLaunchArg = async (instanceId: string): Promise<void> => {
    if (!dshManager) return;
    try {
      await dshManager.startInstance(instanceId);
      recordSelfStartedInstance(instanceId);
    } catch (err) {
      configStore?.appendDiagnosticLog({
        level: 'error',
        source: 'dsh',
        instanceId,
        message: `快捷方式启动实例失败：${err instanceof Error ? err.message : String(err)}`,
      });
    }
  };

  app.on('second-instance', (_event, commandLine) => {
    const parsed = parseCliArgs(commandLine);
    if (parsed.launchInstanceId) {
      void startInstanceFromLaunchArg(parsed.launchInstanceId);
      if (parsed.showWindow) {
        showOrCreateMainWindow();
      }
      return;
    }
    showOrCreateMainWindow();
  });

  app.whenReady().then(async () => {
    const devUrl = process.env.DSH_DECK_DEV_URL?.trim();

    session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
      callback(false);
    });

    session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
      const responseHeaders = { ...(details.responseHeaders ?? {}) };
      if (!devUrl && details.url.startsWith('file://')) {
        responseHeaders['Content-Security-Policy'] = [
          "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
        ];
        responseHeaders['X-Content-Type-Options'] = ['nosniff'];
      }
      callback({ responseHeaders });
    });

    const dataDir =
      process.env.DSH_DECK_DATA_DIR?.trim() || path.join(app.getPath('userData'), 'data');
    configStore = new ConfigStore(dataDir);

    const mihomoEnvDeps = resolveMihomoDepsFromEnv(process.env, (msg) => {
      console.warn(msg);
      configStore?.appendDiagnosticLog({
        level: 'warn',
        source: 'system',
        message: msg,
      });
    });
    mihomoManager = new MihomoManager(configStore, mihomoEnvDeps);
    gatewayManager = new GatewayManager({
      configStore,
      getChannelProxyUrl: (channelId) => mihomoManager?.getChannelProxyUrl(channelId),
      onChannelNetworkFailure: async (channelId, err) => {
        await mihomoManager?.reportChannelNetworkFailure(channelId, err);
      },
      onChannelSuccess: (channelId) => mihomoManager?.reportChannelSuccess(channelId),
    });
    const winNative = createWinNative();
    dshManager = new DshManager({
      store: configStore,
      winNative,
      gatewayBridge: createGatewayBridge(gatewayManager),
      networkBridge: createNetworkBridge(mihomoManager, configStore),
      deckExePath: process.execPath,
    });

    const storeRef = configStore;
    const mihomoRef = mihomoManager;
    const gatewayRef = gatewayManager;
    const dshRef = dshManager;

    ipcHandle = registerIpcHandlers({
      ipcMain: require('electron').ipcMain,
      configStore: storeRef,
      mihomoManager: mihomoRef,
      gatewayManager: gatewayRef,
      dshManager: dshRef,
      verifySender: (event) => isTrustedIpcSender(event, mainWindow, devUrl),
      selectFileOrDirectory: async (opts) => {
        const properties: Array<'openFile' | 'openDirectory'> =
          opts.mode === 'openDirectory' ? ['openDirectory'] : ['openFile'];
        const dialogOpts = {
          title: opts.title,
          defaultPath: opts.defaultPath,
          properties,
          filters: opts.filters,
        };
        const result =
          mainWindow && !mainWindow.isDestroyed()
            ? await dialog.showOpenDialog(mainWindow, dialogOpts)
            : await dialog.showOpenDialog(dialogOpts);
        return { canceled: result.canceled, paths: result.filePaths };
      },
      copyText: (text) => {
        clipboard.writeText(text);
        return { copied: true };
      },
      getAppInfo: () => ({
        version: app.getVersion(),
        electron: process.versions.electron,
        node: process.versions.node,
        dataDir: storeRef.dataDir,
      }),
      onSettingsApplied: (prev, next) => {
        if (prev.general.launchAtStartup !== next.general.launchAtStartup) {
          applyLoginStartupSetting(next);
        }
        if (prev.general.maxLogEntries !== next.general.maxLogEntries) {
          storeRef.setMaxDiagnosticLogs(next.general.maxLogEntries);
        }
        if (prev.network.periodicEgressProbeSec !== next.network.periodicEgressProbeSec) {
          mihomoRef.startPeriodicEgressProbe();
        }
        if (
          prev.network.dshRetryMaxRetries !== next.network.dshRetryMaxRetries ||
          prev.network.dshRetryInitialDelayMs !== next.network.dshRetryInitialDelayMs ||
          prev.network.dshRetryMaxDelayMs !== next.network.dshRetryMaxDelayMs ||
          prev.network.dshRetryIncludePiAiError !== next.network.dshRetryIncludePiAiError
        ) {
          dshRef.syncAllManagedInstancePatches();
        }
        if (prev.general.closeToTray !== next.general.closeToTray) {
          pushScheduler?.scheduleTrayRefresh(true);
        }
      },
      onInstanceStartedByDeck: recordSelfStartedInstance,
      onInstanceStoppedByDeck: removeSelfStartedInstance,
      onSyncCompleted: () => {
        pushScheduler?.scheduleFullState();
      },
      onStateTickNeeded: () => {
        pushScheduler?.scheduleStateTick();
      },
      onFullStateNeeded: () => {
        pushScheduler?.scheduleFullState();
      },
    });

    pushScheduler = new PushScheduler({
      configStore: storeRef,
      mihomoManager: mihomoRef,
      dshManager: dshRef,
      headlessMode: isHeadless,
      buildOverview: () =>
        buildFullOverviewPayload({
          configStore: storeRef,
          mihomoManager: mihomoRef,
          gatewayManager: gatewayRef,
          dshManager: dshRef,
          cachedDshDetect: ipcHandle?.getCachedDshDetect(),
          refreshDshDetect: false,
        }),
      buildStateTick: () =>
        buildStateTickPayload({
          configStore: storeRef,
          mihomoManager: mihomoRef,
          gatewayManager: gatewayRef,
          dshManager: dshRef,
        }),
      onRefreshTray: buildTrayMenu,
    });

    setupTray();

    // 仅作只读检测，绝不自动接管或修改真实主桌面端配置
    await ipcHandle.refreshDshDetectCache().catch(() => undefined);

    const cfg = storeRef.getConfig();
    if (cfg.network.periodicEgressProbeSec > 0) {
      mihomoRef.startPeriodicEgressProbe();
    }

    if (initialArgs.launchInstanceId) {
      void startInstanceFromLaunchArg(initialArgs.launchInstanceId);
      if (initialArgs.showWindow) {
        showOrCreateMainWindow();
      }
    } else {
      showOrCreateMainWindow();
      if (cfg.general.autoStartInstancesOnLaunch) {
        void dshRef
          .startAllInstances()
          .then((results) => {
            for (const item of results) {
              if (item.ok) recordSelfStartedInstance(item.id);
            }
          })
          .catch(() => undefined);
      }
    }
  });

  app.on('window-all-closed', () => {
    if (isQuitting) return;
    const closeToTray = configStore?.getConfig().general.closeToTray !== false;
    if (trayAvailable && closeToTray) {
      // 关窗销毁渲染进程，主进程保留零渲染开销静默常驻系统托盘
      return;
    }
    if (process.platform !== 'darwin') {
      app.quit();
    }
  });

  app.on('before-quit', (event) => {
    if (isQuitting) {
      return;
    }
    event.preventDefault();
    isQuitting = true;
    void shutdownServices({ stopSelfLaunchedInstances: false }).finally(() => {
      app.quit();
    });
  });
}

if (app && typeof app.requestSingleInstanceLock === 'function') {
  bootstrapElectronMain();
}
