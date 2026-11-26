/**
 * Electron + CDP 不透明盒黑盒驱动器
 *
 * 特性：
 * - 基于 Node 24 原生 fetch + WebSocket 与 Electron `--remote-debugging-port=0` 驱动真实应用进程
 * - 自动注入沙箱隔离环境变量与 `--user-data-dir`，不触碰真实用户配置
 * - 封装强类型 `window.dshDeck.invoke`、`invokeOk`、4 类推送事件收集器、Target 巡检、上下文销毁(-32000)重试
 * - 支持优雅关窗退出与 `taskkill /F /T /PID` 兜底清理，自动注册到 `sandbox.trackCleanup`
 */
import { type ChildProcess, spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import type {
  IpcInvokeArgs,
  IpcInvokeChannel,
  IpcInvokeReturn,
  IpcResult,
} from '@shared/ipc';
import type {
  DiagnosticLogEntry,
  DownloadProgress,
  FullOverviewPayload,
  StateTickPayload,
} from '@shared/types';
import {
  buildIsolatedEnv,
  delayMs,
  type E2ESandbox,
  isPidAlive,
  killProcessTree,
  PROJECT_ROOT_DIR,
} from './sandbox';

const require = createRequire(import.meta.url);

export interface LaunchElectronOptions {
  /** 主进程入口文件（默认 <projectRoot>/dist-electron/main.cjs） */
  entryPath?: string;
  /** Electron 可执行文件路径（默认自动解析 node_modules/electron/dist/electron.exe） */
  electronExePath?: string;
  /** 是否开启 --headless（默认 true；测试真实 HWND/托盘可设为 false） */
  headless?: boolean;
  /** 附加命令行参数 */
  extraArgs?: string[];
  /** 附加隔离环境变量 */
  extraEnv?: Record<string, string | undefined>;
  /** 启动并连接页面超时（毫秒，默认 25000） */
  startupTimeoutMs?: number;
  /** 是否等待 window.dshDeck 与 document.readyState === 'complete'（默认 true） */
  waitForReady?: boolean;
  /** 工作目录（默认项目根目录） */
  cwd?: string;
}

export interface CdpTargetInfo {
  id: string;
  type: string;
  title: string;
  url: string;
  webSocketDebuggerUrl?: string;
}

export interface CollectedDeckEvents {
  stateTick: StateTickPayload[];
  fullState: FullOverviewPayload[];
  logBatch: DiagnosticLogEntry[][];
  downloadProgress: DownloadProgress[];
}

export interface EventSubscriptionHandle {
  getEvents(): Promise<CollectedDeckEvents>;
  clearEvents(): Promise<void>;
  unsubscribe(): Promise<void>;
}

export interface ElectronDeckDriver {
  readonly pid: number;
  readonly debugPort: number;
  readonly sandbox: E2ESandbox;

  /** 获取当前所有 CDP targets（含全部与仅非 devtools 的 page targets） */
  getTargets(): Promise<{ all: CdpTargetInfo[]; pages: CdpTargetInfo[] }>;
  /** 当窗口销毁后被重新唤起时，重新连接当前活跃的 page target */
  reconnectPageTarget(timeoutMs?: number): Promise<CdpTargetInfo>;
  /** 在当前渲染页面执行表达式或函数（自动对 -32000 上下文销毁错误做短暂重试） */
  evaluate<T = unknown>(
    expressionOrFn: string | ((...args: any[]) => T | Promise<T>),
    ...args: unknown[]
  ): Promise<T>;
  /** 等待 window.dshDeck 与页面文档就绪 */
  waitForDeckReady(timeoutMs?: number): Promise<void>;
  /** 强类型调用白名单 IPC 通道 */
  invoke<K extends IpcInvokeChannel>(
    channel: K,
    ...args: IpcInvokeArgs<K>
  ): Promise<IpcResult<IpcInvokeReturn<K>>>;
  /** 强类型调用白名单 IPC 通道，并断言 ok === true 后直接返回 data */
  invokeOk<K extends IpcInvokeChannel>(
    channel: K,
    ...args: IpcInvokeArgs<K>
  ): Promise<IpcInvokeReturn<K>>;
  /** 在渲染进程注册 4 个推送事件收集器并返回操作句柄 */
  subscribeEvents(): Promise<EventSubscriptionHandle>;
  /** 关闭当前主窗口并等待对应 page target 销毁 */
  closeMainWindow(timeoutMs?: number): Promise<void>;
  /** 获取主进程已输出的 stdout/stderr 诊断文本 */
  getProcessOutput(): { stdout: string; stderr: string };
  /** 查询主进程当前是否退出 */
  hasExited(): boolean;
  /** 幂等优雅退出（先尝试取消 closeToTray 并关窗，超时使用 taskkill 兜底） */
  quitCleanly(timeoutMs?: number): Promise<void>;
}

/** 定位本地安装的 Electron 可执行文件 */
export function resolveElectronExecutable(customPath?: string): string {
  if (customPath && fs.existsSync(customPath)) {
    return customPath;
  }
  try {
    const resolved = require('electron') as unknown;
    if (typeof resolved === 'string' && fs.existsSync(resolved)) {
      return resolved;
    }
  } catch {
    // 回退静态路径探测
  }

  const candidate =
    process.platform === 'win32'
      ? path.resolve(PROJECT_ROOT_DIR, 'node_modules', 'electron', 'dist', 'electron.exe')
      : path.resolve(PROJECT_ROOT_DIR, 'node_modules', 'electron', 'dist', 'electron');

  if (fs.existsSync(candidate)) {
    return candidate;
  }
  throw new Error(`未能定位 Electron 可执行文件，请先确认已安装依赖: ${candidate}`);
}

interface PendingCdpCall {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  method: string;
}

/** 轻量原生 WebSocket CDP 客户端 */
class CdpSession {
  private ws: WebSocket | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingCdpCall>();
  private closed = false;

  public async connect(wsUrl: string, timeoutMs = 10000): Promise<void> {
    this.close();
    this.closed = false;

    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      this.ws = ws;

      const timer = setTimeout(() => {
        ws.close();
        reject(new Error(`连接 CDP WebSocket 超时: ${wsUrl}`));
      }, timeoutMs);

      const handleOpen = (): void => {
        clearTimeout(timer);
        resolve();
      };

      const handleError = (event: Event): void => {
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket 连接失败: ${String((event as ErrorEvent).message ?? 'unknown')}`));
      };

      ws.addEventListener('open', handleOpen, { once: true });
      ws.addEventListener('error', handleError, { once: true });

      ws.addEventListener('message', (event: MessageEvent) => {
        try {
          const text = typeof event.data === 'string' ? event.data : String(event.data);
          const msg = JSON.parse(text) as {
            id?: number;
            result?: unknown;
            error?: { code?: number; message?: string };
          };
          if (typeof msg.id === 'number') {
            const call = this.pending.get(msg.id);
            if (!call) return;
            this.pending.delete(msg.id);
            if (msg.error) {
              const codeStr = msg.error.code !== undefined ? `${msg.error.code}` : 'ERR';
              call.reject(new Error(`CDP ${call.method} error (${codeStr}): ${msg.error.message ?? ''}`));
            } else {
              call.resolve(msg.result);
            }
          }
        } catch {
          // 忽略不可解析的推送帧
        }
      });

      ws.addEventListener('close', () => {
        this.closed = true;
        for (const [, call] of this.pending) {
          call.reject(new Error(`CDP 连接已关闭 (${call.method})`));
        }
        this.pending.clear();
      });
    });
  }

  public isConnected(): boolean {
    return !this.closed && this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  public async send<T = unknown>(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = 15000,
  ): Promise<T> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error(`CDP 会话未连接，无法发送 ${method}`);
    }
    const id = this.nextId++;
    const payload = JSON.stringify({ id, method, params });

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP 调用 ${method} 超时 (${timeoutMs}ms)`));
      }, timeoutMs);

      this.pending.set(id, {
        method,
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val as T);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });

      this.ws!.send(payload);
    });
  }

  public close(): void {
    this.closed = true;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // 忽略关闭异常
      }
      this.ws = null;
    }
    for (const [, call] of this.pending) {
      call.reject(new Error('CDP 会话已主动关闭'));
    }
    this.pending.clear();
  }
}

function serializeEvalArg(val: unknown): string {
  if (val === undefined) {
    return 'undefined';
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => serializeEvalArg(item)).join(', ')}]`;
  }
  return JSON.stringify(val);
}

function isRetryableContextError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return (
    msg.includes('-32000') ||
    msg.includes('Execution context was destroyed') ||
    msg.includes('Cannot find context with specified id') ||
    msg.includes('Inspected target navigated or closed')
  );
}

/**
 * 启动并接管真实 Electron 应用进程
 */
export async function launchElectronDriver(
  sandbox: E2ESandbox,
  opts?: LaunchElectronOptions,
): Promise<ElectronDeckDriver> {
  const entryPath = path.resolve(
    PROJECT_ROOT_DIR,
    opts?.entryPath ?? path.join('dist-electron', 'main.cjs'),
  );
  if (!fs.existsSync(entryPath)) {
    throw new Error(`未找到主进程构建产物 (${entryPath})，请先构建或检查 entryPath`);
  }

  const electronExe = resolveElectronExecutable(opts?.electronExePath);
  const startupTimeoutMs = opts?.startupTimeoutMs ?? 25000;
  const headless = opts?.headless ?? true;

  const args: string[] = [
    entryPath,
    '--remote-debugging-port=0',
    `--user-data-dir=${sandbox.electronUserData}`,
  ];
  if (headless) {
    args.push('--headless');
  }
  if (opts?.extraArgs?.length) {
    args.push(...opts.extraArgs);
  }

  const env = buildIsolatedEnv(sandbox, opts?.extraEnv);
  const child: ChildProcess = spawn(electronExe, args, {
    cwd: opts?.cwd ?? PROJECT_ROOT_DIR,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (!child.pid) {
    throw new Error('Electron 进程启动失败，未获取到有效 PID');
  }

  const pid = child.pid;
  sandbox.trackProcess(pid);

  let stdoutBuf = '';
  let stderrBuf = '';
  let exited = false;
  let exitPromiseResolve: (() => void) | null = null;
  const exitPromise = new Promise<void>((resolve) => {
    exitPromiseResolve = resolve;
  });

  child.stdout?.on('data', (chunk: Buffer) => {
    stdoutBuf += chunk.toString('utf8');
  });
  child.stderr?.on('data', (chunk: Buffer) => {
    stderrBuf += chunk.toString('utf8');
  });
  child.once('exit', () => {
    exited = true;
    sandbox.untrackProcess(pid);
    exitPromiseResolve?.();
  });

  const cdp = new CdpSession();
  let quitPromise: Promise<void> | null = null;

  // 等待 DevTools 监听端口出现在 stderr 中
  const debugPort = await new Promise<number>((resolve, reject) => {
    const deadline = setTimeout(() => {
      reject(
        new Error(
          `等待 Electron DevTools 监听端口超时 (${startupTimeoutMs}ms)\nstderr:\n${stderrBuf}\nstdout:\n${stdoutBuf}`,
        ),
      );
    }, startupTimeoutMs);

    const checkMatch = (): void => {
      const m = stderrBuf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/);
      if (m) {
        clearTimeout(deadline);
        resolve(Number(m[1]));
      }
    };

    child.stderr?.on('data', checkMatch);
    child.once('exit', (code) => {
      clearTimeout(deadline);
      reject(
        new Error(
          `Electron 在输出 DevTools 端口前已提前退出 (code=${String(code)})\nstderr:\n${stderrBuf}\nstdout:\n${stdoutBuf}`,
        ),
      );
    });
    checkMatch();
  });

  async function fetchTargets(): Promise<{ all: CdpTargetInfo[]; pages: CdpTargetInfo[] }> {
    const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
    if (!res.ok) {
      throw new Error(`查询 CDP /json/list 失败: HTTP ${res.status}`);
    }
    const all = (await res.json()) as CdpTargetInfo[];
    const pages = all.filter(
      (t) => t.type === 'page' && !t.url.startsWith('devtools://') && Boolean(t.webSocketDebuggerUrl),
    );
    return { all, pages };
  }

  async function reconnectPageTarget(timeoutMs = startupTimeoutMs): Promise<CdpTargetInfo> {
    const deadline = Date.now() + timeoutMs;
    let lastErr: unknown;
    while (Date.now() < deadline) {
      if (exited) {
        throw new Error(`Electron 进程已退出，无法连接 page target\nstderr:\n${stderrBuf}`);
      }
      try {
        const { pages } = await fetchTargets();
        const target = pages[0];
        if (target?.webSocketDebuggerUrl) {
          await cdp.connect(target.webSocketDebuggerUrl, 5000);
          await cdp.send('Runtime.enable');
          await cdp.send('Page.enable');
          return target;
        }
      } catch (err) {
        lastErr = err;
      }
      await delayMs(80);
    }
    throw new Error(
      `等待 Electron 页面 target 就绪超时 (${timeoutMs}ms): ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`,
    );
  }

  async function evaluate<T = unknown>(
    expressionOrFn: string | ((...fnArgs: any[]) => T | Promise<T>),
    ...fnArgs: unknown[]
  ): Promise<T> {
    const serializedArgs = fnArgs.map((arg) => serializeEvalArg(arg)).join(', ');
    const expression =
      typeof expressionOrFn === 'string'
        ? expressionOrFn
        : `(${expressionOrFn.toString()})(${serializedArgs})`;

    let lastError: unknown;
    let retryableCount = 0;
    for (let attempt = 0; attempt < 16; attempt += 1) {
      if (!cdp.isConnected()) {
        await reconnectPageTarget(5000);
      }
      try {
        const resp = await cdp.send<{
          result?: { type?: string; value?: unknown; description?: string };
          exceptionDetails?: {
            text?: string;
            exception?: { description?: string; value?: unknown };
          };
        }>('Runtime.evaluate', {
          expression,
          awaitPromise: true,
          returnByValue: true,
        });

        if (resp.exceptionDetails) {
          const detail =
            resp.exceptionDetails.exception?.description ??
            resp.exceptionDetails.exception?.value ??
            resp.exceptionDetails.text ??
            'Unknown evaluation exception';
          throw new Error(`页面脚本执行异常: ${String(detail)}`);
        }
        return resp.result?.value as T;
      } catch (err) {
        lastError = err;
        if (isRetryableContextError(err) && attempt < 15) {
          retryableCount += 1;
          if (retryableCount >= 2) {
            cdp.close();
            await reconnectPageTarget(5000).catch(() => {});
          }
          await delayMs(80);
          continue;
        }
        throw err;
      }
    }
    throw lastError instanceof Error ? lastError : new Error(String(lastError));
  }

  async function waitForDeckReady(timeoutMs = startupTimeoutMs): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    let lastError: unknown;
    while (Date.now() < deadline) {
      if (exited) {
        throw new Error(`Electron 在页面就绪前已退出\nstderr:\n${stderrBuf}`);
      }
      try {
        const ready = await evaluate(
          () =>
            Boolean((window as unknown as { dshDeck?: unknown }).dshDeck) &&
            document.readyState === 'complete',
        );
        if (ready) {
          return;
        }
      } catch (err) {
        lastError = err;
      }
      await delayMs(60);
    }
    throw new Error(
      `等待 window.dshDeck 与页面就绪超时 (${timeoutMs}ms): ${lastError instanceof Error ? lastError.message : ''}`,
    );
  }

  async function invoke<K extends IpcInvokeChannel>(
    channel: K,
    ...callArgs: IpcInvokeArgs<K>
  ): Promise<IpcResult<IpcInvokeReturn<K>>> {
    return evaluate(
      async (ch: string, argsArr: unknown[]) => {
        const api = (window as unknown as {
          dshDeck: {
            invoke: (c: string, ...a: unknown[]) => Promise<IpcResult<unknown>>;
          };
        }).dshDeck;
        return api.invoke(ch, ...argsArr);
      },
      channel,
      callArgs,
    ) as Promise<IpcResult<IpcInvokeReturn<K>>>;
  }

  async function invokeOk<K extends IpcInvokeChannel>(
    channel: K,
    ...callArgs: IpcInvokeArgs<K>
  ): Promise<IpcInvokeReturn<K>> {
    const result = await invoke(channel, ...callArgs);
    if (!result || result.ok !== true) {
      const code = result && !result.ok ? result.error.code : 'UNKNOWN';
      const msg = result && !result.ok ? result.error.message : 'Invalid IPC result';
      throw new Error(`IPC [${channel}] 调用失败 (${code}): ${msg}`);
    }
    return result.data;
  }

  async function subscribeEvents(): Promise<EventSubscriptionHandle> {
    await evaluate(() => {
      const w = window as unknown as {
        dshDeck: {
          onStateTick: (cb: (p: unknown) => void) => () => void;
          onFullState: (cb: (p: unknown) => void) => () => void;
          onLogBatch: (cb: (p: unknown) => void) => () => void;
          onDownloadProgress: (cb: (p: unknown) => void) => () => void;
        };
        __e2eEventHub?: {
          events: {
            stateTick: unknown[];
            fullState: unknown[];
            logBatch: unknown[];
            downloadProgress: unknown[];
          };
          unsubs: Array<() => void>;
        };
      };

      if (w.__e2eEventHub) {
        for (const unsub of w.__e2eEventHub.unsubs) {
          try {
            unsub();
          } catch {
            // 忽略旧监听器清理异常
          }
        }
      }

      const events = {
        stateTick: [] as unknown[],
        fullState: [] as unknown[],
        logBatch: [] as unknown[],
        downloadProgress: [] as unknown[],
      };

      const unsubs = [
        w.dshDeck.onStateTick((payload) => events.stateTick.push(payload)),
        w.dshDeck.onFullState((payload) => events.fullState.push(payload)),
        w.dshDeck.onLogBatch((entries) => events.logBatch.push(entries)),
        w.dshDeck.onDownloadProgress((progress) => events.downloadProgress.push(progress)),
      ];

      w.__e2eEventHub = { events, unsubs };
    });

    return {
      async getEvents(): Promise<CollectedDeckEvents> {
        return evaluate(() => {
          const hub = (window as unknown as { __e2eEventHub?: { events: CollectedDeckEvents } })
            .__e2eEventHub;
          return hub
            ? JSON.parse(JSON.stringify(hub.events))
            : { stateTick: [], fullState: [], logBatch: [], downloadProgress: [] };
        });
      },
      async clearEvents(): Promise<void> {
        await evaluate(() => {
          const hub = (window as unknown as { __e2eEventHub?: { events: CollectedDeckEvents } })
            .__e2eEventHub;
          if (hub) {
            hub.events.stateTick.length = 0;
            hub.events.fullState.length = 0;
            hub.events.logBatch.length = 0;
            hub.events.downloadProgress.length = 0;
          }
        });
      },
      async unsubscribe(): Promise<void> {
        await evaluate(() => {
          const w = window as unknown as {
            __e2eEventHub?: { unsubs: Array<() => void> };
          };
          if (w.__e2eEventHub) {
            for (const unsub of w.__e2eEventHub.unsubs) {
              try {
                unsub();
              } catch {
                // 忽略
              }
            }
            delete w.__e2eEventHub;
          }
        });
      },
    };
  }

  async function closeMainWindow(timeoutMs = 5000): Promise<void> {
    if (exited) return;
    const { pages } = await fetchTargets().catch(() => ({ pages: [] as CdpTargetInfo[] }));
    if (pages.length === 0) {
      cdp.close();
      return;
    }

    try {
      await evaluate(() => {
        window.close();
      });
    } catch {
      // 关窗瞬间可能直接断开 CDP 连接
    }
    cdp.close();

    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (exited) return;
      try {
        const res = await fetchTargets();
        if (res.pages.length === 0) {
          return;
        }
      } catch {
        // 若进程已经开始退出，DevTools HTTP 端口会拒绝连接
        return;
      }
      await delayMs(60);
    }
    throw new Error(`等待关闭主窗口超时 (${timeoutMs}ms)，页面目标仍存在`);
  }

  async function disableCloseToTrayAndCloseWindow(): Promise<void> {
    if (!cdp.isConnected()) {
      await reconnectPageTarget(2000);
    }
    await evaluate(async () => {
      const api = (window as unknown as {
        dshDeck?: { invoke: (c: string, ...a: unknown[]) => Promise<unknown> };
      }).dshDeck;
      if (api) {
        try {
          await api.invoke('app:updateSettings', { general: { closeToTray: false } });
        } catch {
          // M1 阶段 app:updateSettings 未注册时忽略错误
        }
      }
      window.close();
    });
  }

  async function quitCleanly(timeoutMs = 5000): Promise<void> {
    if (quitPromise) {
      return quitPromise;
    }
    quitPromise = (async () => {
      if (exited || !isPidAlive(pid)) {
        cdp.close();
        sandbox.untrackProcess(pid);
        return;
      }

      let waitWindowCloseMs = timeoutMs;
      try {
        const { pages } = await fetchTargets().catch(() => ({ pages: [] as CdpTargetInfo[] }));
        if (pages.length > 0) {
          // M5 托盘常驻启用后，默认 closeToTray=true；先尝试通过白名单 IPC 禁用它再关窗
          try {
            await disableCloseToTrayAndCloseWindow();
          } catch {
            // 忽略关窗过程中的上下文断开
          }
        } else if (!exited && isPidAlive(pid)) {
          // M5 closeToTray 无窗常驻态：拉起短命副进程触发 second-instance 事件唤醒重建主窗口
          const wakeArgs = [entryPath, `--user-data-dir=${sandbox.electronUserData}`];
          if (headless) {
            wakeArgs.push('--headless');
          }
          const wakeChild = spawn(electronExe, wakeArgs, {
            cwd: opts?.cwd ?? PROJECT_ROOT_DIR,
            env,
            stdio: 'ignore',
          });
          const wakePid = wakeChild.pid;
          let woken = false;
          try {
            await reconnectPageTarget(Math.min(timeoutMs, 2500));
            woken = true;
            await disableCloseToTrayAndCloseWindow();
          } catch {
            // 当前阶段不支持唤醒重建或主进程已退出，快速转入兜底清理
            if (!woken) {
              waitWindowCloseMs = Math.min(timeoutMs, 1000);
            }
          } finally {
            if (wakePid && isPidAlive(wakePid)) {
              killProcessTree(wakePid);
            }
          }
        }
      } catch {
        // 忽略探查异常
      }

      cdp.close();

      await Promise.race([exitPromise, delayMs(waitWindowCloseMs)]);

      if (!exited && isPidAlive(pid)) {
        killProcessTree(pid);
        await Promise.race([exitPromise, delayMs(3000)]);
      }

      sandbox.untrackProcess(pid);
    })();
    return quitPromise;
  }

  const driver: ElectronDeckDriver = {
    pid,
    debugPort,
    sandbox,
    getTargets: fetchTargets,
    reconnectPageTarget,
    evaluate,
    waitForDeckReady,
    invoke,
    invokeOk,
    subscribeEvents,
    closeMainWindow,
    getProcessOutput: () => ({ stdout: stdoutBuf, stderr: stderrBuf }),
    hasExited: () => exited,
    quitCleanly,
  };

  sandbox.trackCleanup(() => driver.quitCleanly());

  try {
    await reconnectPageTarget(startupTimeoutMs);
    if (opts?.waitForReady !== false) {
      await waitForDeckReady(startupTimeoutMs);
    }
  } catch (err) {
    await quitCleanly(2000);
    throw err;
  }

  return driver;
}
