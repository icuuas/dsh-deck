import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
  IPC_EVENT_CHANNELS,
  IPC_INVOKE_CHANNELS,
  type DshDeckPreloadApi,
} from '../../src/shared/ipc';

describe('Preload 安全桥接白名单与异常输入防御', () => {
  it('拦截非法通道及 Object.create(null) 无原型对象，覆盖全部 56 通道与 4 事件流及幂等卸载', async () => {
    let exposedName = '';
    let exposedApi: DshDeckPreloadApi | null = null;
    const listeners = new Map<string, Array<(event: unknown, payload: unknown) => void>>();

    const mockInvoke = vi.fn(async (channel: string) => ({ ok: true, data: { channel } }));
    const mockOn = vi.fn((channel: string, fn: (event: unknown, payload: unknown) => void) => {
      const list = listeners.get(channel) ?? [];
      list.push(fn);
      listeners.set(channel, list);
    });
    const mockRemoveListener = vi.fn(
      (channel: string, fn: (event: unknown, payload: unknown) => void) => {
        const list = listeners.get(channel) ?? [];
        listeners.set(
          channel,
          list.filter((item) => item !== fn),
        );
      },
    );

    vi.resetModules();
    vi.doMock('electron', () => ({
      contextBridge: {
        exposeInMainWorld: (name: string, api: DshDeckPreloadApi) => {
          exposedName = name;
          exposedApi = api;
        },
      },
      ipcRenderer: {
        invoke: mockInvoke,
        on: mockOn,
        removeListener: mockRemoveListener,
      },
    }));

    await import('../../src/preload/index');

    expect(exposedName).toBe('dshDeck');
    expect(exposedApi).not.toBeNull();
    const api = exposedApi as unknown as DshDeckPreloadApi;
    expect(Object.isFrozen(api)).toBe(true);

    const rawInvoke = api.invoke as unknown as (
      channel: unknown,
      ...args: unknown[]
    ) => Promise<{ ok: boolean; data?: unknown; error?: { code: string; message: string } }>;

    // 1. 非法字符串通道应被拦截，不触发 ipcRenderer.invoke
    const badRes = await rawInvoke('shell:exec');
    expect(badRes.ok).toBe(false);
    expect(badRes.error?.code).toBe('FORBIDDEN_CHANNEL');

    // 2. Object.create(null) 无原型对象作为通道不得抛出 TypeError
    const nullProto = Object.create(null);
    const nullProtoRes = await rawInvoke(nullProto);
    expect(nullProtoRes.ok).toBe(false);
    expect(nullProtoRes.error?.code).toBe('FORBIDDEN_CHANNEL');
    expect(nullProtoRes.error?.message).toContain('object');
    expect(mockInvoke).not.toHaveBeenCalled();

    // 3. 全部 56 个白名单通道均可正常转发
    for (const ch of IPC_INVOKE_CHANNELS) {
      const res = await rawInvoke(ch);
      expect(res.ok).toBe(true);
    }
    expect(mockInvoke).toHaveBeenCalledTimes(IPC_INVOKE_CHANNELS.length);

    // 4. ipcRenderer.invoke 异常兜底为 INTERNAL_ERROR
    mockInvoke.mockRejectedValueOnce(new Error('IPC 管道断开'));
    const failRes = await api.invoke('app:getAppInfo');
    expect(failRes.ok).toBe(false);
    if (!failRes.ok) {
      expect(failRes.error.code).toBe('INTERNAL_ERROR');
      expect(failRes.error.message).toContain('IPC 管道断开');
    }

    // 5. 4 个事件流剥离 _event 且卸载函数幂等
    expect(IPC_EVENT_CHANNELS).toHaveLength(4);
    const subscribeFns = [
      { channel: 'event:stateTick', fn: api.onStateTick },
      { channel: 'event:fullState', fn: api.onFullState },
      { channel: 'event:logBatch', fn: api.onLogBatch },
      { channel: 'event:downloadProgress', fn: api.onDownloadProgress },
    ] as const;

    for (const item of subscribeFns) {
      const received: unknown[][] = [];
      const unsubscribe = (item.fn as (cb: (...args: unknown[]) => void) => () => void)(
        (...args: unknown[]) => {
          received.push(args);
        },
      );
      const handlers = listeners.get(item.channel) ?? [];
      expect(handlers).toHaveLength(1);
      handlers[0]({ senderId: 999 }, { sample: item.channel });
      expect(received).toEqual([[{ sample: item.channel }]]);

      // 多次调用卸载幂等
      unsubscribe();
      unsubscribe();
      expect(listeners.get(item.channel)).toHaveLength(0);
    }

    // 非函数 listener 安全忽略
    const noopUnsub = (api.onStateTick as unknown as (l: unknown) => () => void)('not-a-fn');
    expect(typeof noopUnsub).toBe('function');
    noopUnsub();

    vi.doUnmock('electron');
  });

  it('Preload 源码严禁导入任何 Node.js 内置模块以兼容 sandbox: true', () => {
    const preloadPath = path.resolve(__dirname, '../../src/preload/index.ts');
    const source = fs.readFileSync(preloadPath, 'utf8');
    expect(source).not.toMatch(/from\s+['"]node:/);
    expect(source).not.toMatch(/require\(['"](?:node:|fs|path|child_process|os|net|http)/);
  });
});
