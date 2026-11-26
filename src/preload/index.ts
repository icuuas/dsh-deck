/**
 * DSH Deck Preload 安全桥接脚本（严格兼容 sandbox: true）
 * 严禁导入任何 Node.js 内置模块，仅通过 contextBridge 暴露白名单 IPC 接口。
 */
import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron';
import {
  IPC_EVENT_CHANNELS,
  IPC_INVOKE_CHANNELS,
  type DshDeckPreloadApi,
  type IpcEventChannel,
  type IpcEventMap,
  type IpcInvokeArgs,
  type IpcInvokeChannel,
  type IpcInvokeReturn,
  type IpcResult,
} from '../shared/ipc';

const INVOKE_ALLOWLIST = new Set<string>(IPC_INVOKE_CHANNELS);
const EVENT_ALLOWLIST = new Set<string>(IPC_EVENT_CHANNELS);

function subscribeEvent<K extends IpcEventChannel>(
  channel: K,
  listener: (payload: IpcEventMap[K]) => void,
): () => void {
  if (!EVENT_ALLOWLIST.has(channel) || typeof listener !== 'function') {
    return () => undefined;
  }

  let active = true;
  const wrapped = (_event: IpcRendererEvent, payload: IpcEventMap[K]): void => {
    if (!active) return;
    listener(payload);
  };

  ipcRenderer.on(channel, wrapped);
  return () => {
    if (!active) return;
    active = false;
    ipcRenderer.removeListener(channel, wrapped);
  };
}

const api: DshDeckPreloadApi = {
  async invoke<K extends IpcInvokeChannel>(
    channel: K,
    ...args: IpcInvokeArgs<K>
  ): Promise<IpcResult<IpcInvokeReturn<K>>> {
    if (typeof channel !== 'string' || !INVOKE_ALLOWLIST.has(channel)) {
      const channelLabel = typeof channel === 'string' ? channel : typeof channel;
      return {
        ok: false,
        error: {
          code: 'FORBIDDEN_CHANNEL',
          message: `未授权的通信通道：${channelLabel}`,
        },
      };
    }
    try {
      return (await ipcRenderer.invoke(channel, ...args)) as IpcResult<IpcInvokeReturn<K>>;
    } catch (err) {
      return {
        ok: false,
        error: {
          code: 'INTERNAL_ERROR',
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }
  },

  onStateTick: (listener) => subscribeEvent('event:stateTick', listener),
  onFullState: (listener) => subscribeEvent('event:fullState', listener),
  onLogBatch: (listener) => subscribeEvent('event:logBatch', listener),
  onDownloadProgress: (listener) => subscribeEvent('event:downloadProgress', listener),
};

contextBridge.exposeInMainWorld('dshDeck', Object.freeze(api));
