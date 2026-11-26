import type {
  IpcError,
  IpcInvokeArgs,
  IpcInvokeChannel,
  IpcInvokeReturn,
  IpcResult,
} from '@shared/ipc';

export type ToastKind = 'ok' | 'info' | 'warn' | 'danger';

export interface ToastItem {
  id: string;
  kind: ToastKind;
  message: string;
}

export class IpcInvokeError extends Error {
  public readonly code: string;
  public readonly details?: unknown;

  constructor(err: IpcError) {
    super(err.message);
    this.name = 'IpcInvokeError';
    this.code = err.code;
    this.details = err.details;
  }
}

export async function invokeIpc<K extends IpcInvokeChannel>(
  channel: K,
  ...args: IpcInvokeArgs<K>
): Promise<IpcInvokeReturn<K>> {
  const bridge = window.dshDeck;
  if (!bridge) {
    throw new IpcInvokeError({
      code: 'INTERNAL_ERROR',
      message: '当前处于纯网页预览模式，无法访问桌面控制桥接接口',
    });
  }
  const result = (await bridge.invoke(channel, ...args)) as IpcResult<IpcInvokeReturn<K>>;
  if (!result.ok) {
    throw new IpcInvokeError(result.error);
  }
  return result.data;
}

export async function copyWithFeedback(
  text: string,
  label: string,
  notify: (kind: ToastKind, message: string) => void,
): Promise<void> {
  try {
    await invokeIpc('app:copyText', text);
    notify('ok', `已复制${label}`);
  } catch (err) {
    notify('danger', `复制失败：${err instanceof Error ? err.message : String(err)}`);
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

export function formatTime(ts?: number): string {
  if (!ts) return '-';
  const d = new Date(ts);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatDateTime(ts?: number): string {
  if (!ts) return '-';
  const d = new Date(ts);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
