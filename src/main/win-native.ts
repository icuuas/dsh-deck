/**
 * Windows 原生桌面能力封装（Win32 窗口置顶唤醒 + 桌面 .lnk 快捷方式生成）
 *
 * 设计约束：
 * - 严禁在模块顶层静态 import 'electron' 或 'koffi'，确保纯 Node / Vitest 环境与非 Windows 平台安全加载
 * - Win64 (LLP64) 严格类型映射：BOOL = int32_t、LPARAM = intptr_t、DWORD = uint32_t
 * - 所有命名 Koffi 类型均通过幂等查重获取，杜绝重复定义异常
 * - EnumWindows 回调与 AttachThreadInput 均在 try/finally 中成对释放，杜绝槽位泄漏与输入队列锁死
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type * as KoffiModule from 'koffi';

export type NativeHwnd = bigint | object | number | null;

export interface Win32Rect {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export interface Win32ThreadProcessInfo {
  tid: number;
  pid: number;
}

/**
 * Win32 API 窄接口抽象（对应 13 个目标 user32 / kernel32 API）
 * 支持在单元测试中通过 DI 完整注入 Mock。
 */
export interface Win32ApiBinding {
  enumWindows(visitor: (hwnd: NativeHwnd) => boolean): boolean;
  getWindowThreadProcessId(hwnd: NativeHwnd): Win32ThreadProcessInfo;
  isWindowVisible(hwnd: NativeHwnd): boolean;
  getWindow(hwnd: NativeHwnd, cmd: number): NativeHwnd;
  getWindowRect(hwnd: NativeHwnd): Win32Rect | null;
  isIconic(hwnd: NativeHwnd): boolean;
  showWindow(hwnd: NativeHwnd, cmdShow: number): boolean;
  allowSetForegroundWindow(processId: number): boolean;
  getForegroundWindow(): NativeHwnd;
  attachThreadInput(idAttach: number, idAttachTo: number, attach: boolean): boolean;
  bringWindowToTop(hwnd: NativeHwnd): boolean;
  setForegroundWindow(hwnd: NativeHwnd): boolean;
  getCurrentThreadId(): number;
  isNullHwnd(hwnd: NativeHwnd): boolean;
  hwndToNumber(hwnd: NativeHwnd): number;
}

export interface ShortcutDetailsLike {
  target: string;
  args?: string;
  cwd?: string;
  description?: string;
  icon?: string;
  iconIndex?: number;
}

export interface ShortcutWriter {
  writeShortcutLink(
    shortcutPath: string,
    operation: 'create' | 'update' | 'replace',
    options: ShortcutDetailsLike,
  ): boolean;
}

export interface ElectronAppLike {
  getPath?(name: string): string;
  getAppPath?(): string;
  isPackaged?: boolean;
}

export interface ElectronShortcutContext {
  shell: ShortcutWriter;
  app?: ElectronAppLike;
}

export interface FocusWindowResult {
  ok: boolean;
  hwnd?: number;
  reason?: string;
}

export interface CreateShortcutOptions {
  instanceId?: string;
  instanceName?: string;
  shortcutName?: string;
  shortcutPath?: string;
  fileName?: string;
  target?: string;
  args?: string;
  cwd?: string;
  defaultWorkDir?: string;
  dshHome?: string;
  dshExePath?: string;
  description?: string;
  icon?: string;
  iconIndex?: number;
}

export interface CreateShortcutResult {
  ok: boolean;
  path: string;
  reason?: string;
}

export interface WinNativeDeps {
  platform?: NodeJS.Platform;
  getWin32Binding?: () => Win32ApiBinding | null;
  shortcutWriter?: ShortcutWriter | null;
  getElectronContext?: () => ElectronShortcutContext | null;
  execPath?: string;
  appPath?: string;
  isPackaged?: boolean;
  desktopDir?: string;
}

const GW_OWNER = 4;
const SW_RESTORE = 9;

const RESERVED_WINDOWS_DEVICE_NAMES = new Set<string>([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'CONIN$',
  'CONOUT$',
  'COM1',
  'COM2',
  'COM3',
  'COM4',
  'COM5',
  'COM6',
  'COM7',
  'COM8',
  'COM9',
  'LPT1',
  'LPT2',
  'LPT3',
  'LPT4',
  'LPT5',
  'LPT6',
  'LPT7',
  'LPT8',
  'LPT9',
]);

type KoffiNamespace = typeof KoffiModule;

/**
 * 在 CJS 与 ESM（如 Vitest）环境下安全动态加载模块
 */
function loadModuleDynamic(moduleId: string): unknown {
  if (typeof require === 'function') {
    return require(moduleId);
  }
  const proc = process as NodeJS.Process & {
    getBuiltinModule?: (
      id: string,
    ) => { createRequire?: (filename: string) => NodeRequire } | undefined;
  };
  const builtinMod = proc.getBuiltinModule?.('module');
  if (builtinMod && typeof builtinMod.createRequire === 'function') {
    const req = builtinMod.createRequire(path.join(process.cwd(), 'package.json'));
    return req(moduleId);
  }
  return null;
}

/**
 * 安全加载 Electron 模块（防范纯 Node 环境下 require('electron') 返回字符串路径）
 */
export function loadElectronShortcutContextSafe(): ElectronShortcutContext | null {
  try {
    const mod = loadModuleDynamic('electron');
    if (mod === null || typeof mod !== 'object') {
      return null;
    }
    const candidate = mod as {
      shell?: { writeShortcutLink?: unknown };
      app?: ElectronAppLike;
    };
    if (!candidate.shell || typeof candidate.shell.writeShortcutLink !== 'function') {
      return null;
    }
    return {
      shell: candidate.shell as ShortcutWriter,
      app: candidate.app,
    };
  } catch {
    return null;
  }
}

/**
 * 安全加载 Koffi 模块
 */
export function loadKoffiSafe(): KoffiNamespace | null {
  try {
    const mod = loadModuleDynamic('koffi');
    if (!mod || typeof mod !== 'object') {
      return null;
    }
    const candidate = (mod as { default?: unknown }).default ?? mod;
    if (
      !candidate ||
      typeof (candidate as KoffiNamespace).load !== 'function' ||
      typeof (candidate as KoffiNamespace).register !== 'function'
    ) {
      return null;
    }
    return candidate as KoffiNamespace;
  } catch {
    return null;
  }
}

/**
 * 幂等获取或注册命名 Koffi 类型，防止 Vitest 重载或多次调用时触发 Duplicate type name
 */
function getOrDefineType<T>(koffi: KoffiNamespace, name: string, defineFn: () => T): T {
  try {
    return koffi.type(name) as unknown as T;
  } catch {
    return defineFn();
  }
}

let cachedKoffiBinding: Win32ApiBinding | null = null;

/**
 * 基于 Koffi 构建 Win64 LLP64 兼容的 Win32 API 绑定（共 13 个函数）
 */
export function createKoffiWin32Binding(koffiOverride?: KoffiNamespace): Win32ApiBinding | null {
  if (!koffiOverride && cachedKoffiBinding) {
    return cachedKoffiBinding;
  }

  const koffi = koffiOverride ?? loadKoffiSafe();
  if (!koffi) {
    return null;
  }

  const HWND = getOrDefineType(koffi, 'DSH_HWND', () =>
    koffi.pointer('DSH_HWND', koffi.opaque()),
  );
  const DWORD = getOrDefineType(koffi, 'DSH_DWORD', () => koffi.alias('DSH_DWORD', 'uint32_t'));
  const BOOL = getOrDefineType(koffi, 'DSH_BOOL', () => koffi.alias('DSH_BOOL', 'int32_t'));
  const LPARAM = getOrDefineType(koffi, 'DSH_LPARAM', () =>
    koffi.alias('DSH_LPARAM', 'intptr_t'),
  );
  const RECT = getOrDefineType(koffi, 'DSH_RECT', () =>
    koffi.struct('DSH_RECT', {
      left: 'int32_t',
      top: 'int32_t',
      right: 'int32_t',
      bottom: 'int32_t',
    }),
  );
  const WNDENUMPROC = getOrDefineType(koffi, 'DSH_WNDENUMPROC', () =>
    koffi.proto('__stdcall', 'DSH_WNDENUMPROC', BOOL, [HWND, LPARAM]),
  );
  const WNDENUMPROC_PTR = koffi.pointer(WNDENUMPROC);

  const user32 = koffi.load('user32.dll');
  const kernel32 = koffi.load('kernel32.dll');

  const rawEnumWindows = user32.func('__stdcall', 'EnumWindows', BOOL, [
    WNDENUMPROC_PTR,
    LPARAM,
  ]);
  const rawGetWindowThreadProcessId = user32.func(
    '__stdcall',
    'GetWindowThreadProcessId',
    DWORD,
    [HWND, koffi.out(koffi.pointer(DWORD))],
  );
  const rawIsWindowVisible = user32.func('__stdcall', 'IsWindowVisible', BOOL, [HWND]);
  const rawGetWindow = user32.func('__stdcall', 'GetWindow', HWND, [HWND, 'uint32_t']);
  const rawGetWindowRect = user32.func('__stdcall', 'GetWindowRect', BOOL, [
    HWND,
    koffi.out(koffi.pointer(RECT)),
  ]);
  const rawIsIconic = user32.func('__stdcall', 'IsIconic', BOOL, [HWND]);
  const rawShowWindow = user32.func('__stdcall', 'ShowWindow', BOOL, [HWND, 'int32_t']);
  const rawAllowSetForegroundWindow = user32.func(
    '__stdcall',
    'AllowSetForegroundWindow',
    BOOL,
    [DWORD],
  );
  const rawGetForegroundWindow = user32.func('__stdcall', 'GetForegroundWindow', HWND, []);
  const rawAttachThreadInput = user32.func('__stdcall', 'AttachThreadInput', BOOL, [
    DWORD,
    DWORD,
    BOOL,
  ]);
  const rawBringWindowToTop = user32.func('__stdcall', 'BringWindowToTop', BOOL, [HWND]);
  const rawSetForegroundWindow = user32.func('__stdcall', 'SetForegroundWindow', BOOL, [
    HWND,
  ]);
  const rawGetCurrentThreadId = kernel32.func('__stdcall', 'GetCurrentThreadId', DWORD, []);

  const isNullHwnd = (hwnd: NativeHwnd): boolean => {
    if (hwnd === null || hwnd === undefined) return true;
    if (typeof hwnd === 'number') return hwnd === 0;
    if (typeof hwnd === 'bigint') return hwnd === 0n;
    try {
      return koffi.address(hwnd) === 0n;
    } catch {
      return false;
    }
  };

  const hwndToNumber = (hwnd: NativeHwnd): number => {
    if (hwnd === null || hwnd === undefined) return 0;
    if (typeof hwnd === 'number') return Number.isFinite(hwnd) ? hwnd : 0;
    if (typeof hwnd === 'bigint') return Number(hwnd);
    try {
      return Number(koffi.address(hwnd));
    } catch {
      return 0;
    }
  };

  const binding: Win32ApiBinding = {
    enumWindows(visitor) {
      const cbToken = koffi.register((hwnd: NativeHwnd, _lParam: number | bigint) => {
        try {
          return visitor(hwnd) ? 1 : 0;
        } catch {
          // 回调内部异常不能中断系统枚举
          return 1;
        }
      }, WNDENUMPROC_PTR);

      try {
        return rawEnumWindows(cbToken, 0) !== 0;
      } finally {
        koffi.unregister(cbToken);
      }
    },
    getWindowThreadProcessId(hwnd) {
      const pidOut = [0];
      const tid = Number(rawGetWindowThreadProcessId(hwnd, pidOut)) >>> 0;
      const pid = Number(pidOut[0]) >>> 0;
      return { tid, pid };
    },
    isWindowVisible(hwnd) {
      return rawIsWindowVisible(hwnd) !== 0;
    },
    getWindow(hwnd, cmd) {
      return rawGetWindow(hwnd, cmd) as NativeHwnd;
    },
    getWindowRect(hwnd) {
      const rect: Win32Rect = { left: 0, top: 0, right: 0, bottom: 0 };
      const ok = rawGetWindowRect(hwnd, rect) !== 0;
      return ok ? rect : null;
    },
    isIconic(hwnd) {
      return rawIsIconic(hwnd) !== 0;
    },
    showWindow(hwnd, cmdShow) {
      return rawShowWindow(hwnd, cmdShow) !== 0;
    },
    allowSetForegroundWindow(processId) {
      return rawAllowSetForegroundWindow(processId >>> 0) !== 0;
    },
    getForegroundWindow() {
      return rawGetForegroundWindow() as NativeHwnd;
    },
    attachThreadInput(idAttach, idAttachTo, attach) {
      return rawAttachThreadInput(idAttach >>> 0, idAttachTo >>> 0, attach ? 1 : 0) !== 0;
    },
    bringWindowToTop(hwnd) {
      return rawBringWindowToTop(hwnd) !== 0;
    },
    setForegroundWindow(hwnd) {
      return rawSetForegroundWindow(hwnd) !== 0;
    },
    getCurrentThreadId() {
      return Number(rawGetCurrentThreadId()) >>> 0;
    },
    isNullHwnd,
    hwndToNumber,
  };

  if (!koffiOverride) {
    cachedKoffiBinding = binding;
  }
  return binding;
}

function truncateByCodePoints(value: string, maxCodePoints: number): string {
  const chars = Array.from(value);
  if (chars.length <= maxCodePoints) {
    return value;
  }
  return chars.slice(0, maxCodePoints).join('');
}

/**
 * 6 步清洗 Windows 快捷方式文件名（含非法字符、首尾点号空白、码点截断与保留设备名防护）
 */
export function sanitizeWindowsFileName(rawName: string): string {
  // 1. 替换 Windows 非法文件名及控制字符
  let cleaned = String(rawName ?? '').replace(/[<>:"/\\|?*\x00-\x1f]/g, '_');
  // 2. 折叠连续空白并修剪
  cleaned = cleaned.replace(/\s+/g, ' ').trim();
  // 3. 剥离首尾非法点号与空格
  cleaned = cleaned.replace(/^[. ]+|[. ]+$/g, '');
  // 4. 按 Unicode 码点限制长度为 80 个字符（防止切断 UTF-16 代理对）并清理尾部点号/空格
  cleaned = truncateByCodePoints(cleaned, 80).replace(/[. ]+$/g, '');
  // 5. 防护 Windows 保留设备名（含带扩展名形态，如 CON.txt）
  if (cleaned.length > 0) {
    const dotIndex = cleaned.indexOf('.');
    const basePart = dotIndex >= 0 ? cleaned.slice(0, dotIndex) : cleaned;
    const extPart = dotIndex >= 0 ? cleaned.slice(dotIndex) : '';
    if (RESERVED_WINDOWS_DEVICE_NAMES.has(basePart.toUpperCase())) {
      cleaned = `${basePart}_shortcut${extPart}`;
      // 追加 _shortcut 后再次按码点限制到 80 字符以内，并清理截断产生的尾部点号/空格
      cleaned = truncateByCodePoints(cleaned, 80).replace(/[. ]+$/g, '');
    }
  }
  // 6. 空串兜底
  if (!cleaned) {
    return 'dsh-instance';
  }
  return cleaned;
}

interface CandidateWindow {
  hwnd: NativeHwnd;
  hwndNum: number;
  pid: number;
  tid: number;
  area: number;
}

export class WinNative {
  private readonly platform: NodeJS.Platform;
  private readonly getWin32BindingFn: () => Win32ApiBinding | null;
  private readonly hasExplicitShortcutWriter: boolean;
  private readonly explicitShortcutWriter: ShortcutWriter | null | undefined;
  private readonly getElectronContextFn: () => ElectronShortcutContext | null;
  private readonly execPath?: string;
  private readonly appPath?: string;
  private readonly isPackaged?: boolean;
  private readonly desktopDir?: string;

  constructor(deps: WinNativeDeps = {}) {
    this.platform = deps.platform ?? process.platform;
    this.getWin32BindingFn = deps.getWin32Binding ?? (() => createKoffiWin32Binding());
    this.hasExplicitShortcutWriter = 'shortcutWriter' in deps;
    this.explicitShortcutWriter = deps.shortcutWriter;
    this.getElectronContextFn = deps.getElectronContext ?? loadElectronShortcutContextSafe;
    this.execPath = deps.execPath;
    this.appPath = deps.appPath;
    this.isPackaged = deps.isPackaged;
    this.desktopDir = deps.desktopDir;
  }

  /**
   * 置顶唤醒指定 PID 集合对应的可见顶层主窗口
   */
  public async focusProcessWindow(
    pids: number[],
    preferredMainPid?: number,
  ): Promise<FocusWindowResult> {
    if (this.platform !== 'win32') {
      return { ok: false, reason: '置顶唤醒窗口仅支持 Windows 平台' };
    }

    const validPids = Array.from(
      new Set(pids.filter((pid) => Number.isInteger(pid) && pid > 0)),
    );
    if (validPids.length === 0) {
      return { ok: false, reason: '实例当前未运行或无有效进程 PID' };
    }

    let binding: Win32ApiBinding | null = null;
    try {
      binding = this.getWin32BindingFn();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, reason: `Win32 原生绑定不可用: ${msg}` };
    }

    if (!binding) {
      return { ok: false, reason: 'Win32 原生绑定不可用' };
    }

    const pidSet = new Set<number>(validPids);
    const candidates: CandidateWindow[] = [];

    try {
      binding.enumWindows((hwnd) => {
        const { pid, tid } = binding!.getWindowThreadProcessId(hwnd);
        if (!pidSet.has(pid)) {
          return true;
        }
        if (!binding!.isWindowVisible(hwnd)) {
          return true;
        }
        const owner = binding!.getWindow(hwnd, GW_OWNER);
        if (!binding!.isNullHwnd(owner)) {
          return true;
        }
        const rect = binding!.getWindowRect(hwnd);
        if (!rect) {
          return true;
        }
        const width = rect.right - rect.left;
        const height = rect.bottom - rect.top;
        if (width <= 0 || height <= 0) {
          return true;
        }
        candidates.push({
          hwnd,
          hwndNum: binding!.hwndToNumber(hwnd),
          pid,
          tid,
          area: width * height,
        });
        return true;
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, reason: `枚举窗口失败: ${msg}` };
    }

    if (candidates.length === 0) {
      return { ok: false, reason: '未找到目标实例的可见主窗口' };
    }

    const mainPid =
      preferredMainPid && Number.isInteger(preferredMainPid) && preferredMainPid > 0
        ? preferredMainPid
        : undefined;

    candidates.sort((a, b) => {
      if (mainPid !== undefined) {
        const aIsMain = a.pid === mainPid ? 1 : 0;
        const bIsMain = b.pid === mainPid ? 1 : 0;
        if (aIsMain !== bIsMain) {
          return bIsMain - aIsMain;
        }
      }
      return b.area - a.area;
    });

    const target = candidates[0];

    try {
      if (binding.isIconic(target.hwnd)) {
        binding.showWindow(target.hwnd, SW_RESTORE);
      }

      binding.allowSetForegroundWindow(target.pid);

      const curTid = binding.getCurrentThreadId();
      const fgHwnd = binding.getForegroundWindow();
      const fgTid = !binding.isNullHwnd(fgHwnd)
        ? binding.getWindowThreadProcessId(fgHwnd).tid
        : 0;

      let attachedTarget = false;
      let attachedFg = false;
      let fgSet = false;

      try {
        if (curTid !== 0 && target.tid !== 0 && curTid !== target.tid) {
          attachedTarget = binding.attachThreadInput(curTid, target.tid, true);
        }
        if (curTid !== 0 && fgTid !== 0 && fgTid !== curTid && fgTid !== target.tid) {
          attachedFg = binding.attachThreadInput(curTid, fgTid, true);
        }
        binding.bringWindowToTop(target.hwnd);
        fgSet = binding.setForegroundWindow(target.hwnd);
      } finally {
        if (attachedFg) {
          try {
            binding.attachThreadInput(curTid, fgTid, false);
          } catch {
            // 忽略解除前台线程附加异常
          }
        }
        if (attachedTarget) {
          try {
            binding.attachThreadInput(curTid, target.tid, false);
          } catch {
            // 忽略解除目标线程附加异常
          }
        }
      }

      return fgSet
        ? { ok: true, hwnd: target.hwndNum }
        : {
            ok: false,
            hwnd: target.hwndNum,
            reason: 'Windows 系统前台锁定阻止了直接聚焦，已尝试恢复并置顶窗口',
          };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, hwnd: target.hwndNum, reason: `前置聚焦窗口异常: ${msg}` };
    }
  }

  /**
   * 生成 Windows 桌面 .lnk 快捷方式（支持开发态与打包态参数区分及依赖注入）
   */
  public async createDesktopShortcut(
    opts: CreateShortcutOptions,
  ): Promise<CreateShortcutResult> {
    if (this.platform !== 'win32') {
      return { ok: false, path: '', reason: '创建桌面快捷方式仅支持 Windows 平台' };
    }

    const electronCtx = this.getElectronContextFn();
    const writer = this.hasExplicitShortcutWriter
      ? (this.explicitShortcutWriter ?? null)
      : (electronCtx?.shell ?? null);

    if (!writer || typeof writer.writeShortcutLink !== 'function') {
      return {
        ok: false,
        path: '',
        reason: '当前运行环境不支持 Electron shell.writeShortcutLink，无法生成桌面快捷方式',
      };
    }

    const electronApp = electronCtx?.app;
    const resolvedDesktop =
      this.desktopDir?.trim() ||
      electronApp?.getPath?.('desktop') ||
      path.join(os.homedir(), 'Desktop');

    let shortcutPath = '';
    if (opts.shortcutPath && opts.shortcutPath.trim().length > 0) {
      shortcutPath = path.resolve(opts.shortcutPath.trim());
    } else if (opts.fileName && opts.fileName.trim().length > 0) {
      const rawFile = opts.fileName.trim().replace(/\.lnk$/i, '');
      shortcutPath = path.join(resolvedDesktop, `${sanitizeWindowsFileName(rawFile)}.lnk`);
    } else {
      const displayName =
        opts.shortcutName?.trim() ||
        opts.instanceName?.trim() ||
        opts.instanceId?.trim() ||
        'dsh-instance';
      shortcutPath = path.join(
        resolvedDesktop,
        `DSH - ${sanitizeWindowsFileName(displayName)}.lnk`,
      );
    }

    fs.mkdirSync(path.dirname(shortcutPath), { recursive: true });

    const execPath = opts.target?.trim() || this.execPath?.trim() || process.execPath;
    const execName = path.basename(execPath).toLowerCase();
    const packaged =
      this.isPackaged ??
      electronApp?.isPackaged ??
      (execName !== 'electron.exe' && execName !== 'node.exe');

    let args = opts.args;
    if (args === undefined && opts.instanceId) {
      if (packaged) {
        args = `--launch-instance=${opts.instanceId}`;
      } else {
        const entryArg =
          this.appPath?.trim() || electronApp?.getAppPath?.() || process.cwd();
        args = `"${entryArg}" --launch-instance=${opts.instanceId}`;
      }
    }

    const cwd = this.resolveShortcutCwd(opts, execPath);
    const icon = this.resolveShortcutIcon(opts, execPath);
    const iconIndex = opts.iconIndex ?? 0;

    const description =
      opts.description ??
      (opts.instanceName
        ? `启动 DSH 实例：${opts.instanceName}${opts.instanceId ? ` (${opts.instanceId})` : ''}`
        : '启动 DSH Deck 实例');

    const details: ShortcutDetailsLike = {
      target: execPath,
      cwd,
      description,
      icon,
      iconIndex,
    };
    if (args !== undefined && args.length > 0) {
      details.args = args;
    }

    try {
      const ok = writer.writeShortcutLink(shortcutPath, 'create', details);
      if (!ok) {
        return {
          ok: false,
          path: shortcutPath,
          reason: 'shell.writeShortcutLink 返回 false，未能写入快捷方式',
        };
      }
      return { ok: true, path: shortcutPath };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        path: shortcutPath,
        reason: `写入桌面快捷方式失败: ${msg}`,
      };
    }
  }

  private resolveShortcutCwd(opts: CreateShortcutOptions, execPath: string): string {
    const candidates = [opts.cwd, opts.defaultWorkDir, opts.dshHome];
    for (const candidate of candidates) {
      const trimmed = candidate?.trim();
      if (!trimmed) continue;
      try {
        if (fs.existsSync(trimmed) && fs.statSync(trimmed).isDirectory()) {
          return path.resolve(trimmed);
        }
      } catch {
        // 忽略无效目录检测
      }
    }
    return path.dirname(path.resolve(execPath));
  }

  private resolveShortcutIcon(opts: CreateShortcutOptions, execPath: string): string {
    const candidates = [opts.icon, opts.dshExePath];
    for (const candidate of candidates) {
      const trimmed = candidate?.trim();
      if (!trimmed) continue;
      try {
        if (fs.existsSync(trimmed) && fs.statSync(trimmed).isFile()) {
          return path.resolve(trimmed);
        }
      } catch {
        // 忽略无效图标路径检测
      }
    }
    return execPath;
  }
}

const defaultWinNative = new WinNative();

export function createWinNative(deps: WinNativeDeps = {}): WinNative {
  return new WinNative(deps);
}

export async function focusProcessWindow(
  pids: number[],
  preferredMainPid?: number,
): Promise<FocusWindowResult> {
  return defaultWinNative.focusProcessWindow(pids, preferredMainPid);
}

export async function createDesktopShortcut(
  opts: CreateShortcutOptions,
): Promise<CreateShortcutResult> {
  return defaultWinNative.createDesktopShortcut(opts);
}
