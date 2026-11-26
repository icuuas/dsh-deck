import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createDesktopShortcut,
  createKoffiWin32Binding,
  createWinNative,
  focusProcessWindow,
  loadElectronShortcutContextSafe,
  loadKoffiSafe,
  sanitizeWindowsFileName,
  type NativeHwnd,
  type ShortcutDetailsLike,
  type ShortcutWriter,
  type Win32ApiBinding,
} from '../../src/main/win-native';

interface MockWindowSpec {
  hwnd: number;
  pid: number;
  tid: number;
  visible: boolean;
  owner: number | null;
  rect: { left: number; top: number; right: number; bottom: number };
  iconic?: boolean;
}

function createMockWin32Binding(
  windows: MockWindowSpec[],
  overrides: Partial<Win32ApiBinding> = {},
): Win32ApiBinding {
  const byHwnd = new Map<number, MockWindowSpec>();
  for (const w of windows) {
    byHwnd.set(w.hwnd, w);
  }

  return {
    enumWindows(visitor) {
      for (const w of windows) {
        const cont = visitor(w.hwnd);
        if (!cont) break;
      }
      return windows.length > 0;
    },
    getWindowThreadProcessId(hwnd: NativeHwnd) {
      const w = byHwnd.get(Number(hwnd));
      return w ? { tid: w.tid, pid: w.pid } : { tid: 0, pid: 0 };
    },
    isWindowVisible(hwnd: NativeHwnd) {
      return byHwnd.get(Number(hwnd))?.visible ?? false;
    },
    getWindow(hwnd: NativeHwnd, cmd: number) {
      if (cmd === 4) {
        return byHwnd.get(Number(hwnd))?.owner ?? null;
      }
      return null;
    },
    getWindowRect(hwnd: NativeHwnd) {
      return byHwnd.get(Number(hwnd))?.rect ?? null;
    },
    isIconic(hwnd: NativeHwnd) {
      return byHwnd.get(Number(hwnd))?.iconic ?? false;
    },
    showWindow: vi.fn(() => true),
    allowSetForegroundWindow: vi.fn(() => true),
    getForegroundWindow: vi.fn(() => 9999),
    attachThreadInput: vi.fn(() => true),
    bringWindowToTop: vi.fn(() => true),
    setForegroundWindow: vi.fn(() => true),
    getCurrentThreadId: vi.fn(() => 1001),
    isNullHwnd(hwnd: NativeHwnd) {
      return hwnd === null || hwnd === undefined || Number(hwnd) === 0;
    },
    hwndToNumber(hwnd: NativeHwnd) {
      return hwnd ? Number(hwnd) : 0;
    },
    ...overrides,
  };
}

describe('WinNative 原生集成与桌面快捷方式测试', () => {
  const tempDirs: string[] = [];

  function createSandboxDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-deck-wn-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('T1: 真实 Koffi Win64 绑定幂等注册且多次枚举后 callbacks 严格零泄漏', async () => {
    if (process.platform !== 'win32') {
      return;
    }
    const koffi = loadKoffiSafe();
    expect(koffi).not.toBeNull();
    const initialCallbacks = koffi!.stats().callbacks;

    // 连续多次构造绑定，校验命名类型不会触发 Duplicate type name
    const b1 = createKoffiWin32Binding(koffi!);
    const b2 = createKoffiWin32Binding(koffi!);
    expect(b1).not.toBeNull();
    expect(b2).not.toBeNull();

    const wn = createWinNative();
    for (let i = 0; i < 5; i += 1) {
      // 即使处于无可见用户窗口的隔离桌面，EnumWindows 返回 0 也必须安全降级不抛错
      const res = await wn.focusProcessWindow([process.pid]);
      expect(typeof res.ok).toBe('boolean');
    }

    expect(koffi!.stats().callbacks).toBe(initialCallbacks);
  });

  it('T2: 纯 Node 环境下安全加载 Electron 不崩溃并优雅降级', async () => {
    // 纯 Node 中 require('electron') 返回字符串路径，必须被安全过滤而非抛 TypeError
    const ctx = loadElectronShortcutContextSafe();
    expect(ctx).toBeNull();

    const res = await createDesktopShortcut({
      instanceId: 'inst-node',
      instanceName: '纯Node测试',
    });
    expect(res.ok).toBe(false);
    expect(res.reason).toContain('writeShortcutLink');
  });

  it('T3: focusProcessWindow 平台/空PID/缺失绑定降级分支校验', async () => {
    const nonWin = createWinNative({ platform: 'linux' });
    const r1 = await nonWin.focusProcessWindow([1234]);
    expect(r1.ok).toBe(false);
    expect(r1.reason).toContain('Windows');

    const winEmpty = createWinNative({ platform: 'win32', getWin32Binding: () => null });
    const r2 = await winEmpty.focusProcessWindow([0, -5, Number.NaN]);
    expect(r2.ok).toBe(false);
    expect(r2.reason).toContain('未运行');

    const r3 = await winEmpty.focusProcessWindow([1234]);
    expect(r3.ok).toBe(false);
    expect(r3.reason).toContain('不可用');

    const r4 = await focusProcessWindow([]);
    expect(r4.ok).toBe(false);
  });

  it('T4: EnumWindows 窗口过滤、preferredMainPid 优先与最大面积择优', async () => {
    const windows: MockWindowSpec[] = [
      // 不可见窗口 -> 跳过
      { hwnd: 10, pid: 100, tid: 2001, visible: false, owner: null, rect: { left: 0, top: 0, right: 1200, bottom: 900 } },
      // 存在 GW_OWNER 的浮窗 -> 跳过
      { hwnd: 11, pid: 100, tid: 2001, visible: true, owner: 10, rect: { left: 0, top: 0, right: 1200, bottom: 900 } },
      // 零宽高隐藏辅助窗口 -> 跳过
      { hwnd: 12, pid: 100, tid: 2001, visible: true, owner: null, rect: { left: 0, top: 0, right: 0, bottom: 0 } },
      // 次要进程的大窗口
      { hwnd: 20, pid: 200, tid: 2002, visible: true, owner: null, rect: { left: 0, top: 0, right: 1000, bottom: 800 } },
      // 主进程的小窗口与主窗口
      { hwnd: 30, pid: 100, tid: 2001, visible: true, owner: null, rect: { left: 0, top: 0, right: 300, bottom: 200 } },
      { hwnd: 31, pid: 100, tid: 2001, visible: true, owner: null, rect: { left: 0, top: 0, right: 800, bottom: 600 }, iconic: true },
    ];

    const binding = createMockWin32Binding(windows);
    const wn = createWinNative({
      platform: 'win32',
      getWin32Binding: () => binding,
    });

    const res = await wn.focusProcessWindow([100, 200], 100);
    expect(res).toEqual({ ok: true, hwnd: 31 });
    expect(binding.showWindow).toHaveBeenCalledWith(31, 9);
    expect(binding.allowSetForegroundWindow).toHaveBeenCalledWith(100);
    expect(binding.bringWindowToTop).toHaveBeenCalledWith(31);
    expect(binding.setForegroundWindow).toHaveBeenCalledWith(31);
  });

  it('T5: AttachThreadInput 必须成对挂载并在聚焦异常时在 finally 中反向解除', async () => {
    const attachCalls: Array<[number, number, boolean]> = [];
    const windows: MockWindowSpec[] = [
      { hwnd: 50, pid: 500, tid: 3001, visible: true, owner: null, rect: { left: 0, top: 0, right: 800, bottom: 600 } },
      { hwnd: 99, pid: 900, tid: 4001, visible: true, owner: null, rect: { left: 0, top: 0, right: 800, bottom: 600 } },
    ];

    const binding = createMockWin32Binding(windows, {
      getCurrentThreadId: () => 1001,
      getForegroundWindow: () => 99,
      attachThreadInput(a, b, attach) {
        attachCalls.push([a, b, attach]);
        return true;
      },
      setForegroundWindow() {
        throw new Error('模拟前置聚焦异常');
      },
    });

    const wn = createWinNative({
      platform: 'win32',
      getWin32Binding: () => binding,
    });

    const res = await wn.focusProcessWindow([500]);
    expect(res.ok).toBe(false);
    expect(res.reason).toContain('模拟前置聚焦异常');
    expect(attachCalls).toEqual([
      [1001, 3001, true],
      [1001, 4001, true],
      [1001, 4001, false],
      [1001, 3001, false],
    ]);

    // 验证 Windows 前台锁返回 false 时给出清晰提示
    const lockedBinding = createMockWin32Binding(windows, {
      setForegroundWindow: () => false,
    });
    const lockedWn = createWinNative({
      platform: 'win32',
      getWin32Binding: () => lockedBinding,
    });
    const lockedRes = await lockedWn.focusProcessWindow([500]);
    expect(lockedRes.ok).toBe(false);
    expect(lockedRes.hwnd).toBe(50);
    expect(lockedRes.reason).toContain('前台锁定');
  });

  it('T6: sanitizeWindowsFileName 覆盖非法字符、首尾点号、全部保留设备名与截断兜底', () => {
    expect(sanitizeWindowsFileName('  <foo>:"/\\|?*\x01bar  ')).toBe('_foo_________bar');
    expect(sanitizeWindowsFileName('...工作区 实例... ')).toBe('工作区 实例');
    expect(sanitizeWindowsFileName('   ...   ')).toBe('dsh-instance');
    expect(sanitizeWindowsFileName('')).toBe('dsh-instance');

    const reserved = ['CON', 'prn', 'Aux', 'NUL', 'com1', 'COM9', 'lpt1', 'LPT9', 'CON.txt', 'com3.log'];
    for (const name of reserved) {
      const cleaned = sanitizeWindowsFileName(name);
      const base = cleaned.split('.')[0].toUpperCase();
      expect(['CON', 'PRN', 'AUX', 'NUL', 'COM1', 'COM9', 'LPT1', 'LPT9']).not.toContain(base);
      expect(cleaned).toContain('_shortcut');
    }

    const longName = `${'a'.repeat(78)}..${'b'.repeat(20)}`;
    const truncated = sanitizeWindowsFileName(longName);
    expect(truncated.length).toBeLessThanOrEqual(80);
    expect(truncated.endsWith('.')).toBe(false);

    // 保留设备名追加 _shortcut 后仍须 <= 80 字符且不留尾随点号
    const reservedLong = `CON.${'b'.repeat(200)}`;
    const cleanedReservedLong = sanitizeWindowsFileName(reservedLong);
    expect(Array.from(cleanedReservedLong).length).toBeLessThanOrEqual(80);
    expect(cleanedReservedLong.startsWith('CON_shortcut.')).toBe(true);
    expect(cleanedReservedLong.endsWith('.')).toBe(false);

function hasLoneSurrogate(str: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

    // 按 Unicode 码点截断避免切断 UTF-16 代理对，杜绝孤立代理码元
    const emojiBoundary = `${'a'.repeat(79)}😀`;
    const cleanedEmojiBoundary = sanitizeWindowsFileName(emojiBoundary);
    expect(Array.from(cleanedEmojiBoundary).length).toBe(80);
    expect(cleanedEmojiBoundary).toBe(emojiBoundary);
    expect(hasLoneSurrogate(cleanedEmojiBoundary)).toBe(false);

    const emojiOverflow = `${'a'.repeat(79)}😀😀`;
    const cleanedEmojiOverflow = sanitizeWindowsFileName(emojiOverflow);
    expect(Array.from(cleanedEmojiOverflow).length).toBe(80);
    expect(cleanedEmojiOverflow).toBe(`${'a'.repeat(79)}😀`);
    expect(hasLoneSurrogate(cleanedEmojiOverflow)).toBe(false);
  });

  it('T7: createDesktopShortcut 开发态/打包态参数、图标回落与 cwd 优先级校验', async () => {
    const sandbox = createSandboxDir();
    const desktopDir = path.join(sandbox, 'Desktop');
    const workDir = path.join(sandbox, 'work-dir');
    const dshHome = path.join(sandbox, 'dsh-home');
    const dshExeDir = path.join(sandbox, 'dsh-app');
    const dshExePath = path.join(dshExeDir, 'DeepSeek Harness.exe');
    fs.mkdirSync(workDir, { recursive: true });
    fs.mkdirSync(dshHome, { recursive: true });
    fs.mkdirSync(dshExeDir, { recursive: true });
    fs.writeFileSync(dshExePath, '', 'utf8');

    const calls: Array<{ shortcutPath: string; op: string; options: ShortcutDetailsLike }> = [];
    const writer: ShortcutWriter = {
      writeShortcutLink(shortcutPath, op, options) {
        calls.push({ shortcutPath, op, options });
        return true;
      },
    };

    // 1. 开发态（electron.exe）+ 存在的 defaultWorkDir + 存在的 dshExePath
    const devWn = createWinNative({
      platform: 'win32',
      shortcutWriter: writer,
      desktopDir,
      execPath: 'C:\\mock-node\\electron.exe',
      appPath: 'C:\\mock-app\\dsh-deck',
    });

    const rDev = await devWn.createDesktopShortcut({
      instanceId: 'inst-1',
      instanceName: 'CON',
      defaultWorkDir: workDir,
      dshHome,
      dshExePath,
    });
    expect(rDev.ok).toBe(true);
    expect(path.basename(rDev.path)).toBe('DSH - CON_shortcut.lnk');
    expect(calls[0].options.target).toBe('C:\\mock-node\\electron.exe');
    expect(calls[0].options.args).toBe('"C:\\mock-app\\dsh-deck" --launch-instance=inst-1');
    expect(calls[0].options.cwd).toBe(workDir);
    expect(calls[0].options.icon).toBe(dshExePath);
    expect(calls[0].options.iconIndex).toBe(0);

    // 2. 打包态（DSH Deck.exe）+ 不存在 defaultWorkDir 回落 dshHome + 不存在 dshExePath 回落 execPath
    const pkgWn = createWinNative({
      platform: 'win32',
      shortcutWriter: writer,
      desktopDir,
      execPath: 'C:\\Program Files\\DSH Deck\\DSH Deck.exe',
      isPackaged: true,
    });

    const rPkg = await pkgWn.createDesktopShortcut({
      instanceId: 'inst-2',
      instanceName: '日常办公',
      defaultWorkDir: path.join(sandbox, 'not-exists'),
      dshHome,
      dshExePath: path.join(sandbox, 'missing.exe'),
    });
    expect(rPkg.ok).toBe(true);
    expect(path.basename(rPkg.path)).toBe('DSH - 日常办公.lnk');
    expect(calls[1].options.args).toBe('--launch-instance=inst-2');
    expect(calls[1].options.cwd).toBe(dshHome);
    expect(calls[1].options.icon).toBe('C:\\Program Files\\DSH Deck\\DSH Deck.exe');
    expect(calls[1].options.iconIndex).toBe(0);

    // 3. writeShortcutLink 返回 false 降级处理
    const failWn = createWinNative({
      platform: 'win32',
      desktopDir,
      shortcutWriter: { writeShortcutLink: () => false },
    });
    const rFail = await failWn.createDesktopShortcut({ instanceId: 'inst-3', instanceName: 'X' });
    expect(rFail.ok).toBe(false);
    expect(rFail.reason).toContain('false');
  });
});
