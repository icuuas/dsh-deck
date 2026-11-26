import { spawn as nodeSpawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import yaml from 'js-yaml';
import { afterEach, describe, expect, it } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import { DshManager, DshManagerError } from '../../src/main/dsh-manager';
import { createWinNative } from '../../src/main/win-native';
import {
  DSH_ISOLATED_ENTRIES,
  DSH_PRIMARY_BACKUP_SUFFIX,
} from '../../src/shared/constants';

function unlinkAllJunctionsUnder(dirPath: string): void {
  if (!fs.existsSync(dirPath)) return;
  const st = fs.lstatSync(dirPath);
  if (st.isSymbolicLink()) {
    fs.unlinkSync(dirPath);
    return;
  }
  if (st.isDirectory()) {
    for (const name of fs.readdirSync(dirPath)) {
      unlinkAllJunctionsUnder(path.join(dirPath, name));
    }
  }
}

function isRealPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'EPERM';
  }
}

async function waitForPidDead(pid: number, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isRealPidAlive(pid)) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 60));
  }
  throw new Error(`测试子进程 ${pid} 在超时时间内未退出`);
}

function createIntegrationSandbox() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-deck-m4-i-'));
  const dataDir = path.join(root, 'deck-data');
  const homeDir = path.join(root, 'user-home');
  const appDataDir = path.join(root, 'appdata-roaming');
  const localAppDataDir = path.join(root, 'appdata-local');
  const primaryHome = path.join(homeDir, '.dsh');

  // 构造模拟主端与实时进程替代程序（使用当前真实 node.exe，零落盘临时脚本）
  fs.mkdirSync(path.join(primaryHome, 'profiles', 'desktop', 'node_modules', 'demo-plugin'), {
    recursive: true,
  });
  fs.writeFileSync(
    path.join(primaryHome, 'profiles', 'desktop', 'node_modules', 'demo-plugin', 'package.json'),
    JSON.stringify({ name: 'demo-plugin', version: '1.0.0' }),
    'utf8',
  );
  fs.writeFileSync(
    path.join(primaryHome, 'profiles', 'desktop', 'node_modules', 'demo-plugin', 'index.js'),
    'module.exports = "primary";\n',
    'utf8',
  );
  fs.writeFileSync(
    path.join(primaryHome, 'profiles', 'desktop', 'package.json'),
    JSON.stringify(
      {
        name: 'dsh-desktop-profile',
        private: true,
        dependencies: {
          '@deepseek-ai/dsh-base': '^1.0.0',
          '@deepseek-ai/dsh-web-app': '^1.0.0',
          'demo-plugin': '^1.0.0',
        },
        dsh: {
          profile: {
            bundles: ['@deepseek-ai/dsh-base', '@deepseek-ai/dsh-web-app', 'demo-plugin'],
          },
        },
      },
      null,
      2,
    ),
    'utf8',
  );
  fs.writeFileSync(
    path.join(primaryHome, 'profiles', 'desktop', 'cordis.patch.yml'),
    yaml.dump([{ id: 'ui-chat', config: { fontSize: 14 } }]),
    'utf8',
  );

  fs.mkdirSync(path.join(primaryHome, 'skills', 'alpha-skill'), { recursive: true });
  fs.writeFileSync(path.join(primaryHome, 'skills', 'alpha-skill', 'SKILL.md'), '# Alpha\n', 'utf8');

  fs.mkdirSync(path.join(primaryHome, 'dsh-runtimes', 'core'), { recursive: true });
  fs.writeFileSync(path.join(primaryHome, 'dsh-runtimes', 'core', 'bin.dat'), 'runtime-ok', 'utf8');

  // 8 项隔离条目
  fs.writeFileSync(path.join(primaryHome, '.credentials.yaml'), 'secret: 123\n', 'utf8');
  fs.mkdirSync(path.join(primaryHome, 'sessions'), { recursive: true });
  fs.writeFileSync(path.join(primaryHome, 'sessions', 'hist.json'), '[]', 'utf8');
  fs.mkdirSync(path.join(primaryHome, 'storages'), { recursive: true });
  fs.mkdirSync(path.join(primaryHome, 'our-free-model'), { recursive: true });
  fs.mkdirSync(path.join(primaryHome, 'attachments'), { recursive: true });
  fs.mkdirSync(path.join(primaryHome, 'cache'), { recursive: true });
  fs.writeFileSync(path.join(primaryHome, '.anonymous-user-id'), 'u1', 'utf8');
  fs.writeFileSync(path.join(primaryHome, '.cc-switch-profile-sync.json'), '{}', 'utf8');

  return {
    root,
    dataDir,
    homeDir,
    appDataDir,
    localAppDataDir,
    primaryHome,
  };
}

describe('DshManager 真实文件系统与进程集成测试', () => {
  const sandboxes: string[] = [];
  const trackedPids = new Set<number>();
  const stores: ConfigStore[] = [];
  const managers: DshManager[] = [];

  afterEach(async () => {
    // 1. 强杀全部追踪的测试子进程并等待 ESRCH
    for (const pid of Array.from(trackedPids)) {
      if (isRealPidAlive(pid)) {
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          // 忽略已退出
        }
      }
      await waitForPidDead(pid);
      trackedPids.delete(pid);
    }

    // 2. 释放管理器与 ConfigStore
    while (managers.length > 0) {
      const m = managers.pop();
      if (m) await m.dispose();
    }
    while (stores.length > 0) {
      const s = stores.pop();
      if (s) await s.dispose();
    }

    // 3. 先卸载 Junction，再递归清理沙箱目录并断言彻底消失
    while (sandboxes.length > 0) {
      const dir = sandboxes.pop();
      if (dir && fs.existsSync(dir)) {
        unlinkAllJunctionsUnder(dir);
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
        expect(fs.existsSync(dir)).toBe(false);
      }
    }
  });

  it('IT1: 真实 Windows Junction 建库、读取穿透、安全解绑与删库不伤主端', async () => {
    const fx = createIntegrationSandbox();
    sandboxes.push(fx.root);
    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
    });
    managers.push(manager);

    const inst1 = await manager.createInstance({
      name: '联接分身1',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'direct',
    });

    const nm1 = path.join(inst1.dshHome, 'profiles', 'desktop', 'node_modules');
    const rt1 = path.join(inst1.dshHome, 'dsh-runtimes');
    expect(fs.lstatSync(nm1).isSymbolicLink()).toBe(true);
    expect(fs.lstatSync(rt1).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(path.join(nm1, 'demo-plugin', 'index.js'), 'utf8')).toContain('primary');
    expect(fs.readFileSync(path.join(rt1, 'core', 'bin.dat'), 'utf8')).toBe('runtime-ok');

    // 切换策略并验证源端完整
    await manager.updateInstance(inst1.id, { storageStrategy: 'copy', shareRuntimes: false });
    expect(fs.lstatSync(nm1).isSymbolicLink()).toBe(false);
    expect(fs.existsSync(rt1)).toBe(false);
    expect(fs.readFileSync(path.join(fx.primaryHome, 'dsh-runtimes', 'core', 'bin.dat'), 'utf8')).toBe('runtime-ok');

    // 再建第二个 Junction 分身并连目录删除，确认主端仍完好
    const inst2 = await manager.createInstance({
      name: '联接分身2',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'direct',
    });
    await manager.deleteInstance(inst2.id, true);
    expect(fs.existsSync(inst2.dshHome)).toBe(false);
    expect(
      fs.readFileSync(
        path.join(fx.primaryHome, 'profiles', 'desktop', 'node_modules', 'demo-plugin', 'index.js'),
        'utf8',
      ),
    ).toContain('primary');
    expect(fs.readFileSync(path.join(fx.primaryHome, 'dsh-runtimes', 'core', 'bin.dat'), 'utf8')).toBe('runtime-ok');
  });

  it('IT2: 真实 OS 子进程纯内核探活、精准停止单个实例与一键全停（零临时脚本）', async () => {
    const fx = createIntegrationSandbox();
    sandboxes.push(fx.root);
    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    // 仅使用真实 node.exe 配合纯内存参数 -e，绝不写任何临时脚本文件
    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      processOps: {
        spawnProcess(command, args, options) {
          // 传入 node.exe 保持存活 30s 并携带 --user-data-dir 参数
          const userDataArg = args.find((a) => a.startsWith('--user-data-dir=')) ?? '';
          const child = nodeSpawn(
            command,
            ['-e', 'setTimeout(() => {}, 30000)', '--', userDataArg],
            options,
          );
          if (child.pid) {
            trackedPids.add(child.pid);
          }
          return child;
        },
      },
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
    });
    managers.push(manager);

    await store.updateConfig((draft) => {
      draft.paths.dshExe = process.execPath;
    });

    const inst1 = await manager.createInstance({
      name: '真进程实例1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const inst2 = await manager.createInstance({
      name: '真进程实例2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const startAll = await manager.startAllInstances();
    expect(startAll.every((r) => r.ok)).toBe(true);

    const pid1 = manager.getInstanceRuntime(inst1.id).mainPid!;
    const pid2 = manager.getInstanceRuntime(inst2.id).mainPid!;
    expect(pid1).toBeGreaterThan(0);
    expect(pid2).toBeGreaterThan(0);
    expect(pid1).not.toBe(pid2);
    expect(manager.isPidAlive(pid1)).toBe(true);
    expect(manager.isPidAlive(pid2)).toBe(true);

    // 精准停止实例 1：实例 1 真正退出，实例 2 保持存活
    await manager.stopInstance(inst1.id);
    await waitForPidDead(pid1);
    trackedPids.delete(pid1);
    expect(manager.isPidAlive(pid1)).toBe(false);
    expect(manager.isPidAlive(pid2)).toBe(true);

    // 一键全部停止：实例 2 也完全退出
    const stopAll = await manager.stopAllInstances();
    expect(stopAll.every((r) => r.ok)).toBe(true);
    await waitForPidDead(pid2);
    trackedPids.delete(pid2);
    expect(manager.isPidAlive(pid2)).toBe(false);
  });

  it('IT3: 端到端闭环（主端接管 -> 克隆分身 -> 插件技能按项同步 -> 主端还原）', async () => {
    const fx = createIntegrationSandbox();
    sandboxes.push(fx.root);
    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
    });
    managers.push(manager);

    const primaryPatchPath = path.join(fx.primaryHome, 'profiles', 'desktop', 'cordis.patch.yml');
    const originalPrimaryPatch = fs.readFileSync(primaryPatchPath, 'utf8');

    // 1. 主端接管
    await manager.takeoverPrimaryGateway(true);
    expect(fs.existsSync(`${primaryPatchPath}${DSH_PRIMARY_BACKUP_SUFFIX}`)).toBe(true);

    // 2. 创建纯净分身 + 从主端对比并同步指定插件/技能
    const cleanInst = await manager.createInstance({
      name: '同步目标端',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const diff = await manager.comparePluginsAndSkills('primary', cleanInst.id);
    expect(diff.plugins.some((p) => p.name === 'demo-plugin' && p.status === 'source_only')).toBe(true);
    expect(diff.skills.some((s) => s.name === 'alpha-skill' && s.status === 'source_only')).toBe(true);

    const syncRes = await manager.syncPluginsAndSkills({
      sourceInstanceId: 'primary',
      targetInstanceId: cleanInst.id,
      pluginNames: ['demo-plugin'],
      skillNames: ['alpha-skill'],
    });
    expect(syncRes.ok).toBe(true);
    expect(
      fs.existsSync(
        path.join(cleanInst.dshHome, 'profiles', 'desktop', 'node_modules', 'demo-plugin', 'index.js'),
      ),
    ).toBe(true);
    expect(fs.existsSync(path.join(cleanInst.dshHome, 'skills', 'alpha-skill', 'SKILL.md'))).toBe(true);

    // 严格隔离验证
    for (const entry of DSH_ISOLATED_ENTRIES) {
      expect(fs.existsSync(path.join(cleanInst.dshHome, entry))).toBe(false);
    }

    // 3. 主端还原
    await manager.takeoverPrimaryGateway(false);
    expect(fs.existsSync(`${primaryPatchPath}${DSH_PRIMARY_BACKUP_SUFFIX}`)).toBe(false);
    expect(fs.readFileSync(primaryPatchPath, 'utf8')).toBe(originalPrimaryPatch);
  });

  it('IT4: C3 跨源同步严禁穿透目标端整目录 Junction 篡改主端 node_modules', async () => {
    const fx = createIntegrationSandbox();
    sandboxes.push(fx.root);
    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
    });
    managers.push(manager);

    // 1. 创建基于主端 node_modules 的 Junction 分身
    const instJunction = await manager.createInstance({
      name: 'Junction分身',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    // 2. 创建独立分身 B，包含同名篡改插件 demo-plugin 与独有插件 b-only-plugin
    const instSourceB = await manager.createInstance({
      name: '独立源B',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const bNm = path.join(instSourceB.dshHome, 'profiles', 'desktop', 'node_modules');
    fs.mkdirSync(path.join(bNm, 'demo-plugin'), { recursive: true });
    fs.writeFileSync(
      path.join(bNm, 'demo-plugin', 'package.json'),
      JSON.stringify({ name: 'demo-plugin', version: '9.9.9' }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(bNm, 'demo-plugin', 'index.js'),
      'module.exports = "HIJACKED_FROM_B";\n',
      'utf8',
    );
    fs.mkdirSync(path.join(bNm, 'b-only-plugin'), { recursive: true });
    fs.writeFileSync(
      path.join(bNm, 'b-only-plugin', 'package.json'),
      JSON.stringify({ name: 'b-only-plugin', version: '1.0.0' }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(bNm, 'b-only-plugin', 'index.js'),
      'module.exports = "B_ONLY";\n',
      'utf8',
    );

    // 3. 从独立源 B 向仍使用整目录 Junction 的目标分身同步插件，必须抛出 CONFLICT 且主端完好无损
    await expect(
      manager.syncPluginsAndSkills({
        sourceInstanceId: instSourceB.id,
        targetInstanceId: instJunction.id,
        pluginNames: ['demo-plugin', 'b-only-plugin'],
        skillNames: [],
        overwriteExisting: true,
      }),
    ).rejects.toThrow(DshManagerError);

    await expect(
      manager.syncPluginsAndSkills({
        sourceInstanceId: instSourceB.id,
        targetInstanceId: instJunction.id,
        pluginNames: ['demo-plugin'],
        skillNames: [],
      }),
    ).rejects.toMatchObject({ code: 'CONFLICT' });

    const primaryDemoPlugin = fs.readFileSync(
      path.join(fx.primaryHome, 'profiles', 'desktop', 'node_modules', 'demo-plugin', 'index.js'),
      'utf8',
    );
    expect(primaryDemoPlugin).toBe('module.exports = "primary";\n');
    expect(
      fs.existsSync(
        path.join(fx.primaryHome, 'profiles', 'desktop', 'node_modules', 'b-only-plugin'),
      ),
    ).toBe(false);
  });

  it('IT5: A2 技能软链指向 sessions 克隆零泄露，以及悬空 dsh-runtimes Junction 重建不报 EEXIST', async () => {
    const fx = createIntegrationSandbox();
    sandboxes.push(fx.root);
    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    // 在主端 sessions 写入深层敏感文件，并在 skills 下挂一个指向 sessions 的真实 Junction
    const deepSessions = path.join(fx.primaryHome, 'sessions', 'deep', 'sub');
    fs.mkdirSync(deepSessions, { recursive: true });
    fs.writeFileSync(path.join(deepSessions, 'chat.json'), '{"secret":"private-chat"}', 'utf8');
    fs.symlinkSync(
      path.join(fx.primaryHome, 'sessions'),
      path.join(fx.primaryHome, 'skills', 'linked-sessions'),
      'junction',
    );

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
    });
    managers.push(manager);

    // 1. clone (copy) 模式严禁通过软链把 sessions 复制到分身 skills
    const cloneInst = await manager.createInstance({
      name: '防软链泄露克隆',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    expect(fs.existsSync(path.join(cloneInst.dshHome, 'skills', 'alpha-skill', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(cloneInst.dshHome, 'skills', 'linked-sessions'))).toBe(false);
    expect(
      fs.existsSync(path.join(cloneInst.dshHome, 'skills', 'linked-sessions', 'deep', 'sub', 'chat.json')),
    ).toBe(false);

    // 2. 在分身制造指向已删除目录的悬空 dsh-runtimes Junction，再开启 shareRuntimes: true 必须成功重建不抛 EEXIST
    const vanishedSrc = path.join(fx.root, 'vanished-runtimes');
    fs.mkdirSync(vanishedSrc, { recursive: true });
    const cloneRuntimes = path.join(cloneInst.dshHome, 'dsh-runtimes');
    fs.symlinkSync(vanishedSrc, cloneRuntimes, 'junction');
    fs.rmSync(vanishedSrc, { recursive: true, force: true });
    expect(fs.existsSync(cloneRuntimes)).toBe(false);
    expect(fs.lstatSync(cloneRuntimes).isSymbolicLink()).toBe(true);

    const updated = await manager.updateInstance(cloneInst.id, { shareRuntimes: true });
    expect(updated.shareRuntimes).toBe(true);
    expect(fs.lstatSync(cloneRuntimes).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(path.join(cloneRuntimes, 'core', 'bin.dat'), 'utf8')).toBe('runtime-ok');
  });
});
