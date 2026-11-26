import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import yaml from 'js-yaml';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import {
  buildLaunchSpec,
  DshManager,
  DshManagerError,
  type DshGatewayBridge,
  type DshNetworkBridge,
  type DshProcessOps,
} from '../../src/main/dsh-manager';
import { createWinNative, type ShortcutWriter } from '../../src/main/win-native';
import {
  DSH_BASE_BUNDLES,
  DSH_DIRECT_NO_PROXY_ARG,
  DSH_EXE_NAME,
  DSH_GATEWAY_PROVIDER_ID,
  DSH_ISOLATED_ENTRIES,
  DSH_PRIMARY_BACKUP_SUFFIX,
  DSH_PROXY_ENV_VARS_TO_CLEAR,
  DSH_SAFE_PROXY_BYPASS_LIST,
} from '../../src/shared/constants';

interface SandboxFixture {
  root: string;
  dataDir: string;
  homeDir: string;
  appDataDir: string;
  localAppDataDir: string;
  desktopDir: string;
  primaryDshHome: string;
  dshExePath: string;
}

function createMockPrimaryDsh(prefix = 'dsh-deck-m4-u-'): SandboxFixture {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const dataDir = path.join(root, 'deck-data');
  const homeDir = path.join(root, 'user-home');
  const appDataDir = path.join(root, 'appdata-roaming');
  const localAppDataDir = path.join(root, 'appdata-local');
  const desktopDir = path.join(root, 'desktop');
  const primaryDshHome = path.join(homeDir, '.dsh');

  const exeDir = path.join(localAppDataDir, 'Programs', 'deepseek-harness');
  const dshExePath = path.join(exeDir, DSH_EXE_NAME);
  fs.mkdirSync(path.join(exeDir, 'resources', 'app'), { recursive: true });
  fs.writeFileSync(dshExePath, 'mock-exe', 'utf8');
  fs.writeFileSync(
    path.join(exeDir, 'resources', 'app', 'package.json'),
    JSON.stringify({ name: 'deepseek-harness', version: '1.9.3' }),
    'utf8',
  );

  // 构造全部 8 个严格隔离条目，用于验证绝对零拷贝
  fs.mkdirSync(primaryDshHome, { recursive: true });
  fs.writeFileSync(path.join(primaryDshHome, '.credentials.yaml'), 'token: secret-primary\n', 'utf8');
  fs.mkdirSync(path.join(primaryDshHome, 'sessions'), { recursive: true });
  fs.writeFileSync(path.join(primaryDshHome, 'sessions', 's1.json'), '{"id":"s1"}', 'utf8');
  fs.mkdirSync(path.join(primaryDshHome, 'storages'), { recursive: true });
  fs.writeFileSync(path.join(primaryDshHome, 'storages', 'store.db'), 'db-data', 'utf8');
  fs.mkdirSync(path.join(primaryDshHome, 'our-free-model'), { recursive: true });
  fs.writeFileSync(path.join(primaryDshHome, 'our-free-model', 'state.json'), '{}', 'utf8');
  fs.mkdirSync(path.join(primaryDshHome, 'attachments'), { recursive: true });
  fs.writeFileSync(path.join(primaryDshHome, 'attachments', 'a.txt'), 'att', 'utf8');
  fs.mkdirSync(path.join(primaryDshHome, 'cache'), { recursive: true });
  fs.writeFileSync(path.join(primaryDshHome, 'cache', 'c.bin'), 'cache', 'utf8');
  fs.writeFileSync(path.join(primaryDshHome, '.anonymous-user-id'), 'anon-123', 'utf8');
  fs.writeFileSync(path.join(primaryDshHome, '.cc-switch-profile-sync.json'), '{}', 'utf8');

  // 构造可克隆资产与运行时
  fs.mkdirSync(path.join(primaryDshHome, 'skills', 'demo-skill'), { recursive: true });
  fs.writeFileSync(
    path.join(primaryDshHome, 'skills', 'demo-skill', 'SKILL.md'),
    '# Demo Skill v1\n',
    'utf8',
  );
  fs.mkdirSync(path.join(primaryDshHome, 'skills', 'extra-skill'), { recursive: true });
  fs.writeFileSync(
    path.join(primaryDshHome, 'skills', 'extra-skill', 'SKILL.md'),
    '# Extra Skill\n',
    'utf8',
  );
  fs.mkdirSync(path.join(primaryDshHome, '.agent-presets'), { recursive: true });
  fs.writeFileSync(path.join(primaryDshHome, '.agent-presets', 'p1.json'), '{"name":"p1"}', 'utf8');
  fs.writeFileSync(path.join(primaryDshHome, 'prompt-inject.md'), '# Prompt\n', 'utf8');
  fs.mkdirSync(path.join(primaryDshHome, 'dsh-runtimes', 'node-v24'), { recursive: true });
  fs.writeFileSync(
    path.join(primaryDshHome, 'dsh-runtimes', 'node-v24', 'runtime.txt'),
    'runtime-binary-marker',
    'utf8',
  );

  // 构造 profiles/desktop
  const profileDir = path.join(primaryDshHome, 'profiles', 'desktop');
  fs.mkdirSync(path.join(profileDir, 'node_modules', '@deepseek-ai', 'dsh-base'), { recursive: true });
  fs.mkdirSync(path.join(profileDir, 'node_modules', '@deepseek-ai', 'dsh-web-app'), { recursive: true });
  fs.mkdirSync(path.join(profileDir, 'node_modules', 'dsh-plugin-custom'), { recursive: true });

  fs.writeFileSync(
    path.join(profileDir, 'node_modules', '@deepseek-ai', 'dsh-base', 'package.json'),
    JSON.stringify({ name: '@deepseek-ai/dsh-base', version: '1.0.0' }),
    'utf8',
  );
  fs.writeFileSync(
    path.join(profileDir, 'node_modules', '@deepseek-ai', 'dsh-web-app', 'package.json'),
    JSON.stringify({ name: '@deepseek-ai/dsh-web-app', version: '1.0.0' }),
    'utf8',
  );
  fs.writeFileSync(
    path.join(profileDir, 'node_modules', 'dsh-plugin-custom', 'package.json'),
    JSON.stringify({ name: 'dsh-plugin-custom', version: '2.1.0' }),
    'utf8',
  );
  fs.writeFileSync(
    path.join(profileDir, 'node_modules', 'dsh-plugin-custom', 'index.js'),
    'module.exports = { ok: true };\n',
    'utf8',
  );

  fs.writeFileSync(
    path.join(profileDir, 'package.json'),
    JSON.stringify(
      {
        name: 'dsh-desktop-profile',
        private: true,
        dependencies: {
          '@deepseek-ai/dsh-base': '^1.0.0',
          '@deepseek-ai/dsh-web-app': '^1.0.0',
          'dsh-plugin-custom': '^2.1.0',
        },
        dsh: {
          profile: {
            bundles: ['@deepseek-ai/dsh-base', '@deepseek-ai/dsh-web-app', 'dsh-plugin-custom'],
          },
        },
      },
      null,
      2,
    ),
    'utf8',
  );
  fs.writeFileSync(path.join(profileDir, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n', 'utf8');
  fs.writeFileSync(path.join(profileDir, 'pnpm-workspace.yaml'), 'packages:\n  - .\n', 'utf8');
  fs.writeFileSync(path.join(profileDir, 'cordis.yml'), '# root\n[]\n', 'utf8');
  fs.writeFileSync(
    path.join(profileDir, 'cordis.patch.yml'),
    yaml.dump([
      { id: 'ui-settings-account', config: { theme: 'nord' } },
      { id: 'compaction-basic', config: { enabled: true } },
      { id: 'dsh-plugin-custom', config: { customFlag: 'enabled' } },
      {
        id: 'llm-pi-ai',
        config: {
          providers: {
            'existing-provider': { baseURL: 'https://api.example.invalid/v1' },
          },
        },
      },
    ]),
    'utf8',
  );

  return {
    root,
    dataDir,
    homeDir,
    appDataDir,
    localAppDataDir,
    desktopDir,
    primaryDshHome,
    dshExePath,
  };
}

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

describe('DshManager 单元测试（沙箱零侵入）', () => {
  const sandboxes: string[] = [];
  const stores: ConfigStore[] = [];
  const managers: DshManager[] = [];

  function setupManager(opts: {
    gatewayBridge?: DshGatewayBridge;
    networkBridge?: DshNetworkBridge;
    processOps?: DshProcessOps;
    shortcutWriter?: ShortcutWriter;
  } = {}) {
    const fx = createMockPrimaryDsh();
    sandboxes.push(fx.root);
    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    const winNative = createWinNative({
      platform: 'win32',
      desktopDir: fx.desktopDir,
      shortcutWriter: opts.shortcutWriter ?? { writeShortcutLink: () => true },
      execPath: 'C:\\mock\\DSH Deck.exe',
      isPackaged: true,
    });

    const manager = new DshManager({
      store,
      winNative,
      gatewayBridge: opts.gatewayBridge,
      networkBridge: opts.networkBridge,
      processOps: opts.processOps,
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
      deckExePath: 'C:\\mock\\DSH Deck.exe',
    });
    managers.push(manager);

    return { fx, store, winNative, manager };
  }

  afterEach(async () => {
    while (managers.length > 0) {
      const m = managers.pop();
      if (m) await m.dispose();
    }
    while (stores.length > 0) {
      const s = stores.pop();
      if (s) await s.dispose();
    }
    while (sandboxes.length > 0) {
      const root = sandboxes.pop();
      if (root && fs.existsSync(root)) {
        unlinkAllJunctionsUnder(root);
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
        expect(fs.existsSync(root)).toBe(false);
      }
    }
  });

  it('T1: detectDshInstallation 自动探测版本、主目录与自定义路径校验（绝不触碰真实用户目录）', async () => {
    const { fx, manager } = setupManager();

    const detected = await manager.detectDshInstallation();
    expect(detected.found).toBe(true);
    expect(detected.exePath).toBe(path.resolve(fx.dshExePath));
    expect(detected.version).toBe('1.9.3');
    expect(detected.primaryDshHome).toBe(fx.primaryDshHome);
    expect(detected.primaryDshHomeExists).toBe(true);
    expect(detected.primaryBackedUp).toBe(false);
    expect(detected.primaryTakenOver).toBe(false);
    expect(detected.primaryDshHome.startsWith(fx.root)).toBe(true);
    expect(detected.primaryDshHome).not.toBe(path.join(os.homedir(), '.dsh'));

    // 显式传入不存在的自定义路径时应返回 found: false
    const badCustom = await manager.detectDshInstallation(path.join(fx.root, 'missing.exe'));
    expect(badCustom.found).toBe(false);
    expect(badCustom.exePath).toBe('');

    const goodCustom = await manager.detectDshInstallation(fx.dshExePath);
    expect(goodCustom.found).toBe(true);
  });

  it('T2: takeoverPrimaryGateway 安全备份、不覆盖既有备份、无损还原并清除备份', async () => {
    const { fx, manager } = setupManager();
    const patchFile = path.join(fx.primaryDshHome, 'profiles', 'desktop', 'cordis.patch.yml');
    const backupFile = `${patchFile}${DSH_PRIMARY_BACKUP_SUFFIX}`;
    const originalBytes = fs.readFileSync(patchFile, 'utf8');

    // 未备份时还原应明确报错
    await expect(manager.takeoverPrimaryGateway(false)).rejects.toMatchObject({
      code: 'NOT_FOUND',
    });

    // 接管主端
    const resOn = await manager.takeoverPrimaryGateway(true);
    expect(resOn).toEqual({ backedUp: true, takenOver: true });
    expect(fs.existsSync(backupFile)).toBe(true);
    expect(fs.readFileSync(backupFile, 'utf8')).toBe(originalBytes);

    const takenOverYaml = yaml.load(fs.readFileSync(patchFile, 'utf8')) as Array<Record<string, unknown>>;
    expect(takenOverYaml.some((e) => e.id === 'agent-default-model')).toBe(true);
    const llmEntry = takenOverYaml.find((e) => e.id === 'llm-pi-ai') as {
      config: { providers: Record<string, unknown> };
    };
    expect(llmEntry.config.providers[DSH_GATEWAY_PROVIDER_ID]).toBeDefined();
    expect(llmEntry.config.providers['existing-provider']).toBeDefined();

    // 重复接管绝不覆盖原始备份
    await manager.takeoverPrimaryGateway(true);
    expect(fs.readFileSync(backupFile, 'utf8')).toBe(originalBytes);

    const statusDuring = await manager.detectDshInstallation();
    expect(statusDuring.primaryBackedUp).toBe(true);
    expect(statusDuring.primaryTakenOver).toBe(true);

    // 还原并校验删除备份
    const resOff = await manager.takeoverPrimaryGateway(false);
    expect(resOff).toEqual({ backedUp: false, takenOver: false });
    expect(fs.existsSync(backupFile)).toBe(false);
    expect(fs.readFileSync(patchFile, 'utf8')).toBe(originalBytes);

    // 测试原无 cordis.patch.yml 时的哨兵备份与还原删除
    fs.unlinkSync(patchFile);
    await manager.takeoverPrimaryGateway(true);
    expect(fs.existsSync(patchFile)).toBe(true);
    expect(fs.existsSync(backupFile)).toBe(true);
    await manager.takeoverPrimaryGateway(false);
    expect(fs.existsSync(patchFile)).toBe(false);
    expect(fs.existsSync(backupFile)).toBe(false);
  });

  it('T3: 双模建库（clone 严格隔离 8 项敏感条目 vs clean 仅初始化基础核心包）', async () => {
    const { fx, manager } = setupManager();

    // 1. clone 模式
    const cloned = await manager.createInstance({
      name: '克隆分身A',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      colorBadge: '#10b981',
      note: '测试备注',
    });

    // 严格隔离 8 项敏感条目
    for (const isolated of DSH_ISOLATED_ENTRIES) {
      expect(fs.existsSync(path.join(cloned.dshHome, isolated))).toBe(false);
    }
    // 继承通用资产与插件
    expect(fs.existsSync(path.join(cloned.dshHome, 'skills', 'demo-skill', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(cloned.dshHome, '.agent-presets', 'p1.json'))).toBe(true);
    expect(fs.existsSync(path.join(cloned.dshHome, 'prompt-inject.md'))).toBe(true);
    expect(
      fs.existsSync(path.join(cloned.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-custom', 'index.js')),
    ).toBe(true);
    expect(fs.existsSync(path.join(cloned.dshHome, 'dsh-runtimes'))).toBe(false);

    // 2. clean 模式
    const cleaned = await manager.createInstance({
      name: '纯净分身B',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const cleanPkg = JSON.parse(
      fs.readFileSync(path.join(cleaned.dshHome, 'profiles', 'desktop', 'package.json'), 'utf8'),
    ) as { dependencies: Record<string, string>; dsh: { profile: { bundles: string[] } } };
    expect(cleanPkg.dependencies).toEqual({});
    expect(cleanPkg.dsh.profile.bundles).toEqual([...DSH_BASE_BUNDLES]);
    expect(fs.existsSync(path.join(cleaned.dshHome, 'skills', 'demo-skill'))).toBe(false);
    expect(fs.existsSync(path.join(cleaned.dshHome, '.agent-presets'))).toBe(false);
    expect(fs.existsSync(path.join(fx.primaryDshHome, 'dsh-runtimes', 'node-v24', 'runtime.txt'))).toBe(true);
  });

  it('T4: junction 与 copy 策略切换、dsh-runtimes 安全卸载与实例删除保护源目录', async () => {
    const { fx, manager } = setupManager();

    const inst = await manager.createInstance({
      name: '联接测试实例',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'direct',
    });

    const nmPath = path.join(inst.dshHome, 'profiles', 'desktop', 'node_modules');
    const rtPath = path.join(inst.dshHome, 'dsh-runtimes');
    expect(fs.lstatSync(nmPath).isSymbolicLink()).toBe(true);
    expect(fs.lstatSync(rtPath).isSymbolicLink()).toBe(true);

    // 切换为独立副本 + 关闭共享运行时
    await manager.updateInstance(inst.id, {
      storageStrategy: 'copy',
      shareRuntimes: false,
    });
    expect(fs.lstatSync(nmPath).isSymbolicLink()).toBe(false);
    expect(fs.existsSync(path.join(nmPath, 'dsh-plugin-custom', 'index.js'))).toBe(true);
    expect(fs.existsSync(rtPath)).toBe(false);

    // 主端源文件必须 100% 完好
    expect(fs.existsSync(path.join(fx.primaryDshHome, 'dsh-runtimes', 'node-v24', 'runtime.txt'))).toBe(true);
    expect(
      fs.existsSync(path.join(fx.primaryDshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-custom', 'index.js')),
    ).toBe(true);

    // 切回 junction 并删除实例文件，再次验证主端源目录无损
    await manager.updateInstance(inst.id, { storageStrategy: 'junction', shareRuntimes: true });
    expect(fs.lstatSync(nmPath).isSymbolicLink()).toBe(true);
    const delRes = await manager.deleteInstance(inst.id, true);
    expect(delRes.deleted).toBe(true);
    expect(fs.existsSync(inst.dshHome)).toBe(false);
    expect(fs.existsSync(fx.primaryDshHome, )).toBe(true);
    expect(fs.existsSync(path.join(fx.primaryDshHome, 'dsh-runtimes', 'node-v24', 'runtime.txt'))).toBe(true);
    expect(
      fs.existsSync(path.join(fx.primaryDshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-custom', 'index.js')),
    ).toBe(true);
  });

  it('T5: 插件与技能可视化对比及按项勾选同步（含防路径穿越检验）', async () => {
    const { fx, manager } = setupManager();

    const target = await manager.createInstance({
      name: '按项同步目标',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    // 在目标添加一个独有插件与独有技能，验证对比状态完整性
    const targetPkgPath = path.join(target.dshHome, 'profiles', 'desktop', 'package.json');
    const targetPkg = JSON.parse(fs.readFileSync(targetPkgPath, 'utf8'));
    targetPkg.dependencies['dsh-plugin-target-only'] = '0.5.0';
    targetPkg.dependencies['@deepseek-ai/dsh-base'] = '0.9.0';
    fs.writeFileSync(targetPkgPath, JSON.stringify(targetPkg, null, 2), 'utf8');
    fs.mkdirSync(path.join(target.dshHome, 'skills', 'target-only-skill'), { recursive: true });
    fs.writeFileSync(path.join(target.dshHome, 'skills', 'target-only-skill', 'SKILL.md'), '# Target\n', 'utf8');
    fs.mkdirSync(path.join(target.dshHome, 'skills', 'demo-skill'), { recursive: true });
    fs.writeFileSync(path.join(target.dshHome, 'skills', 'demo-skill', 'SKILL.md'), '# Modified\n', 'utf8');

    const diff = await manager.comparePluginsAndSkills('primary', target.id);
    expect(diff.plugins.find((p) => p.name === 'dsh-plugin-custom')?.status).toBe('source_only');
    expect(diff.plugins.find((p) => p.name === 'dsh-plugin-target-only')?.status).toBe('target_only');
    expect(diff.plugins.find((p) => p.name === '@deepseek-ai/dsh-base')?.status).toBe('version_diff');
    expect(diff.skills.find((s) => s.name === 'extra-skill')?.status).toBe('source_only');
    expect(diff.skills.find((s) => s.name === 'target-only-skill')?.status).toBe('target_only');
    expect(diff.skills.find((s) => s.name === 'demo-skill')?.status).toBe('modified');

    // 仅勾选同步 dsh-plugin-custom 和 extra-skill（不勾选 demo-skill）
    const syncRes = await manager.syncPluginsAndSkills({
      sourceInstanceId: 'primary',
      targetInstanceId: target.id,
      pluginNames: ['dsh-plugin-custom'],
      skillNames: ['extra-skill'],
      syncAssets: ['prompt-inject'],
    });
    expect(syncRes.ok).toBe(true);
    expect(syncRes.syncedPlugins).toEqual(['dsh-plugin-custom']);
    expect(syncRes.syncedSkills).toEqual(['extra-skill']);
    expect(syncRes.syncedAssets).toEqual(['prompt-inject']);

    expect(
      fs.existsSync(path.join(target.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-custom', 'index.js')),
    ).toBe(true);
    expect(fs.existsSync(path.join(target.dshHome, 'skills', 'extra-skill', 'SKILL.md'))).toBe(true);
    // 未勾选的 demo-skill 不被覆盖
    expect(fs.readFileSync(path.join(target.dshHome, 'skills', 'demo-skill', 'SKILL.md'), 'utf8')).toBe(
      '# Modified\n',
    );
    // 8 项隔离条目绝不越界
    for (const isolated of DSH_ISOLATED_ENTRIES) {
      expect(fs.existsSync(path.join(target.dshHome, isolated))).toBe(false);
    }

    // 路径穿越与隔离项拒绝对照
    await expect(
      manager.syncPluginsAndSkills({
        sourceInstanceId: 'primary',
        targetInstanceId: target.id,
        pluginNames: ['../outside'],
        skillNames: [],
      }),
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });

    await expect(
      manager.syncPluginsAndSkills({
        sourceInstanceId: 'primary',
        targetInstanceId: target.id,
        pluginNames: [],
        skillNames: ['.credentials.yaml'],
      }),
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    expect(fx.primaryDshHome).toBeTruthy();
  });

  it('T6: buildLaunchSpec 防回环红线、环境变量清洗与防撞 IP 护栏严格阻断', async () => {
    const { fx, store } = setupManager();
    const workDir = path.join(fx.root, 'custom-workdir');
    fs.mkdirSync(workDir, { recursive: true });

    const forbiddenLoopback = '<' + '-loopback>';

    // 1. 直连模式：必含 --no-proxy-server，清理 8 个代理环境变量
    const directSpec = buildLaunchSpec(
      {
        id: 'inst-d',
        index: 1,
        name: '直连实例',
        isPrimary: false,
        dshHome: fx.primaryDshHome,
        userDataDir: path.join(fx.root, 'ud-d'),
        createMode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 19100,
        proxyMode: 'direct',
        autoBypassSystemProxy: true,
        providerId: 'dshdeck',
        keyScheduleMode: 'round_robin',
        keyPoolIds: [],
        syncPrimaryProfile: false,
        colorBadge: '#000',
        defaultWorkDir: workDir,
        createdAt: 1,
      },
      {
        exePath: fx.dshExePath,
        gatewayBaseUrl: 'http://127.0.0.1:19100/v1',
        baseEnv: {
          HTTP_PROXY: 'http://127.0.0.1:9999',
          https_proxy: 'http://127.0.0.1:9999',
          ALL_PROXY: 'socks5://127.0.0.1:9999',
        },
      },
    );
    expect(directSpec.args).toContain(DSH_DIRECT_NO_PROXY_ARG);
    expect(directSpec.cwd).toBe(path.resolve(workDir));
    for (const k of DSH_PROXY_ENV_VARS_TO_CLEAR) {
      if (k !== 'NO_PROXY' && k !== 'no_proxy') {
        expect(directSpec.env[k]).toBeUndefined();
      }
    }

    // 2. VPN 通道模式：必含安全绕过列表且绝不含反向排除回环标记
    const vpnSpec = buildLaunchSpec(
      {
        id: 'inst-v',
        index: 2,
        name: 'VPN实例',
        isPrimary: false,
        dshHome: fx.primaryDshHome,
        userDataDir: path.join(fx.root, 'ud-v'),
        createMode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 19101,
        proxyMode: 'vpn_channel',
        vpnChannelId: 'ch-1',
        autoBypassSystemProxy: true,
        providerId: 'dshdeck',
        keyScheduleMode: 'round_robin',
        keyPoolIds: [],
        syncPrimaryProfile: false,
        colorBadge: '#000',
        createdAt: 1,
      },
      {
        exePath: fx.dshExePath,
        gatewayBaseUrl: 'http://127.0.0.1:19101/v1',
        proxyUrl: 'http://127.0.0.2:17892',
        baseEnv: {},
      },
    );
    expect(vpnSpec.args).toContain('--proxy-server=http://127.0.0.2:17892');
    expect(vpnSpec.args).toContain(`--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`);
    expect(vpnSpec.args.join(' ')).not.toContain(forbiddenLoopback);
    expect(vpnSpec.env.ALL_PROXY).toBe('socks5://127.0.0.2:17892');

    // 3. 严格防撞 IP 护栏阻断 startInstance（除非 ignoreCollisionOnce）
    await store.updateConfig((draft) => {
      draft.network.ipCollisionGuard = 'strict';
    });

    const spawned: Array<{ command: string; args: string[] }> = [];
    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      gatewayBridge: {
        ensureInstanceGateway: async (instId) => ({
          host: '127.0.0.1',
          port: 19100,
          baseUrl: `http://127.0.0.1:19100/v1?inst=${instId}`,
        }),
      },
      networkBridge: {
        ensureStarted: async () => ({ running: true }),
        getChannelProxyUrl: () => 'http://127.0.0.2:17892',
        checkIpCollision: async () => ({
          hasConflict: true,
          conflicts: [{ ip: '203.0.113.10', ownerNames: ['实例甲'] }],
        }),
      },
      processOps: {
        isPidAlive: () => false,
        spawnProcess: (command, args) => {
          spawned.push({ command, args });
          return { pid: 8888, unref: () => undefined };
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

    const inst = await manager.createInstance({
      name: '严格护栏实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-1',
    });

    await expect(manager.startInstance(inst.id)).rejects.toBeInstanceOf(DshManagerError);
    await expect(manager.startInstance(inst.id)).rejects.toMatchObject({ code: 'IP_COLLISION' });
    expect(spawned).toHaveLength(0);

    // 显式忽略一次碰撞时允许启动
    const rt = await manager.startInstance(inst.id, { ignoreCollisionOnce: true });
    expect(rt.running).toBe(true);
    expect(rt.mainPid).toBe(8888);
    expect(spawned).toHaveLength(1);
  });

  it('T7: 纯内核探活零外部命令开销与 tasklist PID 签名缓存命中验证', async () => {
    let alive = true;
    const listPidsSpy = vi.fn(async () => [5001, 5002]);
    const queryDetailsSpy = vi.fn(async () => [
      {
        pid: 5001,
        parentPid: 100,
        name: 'DeepSeek Harness.exe',
        commandLine: '',
      },
      {
        pid: 5002,
        parentPid: 5001,
        name: 'DeepSeek Harness.exe',
        commandLine: '--type=renderer',
      },
    ]);
    const killTreeSpy = vi.fn(async () => {
      alive = false;
    });

    const { manager, store } = setupManager({
      gatewayBridge: {
        ensureInstanceGateway: async () => ({
          host: '127.0.0.1',
          port: 19100,
          baseUrl: 'http://127.0.0.1:19100/v1',
        }),
      },
      processOps: {
        isPidAlive: (pid) => alive && (pid === 5001 || pid === 5002),
        spawnProcess: () => ({ pid: 5001, unref: () => undefined }),
        listDshPids: listPidsSpy,
        queryProcessDetails: queryDetailsSpy,
        killProcessTree: killTreeSpy,
      },
    });

    const inst = await manager.createInstance({
      name: '探活测试实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    // 补充真实 userDataDir 命令行供强扫描验证
    queryDetailsSpy.mockImplementation(async () => [
      {
        pid: 5001,
        parentPid: 100,
        name: 'DeepSeek Harness.exe',
        commandLine: `"DeepSeek Harness.exe" --user-data-dir="${inst.userDataDir}"`,
      },
      {
        pid: 5002,
        parentPid: 5001,
        name: 'DeepSeek Harness.exe',
        commandLine: '--type=renderer',
      },
    ]);

    await manager.startInstance(inst.id);

    // 1. 运行期间连续探活 5 次：纯内核 isPidAlive 返回 true 时，0 次调用外部查询
    for (let i = 0; i < 5; i += 1) {
      await manager.refreshInstanceProcesses(false);
    }
    expect(listPidsSpy).toHaveBeenCalledTimes(0);
    expect(queryDetailsSpy).toHaveBeenCalledTimes(0);

    // 2. 强制触发扫描：第 1 次执行 list + queryDetails 并归属子进程 5002
    await manager.refreshInstanceProcesses(true);
    expect(listPidsSpy).toHaveBeenCalledTimes(1);
    expect(queryDetailsSpy).toHaveBeenCalledTimes(1);
    expect(manager.getInstanceRuntime(inst.id).pids).toEqual([5001, 5002]);

    // 3. 真实拉低 alive=false（模拟主进程退出），触发 listDshPids 但因 PID 签名未变，签名缓存命中跳过 queryProcessDetails
    alive = false;
    await manager.refreshInstanceProcesses(false);
    expect(listPidsSpy).toHaveBeenCalledTimes(2);
    expect(queryDetailsSpy).toHaveBeenCalledTimes(1);
    expect(manager.getInstanceRuntime(inst.id).running).toBe(false);

    // 4. 恢复存活后重新启动并停止实例，触发 killProcessTree
    alive = true;
    await manager.startInstance(inst.id);
    await manager.stopInstance(inst.id);
    expect(killTreeSpy).toHaveBeenCalledWith(5001);
    expect(manager.getInstanceRuntime(inst.id).running).toBe(false);
    expect(store.getConfig().instances).toHaveLength(1);
  });

  it('T8: C1 插件/技能名称校验加固（拦截 @acme/.、@acme、@/.credentials.yaml、.、大小写隔离变体）', async () => {
    const { manager } = setupManager();
    const target = await manager.createInstance({
      name: '名称校验目标',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const invalidPlugins = [
      '',
      '.',
      '..',
      './foo',
      '@acme',
      '@acme/.',
      '@acme/..',
      '@/pkg',
      '@scope/',
      '@/.credentials.yaml',
      '@acme/.Credentials.yaml',
      '@acme/sessions',
      'a/b/c',
      'foo/bar',
      '/abs',
      'pkg\0evil',
      'C:evil',
      '.Credentials.yaml',
      'Sessions',
    ];
    for (const badPlugin of invalidPlugins) {
      await expect(
        manager.syncPluginsAndSkills({
          sourceInstanceId: 'primary',
          targetInstanceId: target.id,
          pluginNames: [badPlugin],
          skillNames: [],
        }),
      ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    }

    const invalidSkills = ['', '.', '..', '.Credentials.yaml', 'Sessions', 'a/b', 'a\\b', 'x:y'];
    for (const badSkill of invalidSkills) {
      await expect(
        manager.syncPluginsAndSkills({
          sourceInstanceId: 'primary',
          targetInstanceId: target.id,
          pluginNames: [],
          skillNames: [badSkill],
        }),
      ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    }
  });

  it('T9: B4 takeoverPrimaryGateway 保留 llm-pi-ai.config 非 providers 顶层字段', async () => {
    const { fx, manager } = setupManager();
    const patchFile = path.join(fx.primaryDshHome, 'profiles', 'desktop', 'cordis.patch.yml');
    fs.writeFileSync(
      patchFile,
      yaml.dump([
        { id: 'ui-chat', config: { fontSize: 15 } },
        {
          id: 'llm-pi-ai',
          config: {
            timeoutMs: 60000,
            streamIdleTimeoutMs: 90000,
            customField: 'keep-me',
            providers: {
              'custom-upstream': { baseURL: 'https://api.example.invalid/v1' },
            },
          },
        },
      ]),
      'utf8',
    );

    await manager.takeoverPrimaryGateway(true);
    const parsed = yaml.load(fs.readFileSync(patchFile, 'utf8')) as Array<{
      id: string;
      config: Record<string, unknown>;
    }>;
    const llm = parsed.find((e) => e.id === 'llm-pi-ai');
    expect(llm).toBeDefined();
    expect(llm!.config.timeoutMs).toBe(60000);
    expect(llm!.config.streamIdleTimeoutMs).toBe(90000);
    expect(llm!.config.customField).toBe('keep-me');
    const providers = llm!.config.providers as Record<string, unknown>;
    expect(providers['custom-upstream']).toBeDefined();
    expect(providers[DSH_GATEWAY_PROVIDER_ID]).toBeDefined();
  });

  it('T10: C4 comparePluginsAndSkills 识别 Junction 技能目录且过滤敏感隔离联接', async () => {
    const { fx, manager } = setupManager();
    const externalSkill = path.join(fx.root, 'external-skills', 'junction-skill');
    fs.mkdirSync(externalSkill, { recursive: true });
    fs.writeFileSync(path.join(externalSkill, 'SKILL.md'), '# Junction Skill\n', 'utf8');

    // 创建正常 Junction 技能与指向 sessions 的危险 Junction 技能
    fs.symlinkSync(
      externalSkill,
      path.join(fx.primaryDshHome, 'skills', 'junction-skill'),
      'junction',
    );
    fs.symlinkSync(
      path.join(fx.primaryDshHome, 'sessions'),
      path.join(fx.primaryDshHome, 'skills', 'linked-sessions'),
      'junction',
    );

    const target = await manager.createInstance({
      name: '技能对比目标',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const diff = await manager.comparePluginsAndSkills('primary', target.id);
    expect(diff.skills.some((s) => s.name === 'junction-skill' && s.status === 'source_only')).toBe(true);
    expect(diff.skills.some((s) => s.name === 'linked-sessions')).toBe(false);

    // 同步正常的 Junction 技能应成功，且同步后无 sessions 文件
    const syncRes = await manager.syncPluginsAndSkills({
      sourceInstanceId: 'primary',
      targetInstanceId: target.id,
      pluginNames: [],
      skillNames: ['junction-skill'],
    });
    expect(syncRes.ok).toBe(true);
    expect(
      fs.existsSync(path.join(target.dshHome, 'skills', 'junction-skill', 'SKILL.md')),
    ).toBe(true);

    // 尝试显式同步指向 sessions 的危险技能联接必须被拒绝且不泄露任何文件
    const badSyncRes = await manager.syncPluginsAndSkills({
      sourceInstanceId: 'primary',
      targetInstanceId: target.id,
      pluginNames: [],
      skillNames: ['linked-sessions'],
    });
    expect(badSyncRes.ok).toBe(false);
    expect(fs.existsSync(path.join(target.dshHome, 'skills', 'linked-sessions'))).toBe(false);
  });

  it('T11: 多实例并存时单实例退出立即触发扫描、dshHome 兜底无前缀碰撞、防撞 IP 网关干净回滚', async () => {
    const aliveMap = new Map<number, boolean>([
      [6001, true],
      [6002, true],
    ]);
    let listCalls = 0;
    const activeGateways = new Set<string>();
    const stopGwSpy = vi.fn(async (instId: string) => {
      activeGateways.delete(instId);
    });

    const { fx, store } = setupManager();
    await store.updateConfig((draft) => {
      draft.network.ipCollisionGuard = 'strict';
    });

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      gatewayBridge: {
        ensureInstanceGateway: async (instId) => {
          activeGateways.add(instId);
          return { host: '127.0.0.1', port: 19101, baseUrl: 'http://127.0.0.1:19101/v1' };
        },
        stopInstanceGateway: stopGwSpy,
        getListenerStatus: (instId) => ({
          listening: activeGateways.has(instId),
          host: '127.0.0.1',
          port: 19101,
        }),
      },
      networkBridge: {
        ensureStarted: async () => ({ running: true }),
        getChannelProxyUrl: () => 'http://127.0.0.2:17892',
        checkIpCollision: async (_channelId, proxyMode) =>
          proxyMode === 'vpn_channel'
            ? {
                hasConflict: true,
                conflicts: [{ ip: '198.51.100.8', ownerNames: ['冲突端'] }],
              }
            : { hasConflict: false, conflicts: [] },
      },
      processOps: {
        isPidAlive: (pid) => aliveMap.get(pid) ?? false,
        spawnProcess: (_cmd, args) => {
          const ud = args.find((a) => a.startsWith('--user-data-dir=')) ?? '';
          return { pid: ud.includes('inst-1') ? 6001 : 6002, unref: () => undefined };
        },
        listDshPids: async () => {
          listCalls += 1;
          return Array.from(aliveMap.entries())
            .filter(([, alive]) => alive)
            .map(([pid]) => pid);
        },
        queryProcessDetails: async () => {
          const inst1 = store.getConfig().instances.find((i) => i.id === 'inst-1')!;
          const inst2 = store.getConfig().instances.find((i) => i.id === 'inst-2')!;
          return [
            // inst-1 无 --user-data-dir，仅含 --dsh-home 路径（验证不与主端 .dsh 前缀碰撞）
            ...(aliveMap.get(6001)
              ? [
                  {
                    pid: 6001,
                    parentPid: 10,
                    name: 'DeepSeek Harness.exe',
                    commandLine: `"DeepSeek Harness.exe" --dsh-home="${inst1.dshHome}"`,
                  },
                ]
              : []),
            ...(aliveMap.get(6002)
              ? [
                  {
                    pid: 6002,
                    parentPid: 10,
                    name: 'DeepSeek Harness.exe',
                    commandLine: `"DeepSeek Harness.exe" --user-data-dir="${inst2.userDataDir}"`,
                  },
                ]
              : []),
          ];
        },
      },
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
      processScanIntervalMs: 60_000,
    });
    managers.push(manager);

    // 注册主端（.dsh）以及两个直连分身（.dsh-inst-1、.dsh-inst-2）
    await store.updateConfig((draft) => {
      draft.instances.push({
        id: 'primary',
        index: 0,
        name: '主桌面端',
        isPrimary: true,
        dshHome: fx.primaryDshHome,
        userDataDir: path.join(fx.appDataDir, '@deepseek-ai', 'dsh-desktop'),
        createMode: 'clone',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 19100,
        proxyMode: 'direct',
        autoBypassSystemProxy: true,
        providerId: 'dshdeck',
        keyScheduleMode: 'round_robin',
        keyPoolIds: [],
        syncPrimaryProfile: false,
        colorBadge: '#000',
        createdAt: 1,
      });
    });

    const inst1 = await manager.createInstance({
      name: '并发实例1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const inst2 = await manager.createInstance({
      name: '并发实例2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    await manager.startInstance(inst1.id);
    await manager.startInstance(inst2.id);

    // 强制扫描一次，确认 dshHome 兜底准确归属给 inst-1 而不是主端 .dsh
    await manager.refreshInstanceProcesses(true);
    expect(listCalls).toBe(1);
    expect(manager.getInstanceRuntime(inst1.id).pids).toEqual([6001]);
    expect(manager.getInstanceRuntime('primary').running).toBe(false);

    // 在长扫描间隔（60s）未到期且 inst-2 仍在运行时，让 inst-1 退出
    aliveMap.set(6001, false);
    await manager.refreshInstanceProcesses(false);
    expect(listCalls).toBe(2);
    expect(manager.getInstanceRuntime(inst1.id).running).toBe(false);
    expect(manager.getInstanceRuntime(inst2.id).running).toBe(true);

    // 严格防撞 IP 阻断时，不得残留启动的网关监听
    const vpnInst = await manager.createInstance({
      name: '碰撞阻断实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-1',
    });
    await expect(manager.startInstance(vpnInst.id)).rejects.toMatchObject({ code: 'IP_COLLISION' });
    expect(activeGateways.has(vpnInst.id)).toBe(false);
    expect(manager.getInstanceRuntime(vpnInst.id).gatewayListening).toBe(false);
  });

  it('T12: createInstance 避让磁盘残留目录与主端端口，updateInstance 运行中禁热切与代理校验', async () => {
    const { fx, store } = setupManager();
    let runningAlive = true;

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      processOps: {
        isPidAlive: () => runningAlive,
        spawnProcess: () => ({ pid: 7001, unref: () => undefined }),
        killProcessTree: async () => {
          runningAlive = false;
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

    // 未注册主端时，首个分身应避让默认主端端口 19100
    const inst1 = await manager.createInstance({
      name: '避让测试1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    expect(inst1.id).toBe('inst-1');
    expect(inst1.gatewayPort).toBeGreaterThan(19100);

    // 删除 inst-1 但保留磁盘目录（removeFiles=false）
    await manager.deleteInstance(inst1.id, false);
    expect(fs.existsSync(inst1.dshHome)).toBe(true);

    // 再次创建实例应自动跳过已存在 .dsh-inst-1，分配 inst-2
    const inst2 = await manager.createInstance({
      name: '避让测试2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    expect(inst2.id).toBe('inst-2');

    // 启动 inst2 后，运行中禁止热切 storageStrategy 或 shareRuntimes
    await manager.startInstance(inst2.id);
    await expect(
      manager.updateInstance(inst2.id, { storageStrategy: 'junction' }),
    ).rejects.toMatchObject({ code: 'CONFLICT' });
    await expect(
      manager.updateInstance(inst2.id, { shareRuntimes: true }),
    ).rejects.toMatchObject({ code: 'CONFLICT' });

    // updateInstance 切换代理模式必须校验 vpnChannelId / customProxyUrl 非空
    await expect(
      manager.updateInstance(inst2.id, { proxyMode: 'vpn_channel', vpnChannelId: '  ' }),
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    await expect(
      manager.updateInstance(inst2.id, { proxyMode: 'custom', customProxyUrl: '' }),
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });

    await manager.stopInstance(inst2.id);
  });

  it('T13: detectDshInstallation 通过 reg.exe 注册表查询 Mock 探测 DSH 路径', async () => {
    const fx = createMockPrimaryDsh('dsh-deck-m4-reg-');
    sandboxes.push(fx.root);
    // 删除常规候选目录下的 exe，仅保留另一自定义安装目录下的真实 exe
    fs.rmSync(fx.dshExePath, { force: true });
    const customInstallDir = path.join(fx.root, 'CustomVendor', 'DSH');
    const regExePath = path.join(customInstallDir, DSH_EXE_NAME);
    fs.mkdirSync(customInstallDir, { recursive: true });
    fs.writeFileSync(regExePath, 'mock-reg-exe', 'utf8');

    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    const execFileSpy = vi.fn(async (_file: string, args: string[]) => {
      if (args.includes('/s')) {
        return {
          stdout: 'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DSH\r\n',
          stderr: '',
        };
      }
      return {
        stdout: `    InstallLocation    REG_SZ    ${customInstallDir}\r\n`,
        stderr: '',
      };
    });

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      processOps: { execFile: execFileSpy },
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: false,
      },
    });
    managers.push(manager);

    const detected = await manager.detectDshInstallation();
    if (process.platform === 'win32') {
      expect(execFileSpy).toHaveBeenCalled();
      expect(detected.found).toBe(true);
      expect(detected.exePath).toBe(regExePath);
    }
  });

  it('T14: buildLaunchSpec 大小写不敏感清理混合大小写代理环境变量且不误删 npm_config_*', () => {
    const fx = createMockPrimaryDsh('dsh-deck-m4-env-');
    sandboxes.push(fx.root);

    const mixedBaseEnv: NodeJS.ProcessEnv = {
      Http_Proxy: 'http://127.0.0.1:9991',
      Https_Proxy: 'http://127.0.0.1:9992',
      All_Proxy: 'socks5://127.0.0.1:9993',
      No_Proxy: 'example.com',
      hTtP_pRoXy: 'http://127.0.0.1:9994',
      npm_config_proxy: 'http://127.0.0.1:8888',
    };

    const directSpec = buildLaunchSpec(
      {
        id: 'inst-d-env',
        index: 1,
        name: '直连清洗',
        isPrimary: false,
        dshHome: fx.primaryDshHome,
        userDataDir: path.join(fx.root, 'ud-d-env'),
        createMode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 19100,
        proxyMode: 'direct',
        autoBypassSystemProxy: true,
        providerId: 'dshdeck',
        keyScheduleMode: 'round_robin',
        keyPoolIds: [],
        syncPrimaryProfile: false,
        colorBadge: '#000',
        createdAt: 1,
      },
      {
        exePath: fx.dshExePath,
        gatewayBaseUrl: 'http://127.0.0.1:19100/v1',
        baseEnv: mixedBaseEnv,
      },
    );

    const residualDirectProxyKeys = Object.keys(directSpec.env).filter((k) => {
      const lower = k.toLowerCase();
      return lower.includes('proxy') && lower !== 'no_proxy' && !lower.startsWith('npm_config_');
    });
    expect(residualDirectProxyKeys).toEqual([]);
    expect(directSpec.env.No_Proxy).toBeUndefined();
    expect(directSpec.env.NO_PROXY).toBe('127.0.0.0/8,localhost,::1');
    expect(directSpec.env.no_proxy).toBe('127.0.0.0/8,localhost,::1');
    expect(directSpec.env.npm_config_proxy).toBe('http://127.0.0.1:8888');

    const vpnSpec = buildLaunchSpec(
      {
        id: 'inst-v-env',
        index: 2,
        name: '代理清洗',
        isPrimary: false,
        dshHome: fx.primaryDshHome,
        userDataDir: path.join(fx.root, 'ud-v-env'),
        createMode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 19101,
        proxyMode: 'vpn_channel',
        vpnChannelId: 'ch-1',
        autoBypassSystemProxy: true,
        providerId: 'dshdeck',
        keyScheduleMode: 'round_robin',
        keyPoolIds: [],
        syncPrimaryProfile: false,
        colorBadge: '#000',
        createdAt: 1,
      },
      {
        exePath: fx.dshExePath,
        gatewayBaseUrl: 'http://127.0.0.1:19101/v1',
        proxyUrl: 'http://127.0.0.2:17892',
        baseEnv: mixedBaseEnv,
      },
    );

    expect(vpnSpec.env.Http_Proxy).toBeUndefined();
    expect(vpnSpec.env.Https_Proxy).toBeUndefined();
    expect(vpnSpec.env.All_Proxy).toBeUndefined();
    expect(vpnSpec.env.No_Proxy).toBeUndefined();
    expect(vpnSpec.env.hTtP_pRoXy).toBeUndefined();
    expect(vpnSpec.env.HTTP_PROXY).toBe('http://127.0.0.2:17892');
    expect(vpnSpec.env.ALL_PROXY).toBe('socks5://127.0.0.2:17892');
    expect(vpnSpec.env.npm_config_proxy).toBe('http://127.0.0.1:8888');
  });

  it('T15: queryProcessDetails 返回空数组降级保护存活归属且兼容真退出与 PID 复用收敛', async () => {
    const aliveMap = new Map<number, boolean>([
      [6101, true],
      [6102, true],
    ]);
    let tasklistPids = [6101, 6102];
    let detailsOverride: Array<{
      pid: number;
      parentPid?: number;
      name?: string;
      commandLine?: string;
      executablePath?: string;
    }> = [];
    let spawnSeq = 0;

    const { manager } = setupManager({
      gatewayBridge: {
        ensureInstanceGateway: async (id) => ({
          host: '127.0.0.1',
          port: id === 'inst-1' ? 19101 : 19102,
          baseUrl: `http://127.0.0.1:${id === 'inst-1' ? 19101 : 19102}/v1`,
        }),
      },
      processOps: {
        isPidAlive: (pid) => aliveMap.get(pid) ?? false,
        spawnProcess: () => {
          spawnSeq += 1;
          const pid = spawnSeq === 1 ? 6101 : spawnSeq === 2 ? 6102 : 6103;
          return { pid, unref: () => undefined };
        },
        listDshPids: async () => [...tasklistPids],
        queryProcessDetails: async () => [...detailsOverride],
      },
    });

    const inst1 = await manager.createInstance({
      name: '降级存活1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const inst2 = await manager.createInstance({
      name: '降级存活2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    await manager.startInstance(inst1.id);
    await manager.startInstance(inst2.id);

    // 1. inst1 退出且 queryProcessDetails 返回 [] 时，inst1 收敛为离线，inst2 必须继续保留存活
    aliveMap.set(6101, false);
    tasklistPids = [6102];
    await manager.refreshInstanceProcesses(false);
    expect(manager.getInstanceRuntime(inst1.id).running).toBe(false);
    expect(manager.getInstanceRuntime(inst1.id).pids).toEqual([]);
    expect(manager.getInstanceRuntime(inst2.id).running).toBe(true);
    expect(manager.getInstanceRuntime(inst2.id).pids).toEqual([6102]);

    // 2. 模拟 PID 6102 退出且被非 DSH 进程复用（isPidAlive 为 true，但 tasklist 为空）
    tasklistPids = [];
    await manager.refreshInstanceProcesses(true);
    expect(manager.getInstanceRuntime(inst2.id).running).toBe(false);
    expect(manager.getInstanceRuntime(inst2.id).pids).toEqual([]);

    // 3. 重新启动 inst1（PID 6103），当 queryProcessDetails 返回非空列表且该 PID 归属其他实例时，inst1 应被精准收敛为离线
    aliveMap.set(6103, true);
    tasklistPids = [6103];
    await manager.startInstance(inst1.id);
    expect(manager.getInstanceRuntime(inst1.id).running).toBe(true);
    expect(manager.getInstanceRuntime(inst1.id).pids).toEqual([6103]);

    const fx = createMockPrimaryDsh('dsh-deck-m4-reclaim-');
    sandboxes.push(fx.root);
    detailsOverride = [
      {
        pid: 6103,
        name: DSH_EXE_NAME,
        commandLine: `"${fx.dshExePath}" --user-data-dir="${inst2.userDataDir}"`,
      },
    ];
    await manager.refreshInstanceProcesses(true);
    expect(manager.getInstanceRuntime(inst1.id).running).toBe(false);
    expect(manager.getInstanceRuntime(inst1.id).pids).toEqual([]);
    expect(manager.getInstanceRuntime(inst2.id).running).toBe(true);
    expect(manager.getInstanceRuntime(inst2.id).pids).toEqual([6103]);
  });

  it('T16: queryProcessDetails 瞬态返回空降级后恢复，无需 force=true 即可自动完成 PID 归属重建', async () => {
    const fx = createMockPrimaryDsh('dsh-deck-m4-recover-');
    sandboxes.push(fx.root);
    const store = new ConfigStore(fx.dataDir);
    stores.push(store);

    let targetUserDataDir = '';
    let detailCallCount = 0;
    const queryDetailsSpy = vi.fn(async () => {
      detailCallCount += 1;
      if (detailCallCount === 1) {
        return [];
      }
      return [
        {
          pid: 555,
          parentPid: 10,
          name: DSH_EXE_NAME,
          commandLine: `"${fx.dshExePath}" --user-data-dir="${targetUserDataDir}"`,
        },
      ];
    });

    const manager = new DshManager({
      store,
      winNative: createWinNative({ platform: 'win32' }),
      processOps: {
        isPidAlive: (pid) => pid === 555,
        listDshPids: async () => [555],
        queryProcessDetails: queryDetailsSpy,
      },
      detectRoots: {
        homeDir: fx.homeDir,
        appDataDir: fx.appDataDir,
        localAppDataDir: fx.localAppDataDir,
        programFilesDirs: [],
        disableRegistryQuery: true,
      },
      processScanIntervalMs: 0,
    });
    managers.push(manager);

    const inst = await manager.createInstance({
      name: '恢复识别实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    targetUserDataDir = inst.userDataDir;

    // 首次非强制扫描：tasklist 返回 [555]，queryProcessDetails 瞬态返回 [] 走降级分支
    await manager.refreshInstanceProcesses(false);
    expect(queryDetailsSpy).toHaveBeenCalledTimes(1);
    expect(manager.getInstanceRuntime(inst.id).running).toBe(false);

    // 第二次非强制扫描（PID 签名仍为 '555' 未变）：必须自动重试 queryProcessDetails 并完成归属
    await manager.refreshInstanceProcesses(false);
    expect(queryDetailsSpy).toHaveBeenCalledTimes(2);
    expect(manager.getInstanceRuntime(inst.id).running).toBe(true);
    expect(manager.getInstanceRuntime(inst.id).pids).toEqual([555]);

    // 第三次非强制扫描（已成功归属后）：签名缓存生效，不再重复触发 queryProcessDetails
    await manager.refreshInstanceProcesses(false);
    expect(queryDetailsSpy).toHaveBeenCalledTimes(2);
  });

  it('T17: 干净建库防缺聊天框配置校验、克隆禁用热补丁自启与重连策略热同步', async () => {
    const { fx, store, manager } = setupManager();

    // 在主端补丁中注入一个带 autoApplyOnStart: true 的模拟第三方插件条目
    const primaryPatchPath = path.join(fx.primaryDshHome, 'profiles', 'desktop', 'cordis.patch.yml');
    const primaryEntries = yaml.load(fs.readFileSync(primaryPatchPath, 'utf8')) as Array<Record<string, unknown>>;
    primaryEntries.push({
      id: 'community-host-patcher',
      name: 'mock-community-patcher',
      config: { enabled: true, autoApplyOnStart: true },
    });
    fs.writeFileSync(primaryPatchPath, yaml.dump(primaryEntries), 'utf8');

    // 1. 全新干净模式：绝不写入空 config: {} 污染 ui-settings-account/compaction-basic，且完整写入原生 retryPolicy
    const cleanInst = await manager.createInstance({
      name: '纯净防缺框实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const cleanPatch = yaml.load(
      fs.readFileSync(path.join(cleanInst.dshHome, 'profiles', 'desktop', 'cordis.patch.yml'), 'utf8'),
    ) as Array<Record<string, unknown>>;

    expect(cleanPatch.find((e) => e.id === 'compaction-basic')).toBeUndefined();
    const accountEntry = cleanPatch.find((e) => e.id === 'ui-settings-account') as {
      name?: string;
      config?: Record<string, unknown>;
    };
    expect(accountEntry?.name).toBe('@deepseek-ai/dsh-client-ui-settings-account');
    expect(accountEntry?.config?.step).toBe('done');
    expect(accountEntry?.config?.completion).toBe('completed');

    const defaultModelEntry = cleanPatch.find((e) => e.id === 'agent-default-model') as { name?: string };
    expect(defaultModelEntry?.name).toBe('@deepseek-ai/dsh-agent-default-model');

    const llmEntry = cleanPatch.find((e) => e.id === 'llm-pi-ai') as {
      name?: string;
      config: {
        providers: Record<
          string,
          {
            retryPolicy?: {
              mode: string;
              maxRetries: number;
              retryableCodes: string[];
              backoff: { initialDelayMs: number; maxDelayMs: number; jitterRatio: number };
            };
          }
        >;
      };
    };
    expect(llmEntry?.name).toBe('@deepseek-ai/dsh-llm-pi-ai');
    const retryPolicy = llmEntry.config.providers[DSH_GATEWAY_PROVIDER_ID]?.retryPolicy;
    expect(retryPolicy?.mode).toBe('normal');
    expect(retryPolicy?.maxRetries).toBe(30);
    expect(retryPolicy?.retryableCodes).toContain('PI_AI_ERROR');
    expect(retryPolicy?.backoff).toEqual({
      initialDelayMs: 300,
      maxDelayMs: 2500,
      jitterRatio: 0.15,
    });

    // 2. 克隆模式：自动关闭克隆插件的 autoApplyOnStart，防止多实例并发改写宿主 lib/client.js 触发聊天框消失
    const cloneInst = await manager.createInstance({
      name: '克隆防竞写实例',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const clonePatch = yaml.load(
      fs.readFileSync(path.join(cloneInst.dshHome, 'profiles', 'desktop', 'cordis.patch.yml'), 'utf8'),
    ) as Array<Record<string, unknown>>;
    const clonedPatcher = clonePatch.find((e) => e.id === 'community-host-patcher') as {
      config?: Record<string, unknown>;
    };
    expect(clonedPatcher?.config?.autoApplyOnStart).toBe(false);

    // 校验 clean 与 clone 模式均自动禁用开发态 client-hmr，彻底杜绝共享目录热重载触发掉输入框
    const cleanHmr = cleanPatch.find((e) => e.id === 'client-hmr') as {
      name?: string;
      disabled?: boolean;
    };
    const cloneHmr = clonePatch.find((e) => e.id === 'client-hmr') as {
      name?: string;
      disabled?: boolean;
    };
    expect(cleanHmr).toEqual({
      id: 'client-hmr',
      name: '@deepseek-ai/dsh-client-hmr',
      disabled: true,
    });
    expect(cloneHmr).toEqual({
      id: 'client-hmr',
      name: '@deepseek-ai/dsh-client-hmr',
      disabled: true,
    });

    // 3. 修改重连参数后调用 syncAllManagedInstancePatches 应热刷新所有受管实例
    await store.updateConfig((d) => {
      d.network.dshRetryMaxRetries = 45;
      d.network.dshRetryInitialDelayMs = 200;
      d.network.dshRetryMaxDelayMs = 1800;
      d.network.dshRetryIncludePiAiError = false;
    });
    const syncedCount = manager.syncAllManagedInstancePatches();
    expect(syncedCount).toBe(2);

    const refreshedClean = yaml.load(
      fs.readFileSync(path.join(cleanInst.dshHome, 'profiles', 'desktop', 'cordis.patch.yml'), 'utf8'),
    ) as Array<Record<string, unknown>>;
    const refreshedLlm = refreshedClean.find((e) => e.id === 'llm-pi-ai') as typeof llmEntry;
    const refreshedPolicy = refreshedLlm.config.providers[DSH_GATEWAY_PROVIDER_ID]?.retryPolicy;
    expect(refreshedPolicy?.maxRetries).toBe(45);
    expect(refreshedPolicy?.backoff.initialDelayMs).toBe(200);
    expect(refreshedPolicy?.backoff.maxDelayMs).toBe(1800);
    expect(refreshedPolicy?.retryableCodes).not.toContain('PI_AI_ERROR');
  });
});
