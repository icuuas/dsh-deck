/**
 * E2E 沙箱环境管理器
 *
 * 严格红线：
 * 1. 所有沙箱目录一律建立在 e2e/.sandbox/<label>-<random> 下，严禁使用 os.tmpdir() 或系统 $env:TEMP。
 * 2. 严禁触碰用户真实目录（如 ~/.dsh、真实桌面或真实 AppData）。
 * 3. 提供进程与服务资源追踪器及幂等 cleanup()，在 Windows 文件锁下做短暂退避重试，并在全部清理完成后清除空 .sandbox 目录。
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DSH_BASE_BUNDLES,
  DSH_CLONABLE_ASSETS,
  DSH_DEFAULT_USER_DATA_SUBDIR,
  DSH_ISOLATED_ENTRIES,
  DSH_PROFILE_SUBPATH,
  DSH_PROXY_ENV_VARS_TO_CLEAR,
  DSH_RUNTIMES_DIR,
} from '@shared/constants';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** E2E 轨道根目录（<projectRoot>/e2e） */
export const E2E_ROOT_DIR = path.resolve(__dirname, '..');

/** 仓库根目录 */
export const PROJECT_ROOT_DIR = path.resolve(E2E_ROOT_DIR, '..');

/** E2E 沙箱总根目录（<projectRoot>/e2e/.sandbox） */
export const E2E_SANDBOX_BASE_DIR = path.join(E2E_ROOT_DIR, '.sandbox');

export type CleanupFn = () => void | Promise<void>;

export interface SeedPrimaryDshOptions {
  /** 除基础核心包外额外预置的插件包名 -> 版本号 */
  extraPlugins?: Record<string, string>;
  /** 预置技能名 -> SKILL.md 内容 */
  skills?: Record<string, string>;
  /** 预置 prompt-inject.md 内容 */
  promptInjectContent?: string;
  /** 是否写入全部 8 项敏感隔离条目（默认 true，用于验证严格隔离） */
  includeIsolatedEntries?: boolean;
  /** 自定义 cordis 配置对象（写入 profiles/desktop/cordis.json） */
  cordisConfig?: Record<string, unknown>;
}

export interface SeedClashVergeOptions {
  /** 预置节点列表（YAML proxies 节点对象数组） */
  proxies?: Array<Record<string, unknown>>;
  /** 是否包含常见的流量/到期提示伪节点（默认 true） */
  includeInfoNodes?: boolean;
  /** 自定义 profile 文件名（默认 profile-default.yaml） */
  profileFileName?: string;
}

export interface E2ESandbox {
  /** 沙箱唯一标识 */
  readonly id: string;
  /** 沙箱根目录：e2e/.sandbox/<id> */
  readonly rootDir: string;
  /** DSH Deck 配置/统计/日志数据目录（对应 DSH_DECK_DATA_DIR） */
  readonly dataDir: string;
  /** Electron --user-data-dir 隔离目录 */
  readonly electronUserData: string;
  /** 隔离用户主目录（对应 USERPROFILE / HOME） */
  readonly userProfile: string;
  /** 隔离桌面目录（<userProfile>/Desktop） */
  readonly desktopDir: string;
  /** 隔离 Roaming AppData 目录（对应 APPDATA） */
  readonly appData: string;
  /** 隔离 Clash Verge Rev 配置目录（用于只读导入测试） */
  readonly clashVergeDir: string;
  /** 隔离 LocalAppData 目录（对应 LOCALAPPDATA） */
  readonly localAppData: string;
  /** 模拟 DSH 主桌面端 .dsh 目录 */
  readonly primaryDshHome: string;
  /** 模拟 DSH 主桌面端 userData 目录（@deepseek-ai/dsh-desktop） */
  readonly primaryUserDataDir: string;
  /** 沙箱内伪造可执行文件目录 */
  readonly binDir: string;
  /** 沙箱内工作目录 */
  readonly workDir: string;
  /** 沙箱内日志与启动报告目录 */
  readonly logsDir: string;
  /** 沙箱内安全临时目录（用于子进程 TEMP/TMP，绝不触碰系统 TEMP） */
  readonly tmpDir: string;

  /** 注册需要清理的子进程 PID */
  trackProcess(pid: number): void;
  /** 取消追踪已正常退出的子进程 PID */
  untrackProcess(pid: number): void;
  /** 注册异步/同步清理回调（如 HTTP Server、驱动实例等） */
  trackCleanup(fn: CleanupFn): void;
  /** 在 primaryDshHome 与 primaryUserDataDir 中预置逼真的模拟 DSH 主端文件树 */
  seedPrimaryDshHome(opts?: SeedPrimaryDshOptions): {
    profileDir: string;
    cordisPath: string;
    packageJsonPath: string;
  };
  /** 在 clashVergeDir 中预置逼真的 Clash Verge Rev 配置文件（用于只读导入测试） */
  seedClashVergeProfiles(opts?: SeedClashVergeOptions): {
    profilesYamlPath: string;
    selectedProfilePath: string;
  };
  /** 幂等清理：逆序关闭服务/驱动 -> 兜底清理残留进程树 -> 重试删除沙箱目录 */
  cleanup(): Promise<void>;
}

/** 清理标签中的非法文件名字符 */
function sanitizeLabel(label: string): string {
  const cleaned = label
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned || 'run';
}

/** 异步等待指定毫秒 */
export function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** 禁止占用的宿主关键端口集合（保护本机真实 DSH 与旧版控制台服务） */
export const FORBIDDEN_PORTS: ReadonlySet<number> = new Set<number>([
  9799,
  8791,
  8792,
  17891,
  17892,
  19097,
  7897,
  19098,
]);

/**
 * 分配一个避开 FORBIDDEN_PORTS 且不与 usedPorts 重复的安全空闲本地端口
 */
export async function allocateSafeFreePort(
  host = '127.0.0.1',
  usedPorts?: Set<number>,
): Promise<number> {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const port = await new Promise<number>((resolve, reject) => {
      const srv = net.createServer();
      srv.once('error', reject);
      srv.listen(0, host, () => {
        const addr = srv.address();
        const assigned = addr && typeof addr !== 'string' ? addr.port : 0;
        srv.close((err) => {
          if (err) reject(err);
          else resolve(assigned);
        });
      });
    });
    if (port > 0 && !FORBIDDEN_PORTS.has(port) && !usedPorts?.has(port)) {
      usedPorts?.add(port);
      return port;
    }
  }
  throw new Error(`未能在 ${host} 上分配安全空闲端口`);
}

/** 纯内核探测进程是否仍存活 */
export function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    // EPERM 说明进程存在但当前用户无权限发信号
    return code === 'EPERM';
  }
}

/** 兜底强杀进程树（Windows 使用 taskkill /F /T /PID） */
export function killProcessTree(pid: number): void {
  if (!Number.isInteger(pid) || pid <= 0) {
    return;
  }
  if (process.platform === 'win32') {
    try {
      execFileSync('taskkill', ['/F', '/T', '/PID', String(pid)], {
        stdio: 'ignore',
      });
      return;
    } catch {
      // 进程可能已先一步退出，回退尝试普通 kill
    }
  }
  try {
    process.kill(pid, 'SIGKILL');
  } catch {
    // 忽略已退出进程报错
  }
}

/** 带 Windows 文件锁退避重试的目录递归删除 */
async function removeDirectoryWithRetry(targetDir: string, maxAttempts = 12): Promise<void> {
  if (!fs.existsSync(targetDir)) {
    return;
  }
  let lastError: unknown;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      fs.rmSync(targetDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
      if (!fs.existsSync(targetDir)) {
        return;
      }
    } catch (err) {
      lastError = err;
    }
    const backoff = Math.min(50 * (attempt + 1), 300);
    await delayMs(backoff);
  }
  if (fs.existsSync(targetDir)) {
    throw new Error(
      `清理沙箱目录失败 (${targetDir}): ${lastError instanceof Error ? lastError.message : String(lastError)}`,
    );
  }
}

/** 若 e2e/.sandbox 为空则顺带清理，保持工作区整洁 */
function removeSandboxBaseIfEmpty(): void {
  try {
    if (!fs.existsSync(E2E_SANDBOX_BASE_DIR)) {
      return;
    }
    const entries = fs.readdirSync(E2E_SANDBOX_BASE_DIR);
    if (entries.length === 0) {
      fs.rmdirSync(E2E_SANDBOX_BASE_DIR);
    }
  } catch {
    // 忽略并发清理竞争
  }
}

/**
 * 构建完全隔离的子进程环境变量
 *
 * 隔离 DSH_DECK_DATA_DIR、APPDATA、LOCALAPPDATA、USERPROFILE、HOME 与 TEMP/TMP，
 * 并清除外部宿主可能带入的代理环境变量，避免污染测试结果。
 */
export function buildIsolatedEnv(
  sandbox: E2ESandbox,
  extraEnv?: Record<string, string | undefined>,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };

  // 先清除可能影响子进程的外部代理变量
  for (const key of DSH_PROXY_ENV_VARS_TO_CLEAR) {
    delete env[key];
  }
  // 清除可能干扰 Electron/Node 测试的运行期变量
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.DSH_DECK_DEV_URL;
  delete env.DEEPSEEK_HARNESS_HOME;
  delete env.OPENAI_BASE_URL;

  const parsedRoot = path.parse(sandbox.userProfile).root;
  const homeDrive = parsedRoot.endsWith('\\') ? parsedRoot.slice(0, 2) : parsedRoot;
  const homePath = sandbox.userProfile.slice(homeDrive.length) || '\\';

  env.DSH_DECK_DATA_DIR = sandbox.dataDir;
  env.APPDATA = sandbox.appData;
  env.LOCALAPPDATA = sandbox.localAppData;
  env.USERPROFILE = sandbox.userProfile;
  env.HOME = sandbox.userProfile;
  env.HOMEDRIVE = homeDrive;
  env.HOMEPATH = homePath;
  env.TEMP = sandbox.tmpDir;
  env.TMP = sandbox.tmpDir;

  if (extraEnv) {
    for (const [k, v] of Object.entries(extraEnv)) {
      if (v === undefined) {
        delete env[k];
      } else {
        env[k] = v;
      }
    }
  }

  return env;
}

/**
 * 创建独立 E2E 隔离沙箱
 */
export async function createSandbox(label: string): Promise<E2ESandbox> {
  const suffix = randomBytes(4).toString('hex');
  const id = `${sanitizeLabel(label)}-${Date.now()}-${suffix}`;
  const rootDir = path.join(E2E_SANDBOX_BASE_DIR, id);

  const dataDir = path.join(rootDir, 'data');
  const electronUserData = path.join(rootDir, 'electron-user-data');
  const userProfile = path.join(rootDir, 'user-profile');
  const desktopDir = path.join(userProfile, 'Desktop');
  const appData = path.join(rootDir, 'app-data');
  const clashVergeDir = path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev');
  const localAppData = path.join(rootDir, 'local-app-data');
  const primaryDshHome = path.join(userProfile, '.dsh');
  const primaryUserDataDir = path.join(appData, ...DSH_DEFAULT_USER_DATA_SUBDIR);
  const binDir = path.join(rootDir, 'bin');
  const workDir = path.join(rootDir, 'work');
  const logsDir = path.join(rootDir, 'logs');
  const tmpDir = path.join(rootDir, 'tmp');

  const dirs = [
    rootDir,
    dataDir,
    electronUserData,
    userProfile,
    desktopDir,
    appData,
    clashVergeDir,
    localAppData,
    primaryDshHome,
    primaryUserDataDir,
    binDir,
    workDir,
    logsDir,
    tmpDir,
  ];
  for (const dir of dirs) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const trackedPids = new Set<number>();
  const cleanupCallbacks: CleanupFn[] = [];
  let cleanupPromise: Promise<void> | null = null;

  const sandbox: E2ESandbox = {
    id,
    rootDir,
    dataDir,
    electronUserData,
    userProfile,
    desktopDir,
    appData,
    clashVergeDir,
    localAppData,
    primaryDshHome,
    primaryUserDataDir,
    binDir,
    workDir,
    logsDir,
    tmpDir,

    trackProcess(pid: number): void {
      if (Number.isInteger(pid) && pid > 0) {
        trackedPids.add(pid);
      }
    },

    untrackProcess(pid: number): void {
      trackedPids.delete(pid);
    },

    trackCleanup(fn: CleanupFn): void {
      cleanupCallbacks.push(fn);
    },

    seedPrimaryDshHome(opts?: SeedPrimaryDshOptions) {
      const profileDir = path.join(primaryDshHome, ...DSH_PROFILE_SUBPATH);
      const nodeModulesDir = path.join(profileDir, 'node_modules');
      const skillsDir = path.join(profileDir, 'skills');
      const presetsDir = path.join(profileDir, '.agent-presets');
      const runtimesDir = path.join(primaryDshHome, DSH_RUNTIMES_DIR);

      fs.mkdirSync(nodeModulesDir, { recursive: true });
      fs.mkdirSync(skillsDir, { recursive: true });
      fs.mkdirSync(presetsDir, { recursive: true });
      fs.mkdirSync(runtimesDir, { recursive: true });
      fs.mkdirSync(primaryUserDataDir, { recursive: true });

      const dependencies: Record<string, string> = {};
      const bundles: string[] = [...DSH_BASE_BUNDLES];

      for (const basePkg of DSH_BASE_BUNDLES) {
        dependencies[basePkg] = '1.0.0';
        const pkgDir = path.join(nodeModulesDir, ...basePkg.split('/'));
        fs.mkdirSync(pkgDir, { recursive: true });
        fs.writeFileSync(
          path.join(pkgDir, 'package.json'),
          JSON.stringify({ name: basePkg, version: '1.0.0' }, null, 2),
          'utf8',
        );
      }

      if (opts?.extraPlugins) {
        for (const [pkgName, version] of Object.entries(opts.extraPlugins)) {
          dependencies[pkgName] = version;
          bundles.push(pkgName);
          const pkgDir = path.join(nodeModulesDir, ...pkgName.split('/'));
          fs.mkdirSync(pkgDir, { recursive: true });
          fs.writeFileSync(
            path.join(pkgDir, 'package.json'),
            JSON.stringify({ name: pkgName, version }, null, 2),
            'utf8',
          );
          fs.writeFileSync(
            path.join(pkgDir, 'index.js'),
            `// 模拟插件包 ${pkgName}@${version}\nmodule.exports = { name: ${JSON.stringify(pkgName)} };\n`,
            'utf8',
          );
        }
      }

      const packageJsonPath = path.join(profileDir, 'package.json');
      fs.writeFileSync(
        packageJsonPath,
        JSON.stringify(
          {
            name: 'dsh-profile-desktop',
            private: true,
            dependencies,
            dsh: {
              profile: {
                bundles,
              },
            },
          },
          null,
          2,
        ),
        'utf8',
      );

      // 写入通用非敏感 cordis 配置及网关目标段
      const defaultCordis: Record<string, unknown> = opts?.cordisConfig ?? {
        plugins: {
          'ui-settings': { theme: 'dark' },
          'ui-chat': { compact: false },
          'agent-default-model': {
            provider: 'openai',
            model: 'deepseek-chat',
          },
          'llm-pi-ai': {
            providers: {
              openai: {
                baseUrl: 'https://api.example.invalid/v1',
                apiKey: 'mock-primary-placeholder',
              },
            },
          },
        },
      };
      const cordisPath = path.join(profileDir, 'cordis.json');
      fs.writeFileSync(cordisPath, JSON.stringify(defaultCordis, null, 2), 'utf8');

      // 预置 skills、presets 与 prompt-inject.md
      const skillMap = opts?.skills ?? {
        'sample-skill': '# 示例技能\n\n仅供沙箱测试使用。\n',
      };
      for (const [skillName, content] of Object.entries(skillMap)) {
        const sDir = path.join(skillsDir, skillName);
        fs.mkdirSync(sDir, { recursive: true });
        fs.writeFileSync(path.join(sDir, 'SKILL.md'), content, 'utf8');
      }

      fs.writeFileSync(
        path.join(presetsDir, 'default.json'),
        JSON.stringify({ name: '沙箱默认预设', temperature: 0.2 }, null, 2),
        'utf8',
      );

      const promptInjectPath = path.join(profileDir, DSH_CLONABLE_ASSETS[2]);
      fs.writeFileSync(
        promptInjectPath,
        opts?.promptInjectContent ?? '<!-- 沙箱测试全局提示词注入 -->\n',
        'utf8',
      );

      // 模拟 dsh-runtimes 运行时文件
      fs.writeFileSync(
        path.join(runtimesDir, 'runtime-manifest.json'),
        JSON.stringify({ runtime: 'sandbox-mock', version: '1.0.0' }, null, 2),
        'utf8',
      );

      // 预置 8 项必须严格隔离的账号与会话条目
      if (opts?.includeIsolatedEntries !== false) {
        for (const entry of DSH_ISOLATED_ENTRIES) {
          const targetInHome = path.join(primaryDshHome, entry);
          const targetInProfile = path.join(profileDir, entry);
          const targetInUserData = path.join(primaryUserDataDir, entry);
          if (entry.includes('.')) {
            fs.writeFileSync(targetInHome, `SENSITIVE_DO_NOT_COPY:${entry}\n`, 'utf8');
            fs.writeFileSync(targetInProfile, `SENSITIVE_DO_NOT_COPY:${entry}\n`, 'utf8');
            fs.writeFileSync(targetInUserData, `SENSITIVE_DO_NOT_COPY:${entry}\n`, 'utf8');
          } else {
            for (const dirTarget of [targetInHome, targetInProfile, targetInUserData]) {
              fs.mkdirSync(dirTarget, { recursive: true });
              fs.writeFileSync(
                path.join(dirTarget, 'secret-session.json'),
                JSON.stringify({ isolated: true, entry }),
                'utf8',
              );
            }
          }
        }
      }

      return { profileDir, cordisPath, packageJsonPath };
    },

    seedClashVergeProfiles(opts?: SeedClashVergeOptions) {
      const profilesSubDir = path.join(clashVergeDir, 'profiles');
      fs.mkdirSync(profilesSubDir, { recursive: true });
      const profileFileName = opts?.profileFileName ?? 'profile-default.yaml';
      const selectedProfilePath = path.join(profilesSubDir, profileFileName);
      const profilesYamlPath = path.join(clashVergeDir, 'profiles.yaml');

      const baseProxies: Array<Record<string, unknown>> = opts?.proxies ?? [
        {
          name: 'Mock-HK-Node-01',
          type: 'socks5',
          server: '127.0.0.1',
          port: 10801,
        },
        {
          name: 'Mock-JP-Node-02',
          type: 'http',
          server: '127.0.0.1',
          port: 10802,
        },
      ];

      const infoProxies: Array<Record<string, unknown>> =
        opts?.includeInfoNodes !== false
          ? [
              {
                name: '剩余流量：999 GB',
                type: 'socks5',
                server: '127.0.0.1',
                port: 10899,
              },
              {
                name: '套餐到期：2099-12-31',
                type: 'http',
                server: '127.0.0.1',
                port: 10898,
              },
            ]
          : [];

      const allProxies = [...infoProxies, ...baseProxies];
      const yamlLines = ['proxies:'];
      for (const p of allProxies) {
        yamlLines.push(`  - name: ${JSON.stringify(String(p.name))}`);
        for (const [k, v] of Object.entries(p)) {
          if (k === 'name') continue;
          yamlLines.push(`    ${k}: ${typeof v === 'string' ? JSON.stringify(v) : String(v)}`);
        }
      }

      fs.writeFileSync(selectedProfilePath, `${yamlLines.join('\n')}\n`, 'utf8');
      fs.writeFileSync(
        profilesYamlPath,
        [
          'current: mock-profile-1',
          'items:',
          '  - uid: mock-profile-1',
          '    type: remote',
          '    name: 沙箱模拟订阅',
          `    file: ${profileFileName}`,
          '',
        ].join('\n'),
        'utf8',
      );

      return { profilesYamlPath, selectedProfilePath };
    },

    async cleanup(): Promise<void> {
      if (cleanupPromise) {
        return cleanupPromise;
      }
      cleanupPromise = (async () => {
        // 1. 逆序执行资源关闭回调（驱动、HTTP/SOCKS5 服务等）
        for (let i = cleanupCallbacks.length - 1; i >= 0; i -= 1) {
          const fn = cleanupCallbacks[i];
          if (!fn) continue;
          try {
            await fn();
          } catch {
            // 确保一个清理失败不阻断后续清理
          }
        }

        // 2. 对仍然存活的受追踪子进程执行进程树兜底查杀
        for (const pid of Array.from(trackedPids)) {
          if (isPidAlive(pid)) {
            killProcessTree(pid);
          }
          trackedPids.delete(pid);
        }

        // 3. 删除整个沙箱目录（Windows 文件锁做短暂退避重试）
        await removeDirectoryWithRetry(rootDir);

        // 4. 若 e2e/.sandbox 为空则一并清理
        removeSandboxBaseIfEmpty();
      })();
      return cleanupPromise;
    },
  };

  return sandbox;
}
