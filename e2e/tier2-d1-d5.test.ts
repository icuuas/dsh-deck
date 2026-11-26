/**
 * DSH Deck 端到端不透明盒测试 — Tier 2（D1–D5 边界值与异常注入覆盖，共 25 条）
 *
 * 覆盖范围：
 * - D1（T2-D1-01 ~ T2-D1-05）：混排分享链接与精确行号错误、URL-Safe Base64/IPv6/Emoji、重名去重与损坏 YAML、订阅异常保护、本地目录缺失与空配置
 * - D2（T2-D2-01 ~ T2-D2-05）：GitHub 403 回退 HTML 解析与下载重定向、SHA256 篡改/损坏 ZIP 保护、端口冲突诚实失败、测速超时与空节点、并发启停防重入
 * - D3（T2-D3-01 ~ T2-D3-05）：住宅代理边界参数与特殊字符密码转义、删除被引用代理自动清理重载、认证失败/不可达报错、空节点池降级 DIRECT、链式出口撞 IP 识别
 * - D4（T2-D4-01 ~ T2-D4-05）：4 源降级至 ipify、全源失败覆写失效、allowSharedDirectIp 语义、无备选进入 degraded 退避、防抖与 401/429 非传输故障隔离
 * - D5（T2-D5-01 ~ T2-D5-05）：供应商非法 URL 与尾斜杠规范化、Key 空串/负数与 0 无限制校验、500ms 探活超时与畸形配额头降级、不存在 Key 报错、全停用 Key 跳过与网关 503
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { MihomoProcessStatus } from '@shared/types';
import {
  buildIsolatedEnv,
  createFakeDshBinary,
  createFakeMihomoBinary,
  createMockEgressServer,
  createMockGithubReleaseServer,
  createMockOpenAiServer,
  createMockProxyCluster,
  createMockSubscriptionServer,
  createSandbox,
  delayMs,
  type E2ESandbox,
  type ElectronDeckDriver,
  httpRequestViaProxy,
  isPidAlive,
  launchElectronDriver,
  type MockEgressServer,
  sha256File,
  waitForCondition,
} from './harness';

/** 严格避让的用户运行期红线端口集合 */
const FORBIDDEN_PORTS = new Set<number>([
  9799,
  8791,
  8792,
  17891,
  17892,
  19097,
  7897,
  19098,
]);

/** 分配一个避开红线端口且当前未占用的本地空闲端口 */
async function allocateSafeFreePort(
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

/** 启动本地 HTTP 204 测速目标桩并绑定沙箱自动清理 */
async function startLocal204Server(sandbox: E2ESandbox): Promise<{ url: string }> {
  const srv = http.createServer((_req, res) => {
    res.statusCode = 204;
    res.end();
  });
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      srv.removeListener('error', reject);
      resolve();
    });
  });
  const addr = srv.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('本地 204 测速桩启动失败');
  }
  sandbox.trackCleanup(() => new Promise<void>((r) => srv.close(() => r())));
  return { url: `http://127.0.0.1:${addr.port}/generate_204` };
}

/** 启动本地 HTTP 目标应答服务并绑定沙箱自动清理 */
async function startLocalTargetServer(
  sandbox: E2ESandbox,
  responseText = 'ok-target',
): Promise<{ url: string }> {
  const srv = http.createServer((_req, res) => {
    res.statusCode = 200;
    res.setHeader('content-type', 'text/plain; charset=utf-8');
    res.end(responseText);
  });
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      srv.removeListener('error', reject);
      resolve();
    });
  });
  const addr = srv.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('本地目标服务启动失败');
  }
  sandbox.trackCleanup(() => new Promise<void>((r) => srv.close(() => r())));
  return { url: `http://127.0.0.1:${addr.port}/ping` };
}

/** 初始化完全隔离的应用配置 */
async function initIsolatedSettings(
  driver: ElectronDeckDriver,
  sandbox: E2ESandbox,
  opts?: {
    usedPorts?: Set<number>;
    mihomoExe?: string;
    dshExe?: string;
    delayTestUrl?: string;
    ipCollisionGuard?: 'warn' | 'strict';
    allowSharedDirectIp?: boolean;
  },
): Promise<{ mihomoApiPort: number; delayTestUrl: string }> {
  const mihomoApiPort = await allocateSafeFreePort('127.0.0.1', opts?.usedPorts);
  const delayTestUrl = opts?.delayTestUrl ?? (await startLocal204Server(sandbox)).url;

  await driver.invokeOk('app:updateSettings', {
    general: { closeToTray: false },
    paths: {
      autoDetectDsh: false,
      autoDetectMihomo: false,
      primaryDshHome: sandbox.primaryDshHome,
      primaryUserDataDir: sandbox.primaryUserDataDir,
      ...(opts?.mihomoExe !== undefined ? { mihomoExe: opts.mihomoExe } : {}),
      ...(opts?.dshExe !== undefined ? { dshExe: opts.dshExe } : {}),
    },
    network: {
      mihomoApiHost: '127.0.0.1',
      mihomoApiPort,
      delayTestUrl,
      ...(opts?.ipCollisionGuard !== undefined ? { ipCollisionGuard: opts.ipCollisionGuard } : {}),
      ...(opts?.allowSharedDirectIp !== undefined
        ? { allowSharedDirectIp: opts.allowSharedDirectIp }
        : {}),
    },
  });

  return { mihomoApiPort, delayTestUrl };
}

/** 构造用于测试环境变量注入的本地 4 源出口探测配置 */
function buildEgressSourcesEnv(egress: MockEgressServer): string {
  const urls = egress.getUrls();
  return JSON.stringify([
    { id: 'ip.sb', url: urls['ip.sb'], timeoutMs: 2500 },
    { id: 'ipwho.is', url: urls['ipwho.is'], timeoutMs: 2500 },
    { id: 'ipapi.co', url: urls['ipapi.co'], timeoutMs: 2500 },
    { id: 'ipify', url: urls.ipify, timeoutMs: 2500 },
  ]);
}

/** 构造用于测试环境变量注入且允许自定义超时的出口探测配置 */
function buildEgressSourcesEnvWithTimeout(
  egress: MockEgressServer,
  timeoutMs: number,
): string {
  const urls = egress.getUrls();
  return JSON.stringify([
    { id: 'ip.sb', url: urls['ip.sb'], timeoutMs },
    { id: 'ipwho.is', url: urls['ipwho.is'], timeoutMs },
    { id: 'ipapi.co', url: urls['ipapi.co'], timeoutMs },
    { id: 'ipify', url: urls.ipify, timeoutMs },
  ]);
}

/** 构造用于测试环境变量注入的本地 GitHub Release 地址配置 */
function buildMihomoReleaseUrlsEnv(ghSrv: {
  apiLatestUrl: string;
  releaseLatestUrl: string;
  expandedAssetsBaseUrl: string;
}): string {
  return JSON.stringify({
    apiUrl: ghSrv.apiLatestUrl,
    latestUrl: ghSrv.releaseLatestUrl,
    expandedAssetsBaseUrl: ghSrv.expandedAssetsBaseUrl,
  });
}

const WIN_CSC_PATH = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';

/** 在沙箱临时目录编译完全自包含、无外部 .launcher.txt 依赖且响应 -v 的轻量 Mihomo 桩可执行文件 */
function buildSelfContainedMihomoStubExe(
  sandbox: E2ESandbox,
  version = 'v1.19.11',
): Buffer {
  const csPath = path.join(sandbox.tmpDir, 'mihomo_selfcontained_stub.cs');
  const exePath = path.join(sandbox.tmpDir, 'mihomo_selfcontained_stub.exe');
  const safeVersion = version.replace(/[^A-Za-z0-9._-]/g, '');
  const csSource = `
using System;

class SelfContainedMihomoStub {
  static int Main(string[] args) {
    foreach (string a in args) {
      if (a == "-v" || a == "--version") {
        Console.WriteLine("Mihomo Meta ${safeVersion} windows amd64");
        return 0;
      }
    }
    Console.WriteLine("Mihomo Meta ${safeVersion} windows amd64");
    return 0;
  }
}
`;
  fs.mkdirSync(sandbox.tmpDir, { recursive: true });
  fs.writeFileSync(csPath, csSource, 'utf8');
  try {
    execFileSync(
      WIN_CSC_PATH,
      ['/nologo', '/optimize+', `/out:${exePath}`, csPath],
      {
        env: buildIsolatedEnv(sandbox),
        stdio: 'pipe',
      },
    );
    return fs.readFileSync(exePath);
  } finally {
    fs.rmSync(csPath, { force: true });
    fs.rmSync(exePath, { force: true });
  }
}

/** 创建 FakeDsh 并注册沙箱退出兜底清理，防止独立进程残留文件锁 */
function createTrackedFakeDsh(sandbox: E2ESandbox) {
  const fakeDsh = createFakeDshBinary(sandbox);
  sandbox.trackCleanup(() => {
    for (const launch of fakeDsh.getLaunches()) {
      if (fakeDsh.isProcessAlive(launch.pid)) {
        fakeDsh.killProcess(launch.pid);
      }
      if (fakeDsh.isProcessAlive(launch.workerPid)) {
        fakeDsh.killProcess(launch.workerPid);
      }
    }
  });
  return fakeDsh;
}

/** 启动 Electron 并注册先停实例与 Mihomo 副核的逆序清理钩子，杜绝文件锁残留 */
async function launchTrackedDriver(
  sandbox: E2ESandbox,
  opts?: Parameters<typeof launchElectronDriver>[1],
): Promise<ElectronDeckDriver> {
  const driver = await launchElectronDriver(sandbox, opts);
  sandbox.trackCleanup(async () => {
    if (!driver.hasExited()) {
      await driver.invoke('instance:stopAll').catch(() => undefined);
      await driver.invoke('mihomo:stop').catch(() => undefined);
    }
  });
  return driver;
}

/** 生成简化 Clash YAML 节点片段 */
function buildNodeYaml(
  nodes: Array<{ name: string; type: 'http' | 'socks5'; server: string; port: number }>,
): string {
  const lines = ['proxies:'];
  for (const n of nodes) {
    lines.push(`  - name: ${n.name}`);
    lines.push(`    type: ${n.type}`);
    lines.push(`    server: ${n.server}`);
    lines.push(`    port: ${n.port}`);
  }
  return `${lines.join('\n')}\n`;
}

describe('Tier 2 — D1–D5 边界与异常注入端到端测试（25 条）', () => {
  const sandboxes: E2ESandbox[] = [];

  const registerSandbox = async (label: string): Promise<E2ESandbox> => {
    const sb = await createSandbox(label);
    sandboxes.push(sb);
    return sb;
  };

  afterEach(async () => {
    while (sandboxes.length > 0) {
      const sb = sandboxes.pop();
      if (sb) {
        await sb.cleanup();
      }
    }
  });

  // ==================== D1 边界与异常 ====================

  it('T2-D1-01：混排分享链接边界（空输入拦截、纯注释放行与精确 1-based 行号报错）', async () => {
    const sandbox = await registerSandbox('t2-d1-01');
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    // 子场景 A：空字符串在 IPC 校验层返回 VALIDATION_ERROR
    const emptyRes = await driver.invoke('vpn:parseShareLinks', {
      input: '',
      saveToPool: true,
    });
    expect(emptyRes.ok).toBe(false);
    if (!emptyRes.ok) {
      expect(emptyRes.error.code).toBe('VALIDATION_ERROR');
    }

    // 子场景 B：仅包含注释与空行时正常放行且返回空集合
    const commentsRes = await driver.invokeOk('vpn:parseShareLinks', {
      input: '# 仅注释行\n// 另一条注释\n\n',
      saveToPool: true,
    });
    expect(commentsRes.parsed).toEqual([]);
    expect(commentsRes.added).toEqual([]);
    expect(commentsRes.errors).toEqual([]);

    // 子场景 C：8 行混排（2 条合法 + 5 种坏链接 + 1 行注释）
    const ssAuth = Buffer.from('aes-256-gcm:pass1', 'utf8').toString('base64');
    const mixedInput = [
      '# 第1行注释',
      'vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.11:443?security=none#OK-1',
      'trojan://pw@198.51.100.1',
      'vmess://!!!bad_base64!!!',
      `ss://${ssAuth}@198.51.100.2:99999#BadPortHigh`,
      'socks5://198.51.100.3:0#BadPortZero',
      'foo://bar@1.2.3.4:443#UnknownScheme',
      'socks5://198.51.100.2:1080#OK-2',
    ].join('\n');

    const mixedRes = await driver.invokeOk('vpn:parseShareLinks', {
      input: mixedInput,
      saveToPool: true,
    });
    expect(mixedRes.parsed.length).toBe(2);
    expect(mixedRes.added.length).toBe(2);
    expect(mixedRes.errors.length).toBe(5);
    expect(mixedRes.errors.map((e) => e.line)).toEqual([3, 4, 5, 6, 7]);
    for (const err of mixedRes.errors) {
      expect(err.reason.trim().length).toBeGreaterThan(0);
    }
  });

  it('T2-D1-02：URL 安全 Base64（无 = 填充）、IPv6 字面量与中文 Emoji 正确解码', async () => {
    const sandbox = await registerSandbox('t2-d1-02');
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const vmessRaw = JSON.stringify({
      v: '2',
      ps: '🚀东京节点_测试',
      add: '2001:db8::1',
      port: 443,
      id: 'b831381d-6324-4d53-ad4f-8cda48b30812',
      aid: 0,
      net: 'tcp',
      type: 'none',
      tls: 'tls',
    });
    const urlSafeB64 = Buffer.from(vmessRaw, 'utf8')
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');

    const input = [
      `vmess://${urlSafeB64}`,
      `vless://b831381d-6324-4d53-ad4f-8cda48b30811@[2001:db8::1]:443?security=none#${encodeURIComponent('🇯🇵东京节点')}`,
    ].join('\n');

    const res = await driver.invokeOk('vpn:parseShareLinks', { input, saveToPool: true });
    expect(res.errors).toEqual([]);
    expect(res.parsed.length).toBe(2);
    expect(res.added.length).toBe(2);

    const vmessNode = res.added.find((n) => n.type === 'vmess');
    const vlessNode = res.added.find((n) => n.type === 'vless');
    expect(vmessNode?.name).toBe('🚀东京节点_测试');
    expect(vmessNode?.server).toBe('2001:db8::1');
    expect(vmessNode?.port).toBe(443);

    expect(vlessNode?.name).toBe('🇯🇵东京节点');
    expect(vlessNode?.server).toBe('2001:db8::1');
    expect(vlessNode?.port).toBe(443);
  });

  it('T2-D1-03：重名节点自动去重与非法 YAML / 缺失字段不破坏既有节点池', async () => {
    const sandbox = await registerSandbox('t2-d1-03');
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const first = await driver.invokeOk('vpn:parseShareLinks', {
      input: 'socks5://198.51.100.10:1080#DupNode',
      saveToPool: true,
    });
    expect(first.added.map((n) => n.name)).toEqual(['DupNode']);

    const yamlWithDupAndInvalid = [
      'proxies:',
      '  - name: DupNode',
      '    type: socks5',
      '    server: 198.51.100.11',
      '    port: 1080',
      '  - name: DupNode',
      '    type: http',
      '    server: 198.51.100.12',
      '    port: 8080',
      '  - name: MissingServer',
      '    type: socks5',
      '    port: 1080',
      '  - name: MissingPort',
      '    type: socks5',
      '    server: 198.51.100.13',
      '',
    ].join('\n');

    const yamlRes = await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: yamlWithDupAndInvalid,
      saveToPool: true,
    });
    expect(yamlRes.added.map((n) => n.name)).toEqual(['DupNode #2', 'DupNode #3']);
    expect(yamlRes.errors.length).toBe(2);

    const brokenRes = await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: 'proxies:\n  - name: [broken',
      saveToPool: true,
    });
    expect(brokenRes.added).toEqual([]);
    expect(brokenRes.parsed).toEqual([]);
    expect(brokenRes.errors.length).toBeGreaterThanOrEqual(1);

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.clashProxies.map((n) => n.name)).toEqual([
      'DupNode',
      'DupNode #2',
      'DupNode #3',
    ]);
  });

  it(
    'T2-D1-04：远程订阅 500、空响应、HTML 错误页与超时挂起时保护旧节点不被清空',
    { timeout: 60000 },
    async () => {
      const sandbox = await registerSandbox('t2-d1-04');
      const subSrv = await createMockSubscriptionServer(sandbox);
      subSrv.setRoute('/sub', {
        body: 'socks5://198.51.100.61:1080#KeepOld',
      });

      const driver = await launchTrackedDriver(sandbox, { headless: true });
      const added = await driver.invokeOk('vpn:addSubscription', {
        name: 'FaultSub',
        url: subSrv.url('/sub'),
      });
      expect(added.nodeCount).toBe(1);

      const failureCases = [
        { statusCode: 500, body: 'Server Error' },
        { body: '' },
        { body: '<html>502 Bad Gateway</html>', contentType: 'text/html' },
        { body: '', hang: true },
      ];

      for (const routeCfg of failureCases) {
        subSrv.setRoute('/sub', routeCfg);
        // 挂起响应最长等待 15s，使用异步轮询避免命中 CDP 单次 Runtime.evaluate 的 15s 上限
        await driver.evaluate((subId: string) => {
          const w = window as unknown as {
            __subRefreshDone?: boolean;
            __subRefreshRes?: unknown;
            dshDeck: { invoke: (c: string, ...a: unknown[]) => Promise<unknown> };
          };
          w.__subRefreshDone = false;
          w.__subRefreshRes = undefined;
          w.dshDeck.invoke('vpn:refreshSubscription', subId).then(
            (res) => {
              w.__subRefreshRes = res;
              w.__subRefreshDone = true;
            },
            (err) => {
              w.__subRefreshRes = { ok: false, error: { code: 'ERR', message: String(err) } };
              w.__subRefreshDone = true;
            },
          );
        }, added.subscription.id);

        const refreshRes = await waitForCondition(
          async () => {
            return driver.evaluate(() => {
              const w = window as unknown as {
                __subRefreshDone?: boolean;
                __subRefreshRes?: { ok: boolean; error?: { code?: string; message?: string } };
              };
              return w.__subRefreshDone ? w.__subRefreshRes : null;
            });
          },
          { timeoutMs: 25000, intervalMs: 200, message: '等待异常订阅刷新返回超时' },
        );
        expect(refreshRes.ok).toBe(false);

        const overview = await driver.invokeOk('app:getOverview');
        const subEntry = overview.subscriptions.find((s) => s.id === added.subscription.id);
        expect(subEntry?.lastError?.trim().length).toBeGreaterThan(0);
        expect(subEntry?.nodeCount).toBe(1);
        expect(overview.clashProxies.length).toBe(1);
        expect(overview.clashProxies.some((n) => n.name === 'KeepOld')).toBe(true);
      }
    },
  );

  it('T2-D1-05：Clash Verge Rev 目录缺失、仅含提示节点与空文件导入边界', async () => {
    const sandbox = await registerSandbox('t2-d1-05');
    // 显式移除 createSandbox 预建的空 clashVergeDir，测试目录缺失分支
    fs.rmSync(sandbox.clashVergeDir, { recursive: true, force: true });

    const driver = await launchTrackedDriver(sandbox, { headless: true });

    // 子场景 A：目录不存在返回 VALIDATION_ERROR 且不创建目录
    const missingRes = await driver.invoke('vpn:importLocalClient', {
      client: 'clash-verge-rev',
      saveToPool: true,
    });
    expect(missingRes.ok).toBe(false);
    if (!missingRes.ok) {
      expect(missingRes.error.code).toBe('VALIDATION_ERROR');
    }
    expect(fs.existsSync(sandbox.clashVergeDir)).toBe(false);

    // 子场景 B：仅包含提示伪节点
    const seeded = sandbox.seedClashVergeProfiles({
      proxies: [],
      includeInfoNodes: true,
    });
    const onlyInfoRes = await driver.invokeOk('vpn:importLocalClient', {
      client: 'clash-verge-rev',
      saveToPool: true,
    });
    expect(onlyInfoRes.added).toEqual([]);
    expect(onlyInfoRes.result.proxies).toEqual([]);
    expect(onlyInfoRes.result.filteredInfoCount).toBe(2);

    // 子场景 C：空 YAML 文件
    fs.writeFileSync(seeded.selectedProfilePath, '', 'utf8');
    const emptyYamlRes = await driver.invokeOk('vpn:importLocalClient', {
      client: 'clash-verge-rev',
      saveToPool: true,
    });
    expect(emptyYamlRes.added).toEqual([]);
    expect(emptyYamlRes.result.proxies).toEqual([]);
  });

  // ==================== D2 边界与异常 ====================

  it(
    'T2-D2-01：GitHub API 403 限流回退 302 与 expanded_assets HTML 解析及下载重定向',
    { timeout: 60000 },
    async () => {
      const sandbox = await registerSandbox('t2-d2-01');
      const stubExeBuf = buildSelfContainedMihomoStubExe(sandbox, 'v1.19.11');
      const assetName = 'mihomo-windows-amd64-v3-v1.19.11.zip';
      const ghSrv = await createMockGithubReleaseServer(sandbox, {
        tagName: 'v1.19.11',
        assets: [
          {
            name: assetName,
            zipEntries: [
              {
                name: 'mihomo-windows-amd64-v3-v1.19.11.exe',
                content: stubExeBuf,
              },
            ],
          },
        ],
      });
      ghSrv.setRateLimitApi(true);
      ghSrv.setUseDownloadRedirect(true);

      const driver = await launchTrackedDriver(sandbox, {
        headless: true,
        extraEnv: {
          DSH_DECK_MIHOMO_RELEASE_URLS: buildMihomoReleaseUrlsEnv(ghSrv),
        },
      });
      await initIsolatedSettings(driver, sandbox, { mihomoExe: '' });

      const dlRes = await driver.invokeOk('mihomo:downloadOfficial', {
        variant: 'v3',
      });

      const reqPaths = ghSrv.getRequests().map((r) => r.path);
      expect(reqPaths.some((p) => p.includes('/releases/latest'))).toBe(true);
      expect(reqPaths.some((p) => p.includes('/releases/expanded_assets/'))).toBe(true);
      expect(reqPaths.some((p) => p.includes('/cdn/'))).toBe(true);
      expect(dlRes.version).toContain('v1.19.11');
      expect(dlRes.sha256).toBe(ghSrv.getAssetSha256(assetName));
      expect(fs.existsSync(dlRes.path)).toBe(true);
    },
  );

  it(
    'T2-D2-02：SHA256 校验失败与损坏 ZIP 不覆盖既有内核且无临时文件残留',
    { timeout: 60000 },
    async () => {
      const sandbox = await registerSandbox('t2-d2-02');
      const stubExeBuf = buildSelfContainedMihomoStubExe(sandbox, 'v1.19.11');
      const dataBinDir = path.join(sandbox.dataDir, 'bin');
      fs.mkdirSync(dataBinDir, { recursive: true });
      const existingBinPath = path.join(dataBinDir, 'mihomo.exe');
      fs.writeFileSync(existingBinPath, stubExeBuf);
      const origHash = sha256File(existingBinPath);

      const assetName = 'mihomo-windows-amd64-v3-v1.19.11.zip';
      const ghSrv = await createMockGithubReleaseServer(sandbox, {
        tagName: 'v1.19.11',
        assets: [
          {
            name: assetName,
            zipEntries: [
              {
                name: 'mihomo-windows-amd64-v3-v1.19.11.exe',
                content: stubExeBuf,
              },
            ],
          },
        ],
      });
      ghSrv.setTamperSha256(assetName, '0'.repeat(64));

      const driver = await launchTrackedDriver(sandbox, {
        headless: true,
        extraEnv: {
          DSH_DECK_MIHOMO_RELEASE_URLS: buildMihomoReleaseUrlsEnv(ghSrv),
        },
      });
      await initIsolatedSettings(driver, sandbox, { mihomoExe: existingBinPath });

      const events = await driver.subscribeEvents();
      const tamperedRes = await driver.invoke('mihomo:downloadOfficial', {
        variant: 'v3',
      });
      expect(ghSrv.getRequests().some((r) => r.path.includes('/releases/download/'))).toBe(true);
      expect(tamperedRes.ok).toBe(false);
      if (!tamperedRes.ok) {
        expect(tamperedRes.error.code).toBe('MIHOMO_ERROR');
        expect(tamperedRes.error.message).toContain('SHA256 校验失败');
      }
      expect(sha256File(existingBinPath)).toBe(origHash);

      const collected = await events.getEvents();
      expect(collected.downloadProgress.some((p) => p.stage === 'verifying')).toBe(true);
      expect(collected.downloadProgress.some((p) => p.stage === 'error')).toBe(true);

      // 场景 2：SHA256 与载荷匹配但 ZIP 归档本身损坏
      ghSrv.clearRequests();
      ghSrv.setTamperSha256(assetName, null);
      ghSrv.setRelease({
        tagName: 'v1.19.11',
        assets: [{ name: assetName, rawContent: Buffer.from('CORRUPTED_NOT_A_ZIP') }],
      });

      const badZipRes = await driver.invoke('mihomo:downloadOfficial', {
        variant: 'v3',
      });
      expect(ghSrv.getRequests().some((r) => r.path.includes('/releases/download/'))).toBe(true);
      expect(badZipRes.ok).toBe(false);
      if (!badZipRes.ok) {
        expect(badZipRes.error.code).toBe('MIHOMO_ERROR');
      }
      expect(sha256File(existingBinPath)).toBe(origHash);

      const remainingFiles = fs.readdirSync(dataBinDir);
      expect(remainingFiles.some((f) => f.includes('.tmp') || f.includes('.new.'))).toBe(false);
    },
  );

  it('T2-D2-03：目标通道端口已被外部占用时启动诚实报错，移除冲突后恢复成功', async () => {
    const sandbox = await registerSandbox('t2-d2-03');
    const usedPorts = new Set<number>();
    const conflictPort = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const safeFallbackPort = await allocateSafeFreePort('127.0.0.2', usedPorts);

    const occupier = net.createServer();
    await new Promise<void>((resolve, reject) => {
      occupier.once('error', reject);
      occupier.listen(conflictPort, '127.0.0.2', () => {
        occupier.removeListener('error', reject);
        resolve();
      });
    });
    let occupierClosed = false;
    const closeOccupier = async (): Promise<void> => {
      if (occupierClosed) return;
      occupierClosed = true;
      await new Promise<void>((r) => occupier.close(() => r()));
    };
    sandbox.trackCleanup(closeOccupier);

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    const chConflict = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Conflict-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: conflictPort,
      selectedNodeName: '',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    const failStart = await driver.invoke('mihomo:start');
    expect(failStart.ok).toBe(false);
    if (!failStart.ok) {
      expect(failStart.error.code).toBe('MIHOMO_ERROR');
    }
    const afterFail = await driver.invokeOk('app:getOverview');
    expect(afterFail.mihomo.running).toBe(false);

    // 停用冲突通道并启用空闲端口通道，应恢复启动成功
    await driver.invokeOk('vpn:deleteChannel', chConflict.id);
    await driver.invokeOk('vpn:upsertChannel', {
      name: 'Clean-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: safeFallbackPort,
      selectedNodeName: '',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    const okStart = await driver.invokeOk('mihomo:start');
    expect(okStart.running).toBe(true);
    expect(okStart.pid).toBeGreaterThan(0);

    await closeOccupier();
  });

  it('T2-D2-04：节点测速超时、无此节点与未启动内核状态下测速优雅处理', async () => {
    const sandbox = await registerSandbox('t2-d2-04');
    const usedPorts = new Set<number>();
    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({ name: 'delay-p1' });
    const fakeMihomo = createFakeMihomoBinary(sandbox, {
      initialDelays: { TimeoutNode: null },
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([{ name: 'TimeoutNode', type: 'http', server: p1.host, port: p1.port }]),
      saveToPool: true,
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    await driver.invokeOk('vpn:upsertChannel', {
      name: 'DelayEdge-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'TimeoutNode',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    // 子场景 A：内核未运行时测速返回 delayMs: null 与可读错误说明
    const notRunningRes = await driver.invokeOk('vpn:testNodeDelay', {
      nodeName: 'NoSuchNode',
    });
    expect(notRunningRes.delayMs).toBeNull();
    expect(notRunningRes.error?.trim().length).toBeGreaterThan(0);

    // 子场景 B：内核运行后测速超时节点及不存在节点
    await driver.invokeOk('mihomo:start');
    const timeoutRes = await driver.invokeOk('vpn:testNodeDelay', {
      nodeName: 'TimeoutNode',
    });
    expect(timeoutRes.delayMs).toBeNull();
    expect(timeoutRes.error?.trim().length).toBeGreaterThan(0);

    const missingNodeRes = await driver.invokeOk('vpn:testNodeDelay', {
      nodeName: 'NotExistsNode',
    });
    expect(missingNodeRes.delayMs).toBeNull();
    expect(missingNodeRes.error?.trim().length).toBeGreaterThan(0);

    const overview = await driver.invokeOk('app:getOverview');
    const timeoutNode = overview.clashProxies.find((n) => n.name === 'TimeoutNode');
    expect(timeoutNode).toBeDefined();
    expect(timeoutNode?.lastDelayMs).toBeNull();
    expect(timeoutNode?.delayError?.trim().length).toBeGreaterThan(0);
  });

  it('T2-D2-05：连续并发调用 mihomo:start / restart / stop 防重入且端口进程彻底释放', async () => {
    const sandbox = await registerSandbox('t2-d2-05');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    const { mihomoApiPort } = await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
    });

    const safePort = await allocateSafeFreePort('127.0.0.2', usedPorts);
    await driver.invokeOk('vpn:upsertChannel', {
      name: 'Concurrency-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: safePort,
      selectedNodeName: '',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    const concurrentRes = await Promise.all([
      driver.invoke('mihomo:start'),
      driver.invoke('mihomo:start'),
      driver.invoke('mihomo:restart'),
    ]);
    for (const r of concurrentRes) {
      expect(r.ok).toBe(true);
    }

    const overviewRunning = await driver.invokeOk('app:getOverview');
    expect(overviewRunning.mihomo.running).toBe(true);
    const activePid = overviewRunning.mihomo.pid!;
    expect(activePid).toBeGreaterThan(0);
    expect(isPidAlive(activePid)).toBe(true);

    const stop1 = await driver.invokeOk('mihomo:stop');
    const stop2 = await driver.invokeOk('mihomo:stop');
    expect(stop1.running).toBe(false);
    expect(stop2.running).toBe(false);

    // 验证 FakeMihomo 进程彻底退出且双端口均可重新绑定
    await waitForCondition(() => !isPidAlive(activePid), {
      timeoutMs: 8000,
      message: '等待 FakeMihomo 进程退出超时',
    });

    const canBind = (host: string, port: number): Promise<boolean> =>
      new Promise((resolve) => {
        const srv = net.createServer();
        srv.once('error', () => resolve(false));
        srv.listen(port, host, () => {
          srv.close(() => resolve(true));
        });
      });

    const status = (await driver.invokeOk('app:getOverview')).mihomo as MihomoProcessStatus;
    expect(status.running).toBe(false);
    expect(await waitForCondition(() => canBind('127.0.0.1', mihomoApiPort))).toBe(true);
    expect(await waitForCondition(() => canBind('127.0.0.2', safePort))).toBe(true);
  });

  // ==================== D3 边界与异常 ====================

  it('T2-D3-01：住宅代理越界端口/空主机拦截及含特殊字符密码 YAML 转义与认证转发', async () => {
    const sandbox = await registerSandbox('t2-d3-01');
    const usedPorts = new Set<number>();
    const targetSrv = await startLocalTargetServer(sandbox, 'special-pass-ok');
    const specialUser = 'u@1';
    const specialPass = 'p@ss/w:o#r"d';
    const proxyCluster = createMockProxyCluster(sandbox);
    const frontProxy = await proxyCluster.createHttpProxy({ name: 'sp-front' });
    const exitProxy = await proxyCluster.createSocks5Proxy({
      name: 'sp-exit',
      username: specialUser,
      password: specialPass,
    });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    const invalidInputs = [
      { name: 'bad-port-0', protocol: 'socks5' as const, host: '127.0.0.1', port: 0 },
      { name: 'bad-port-high', protocol: 'socks5' as const, host: '127.0.0.1', port: 65536 },
      { name: 'bad-host-empty', protocol: 'socks5' as const, host: '', port: 1080 },
      { name: 'bad-host-proto', protocol: 'http' as const, host: 'http://1.2.3.4', port: 8080 },
      { name: 'bad-host-path', protocol: 'http' as const, host: '1.2.3.4/path', port: 8080 },
    ];
    for (const bad of invalidInputs) {
      const res = await driver.invoke('residential:upsert', bad);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe('VALIDATION_ERROR');
      }
    }

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'FrontN', type: 'http', server: frontProxy.host, port: frontProxy.port },
      ]),
      saveToPool: true,
    });
    const rSpecial = await driver.invokeOk('residential:upsert', {
      name: 'SpecialPassRes',
      protocol: 'socks5',
      host: exitProxy.host,
      port: exitProxy.port,
      username: specialUser,
      password: specialPass,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Special-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'FrontN',
      chainedResidentialId: rSpecial.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    const resp = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(resp.statusCode).toBe(200);
    expect(resp.body).toBe('special-pass-ok');

    const snap = fakeMihomo.readSnapshot()!;
    const proxies = snap.config.proxies as Array<Record<string, unknown>>;
    const exitNode = proxies.find((p) => p.name === `DSH-EXIT-${ch1.id}`);
    expect(exitNode?.username).toBe(specialUser);
    expect(exitNode?.password).toBe(specialPass);
    expect(exitProxy.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitProxy.getStats().authFailures).toBe(0);
  });

  it('T2-D3-02：删除正被通道引用的住宅代理时自动清空引用并热重载副核', async () => {
    const sandbox = await registerSandbox('t2-d3-02');
    const usedPorts = new Set<number>();
    const targetSrv = await startLocalTargetServer(sandbox, 'del-res-ok');
    const proxyCluster = createMockProxyCluster(sandbox);
    const frontProxy = await proxyCluster.createHttpProxy({ name: 'delres-front' });
    const exitProxy = await proxyCluster.createSocks5Proxy({ name: 'delres-exit' });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'FrontN', type: 'http', server: frontProxy.host, port: frontProxy.port },
      ]),
      saveToPool: true,
    });
    const r1 = await driver.invokeOk('residential:upsert', {
      name: 'RefRes',
      protocol: 'socks5',
      host: exitProxy.host,
      port: exitProxy.port,
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Ref-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'FrontN',
      chainedResidentialId: r1.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    expect(
      (fakeMihomo.readSnapshot()?.config.proxies as Array<Record<string, unknown>>).some(
        (p) => p.name === `DSH-EXIT-${ch1.id}`,
      ),
    ).toBe(true);

    exitProxy.resetStats();
    const delRes = await driver.invokeOk('residential:delete', r1.id);
    expect(delRes.deleted).toBe(true);

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.mihomo.running).toBe(true);
    expect(overview.vpnChannels.find((c) => c.id === ch1.id)?.chainedResidentialId).toBeUndefined();

    await waitForCondition(() => {
      const proxies =
        (fakeMihomo.readSnapshot()?.config.proxies as Array<Record<string, unknown>> | undefined) ??
        [];
      return !proxies.some((p) => p.name === `DSH-EXIT-${ch1.id}`);
    });

    const resp = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(resp.statusCode).toBe(200);
    expect(exitProxy.getStats().connections).toBe(0);
  });

  it('T2-D3-03：住宅代理认证失败与端口不可达时 residential:test 优雅返回失败信息', async () => {
    const sandbox = await registerSandbox('t2-d3-03');
    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const exitProxy = await proxyCluster.createSocks5Proxy({
      name: 'badauth-exit',
      username: 'u1',
      password: 'rightPassword',
      egressBinding: { server: egress, identity: { ip: '192.0.2.50', countryCode: 'US' } },
    });
    const deadPort = await allocateSafeFreePort('127.0.0.1', usedPorts);

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });

    const rBadAuth = await driver.invokeOk('residential:upsert', {
      name: 'BadAuthRes',
      protocol: 'socks5',
      host: exitProxy.host,
      port: exitProxy.port,
      username: 'u1',
      password: 'wrongPassword',
    });
    const rUnreach = await driver.invokeOk('residential:upsert', {
      name: 'UnreachRes',
      protocol: 'socks5',
      host: '127.0.0.1',
      port: deadPort,
    });

    const badAuthRes = await driver.invokeOk('residential:test', rBadAuth.id);
    expect(badAuthRes.ok).toBe(false);
    expect(badAuthRes.error?.trim().length).toBeGreaterThan(0);
    expect(exitProxy.getStats().authFailures).toBeGreaterThanOrEqual(1);

    const unreachRes = await driver.invokeOk('residential:test', rUnreach.id);
    expect(unreachRes.ok).toBe(false);
    expect(unreachRes.error?.trim().length).toBeGreaterThan(0);
  });

  it('T2-D3-04：链式代理前置节点池为空时启动副核安全退化为 DIRECT 并记录告警日志', async () => {
    const sandbox = await registerSandbox('t2-d3-04');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    const unusedResPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    const r1 = await driver.invokeOk('residential:upsert', {
      name: 'EmptyPoolRes',
      protocol: 'socks5',
      host: '127.0.0.1',
      port: unusedResPort,
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'EmptyPool-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: '',
      chainedResidentialId: r1.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    const startRes = await driver.invokeOk('mihomo:start');
    expect(startRes.running).toBe(true);

    const snap = fakeMihomo.readSnapshot()!;
    const proxies = (snap.config.proxies as Array<Record<string, unknown>>) ?? [];
    const groups = (snap.config['proxy-groups'] as Array<Record<string, unknown>>) ?? [];
    expect(proxies.some((p) => p.name === `DSH-EXIT-${ch1.id}`)).toBe(false);
    expect(groups.some((g) => g.name === `DSH-PRE-${ch1.id}`)).toBe(false);
    expect(groups.find((g) => g.name === `DSH-${ch1.id}`)?.proxies).toEqual(['DIRECT']);

    const logs = await driver.invokeOk('diagnostics:queryLogs', { level: 'warn', source: 'mihomo' });
    expect(logs.items.length).toBeGreaterThan(0);
  });

  it('T2-D3-05：链式落地代理出口 IP 与已有直出通道出口 IP 相撞的精确识别', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t2-d3-05');
    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const pDirect = await proxyCluster.createHttpProxy({
      name: 'col-direct',
      egressBinding: { server: egress, identity: { ip: '203.0.113.77', countryCode: 'US' } },
    });
    const pFront = await proxyCluster.createHttpProxy({
      name: 'col-front',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const pExit = await proxyCluster.createSocks5Proxy({
      name: 'col-exit',
      egressBinding: { server: egress, identity: { ip: '203.0.113.77', countryCode: 'US' } },
    });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      ipCollisionGuard: 'strict',
    });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'N_direct', type: 'http', server: pDirect.host, port: pDirect.port },
        { name: 'N_front', type: 'http', server: pFront.host, port: pFront.port },
      ]),
      saveToPool: true,
    });
    const rExit = await driver.invokeOk('residential:upsert', {
      name: 'CollideExitRes',
      protocol: 'socks5',
      host: pExit.host,
      port: pExit.port,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Direct-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N_direct',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Chained-CH',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'N_front',
      chainedResidentialId: rExit.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    const probeAll = await driver.invokeOk('vpn:probeAllEgress');

    expect(egress.getRequests().length).toBeGreaterThan(0);
    expect(probeAll.channelEgress[ch1.id]?.ip).toBe('203.0.113.77');
    expect(probeAll.channelEgress[ch2.id]?.ip).toBe('203.0.113.77');
    expect(probeAll.collision.hasConflict).toBe(true);

    const hit = probeAll.collision.collisions.find((c) => c.ip === '203.0.113.77');
    expect(hit).toBeDefined();
    expect(hit?.ownerIds).toContain(ch1.id);
    expect(hit?.ownerIds).toContain(ch2.id);
  });

  // ==================== D4 边界与异常 ====================

  it('T2-D4-01：4 源探测前 3 源超时/畸形 JSON/502 降级至第 4 源 ipify 成功', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t2-d4-01');
    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    egress.setSourceBehavior('ip.sb', { hang: true });
    egress.setSourceBehavior('ipwho.is', { malformed: true });
    egress.setSourceBehavior('ipapi.co', { failStatus: 502 });

    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 'fallback-src-p1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.77', countryCode: 'SG' } },
    });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnvWithTimeout(egress, 1200),
      },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([{ name: 'N1', type: 'http', server: p1.host, port: p1.port }]),
      saveToPool: true,
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'FallbackSrc-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    const res = await driver.invokeOk('vpn:probeChannelEgress', ch1.id);

    const trace = egress.getRequests().map((r) => r.sourceId);
    expect(trace).toEqual(['ip.sb', 'ipwho.is', 'ipapi.co', 'ipify']);
    expect(res.egress.ok).toBe(true);
    expect(res.egress.source).toBe('ipify');
    expect(res.egress.ip).toBe('198.51.100.77');
  });

  it('T2-D4-02：4 个探测源全部失败时诚实标记探测失败状态并覆写无效 IP 缓存', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t2-d4-02');
    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 'all-fail-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.88', countryCode: 'JP' } },
    });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([{ name: 'N1', type: 'http', server: p1.host, port: p1.port }]),
      saveToPool: true,
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'AllFail-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    const firstProbe = await driver.invokeOk('vpn:probeChannelEgress', ch1.id);
    expect(egress.getRequests().length).toBeGreaterThan(0);
    expect(firstProbe.egress.ok).toBe(true);
    expect(firstProbe.egress.ip).toBe('203.0.113.88');

    // 将 4 个源全部置为异常响应
    egress.clearRequests();
    egress.setSourceBehavior('ip.sb', { failStatus: 500 });
    egress.setSourceBehavior('ipwho.is', { failStatus: 503 });
    egress.setSourceBehavior('ipapi.co', { malformed: true });
    egress.setSourceBehavior('ipify', { failStatus: 502 });

    const failProbe = await driver.invokeOk('vpn:probeChannelEgress', ch1.id);
    expect(egress.getRequests().map((r) => r.sourceId)).toEqual([
      'ip.sb',
      'ipwho.is',
      'ipapi.co',
      'ipify',
    ]);
    expect(failProbe.egress.ok).toBe(false);
    expect(failProbe.egress.ip).toBe('');
    expect(failProbe.egress.source).toBe('none');
    expect(failProbe.egress.error?.trim().length).toBeGreaterThan(0);

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.channelRuntimes[ch1.id]?.egress?.ok).toBe(false);
    expect(overview.channelRuntimes[ch1.id]?.egress?.ip).toBe('');
    expect(overview.ipCollision.hasConflict).toBe(false);
  });

  it('T2-D4-03：allowSharedDirectIp 开关对多直连实例防撞语义与启动放行/阻断的影响', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t2-d4-03');
    const usedPorts = new Set<number>();
    sandbox.seedPrimaryDshHome();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    egress.setDefaultIdentity({ ip: '198.51.100.55', countryCode: 'JP', isp: 'DirectISP' });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      dshExe: fakeDsh.exePath,
      ipCollisionGuard: 'strict',
      allowSharedDirectIp: true,
    });

    const d1 = await driver.invokeOk('instance:create', {
      name: 'Direct-1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const d2 = await driver.invokeOk('instance:create', {
      name: 'Direct-2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    await driver.invokeOk('instance:update', {
      id: d1.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });
    await driver.invokeOk('instance:update', {
      id: d2.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    // 阶段 A：allowSharedDirectIp = true 仅作 shared_direct_notice 提示且允许同时启动
    const probeAllow = await driver.invokeOk('vpn:probeAllEgress');
    expect(egress.getRequests().length).toBeGreaterThan(0);
    expect(probeAllow.collision.hasConflict).toBe(false);
    const notice = probeAllow.collision.collisions.find(
      (c) => c.ip === '198.51.100.55' && c.severity === 'shared_direct_notice',
    );
    expect(notice).toBeDefined();
    expect(notice?.ownerIds).toContain(d1.id);
    expect(notice?.ownerIds).toContain(d2.id);

    const rt1 = await driver.invokeOk('instance:start', { id: d1.id });
    const rt2 = await driver.invokeOk('instance:start', { id: d2.id });
    expect(rt1.running).toBe(true);
    expect(rt2.running).toBe(true);
    await driver.invokeOk('instance:stop', d1.id);
    await driver.invokeOk('instance:stop', d2.id);

    // 阶段 B：allowSharedDirectIp = false 在 strict 模式下判定为冲突并阻止启动
    await driver.invokeOk('app:updateSettings', {
      network: { allowSharedDirectIp: false, ipCollisionGuard: 'strict' },
    });
    const probeDeny = await driver.invokeOk('vpn:probeAllEgress');
    expect(probeDeny.collision.hasConflict).toBe(true);
    expect(
      probeDeny.collision.collisions.some(
        (c) => c.ip === '198.51.100.55' && c.severity === 'conflict',
      ),
    ).toBe(true);

    const blockedStart = await driver.invoke('instance:start', { id: d1.id });
    expect(blockedStart.ok).toBe(false);
    if (!blockedStart.ok) {
      expect(blockedStart.error.code).toBe('IP_COLLISION');
    }
  });

  it('T2-D4-04：备用节点全部不可用或均撞 IP 时触发切备状态机退避（degraded）', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t2-d4-04');
    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 'deg-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 'deg-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.20', countryCode: 'JP' } },
    });
    const pF1 = await proxyCluster.createHttpProxy({
      name: 'deg-f1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.30', countryCode: 'SG' } },
    });
    const pF2 = await proxyCluster.createHttpProxy({
      name: 'deg-f2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox, {
      initialDelays: { N1: 15, N2: null, F1: null, F2: 20 },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      ipCollisionGuard: 'strict',
    });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'N1', type: 'http', server: p1.host, port: p1.port },
        { name: 'N2', type: 'http', server: p2.host, port: p2.port },
        { name: 'F1', type: 'http', server: pF1.host, port: pF1.port },
        { name: 'F2', type: 'http', server: pF2.host, port: pF2.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    await driver.invokeOk('vpn:upsertChannel', {
      name: 'Deg-CH1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Deg-CH2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'N2',
      fallbackNodeNames: ['F1', 'F2'],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    await driver.invokeOk('vpn:probeAllEgress');
    expect(egress.getRequests().length).toBeGreaterThan(0);

    const firstFailover = await driver.invokeOk('vpn:triggerChannelFailover', ch2.id);
    expect(firstFailover.switched).toBe(false);
    expect(firstFailover.reason).toBe('无可用健康备用节点');

    const overview = await driver.invokeOk('app:getOverview');
    const ch2After = overview.vpnChannels.find((c) => c.id === ch2.id);
    const ch2Rt = overview.channelRuntimes[ch2.id];
    expect(ch2After?.selectedNodeName).toBe('N2');
    expect(ch2Rt?.failoverState).toBe('degraded');
    expect(ch2Rt?.blacklistedNodes?.N2).toBeGreaterThan(Date.now());

    const errLogs = await driver.invokeOk('diagnostics:queryLogs', { level: 'error' });
    expect(errLogs.items.length).toBeGreaterThan(0);

    // 退避冷却窗口内再次触发切备应直接返回冷却期保护原因
    const secondFailover = await driver.invokeOk('vpn:triggerChannelFailover', ch2.id);
    expect(secondFailover.switched).toBe(false);
    expect(secondFailover.reason).toBe('通道处于降级退避冷却期内');
  });

  it('T2-D4-05：最小切换间隔防抖与非传输业务错误（401/429）不误触发切备', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t2-d4-05');
    const usedPorts = new Set<number>();
    sandbox.seedPrimaryDshHome();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    openAi.setKeyBehavior('sk-429-only', {
      statusCode: 429,
      errorBody: { error: { message: 'rate_limit', retry_after_s: 0.05 } },
    });
    openAi.setKeyBehavior('sk-401-only', { statusCode: 401 });

    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 'db-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.41', countryCode: 'HK' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 'db-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.42', countryCode: 'JP' } },
    });
    const p3 = await proxyCluster.createHttpProxy({
      name: 'db-p3',
      egressBinding: { server: egress, identity: { ip: '203.0.113.43', countryCode: 'SG' } },
    });
    const fakeMihomo = createFakeMihomoBinary(sandbox, {
      initialDelays: { N1: 15, N2: 20, N3: 25 },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
    });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'N1', type: 'http', server: p1.host, port: p1.port },
        { name: 'N2', type: 'http', server: p2.host, port: p2.port },
        { name: 'N3', type: 'http', server: p3.host, port: p3.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Debounce-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N1',
      fallbackNodeNames: ['N2', 'N3'],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 2,
    });

    const provider = await driver.invokeOk('provider:upsert', {
      name: 'DebounceProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });
    const k429 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K-429',
      key: 'sk-429-only',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k401 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K-401',
      key: 'sk-401-only',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const inst = await driver.invokeOk('instance:create', {
      name: 'Debounce-Inst',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k429.id,
      keyPoolIds: [k429.id, k401.id],
    });
    await driver.invokeOk('instance:update', {
      id: inst.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    await driver.invokeOk('mihomo:start');
    const instRt = await driver.invokeOk('instance:start', { id: inst.id });

    // 步骤 A：连续 10 次上游业务 429/401 错误全部穿透代理到达上游，且绝不能触发代理通道故障切备
    for (let i = 0; i < 5; i += 1) {
      const resp = await fetch(`${instRt.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
      });
      expect(resp.status).toBe(429);
      await delayMs(80);
    }

    await driver.invokeOk('instance:update', {
      id: inst.id,
      patch: { primaryKeyId: k401.id },
    });
    for (let i = 0; i < 5; i += 1) {
      const resp = await fetch(`${instRt.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
      });
      expect(resp.status).toBe(401);
      await driver.invokeOk('key:resetRuntime', k401.id);
    }

    expect(openAi.getRequests().length).toBeGreaterThanOrEqual(10);
    const afterBizErrors = await driver.invokeOk('app:getOverview');
    expect(afterBizErrors.vpnChannels.find((c) => c.id === ch1.id)?.selectedNodeName).toBe('N1');
    expect(afterBizErrors.channelRuntimes[ch1.id]?.consecutiveFailures).toBe(0);
    expect(afterBizErrors.channelRuntimes[ch1.id]?.failoverState).toBe('healthy');

    // 步骤 B：触发切换 N1 -> N2 后，立即让 N2 断连产生 2 次传输失败，15 秒防抖窗内应拦截二次跳切到 N3
    const firstSwitch = await driver.invokeOk('vpn:triggerChannelFailover', ch1.id);
    expect(egress.getRequests().length).toBeGreaterThan(0);
    expect(firstSwitch.switched).toBe(true);
    expect(firstSwitch.newNode).toBe('N2');

    p2.setDropConnections(true);
    for (let i = 0; i < 2; i += 1) {
      const transportFail = await fetch(`${instRt.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
      });
      expect(transportFail.status).toBe(502);
    }

    const afterDebounce = await driver.invokeOk('app:getOverview');
    expect(afterDebounce.vpnChannels.find((c) => c.id === ch1.id)?.selectedNodeName).toBe('N2');
    expect(afterDebounce.channelRuntimes[ch1.id]?.consecutiveFailures).toBeGreaterThanOrEqual(2);

    await driver.invokeOk('instance:stop', inst.id);
  });

  // ==================== D5 边界与异常 ====================

  it('T2-D5-01：供应商 baseUrl 非法协议/空串拦截与尾随斜杠标准化', async () => {
    const sandbox = await registerSandbox('t2-d5-01');
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const invalidUrls = ['', 'ftp://example.invalid/v1', 'not-a-valid-url'];
    for (const badUrl of invalidUrls) {
      const res = await driver.invoke('provider:upsert', {
        name: 'BadProvider',
        baseUrl: badUrl,
        models: [],
        enabled: true,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe('VALIDATION_ERROR');
      }
    }

    const normalized = await driver.invokeOk('provider:upsert', {
      name: 'TrailingSlashProvider',
      baseUrl: `${openAi.v1BaseUrl}///`,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });
    expect(normalized.baseUrl).toBe(openAi.v1BaseUrl);

    const k1 = await driver.invokeOk('key:upsert', {
      providerId: normalized.id,
      name: 'K-Norm',
      key: 'sk-norm-1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    await driver.invokeOk('key:probeQuota', { providerId: normalized.id, keyId: k1.id });
    expect(openAi.getRequests()[0]?.path).toBe('/v1/models');
  });

  it('T2-D5-02：Key 空串、负数/越界 rpm 与 concurrency 校验拦截及 0 无限制放行', async () => {
    const sandbox = await registerSandbox('t2-d5-02');
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const p1 = await driver.invokeOk('provider:upsert', {
      name: 'KeyValidationProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [],
      enabled: true,
    });

    const invalidCases = [
      { name: 'empty-key', key: '   ', rpm: 10, concurrency: 1 },
      { name: 'neg-rpm', key: 'sk-valid-1', rpm: -1, concurrency: 1 },
      { name: 'neg-conc', key: 'sk-valid-2', rpm: 10, concurrency: -5 },
      { name: 'over-rpm', key: 'sk-valid-3', rpm: 1_000_001, concurrency: 1 },
    ];
    for (const c of invalidCases) {
      const res = await driver.invoke('key:upsert', {
        providerId: p1.id,
        name: c.name,
        key: c.key,
        rpm: c.rpm,
        concurrency: c.concurrency,
        priority: 1,
        disabled: false,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe('VALIDATION_ERROR');
      }
    }

    const unlimited = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'k-zero-unlimited',
      key: 'sk-zero-unlimited',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    expect(unlimited.rpm).toBe(0);
    expect(unlimited.concurrency).toBe(0);
  });

  it('T2-D5-03：GET /v1/models 500ms 探测超时与非数字 x-quota-* 头安全降级', async () => {
    const sandbox = await registerSandbox('t2-d5-03');
    const openAi = await createMockOpenAiServer(sandbox);
    openAi.setKeyBehavior('sk-slow-probe', { delayMs: 1200 });
    openAi.setKeyBehavior('sk-bad-quota-hdr', {
      quotaHeaders: { limit: 'NaN', used: -10, remaining: 'invalid' },
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    const p1 = await driver.invokeOk('provider:upsert', {
      name: 'ProbeEdgeProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [],
      enabled: true,
    });

    const kSlow = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'SlowKey',
      key: 'sk-slow-probe',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const kBadHdr = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'BadHdrKey',
      key: 'sk-bad-quota-hdr',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const t0 = Date.now();
    const slowRes = await driver.invokeOk('key:probeQuota', {
      providerId: p1.id,
      keyId: kSlow.id,
    });
    const elapsedMs = Date.now() - t0;
    expect(elapsedMs).toBeLessThan(1500);
    expect(slowRes.ok).toBe(false);
    expect(slowRes.status).toBe(0);
    expect(slowRes.runtime.dead).toBe(false);
    expect(slowRes.error?.trim().length).toBeGreaterThan(0);

    const badHdrRes = await driver.invokeOk('key:probeQuota', {
      providerId: p1.id,
      keyId: kBadHdr.id,
    });
    expect(badHdrRes.ok).toBe(true);
    expect(badHdrRes.quotaSupported).toBe(false);
    expect(badHdrRes.runtime.limit).toBe(0);
    expect(badHdrRes.runtime.used).toBe(0);
    expect(badHdrRes.runtime.remaining).toBeNull();
  });

  it('T2-D5-04：key:reveal 与 key:resetRuntime 查询不存在的 keyId 返回 NOT_FOUND', async () => {
    const sandbox = await registerSandbox('t2-d5-04');
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const revealRes = await driver.invoke('key:reveal', 'non-existent-key-id-999');
    expect(revealRes.ok).toBe(false);
    if (!revealRes.ok) {
      expect(revealRes.error.code).toBe('NOT_FOUND');
      expect(revealRes.error.message).toContain('不存在');
    }

    const resetRes = await driver.invoke('key:resetRuntime', 'non-existent-key-id-999');
    expect(resetRes.ok).toBe(false);
    if (!resetRes.ok) {
      expect(resetRes.error.code).toBe('NOT_FOUND');
    }
  });

  it('T2-D5-05：全部 Key 均被停用后 key:probeAll 跳过返回空数组且网关请求返回 503', async () => {
    const sandbox = await registerSandbox('t2-d5-05');
    const usedPorts = new Set<number>();
    sandbox.seedPrimaryDshHome();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const p1 = await driver.invokeOk('provider:upsert', {
      name: 'DisabledKeysProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'Dis-K1',
      key: 'sk-dis-1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: true,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'Dis-K2',
      key: 'sk-dis-2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: true,
    });

    const inst = await driver.invokeOk('instance:create', {
      name: 'DisabledKey-Inst',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: p1.id,
      keyScheduleMode: 'round_robin',
      keyPoolIds: [k1.id, k2.id],
    });
    await driver.invokeOk('instance:update', {
      id: inst.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const instRt = await driver.invokeOk('instance:start', { id: inst.id });
    expect(instRt.gatewayListening).toBe(true);

    // 全部 Key 停用时 probeAll 主动过滤跳过，返回空数组且零上游请求
    const probeResults = await driver.invokeOk('key:probeAll', p1.id);
    expect(probeResults).toEqual([]);
    expect(openAi.getRequests().length).toBe(0);

    // 向本地网关发送请求应返回 503 pool_keys_unavailable 且不触达上游
    const gwResp = await fetch(`${instRt.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
    });
    expect(gwResp.status).toBe(503);
    const gwJson = (await gwResp.json()) as { error?: { code?: string } };
    expect(gwJson.error?.code).toBe('pool_keys_unavailable');
    expect(openAi.getRequests().length).toBe(0);

    await driver.invokeOk('instance:stop', inst.id);
  });
});
