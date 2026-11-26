/**
 * DSH Deck 端到端不透明盒测试 — Tier 3（跨特性成对组合覆盖，共 14 条：T3-01 ~ T3-14）
 *
 * 严格遵循：
 * - 仅导入 node:* / vitest / @shared/* / ./harness
 * - 全程使用 e2e/.sandbox/<label> 隔离沙箱与 allocateSafeFreePort 动态端口
 * - 严禁触碰真实 DSH 进程、旧版控制台及真实用户 .dsh 目录
 */
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DSH_BASE_BUNDLES,
  DSH_ISOLATED_ENTRIES,
  DSH_PRIMARY_BACKUP_SUFFIX,
  DSH_RUNTIMES_DIR,
  DSH_SAFE_PROXY_BYPASS_LIST,
} from '@shared/constants';
import type { DiagnosticLogEntry, DshInstance, StateTickPayload } from '@shared/types';
import {
  allocateSafeFreePort,
  buildIsolatedEnv,
  createFakeDshBinary,
  createFakeMihomoBinary,
  createMockEgressServer,
  createMockOpenAiServer,
  createMockProxyCluster,
  createMockSubscriptionServer,
  createSandbox,
  delayMs,
  type E2ESandbox,
  type ElectronDeckDriver,
  httpRequestViaProxy,
  isPidAlive,
  killProcessTree,
  launchElectronDriver,
  type MockEgressServer,
  PROJECT_ROOT_DIR,
  resolveElectronExecutable,
  sha256File,
  waitForCondition,
} from './harness';

const WIN_CSC_PATH = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
const FORBIDDEN_LOOPBACK_MARKER = ['<-', 'loopback>'].join('');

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
): Promise<{ url: string; host: string; port: number; getHits: () => number }> {
  let hits = 0;
  const srv = http.createServer((_req, res) => {
    hits += 1;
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
  return {
    url: `http://127.0.0.1:${addr.port}/ping`,
    host: '127.0.0.1',
    port: addr.port,
    getHits: () => hits,
  };
}

/** 构造用于环境变量注入的本地 4 源出口探测配置 */
function buildEgressSourcesEnv(egress: MockEgressServer): string {
  const urls = egress.getUrls();
  return JSON.stringify([
    { id: 'ip.sb', url: urls['ip.sb'], timeoutMs: 2500 },
    { id: 'ipwho.is', url: urls['ipwho.is'], timeoutMs: 2500 },
    { id: 'ipapi.co', url: urls['ipapi.co'], timeoutMs: 2500 },
    { id: 'ipify', url: urls.ipify, timeoutMs: 2500 },
  ]);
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
    closeToTray?: boolean;
    ipCollisionGuard?: 'warn' | 'strict';
    autoProbeEgressOnStart?: boolean;
  },
): Promise<{ mihomoApiPort: number; delayTestUrl: string }> {
  const mihomoApiPort = await allocateSafeFreePort('127.0.0.1', opts?.usedPorts);
  const delayTestUrl = opts?.delayTestUrl ?? (await startLocal204Server(sandbox)).url;

  await driver.invokeOk('app:updateSettings', {
    general: { closeToTray: opts?.closeToTray ?? false },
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
      autoProbeEgressOnStart: opts?.autoProbeEgressOnStart ?? false,
      ...(opts?.ipCollisionGuard !== undefined ? { ipCollisionGuard: opts.ipCollisionGuard } : {}),
    },
  });

  return { mihomoApiPort, delayTestUrl };
}

/** 创建 FakeDsh 并注册沙箱退出兜底清理 */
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

/** 启动 Electron 并注册先停实例与 Mihomo 副核的逆序清理钩子 */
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

/** 在沙箱主端补齐 DshManager 真实读取的根目录资产与 cordis.patch.yml */
function seedCompletePrimaryDshHome(
  sandbox: E2ESandbox,
  opts?: {
    extraPlugins?: Record<string, string>;
    skills?: Record<string, string>;
    promptInjectContent?: string;
    includeIsolatedEntries?: boolean;
    cordisPatchYaml?: string;
  },
) {
  const seeded = sandbox.seedPrimaryDshHome({
    extraPlugins: opts?.extraPlugins,
    skills: opts?.skills,
    promptInjectContent: opts?.promptInjectContent,
    includeIsolatedEntries: opts?.includeIsolatedEntries,
  });

  const rootSkillsDir = path.join(sandbox.primaryDshHome, 'skills');
  const rootPresetsDir = path.join(sandbox.primaryDshHome, '.agent-presets');
  fs.mkdirSync(rootSkillsDir, { recursive: true });
  fs.mkdirSync(rootPresetsDir, { recursive: true });

  const skillMap = opts?.skills ?? {
    'sample-skill': '# 示例技能\n\n仅供沙箱测试使用。\n',
  };
  for (const [skillName, content] of Object.entries(skillMap)) {
    const sDir = path.join(rootSkillsDir, skillName);
    fs.mkdirSync(sDir, { recursive: true });
    fs.writeFileSync(path.join(sDir, 'SKILL.md'), content, 'utf8');
  }

  fs.writeFileSync(
    path.join(rootPresetsDir, 'default.json'),
    JSON.stringify({ name: '沙箱默认预设', temperature: 0.2 }, null, 2),
    'utf8',
  );
  fs.writeFileSync(
    path.join(sandbox.primaryDshHome, 'prompt-inject.md'),
    opts?.promptInjectContent ?? '<!-- 沙箱测试全局提示词注入 -->\n',
    'utf8',
  );

  const cordisPatchPath = path.join(seeded.profileDir, 'cordis.patch.yml');
  const defaultPatchYaml = [
    '- id: ui-settings',
    '  name: ui-settings',
    '  config:',
    '    theme: dark',
    '- id: agent-default-model',
    '  name: agent-default-model',
    '  config:',
    '    provider: openai',
    '    model: deepseek-chat',
    '- id: llm-pi-ai',
    '  name: llm-pi-ai',
    '  config:',
    '    providers:',
    '      openai:',
    '        baseUrl: https://api.example.invalid/v1',
    '        apiKey: mock-primary-placeholder',
    '',
  ].join('\n');
  fs.writeFileSync(cordisPatchPath, opts?.cordisPatchYaml ?? defaultPatchYaml, 'utf8');

  return {
    ...seeded,
    cordisPatchPath,
    rootSkillsDir,
    rootPresetsDir,
    rootPromptInjectPath: path.join(sandbox.primaryDshHome, 'prompt-inject.md'),
  };
}

/** 构造 Clash YAML 节点片段 */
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

/** 通过 HTTP 代理发起 CONNECT 隧道并交互明文 HTTP 请求 */
async function sendHttpConnectTunnelRequest(
  proxyHost: string,
  proxyPort: number,
  targetHost: string,
  targetPort: number,
  httpPath = '/ping',
): Promise<{ statusCode: number; body: string }> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(proxyPort, proxyHost);
    let stage: 'connect' | 'http' = 'connect';
    let buffer = Buffer.alloc(0);

    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`CONNECT 隧道请求超时: ${proxyHost}:${proxyPort} -> ${targetHost}:${targetPort}`));
    }, 8000);

    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    socket.on('connect', () => {
      socket.write(
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n\r\n`,
      );
    });

    socket.on('data', (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (stage === 'connect') {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;
        const head = buffer.subarray(0, headerEnd).toString('utf8');
        if (!/^HTTP\/1\.[01]\s+200\b/i.test(head)) {
          clearTimeout(timer);
          socket.destroy();
          reject(new Error(`CONNECT 握手失败: ${head}`));
          return;
        }
        buffer = buffer.subarray(headerEnd + 4);
        stage = 'http';
        socket.write(
          `GET ${httpPath} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\nConnection: close\r\n\r\n`,
        );
      }
    });

    socket.on('end', () => {
      clearTimeout(timer);
      const raw = buffer.toString('utf8');
      const sep = raw.indexOf('\r\n\r\n');
      if (sep === -1) {
        reject(new Error(`隧道内未收到完整 HTTP 响应: ${raw}`));
        return;
      }
      const statusLine = raw.slice(0, raw.indexOf('\r\n'));
      const m = statusLine.match(/^HTTP\/1\.[01]\s+(\d+)/i);
      resolve({
        statusCode: m ? Number(m[1]) : 0,
        body: raw.slice(sep + 4),
      });
    });
  });
}

/** 编译带真实 Win32 窗口的 WinForms DSH 桩 */
function buildWinFormsDshStubExe(sandbox: E2ESandbox, launchRecordPath: string): string {
  const csPath = path.join(sandbox.tmpDir, 'winforms_dsh_t310.cs');
  const exePath = path.join(sandbox.binDir, 'DeepSeek Harness.exe');
  const safeLogPath = launchRecordPath.replace(/\\/g, '\\\\');
  const csSource = `
using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

class WinFormsDshStub {
  [STAThread]
  static int Main(string[] args) {
    foreach (string a in args) {
      if (a == "--version" || a == "-v") {
        Console.WriteLine("DeepSeek Harness 1.0.0-winforms-stub");
        return 0;
      }
    }
    int pid = Process.GetCurrentProcess().Id;
    Form form = new Form();
    form.Text = "DSH Deck T3-10 WinForms " + pid;
    form.Width = 360;
    form.Height = 200;
    form.StartPosition = FormStartPosition.CenterScreen;
    form.ShowInTaskbar = true;
    form.Shown += delegate {
      File.AppendAllText("${safeLogPath}", pid + Environment.NewLine);
    };
    Application.Run(form);
    return 0;
  }
}
`;
  fs.mkdirSync(sandbox.tmpDir, { recursive: true });
  fs.mkdirSync(sandbox.binDir, { recursive: true });
  fs.writeFileSync(csPath, csSource, 'utf8');
  try {
    execFileSync(
      WIN_CSC_PATH,
      [
        '/nologo',
        '/optimize+',
        '/target:winexe',
        '/r:System.Windows.Forms.dll',
        '/r:System.Drawing.dll',
        `/out:${exePath}`,
        csPath,
      ],
      { env: buildIsolatedEnv(sandbox), stdio: 'pipe' },
    );
    return exePath;
  } finally {
    fs.rmSync(csPath, { force: true });
  }
}

/** 通过隔离 Electron 子进程调用 shell.readShortcutLink 读取 .lnk 详情 */
async function readShortcutViaElectron(
  sandbox: E2ESandbox,
  lnkPath: string,
): Promise<{
  target: string;
  args: string;
  cwd: string;
  description: string;
}> {
  const electronExe = resolveElectronExecutable();
  const scriptPath = path.join(sandbox.tmpDir, `read_lnk_${Date.now()}.cjs`);
  const udDir = path.join(sandbox.tmpDir, `read_lnk_ud_${Date.now()}`);
  fs.mkdirSync(udDir, { recursive: true });

  const scriptCode = `
const { app, shell } = require('electron');
app.whenReady().then(() => {
  try {
    const info = shell.readShortcutLink(${JSON.stringify(lnkPath)});
    process.stdout.write(JSON.stringify({ ok: true, info }) + '\\n');
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: String(err) }) + '\\n');
  } finally {
    app.quit();
  }
});
`;
  fs.writeFileSync(scriptPath, scriptCode, 'utf8');
  try {
    const stdout = execFileSync(
      electronExe,
      [scriptPath, `--user-data-dir=${udDir}`, '--headless'],
      {
        env: buildIsolatedEnv(sandbox),
        encoding: 'utf8',
        timeout: 15000,
      },
    );
    const jsonLine = stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.startsWith('{'));
    if (!jsonLine) {
      throw new Error(`未能解析 readShortcutLink 输出: ${stdout}`);
    }
    const parsed = JSON.parse(jsonLine) as {
      ok: boolean;
      info?: { target: string; args: string; cwd: string; description: string };
      error?: string;
    };
    if (!parsed.ok || !parsed.info) {
      throw new Error(`读取快捷方式失败: ${parsed.error ?? 'unknown'}`);
    }
    return parsed.info;
  } finally {
    fs.rmSync(scriptPath, { force: true });
    fs.rmSync(udDir, { recursive: true, force: true });
  }
}

/** 大小写不敏感扫描不应存在的多余代理环境变量 */
function findLeakedProxyEnvVars(envObj: Record<string, string | undefined>): string[] {
  return Object.entries(envObj)
    .filter(([k, v]) => {
      const lower = k.toLowerCase();
      return (
        v !== undefined &&
        lower.includes('proxy') &&
        lower !== 'no_proxy' &&
        !lower.startsWith('npm_config_')
      );
    })
    .map(([k, v]) => `${k}=${v}`);
}

describe('Tier 3 — 跨特性成对组合端到端测试（14 条：T3-01 ~ T3-14）', () => {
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

  it('T3-01（D1+D2）：订阅拉取 4 节点 + 双通道独立端口 + 测速选最快节点并热切不重启副核', async () => {
    const sandbox = await registerSandbox('t3-01');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const subSrv = await createMockSubscriptionServer(sandbox);
    const targetSrv = await startLocalTargetServer(sandbox, 't3-01-pong');
    const proxyCluster = createMockProxyCluster(sandbox);

    const pSlow1 = await proxyCluster.createHttpProxy({
      name: 'p-slow-1',
      delayMs: 220,
      egressBinding: { server: egress, identity: { ip: '198.51.100.11', country: 'JP' } },
    });
    const pMid2 = await proxyCluster.createHttpProxy({
      name: 'p-mid-2',
      delayMs: 110,
      egressBinding: { server: egress, identity: { ip: '198.51.100.12', country: 'SG' } },
    });
    const pFast3 = await proxyCluster.createHttpProxy({
      name: 'p-fast-3',
      delayMs: 10,
      egressBinding: { server: egress, identity: { ip: '198.51.100.13', country: 'US' } },
    });
    const pSlow4 = await proxyCluster.createHttpProxy({
      name: 'p-slow-4',
      delayMs: 180,
      egressBinding: { server: egress, identity: { ip: '198.51.100.14', country: 'DE' } },
    });

    subSrv.setRoute('/clash-4nodes', {
      body: buildNodeYaml([
        { name: 'N-Slow-1', type: 'http', server: pSlow1.host, port: pSlow1.port },
        { name: 'N-Mid-2', type: 'http', server: pMid2.host, port: pMid2.port },
        { name: 'N-Fast-3', type: 'http', server: pFast3.host, port: pFast3.port },
        { name: 'N-Slow-4', type: 'http', server: pSlow4.host, port: pSlow4.port },
      ]),
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    const subRes = await driver.invokeOk('vpn:addSubscription', {
      name: 'T3-01订阅',
      url: subSrv.url('/clash-4nodes'),
    });
    expect(subRes.nodeCount).toBe(4);
    expect(subRes.errors).toEqual([]);

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '通道1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N-Slow-1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: '通道2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'N-Mid-2',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const status = await driver.invokeOk('mihomo:start');
    expect(status.running).toBe(true);
    const pidBefore = status.pid!;
    expect(pidBefore).toBeGreaterThan(0);

    const delays = await driver.invokeOk('vpn:testAllNodesDelay', {
      subscriptionId: subRes.subscription.id,
    });
    expect(delays.length).toBe(4);
    for (const d of delays) {
      expect(d.delayMs).not.toBeNull();
      expect(d.delayMs!).toBeGreaterThan(0);
    }
    const slow1Delay = delays.find((d) => d.nodeName === 'N-Slow-1')!.delayMs!;
    const fast3Delay = delays.find((d) => d.nodeName === 'N-Fast-3')!.delayMs!;
    expect(fast3Delay).toBeLessThan(slow1Delay);

    const fastest = [...delays].sort((a, b) => a.delayMs! - b.delayMs!)[0]!;
    expect(fastest.nodeName).toBe('N-Fast-3');

    await driver.invokeOk('vpn:selectChannelNode', {
      channelId: ch1.id,
      nodeName: fastest.nodeName,
    });

    const ov = await driver.invokeOk('app:getOverview');
    expect(ov.mihomo.running).toBe(true);
    expect(ov.mihomo.pid).toBe(pidBefore);
    expect(ov.clashProxies.filter((n) => n.subscriptionId === subRes.subscription.id).length).toBe(4);
    expect(ov.vpnChannels.find((c) => c.id === ch1.id)?.selectedNodeName).toBe('N-Fast-3');
    expect(ov.vpnChannels.find((c) => c.id === ch2.id)?.selectedNodeName).toBe('N-Mid-2');

    pFast3.resetStats();
    pSlow1.resetStats();
    pMid2.resetStats();

    const r1 = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    const r2 = await httpRequestViaProxy(`http://127.0.0.3:${port2}`, targetSrv.url);
    expect(r1.statusCode).toBe(200);
    expect(r1.body).toBe('t3-01-pong');
    expect(r2.statusCode).toBe(200);
    expect(r2.body).toBe('t3-01-pong');

    expect(pFast3.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(pSlow1.getStats().connections).toBe(0);
    expect(pMid2.getStats().connections).toBeGreaterThanOrEqual(1);
  });

  it('T3-02（D1+D2+D3）：分享链接解析 + 链式住宅 SOCKS5 落地端到端（HTTP 与 CONNECT）', async () => {
    const sandbox = await registerSandbox('t3-02');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const targetSrv = await startLocalTargetServer(sandbox, 't3-02-chain-ok');
    const proxyCluster = createMockProxyCluster(sandbox);

    // hy2:// 解析不带 username，FakeMihomo 对其发起无认证 SOCKS5 握手
    const frontSocks = await proxyCluster.createSocks5Proxy({ name: 'hy2-front-stub' });
    const exitSocks = await proxyCluster.createSocks5Proxy({
      name: 'res-exit-stub',
      username: 'resUser',
      password: 'resPass#1',
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    const vlessLink = `vless://11111111-2222-4333-8444-555555555555@127.0.0.1:${frontSocks.port}?type=tcp&security=none#VLESS-Node`;
    const hy2Link = `hy2://hy2pass@127.0.0.1:${frontSocks.port}?sni=example.invalid&insecure=1#HY2-Front`;

    const parsed = await driver.invokeOk('vpn:parseShareLinks', {
      input: `${vlessLink}\n${hy2Link}`,
      saveToPool: true,
    });
    expect(parsed.errors).toEqual([]);
    expect(parsed.parsed.length).toBe(2);
    expect(parsed.added.map((n) => n.type)).toEqual(['vless', 'hysteria2']);

    const resProxy = await driver.invokeOk('residential:upsert', {
      name: 'T3-02住宅S5',
      protocol: 'socks5',
      host: exitSocks.host,
      port: exitSocks.port,
      username: 'resUser',
      password: 'resPass#1',
    });
    expect(resProxy.hasPassword).toBe(true);
    expect((resProxy as unknown as Record<string, unknown>).password).toBeUndefined();

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Chain-HY2-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'HY2-Front',
      chainedResidentialId: resProxy.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    const snap = fakeMihomo.readSnapshot();
    expect(snap).not.toBeNull();
    const proxiesList = Array.isArray(snap!.config.proxies)
      ? (snap!.config.proxies as Array<Record<string, unknown>>)
      : [];
    const exitProxyCfg = proxiesList.find(
      (p) => p.name === `DSH-EXIT-${ch1.id}`,
    );
    expect(exitProxyCfg).toBeDefined();
    expect(exitProxyCfg!['dialer-proxy']).toBe(`DSH-PRE-${ch1.id}`);

    fakeMihomo.clearForwards();
    frontSocks.resetStats();
    exitSocks.resetStats();

    const httpResp = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(httpResp.statusCode).toBe(200);
    expect(httpResp.body).toBe('t3-02-chain-ok');

    const connectResp = await sendHttpConnectTunnelRequest(
      '127.0.0.2',
      port1,
      targetSrv.host,
      targetSrv.port,
      '/ping',
    );
    expect(connectResp.statusCode).toBe(200);
    expect(connectResp.body).toBe('t3-02-chain-ok');

    expect(frontSocks.getStats().connectTargets).toContain(`${exitSocks.host}:${exitSocks.port}`);
    expect(exitSocks.getStats().connectTargets).toContain(`${targetSrv.host}:${targetSrv.port}`);
    expect(exitSocks.getStats().authFailures).toBe(0);

    const snapAfter = fakeMihomo.readSnapshot()!;
    const matchingForwards = snapAfter.forwards.filter(
      (f) =>
        Array.isArray(f.chain) &&
        f.chain.length === 2 &&
        f.chain[0] === 'HY2-Front' &&
        f.chain[1] === `DSH-EXIT-${ch1.id}`,
    );
    expect(matchingForwards.length).toBeGreaterThanOrEqual(2);
  });

  it('T3-03（D2+D3+D4）：链式代理出口探测 + strict 防撞 IP 拦截与改绑新住宅放行', async () => {
    const sandbox = await registerSandbox('t3-03');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const front1 = await proxyCluster.createHttpProxy({ name: 't303-front1' });
    const front2 = await proxyCluster.createHttpProxy({ name: 't303-front2' });
    const exitR1 = await proxyCluster.createSocks5Proxy({
      name: 't303-exit-r1',
      username: 'u1',
      password: 'p1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.88', country: 'US' } },
    });
    const exitR2 = await proxyCluster.createSocks5Proxy({
      name: 't303-exit-r2',
      username: 'u2',
      password: 'p2',
      egressBinding: { server: egress, identity: { ip: '198.51.100.99', country: 'JP' } },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
      ipCollisionGuard: 'strict',
      autoProbeEgressOnStart: true,
    });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'FrontN1', type: 'http', server: front1.host, port: front1.port },
        { name: 'FrontN2', type: 'http', server: front2.host, port: front2.port },
      ]),
      saveToPool: true,
    });

    const r1 = await driver.invokeOk('residential:upsert', {
      name: 'R1-88',
      protocol: 'socks5',
      host: exitR1.host,
      port: exitR1.port,
      username: 'u1',
      password: 'p1',
    });
    const r2 = await driver.invokeOk('residential:upsert', {
      name: 'R2-99',
      protocol: 'socks5',
      host: exitR2.host,
      port: exitR2.port,
      username: 'u2',
      password: 'p2',
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '通道1-R1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'FrontN1',
      chainedResidentialId: r1.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: '通道2-R1',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'FrontN2',
      chainedResidentialId: r1.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');

    const probe1 = await driver.invokeOk('vpn:probeChannelEgress', ch1.id);
    expect(probe1.egress.ok).toBe(true);
    expect(probe1.egress.ip).toBe('198.51.100.88');

    const probe2 = await driver.invokeOk('vpn:probeChannelEgress', ch2.id);
    expect(probe2.egress.ok).toBe(true);
    expect(probe2.egress.ip).toBe('198.51.100.88');
    expect(probe2.collision.hasConflict).toBe(true);

    const inst2Base = await driver.invokeOk('instance:create', {
      name: '链式防撞分身',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch2.id,
    });
    const inst2 = await driver.invokeOk('instance:update', {
      id: inst2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const blockedStart = await driver.invoke('instance:start', { id: inst2.id });
    expect(blockedStart.ok).toBe(false);
    if (!blockedStart.ok) {
      expect(blockedStart.error.code).toBe('IP_COLLISION');
    }
    expect(fakeDsh.getLaunches().length).toBe(0);
    const ovBlocked = await driver.invokeOk('app:getOverview');
    expect(ovBlocked.instanceRuntimes[inst2.id]?.gatewayListening ?? false).toBe(false);

    // 改绑不撞 IP 的住宅代理 R2 后放行启动
    await driver.invokeOk('vpn:upsertChannel', {
      id: ch2.id,
      name: ch2.name,
      enabled: true,
      listenHost: ch2.listenHost,
      listenPort: ch2.listenPort,
      selectedNodeName: ch2.selectedNodeName,
      chainedResidentialId: r2.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const startedRt = await driver.invokeOk('instance:start', { id: inst2.id });
    expect(startedRt.running).toBe(true);
    expect(startedRt.gatewayListening).toBe(true);
    expect(startedRt.effectiveEgress?.ip).toBe('198.51.100.99');

    const launches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 1 ? list : null;
      },
      { message: '等待改绑 R2 后的 FakeDsh 落盘超时' },
    );
    expect(launches.length).toBe(1);
  });

  it('T3-04（D4+D5+D6）：网关透传网络断连切备 vs 上游 429 Key 切换严格解耦', async () => {
    const sandbox = await registerSandbox('t3-04');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 't304-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.41', country: 'SG' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 't304-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.42', country: 'SG' } },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress),
        DSH_DECK_FAILOVER_TIMING: JSON.stringify({
          nodeCooldownMs: 5000,
          minSwitchIntervalMs: 200,
          degradedBackoffMs: 500,
          delayThresholdMs: 3000,
        }),
      },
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
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '解耦通道',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N1',
      fallbackNodeNames: ['N2'],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 2,
    });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '解耦供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-t304-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K2',
      key: 'sk-test-t304-k2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const instBase = await driver.invokeOk('instance:create', {
      name: '解耦实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
      providerId: provider.id,
      keyScheduleMode: 'failover',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id, k2.id],
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    await driver.invokeOk('mihomo:start');
    const rt = await driver.invokeOk('instance:start', { id: inst.id });
    const gwUrl = rt.gatewayBaseUrl;

    // 场景 A：上游对 K1 返回 429，网关自动切备至 K2 成功，但绝不触发 VPN 通道切备
    openAi.enqueueKeyBehavior('sk-test-t304-k1', [{ statusCode: 429 }]);
    openAi.setKeyBehavior('sk-test-t304-k2', { statusCode: 200, chatContent: 'from-k2' });

    const respA = await fetch(`${gwUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(respA.status).toBe(200);
    const jsonA = (await respA.json()) as { choices: Array<{ message: { content: string } }> };
    expect(jsonA.choices[0]?.message.content).toBe('from-k2');

    const ovA = await driver.invokeOk('app:getOverview');
    expect(ovA.vpnChannels.find((c) => c.id === ch1.id)?.selectedNodeName).toBe('N1');
    expect(ovA.channelRuntimes[ch1.id]?.consecutiveFailures).toBe(0);
    expect(ovA.channelRuntimes[ch1.id]?.failoverState).toBe('healthy');
    expect(ovA.keys.find((k) => k.id === k1.id)?.runtime.status).toBe('cooling');
    expect(ovA.keys.find((k) => k.id === k2.id)?.runtime.status).toBe('ready');

    // 场景 B：模拟代理节点 N1 连续 2 次 TCP 断连，触发通道自动切备到 N2，同时绝不把 K2 标死或冷却
    p1.setDropConnections(true);
    for (let i = 0; i < 2; i += 1) {
      const failResp = await fetch(`${gwUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'drop' }] }),
      });
      expect(failResp.status).toBe(502);
    }

    const ovB = await waitForCondition(
      async () => {
        const ov = await driver.invokeOk('app:getOverview');
        const ch = ov.vpnChannels.find((c) => c.id === ch1.id);
        const chRt = ov.channelRuntimes[ch1.id];
        if (ch?.selectedNodeName === 'N2' && chRt?.failoverState === 'healthy') {
          return ov;
        }
        return null;
      },
      { timeoutMs: 12000, message: '等待通道 ch1 自动切备至 N2 超时' },
    );

    expect(ovB.channelRuntimes[ch1.id]?.lastSwitchReason ?? '').toContain('N1 -> N2');
    const k2After = ovB.keys.find((k) => k.id === k2.id)!.runtime;
    expect(k2After.status).toBe('ready');
    expect(k2After.dead).toBe(false);
    expect(k2After.exhaustedUntil).toBe(0);

    // 不重启网关与实例，复用同一 ProxyAgent 验证新请求立即经过 N2 + K2 成功
    p2.resetStats();
    openAi.clearRequests();
    const respC = await fetch(`${gwUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'ok-after' }] }),
    });
    expect(respC.status).toBe(200);
    expect(p2.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(openAi.getRequests().some((r) => r.apiKey === 'sk-test-t304-k2')).toBe(true);
  });

  it('T3-05（D5+D6+D7）：round_robin 轮换 + key:probeAll 查额度 + 1h 趋势与慢请求/429 日志联动', { timeout: 45000 }, async () => {
    const sandbox = await registerSandbox('t3-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);

    openAi.setKeyBehavior('sk-test-t305-k1', {
      statusCode: 200,
      quotaHeaders: { limit: 100, used: 0, remaining: 100, reset: '2026-12-01T00:00:00Z' },
      sseChunks: ['k1-a', 'k1-b'],
    });
    openAi.setKeyBehavior('sk-test-t305-k2', {
      statusCode: 200,
      quotaHeaders: { limit: 50, used: 0, remaining: 50, reset: '2026-12-01T00:00:00Z' },
      sseChunks: ['k2-a', 'k2-b'],
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '轮换统计供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      timeoutMs: 30000,
      streamIdleTimeoutMs: 30000,
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-t305-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K2',
      key: 'sk-test-t305-k2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const probeResults = await driver.invokeOk('key:probeAll', provider.id);
    expect(probeResults.length).toBe(2);
    expect(probeResults.find((r) => r.keyId === k1.id)?.runtime.limit).toBe(100);
    expect(probeResults.find((r) => r.keyId === k2.id)?.runtime.limit).toBe(50);

    const instBase = await driver.invokeOk('instance:create', {
      name: '轮换统计实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: provider.id,
      keyScheduleMode: 'round_robin',
      keyPoolIds: [k1.id, k2.id],
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });
    const rt = await driver.invokeOk('instance:start', { id: inst.id });
    const gwUrl = rt.gatewayBaseUrl;

    // 前 7 次快速流式请求
    for (let i = 0; i < 7; i += 1) {
      const resp = await fetch(`${gwUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: `f-${i}` }] }),
      });
      expect(resp.status).toBe(200);
      await resp.text();
    }

    // 第 8、9 次并发慢流请求（> DEFAULT_SLOW_REQUEST_THRESHOLD_MS=8000ms）
    openAi.enqueueKeyBehavior('sk-test-t305-k1', [{ statusCode: 200, delayMs: 8200, sseChunks: ['slow1'] }]);
    openAi.enqueueKeyBehavior('sk-test-t305-k2', [{ statusCode: 200, delayMs: 8200, sseChunks: ['slow2'] }]);
    const slowResps = await Promise.all([
      fetch(`${gwUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 's1' }] }),
      }),
      fetch(`${gwUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 's2' }] }),
      }),
    ]);
    for (const sr of slowResps) {
      expect(sr.status).toBe(200);
      await sr.text();
    }

    const reqsBefore10 = openAi.getRequests().filter((r) => r.path.includes('chat/completions'));
    expect(reqsBefore10.filter((r) => r.apiKey === 'sk-test-t305-k1').length).toBeGreaterThanOrEqual(3);
    expect(reqsBefore10.filter((r) => r.apiKey === 'sk-test-t305-k2').length).toBeGreaterThanOrEqual(3);

    // 说明：round_robin 具备 429 自动重试切备机制，若两把 Key 均启用则单次客户端请求会产生 2 条 usage；
    // 第 10 次前先停用 K2 以精准验证第 10 次请求单条 429 计数及 90% 成功率
    await driver.invokeOk('key:toggleDisabled', { id: k2.id, disabled: true });
    openAi.enqueueKeyBehavior('sk-test-t305-k1', [{ statusCode: 429 }]);
    const resp10 = await fetch(`${gwUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 'err-10' }] }),
    });
    expect(resp10.status).toBe(429);
    await driver.invokeOk('key:toggleDisabled', { id: k2.id, disabled: false });

    const series1h = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '1h',
      providerId: provider.id,
    });
    expect(series1h.length).toBe(60);
    const totalReq = series1h.reduce((acc, b) => acc + b.requests, 0);
    const totalSucc = series1h.reduce((acc, b) => acc + b.successes, 0);
    const totalFail = series1h.reduce((acc, b) => acc + b.failures, 0);
    expect(totalReq).toBe(10);
    expect(totalSucc).toBe(9);
    expect(totalFail).toBe(1);
    expect(Math.round((totalSucc / totalReq) * 100)).toBe(90);

    const slowLogs = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: inst.id,
      slowOnly: true,
    });
    expect(slowLogs.total).toBe(2);
    for (const item of slowLogs.items) {
      expect(item.slow).toBe(true);
      expect(item.latencyMs!).toBeGreaterThanOrEqual(8000);
    }

    const errLogs = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: inst.id,
      onlyErrors: true,
    });
    expect(errLogs.total).toBe(1);
    expect(errLogs.items[0]?.statusCode).toBe(429);

    const ov = await driver.invokeOk('app:getOverview');
    expect(ov.keys.find((k) => k.id === k1.id)?.runtime.status).toBe('cooling');
  });

  it('T3-06（D1+D4）：使用 network.subscriptionProxyChannelId 代理刷新受限远程订阅', async () => {
    const sandbox = await registerSandbox('t3-06');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    // 通过 egressBinding 追踪经过通道 1 出口代理桩真实建立的出站 TCP 源端口
    const channelOutboundPorts = new Set<number>();
    const portTracker = {
      registerPortIdentity: (remotePort: number) => {
        channelOutboundPorts.add(remotePort);
      },
      unregisterPortIdentity: (remotePort: number) => {
        channelOutboundPorts.delete(remotePort);
      },
    } as unknown as MockEgressServer;

    const p1 = await proxyCluster.createHttpProxy({
      name: 't306-sub-proxy',
      egressBinding: { server: portTracker, identity: { ip: '198.51.100.66' } },
    });

    // 动态鉴权订阅桩：初始放行 1 节点；开启严格鉴权后仅放行真实来自通道 1 代理桩出站端口的连接
    let strictMode = false;
    const subRequests: Array<{ viaChannelProxy: boolean; status: number }> = [];
    const subSrv = http.createServer((req, res) => {
      const viaChannelProxy = channelOutboundPorts.has(req.socket.remotePort ?? -1);
      if (strictMode && !viaChannelProxy) {
        subRequests.push({ viaChannelProxy, status: 403 });
        res.statusCode = 403;
        res.end('Forbidden: proxy channel required');
        return;
      }
      subRequests.push({ viaChannelProxy, status: 200 });
      res.statusCode = 200;
      res.setHeader('content-type', 'text/yaml; charset=utf-8');
      const yaml = strictMode
        ? buildNodeYaml([
            { name: 'Refreshed-1', type: 'http', server: '127.0.0.1', port: 18001 },
            { name: 'Refreshed-2', type: 'http', server: '127.0.0.1', port: 18002 },
            { name: 'Refreshed-3', type: 'http', server: '127.0.0.1', port: 18003 },
          ])
        : buildNodeYaml([{ name: 'Init-Node-1', type: 'http', server: '127.0.0.1', port: 18000 }]);
      res.end(yaml);
    });
    await new Promise<void>((resolve, reject) => {
      subSrv.once('error', reject);
      subSrv.listen(0, '127.0.0.1', () => {
        subSrv.removeListener('error', reject);
        resolve();
      });
    });
    const subAddr = subSrv.address();
    if (!subAddr || typeof subAddr === 'string') {
      throw new Error('受限订阅测试桩启动失败');
    }
    sandbox.trackCleanup(() => new Promise<void>((r) => subSrv.close(() => r())));
    const subUrl = `http://127.0.0.1:${subAddr.port}/sub`;

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([{ name: 'SubProxyNode', type: 'http', server: p1.host, port: p1.port }]),
      saveToPool: true,
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '订阅代理通道',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'SubProxyNode',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    await driver.invokeOk('mihomo:start');

    const added = await driver.invokeOk('vpn:addSubscription', {
      name: '受限订阅',
      url: subUrl,
    });
    expect(added.nodeCount).toBe(1);

    // 开启严格鉴权：直连刷新必须失败且保留旧节点
    strictMode = true;
    const directFail = await driver.invoke('vpn:refreshSubscription', added.subscription.id);
    expect(directFail.ok).toBe(false);
    expect(subRequests[subRequests.length - 1]?.status).toBe(403);
    expect(subRequests[subRequests.length - 1]?.viaChannelProxy).toBe(false);

    const ovAfterFail = await driver.invokeOk('app:getOverview');
    expect(
      ovAfterFail.clashProxies.filter((n) => n.subscriptionId === added.subscription.id).length,
    ).toBe(1);

    // 开启全局订阅代理通道后再刷新
    await driver.invokeOk('app:updateSettings', {
      network: { subscriptionProxyChannelId: ch1.id },
    });
    p1.resetStats();

    const proxyOk = await driver.invokeOk('vpn:refreshSubscription', added.subscription.id);
    expect(proxyOk.nodeCount).toBe(3);
    expect(proxyOk.subscription.lastError ?? '').toBe('');
    expect(p1.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(subRequests[subRequests.length - 1]?.status).toBe(200);
    expect(subRequests[subRequests.length - 1]?.viaChannelProxy).toBe(true);

    const ovAfterOk = await driver.invokeOk('app:getOverview');
    const subNodes = ovAfterOk.clashProxies.filter(
      (n) => n.subscriptionId === added.subscription.id,
    );
    expect(subNodes.map((n) => n.name).sort()).toEqual([
      'Refreshed-1',
      'Refreshed-2',
      'Refreshed-3',
    ]);
  });

  it('T3-07（D6+D8+D9）：双模建库 + 防回环代理启动参数 + 独立本地网关协同', async () => {
    const sandbox = await registerSandbox('t3-07');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi1 = await createMockOpenAiServer(sandbox);
    const openAi2 = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1Proxy = await proxyCluster.createHttpProxy({
      name: 't307-ch1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.71', country: 'JP' } },
    });

    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'dsh-ext-clone': '1.0.0' },
      skills: { 's1': '# S1\n' },
      includeIsolatedEntries: true,
    });

    // 显式向 Electron 主进程注入标准 8 项代理环境变量，实证验证直连模式下 DshManager 的主动清除能力
    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress),
        HTTP_PROXY: 'http://127.0.0.1:9999',
        HTTPS_PROXY: 'http://127.0.0.1:9999',
        ALL_PROXY: 'socks5://127.0.0.1:9998',
        NO_PROXY: 'example.invalid',
        http_proxy: 'http://127.0.0.1:9999',
        https_proxy: 'http://127.0.0.1:9999',
        all_proxy: 'socks5://127.0.0.1:9998',
        no_proxy: 'example.invalid',
      },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
    });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([{ name: 'Ch1Node', type: 'http', server: p1Proxy.host, port: p1Proxy.port }]),
      saveToPool: true,
    });
    const chPort = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '通道1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: chPort,
      selectedNodeName: 'Ch1Node',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const p1Def = await driver.invokeOk('provider:upsert', {
      name: '上游P1',
      baseUrl: openAi1.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const p2Def = await driver.invokeOk('provider:upsert', {
      name: '上游P2',
      baseUrl: openAi2.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: p1Def.id,
      name: 'K1',
      key: 'sk-test-t307-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: p2Def.id,
      name: 'K2',
      key: 'sk-test-t307-k2',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    const inst1Base = await driver.invokeOk('instance:create', {
      name: '克隆代理分身',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
      providerId: p1Def.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
    });
    const inst1 = await driver.invokeOk('instance:update', {
      id: inst1Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const inst2Base = await driver.invokeOk('instance:create', {
      name: '干净直连分身',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: p2Def.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k2.id,
      keyPoolIds: [k2.id],
    });
    const inst2 = await driver.invokeOk('instance:update', {
      id: inst2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    // 验证双模建库内容与 8 项隔离
    const inst1Pkg = JSON.parse(
      fs.readFileSync(path.join(inst1.dshHome, 'profiles', 'desktop', 'package.json'), 'utf8'),
    ) as { dependencies: Record<string, string> };
    expect(inst1Pkg.dependencies['dsh-ext-clone']).toBe('1.0.0');
    const inst2Pkg = JSON.parse(
      fs.readFileSync(path.join(inst2.dshHome, 'profiles', 'desktop', 'package.json'), 'utf8'),
    ) as { dependencies: Record<string, string>; dsh: { profile: { bundles: string[] } } };
    expect(inst2Pkg.dependencies).toEqual({});
    expect(inst2Pkg.dsh.profile.bundles).toEqual([...DSH_BASE_BUNDLES]);

    for (const inst of [inst1, inst2]) {
      for (const isolated of DSH_ISOLATED_ENTRIES) {
        expect(fs.existsSync(path.join(inst.dshHome, isolated))).toBe(false);
        expect(fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', isolated))).toBe(false);
        expect(fs.existsSync(path.join(inst.userDataDir, isolated))).toBe(false);
      }
    }

    await driver.invokeOk('mihomo:start');
    const rt1 = await driver.invokeOk('instance:start', { id: inst1.id });
    const rt2 = await driver.invokeOk('instance:start', { id: inst2.id });

    const launches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 2 ? list : null;
      },
      { message: '等待双实例 FakeDsh 写盘超时' },
    );

    const launch1 = launches.find((l) => l.env.DSH_HOME === inst1.dshHome)!;
    const launch2 = launches.find((l) => l.env.DSH_HOME === inst2.dshHome)!;
    expect(launch1).toBeDefined();
    expect(launch2).toBeDefined();

    expect(launch1.argv).toContain(`--proxy-server=http://127.0.0.2:${chPort}`);
    expect(launch1.argv).toContain(`--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`);
    expect(launch1.argv.join(' ')).not.toContain(FORBIDDEN_LOOPBACK_MARKER);
    expect(launch1.env.DSH_GATEWAY_BASE_URL).toBe(rt1.gatewayBaseUrl);
    expect(launch1.env.DSH_DECK_PLACEHOLDER_KEY).toBeTruthy();

    expect(launch2.argv).toContain('--no-proxy-server');
    expect(launch2.argv.join(' ')).not.toContain(FORBIDDEN_LOOPBACK_MARKER);
    expect(launch2.env.DSH_GATEWAY_BASE_URL).toBe(rt2.gatewayBaseUrl);
    // 验证主动注入的 8 项代理环境变量已被 DshManager 清除或覆写，且无残留代理变量
    expect(launch2.env.NO_PROXY).not.toBe('example.invalid');
    expect(launch2.env.no_proxy).not.toBe('example.invalid');
    expect(findLeakedProxyEnvVars(launch2.env)).toEqual([]);

    // 分别经由注入的 DSH_GATEWAY_BASE_URL 请求各自上游（inst1 走 ch1/p1Proxy CONNECT 隧道，inst2 直连）
    p1Proxy.resetStats();
    const r1 = await fetch(`${launch1.env.DSH_GATEWAY_BASE_URL}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${launch1.env.DSH_DECK_PLACEHOLDER_KEY}`,
      },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'g1' }] }),
    });
    expect(r1.status).toBe(200);
    expect(p1Proxy.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(p1Proxy.getStats().connectTargets).toContain(`127.0.0.1:${openAi1.port}`);
    expect(openAi1.getRequests()[0]?.apiKey).toBe('sk-test-t307-k1');

    p1Proxy.resetStats();
    const r2 = await fetch(`${launch2.env.DSH_GATEWAY_BASE_URL}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${launch2.env.DSH_DECK_PLACEHOLDER_KEY}`,
      },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'g2' }] }),
    });
    expect(r2.status).toBe(200);
    expect(p1Proxy.getStats().connections).toBe(0);
    expect(openAi2.getRequests()[0]?.apiKey).toBe('sk-test-t307-k2');
  });

  it('T3-08（D8+D9）：Junction 克隆立即可见运行时/插件 + 主端新增后按项同步至 copy 实例', async () => {
    const sandbox = await registerSandbox('t3-08');
    const usedPorts = new Set<number>();

    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'dsh-plugin-p1': '1.0.0' },
      skills: { 'skill-s1': '# S1\n' },
      includeIsolatedEntries: true,
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const j1 = await driver.invokeOk('instance:create', {
      name: 'Junction分身J1',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'direct',
    });
    const c1 = await driver.invokeOk('instance:create', {
      name: '独立副本分身C1',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const j1NodeModules = path.join(j1.dshHome, 'profiles', 'desktop', 'node_modules');
    const j1Runtimes = path.join(j1.dshHome, DSH_RUNTIMES_DIR);
    expect(fs.lstatSync(j1NodeModules).isSymbolicLink()).toBe(true);
    expect(fs.lstatSync(j1Runtimes).isSymbolicLink()).toBe(true);

    // 在沙箱主端动态新增插件 P2、技能 S2 与未勾选技能 skill-extra、以及运行时文件
    const primaryProfile = path.join(sandbox.primaryDshHome, 'profiles', 'desktop');
    const p2Dir = path.join(primaryProfile, 'node_modules', 'dsh-plugin-p2');
    fs.mkdirSync(p2Dir, { recursive: true });
    fs.writeFileSync(
      path.join(p2Dir, 'package.json'),
      JSON.stringify({ name: 'dsh-plugin-p2', version: '2.0.0' }, null, 2),
      'utf8',
    );
    const primaryPkg = JSON.parse(
      fs.readFileSync(path.join(primaryProfile, 'package.json'), 'utf8'),
    ) as {
      dependencies: Record<string, string>;
      dsh: { profile: { bundles: string[] } };
    };
    primaryPkg.dependencies['dsh-plugin-p2'] = '2.0.0';
    primaryPkg.dsh.profile.bundles.push('dsh-plugin-p2');
    fs.writeFileSync(
      path.join(primaryProfile, 'package.json'),
      JSON.stringify(primaryPkg, null, 2),
      'utf8',
    );

    const s2Dir = path.join(sandbox.primaryDshHome, 'skills', 'skill-s2');
    fs.mkdirSync(s2Dir, { recursive: true });
    fs.writeFileSync(path.join(s2Dir, 'SKILL.md'), '# S2\n', 'utf8');

    const extraSkillDir = path.join(sandbox.primaryDshHome, 'skills', 'skill-extra');
    fs.mkdirSync(extraSkillDir, { recursive: true });
    fs.writeFileSync(path.join(extraSkillDir, 'SKILL.md'), '# Extra\n', 'utf8');

    const addedRtFile = path.join(sandbox.primaryDshHome, DSH_RUNTIMES_DIR, 'added-rt.json');
    fs.writeFileSync(addedRtFile, JSON.stringify({ added: true }), 'utf8');

    // J1 通过 Junction 无需同步即可见新插件目录与运行时文件
    expect(
      fs.existsSync(path.join(j1.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-p2', 'package.json')),
    ).toBe(true);
    expect(fs.existsSync(path.join(j1.dshHome, DSH_RUNTIMES_DIR, 'added-rt.json'))).toBe(true);

    // C1 同步前不可见新插件与技能
    expect(
      fs.existsSync(path.join(c1.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-p2')),
    ).toBe(false);
    expect(fs.existsSync(path.join(c1.dshHome, 'skills', 'skill-s2'))).toBe(false);

    const diff = await driver.invokeOk('plugin:compare', {
      sourceInstanceId: 'primary',
      targetInstanceId: c1.id,
    });
    expect(diff.plugins.find((p) => p.name === 'dsh-plugin-p2')?.status).toBe('source_only');
    expect(diff.skills.find((s) => s.name === 'skill-s2')?.status).toBe('source_only');
    expect(diff.skills.find((s) => s.name === 'skill-extra')?.status).toBe('source_only');

    // 仅勾选 dsh-plugin-p2 与 skill-s2 按项同步到 C1
    const syncRes = await driver.invokeOk('plugin:sync', {
      sourceInstanceId: 'primary',
      targetInstanceId: c1.id,
      pluginNames: ['dsh-plugin-p2'],
      skillNames: ['skill-s2'],
      storageStrategy: 'copy',
      overwriteExisting: true,
    });
    expect(syncRes.ok).toBe(true);
    expect(syncRes.syncedPlugins).toContain('dsh-plugin-p2');
    expect(syncRes.syncedSkills).toContain('skill-s2');

    expect(
      fs.existsSync(path.join(c1.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-p2', 'package.json')),
    ).toBe(true);
    expect(fs.existsSync(path.join(c1.dshHome, 'skills', 'skill-s2', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(c1.dshHome, 'skills', 'skill-extra'))).toBe(false);

    // 校验 C1 package.json 依赖与 bundles 已同步更新，且二次 compare 状态转为 same
    const c1Pkg = JSON.parse(
      fs.readFileSync(path.join(c1.dshHome, 'profiles', 'desktop', 'package.json'), 'utf8'),
    ) as {
      dependencies: Record<string, string>;
      dsh: { profile: { bundles: string[] } };
    };
    expect(c1Pkg.dependencies['dsh-plugin-p2']).toBe('2.0.0');
    expect(c1Pkg.dsh.profile.bundles).toContain('dsh-plugin-p2');

    const diffAfterSync = await driver.invokeOk('plugin:compare', {
      sourceInstanceId: 'primary',
      targetInstanceId: c1.id,
    });
    expect(diffAfterSync.plugins.find((p) => p.name === 'dsh-plugin-p2')?.status).toBe('same');
    expect(diffAfterSync.skills.find((s) => s.name === 'skill-s2')?.status).toBe('same');
    expect(diffAfterSync.skills.find((s) => s.name === 'skill-extra')?.status).toBe('source_only');

    // 三层目录全量复核 8 项隔离条目
    for (const inst of [j1, c1]) {
      for (const isolated of DSH_ISOLATED_ENTRIES) {
        expect(fs.existsSync(path.join(inst.dshHome, isolated))).toBe(false);
        expect(fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', isolated))).toBe(false);
        expect(fs.existsSync(path.join(inst.userDataDir, isolated))).toBe(false);
      }
    }

    // 删除 Junction 实例 J1 绝不删除主端共享文件，且目标目录已彻底清理
    await driver.invokeOk('instance:delete', { id: j1.id, removeFiles: true });
    expect(fs.existsSync(j1.dshHome)).toBe(false);
    expect(fs.existsSync(path.join(p2Dir, 'package.json'))).toBe(true);
    expect(fs.existsSync(path.join(s2Dir, 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(addedRtFile)).toBe(true);
  });

  it('T3-09（D2+D9+D10）：Mihomo 变更 + DSH 启停 + Key 探活并发节流推流至渲染器', async () => {
    const sandbox = await registerSandbox('t3-09');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 't309-p1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.31', country: 'JP' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 't309-p2',
      egressBinding: { server: egress, identity: { ip: '198.51.100.32', country: 'SG' } },
    });

    openAi.setKeyBehavior('sk-test-t309-k1', {
      statusCode: 200,
      quotaHeaders: { limit: 100, used: 10, remaining: 90, reset: '2026-12-01T00:00:00Z' },
    });

    // 必须使用 headless: false 保证窗口可见，使 PushScheduler.canPush() 正常推送事件
    const driver = await launchTrackedDriver(sandbox, {
      headless: false,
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
      ]),
      saveToPool: true,
    });
    const chPort = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '推流通道',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: chPort,
      selectedNodeName: 'N1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    const provider = await driver.invokeOk('provider:upsert', {
      name: '推流供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-t309-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const instBase = await driver.invokeOk('instance:create', {
      name: '推流分身',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    await driver.invokeOk('mihomo:start');
    await delayMs(450);

    const events = await driver.subscribeEvents();
    await events.clearEvents();

    // 在渲染器挂载 console.error 与未捕获异常采集器，验证推流期间页面无任何报错或崩溃
    await driver.evaluate(() => {
      const w = window as unknown as {
        __e2eT309PageErrors?: string[];
        __e2eT309ConsoleErrors?: string[];
        __e2eT309ConsoleHooked?: boolean;
      };
      w.__e2eT309PageErrors = [];
      w.__e2eT309ConsoleErrors = [];
      window.addEventListener('error', (e) => w.__e2eT309PageErrors!.push(e.message));
      window.addEventListener('unhandledrejection', (e) => w.__e2eT309PageErrors!.push(String(e.reason)));
      if (!w.__e2eT309ConsoleHooked) {
        w.__e2eT309ConsoleHooked = true;
        const origErr = console.error.bind(console);
        console.error = (...args: unknown[]) => {
          w.__e2eT309ConsoleErrors!.push(args.map((a) => String(a)).join(' '));
          origErr(...args);
        };
      }
    });

    const t0 = Date.now();
    await Promise.all([
      driver.invokeOk('vpn:selectChannelNode', { channelId: ch1.id, nodeName: 'N2' }),
      (async () => {
        await driver.invokeOk('instance:start', { id: inst.id });
        await driver.invokeOk('instance:stop', inst.id);
      })(),
      (async () => {
        for (let i = 0; i < 5; i += 1) {
          await driver.invokeOk('key:probeQuota', {
            providerId: provider.id,
            keyId: k1.id,
            mode: 'models',
          });
        }
      })(),
    ]);

    await delayMs(1100);
    const collected = await waitForCondition(
      async () => {
        const ev = await events.getEvents();
        const hasAnyLogs =
          ev.logBatch.length >= 1 || ev.fullState.some((f) => f.recentLogs.length > 0);
        if (ev.stateTick.length >= 1 && hasAnyLogs) return ev;
        return null;
      },
      { message: '等待节流推流 stateTick 与日志推送超时' },
    );
    const t1 = Date.now();

    const maxExpectedTicks = Math.ceil((t1 - t0) / 550) + 2;
    expect(collected.stateTick.length).toBeGreaterThanOrEqual(1);
    expect(collected.stateTick.length).toBeLessThanOrEqual(maxExpectedTicks);

    for (const tick of collected.stateTick) {
      const raw = tick as unknown as Record<string, unknown>;
      expect(raw.clashProxies).toBeUndefined();
      expect(raw.recentLogs).toBeUndefined();
      expect(raw.keys).toBeUndefined();
      expect(raw.providers).toBeUndefined();
    }

    const lastTick: StateTickPayload = collected.stateTick[collected.stateTick.length - 1]!;
    expect(lastTick.mihomo.running).toBe(true);
    expect(lastTick.instanceRuntimes[inst.id]?.running).toBe(false);
    expect(lastTick.keyRuntimes[k1.id]?.limit).toBe(100);
    expect(lastTick.channelRuntimes[ch1.id]).toBeDefined();
    expect(lastTick.channelRuntimes[ch1.id]?.egress?.ip).toBe('198.51.100.32');

    const rendererErrors = await driver.evaluate(() => {
      const w = window as unknown as {
        __e2eT309PageErrors?: string[];
        __e2eT309ConsoleErrors?: string[];
      };
      return {
        pageErrors: w.__e2eT309PageErrors ?? [],
        consoleErrors: w.__e2eT309ConsoleErrors ?? [],
      };
    });
    expect(rendererErrors.pageErrors).toEqual([]);
    expect(rendererErrors.consoleErrors).toEqual([]);

    // selectChannelNode 触发的 fullState 会将当时已落盘的 recentLogs 合并推送并去重，合并校验渲染器收到的全量推送日志
    const allPushedLogs: DiagnosticLogEntry[] = [
      ...collected.logBatch.flat(),
      ...collected.fullState.flatMap((f) => f.recentLogs),
    ];
    expect(allPushedLogs.some((l) => l.source === 'dsh')).toBe(true);
    expect(allPushedLogs.some((l) => l.source === 'probe')).toBe(true);
  });

  it('T3-10（D8+D10）：主桌面端接管 + isPrimary 启动网关 + Win32 置顶 + .lnk + 字节级还原', { timeout: 45000 }, async () => {
    const sandbox = await registerSandbox('t3-10');
    const usedPorts = new Set<number>();
    const openAi = await createMockOpenAiServer(sandbox);
    const launchLogPath = path.join(sandbox.logsDir, 't310-winforms.log');
    const winFormsExe = buildWinFormsDshStubExe(sandbox, launchLogPath);

    const seeded = seedCompletePrimaryDshHome(sandbox, { includeIsolatedEntries: true });
    const origPatchSha = sha256File(seeded.cordisPatchPath);
    const credPath = path.join(sandbox.primaryDshHome, '.credentials.yaml');
    const sessionPath = path.join(sandbox.primaryDshHome, 'sessions', 'secret-session.json');
    const origCredSha = sha256File(credPath);
    const origSessionSha = sha256File(sessionPath);

    // 首次启动创建基础设置与供应商/Key，然后退出并在沙箱 config.json 预置 isPrimary: true 实例
    const driver1 = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver1, sandbox, { usedPorts, dshExe: winFormsExe });
    const provider = await driver1.invokeOk('provider:upsert', {
      name: '主端供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver1.invokeOk('key:upsert', {
      providerId: provider.id,
      name: '主端Key',
      key: 'sk-test-t310-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    await driver1.quitCleanly();

    const primaryGwPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    const configPath = path.join(sandbox.dataDir, 'config.json');
    const diskConfig = JSON.parse(fs.readFileSync(configPath, 'utf8')) as {
      instances: DshInstance[];
    };
    diskConfig.instances.push({
      id: 'primary',
      index: 0,
      name: '主桌面端',
      isPrimary: true,
      dshHome: sandbox.primaryDshHome,
      userDataDir: sandbox.primaryUserDataDir,
      createMode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      gatewayHost: '127.0.0.1',
      gatewayPort: primaryGwPort,
      proxyMode: 'direct',
      autoBypassSystemProxy: true,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
      syncPrimaryProfile: false,
      colorBadge: '#2EA8E6',
      createdAt: Date.now(),
    });
    fs.writeFileSync(configPath, JSON.stringify(diskConfig, null, 2), 'utf8');

    const driver2 = await launchTrackedDriver(sandbox, { headless: false });

    const takeoverRes = await driver2.invokeOk('dsh:takeoverPrimary', true);
    expect(takeoverRes.backedUp).toBe(true);
    expect(takeoverRes.takenOver).toBe(true);

    const backupPath = `${seeded.cordisPatchPath}${DSH_PRIMARY_BACKUP_SUFFIX}`;
    expect(fs.existsSync(backupPath)).toBe(true);
    expect(sha256File(backupPath)).toBe(origPatchSha);

    const rt = await driver2.invokeOk('instance:start', { id: 'primary' });
    expect(rt.mainPid).toBeGreaterThan(0);
    sandbox.trackProcess(rt.mainPid!);

    await waitForCondition(() => (fs.existsSync(launchLogPath) ? true : null), {
      timeoutMs: 10000,
      message: '等待主端 WinForms DSH 窗口就绪超时',
    });

    const gwResp = await fetch(`${rt.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'primary' }] }),
    });
    expect(gwResp.status).toBe(200);

    const focusRes = await driver2.invokeOk('instance:focusWindow', 'primary');
    expect(typeof focusRes.hwnd).toBe('number');
    expect(focusRes.hwnd!).toBeGreaterThan(0);
    if (!focusRes.ok) {
      expect(focusRes.reason ?? '').toContain('前台锁定');
    }

    const lnkRes = await driver2.invokeOk('instance:createDesktopShortcut', 'primary');
    expect(lnkRes.ok).toBe(true);
    expect(lnkRes.path.startsWith(path.resolve(sandbox.desktopDir))).toBe(true);
    const lnkInfo = await readShortcutViaElectron(sandbox, lnkRes.path);
    expect(lnkInfo.args).toContain('--launch-instance=primary');
    expect(fs.existsSync(lnkInfo.target)).toBe(true);

    await driver2.invokeOk('instance:stop', 'primary');
    const restoreRes = await driver2.invokeOk('dsh:takeoverPrimary', false);
    expect(restoreRes.backedUp).toBe(false);
    expect(restoreRes.takenOver).toBe(false);

    expect(fs.existsSync(backupPath)).toBe(false);
    expect(sha256File(seeded.cordisPatchPath)).toBe(origPatchSha);
    expect(sha256File(credPath)).toBe(origCredSha);
    expect(sha256File(sessionPath)).toBe(origSessionSha);

    const ovEnd = await driver2.invokeOk('app:getOverview');
    expect(ovEnd.instances.find((i) => i.id === 'primary')?.syncPrimaryProfile).toBe(false);
  });

  it('T3-11（D3+D6+D7）：链式住宅代理长流式请求诊断与慢请求精确归因', { timeout: 45000 }, async () => {
    const sandbox = await registerSandbox('t3-11');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    // 初始保持快速以便 guardChannelBeforeStart 出口探测迅速完成，发起流式请求前再注入双跳 4200ms 延迟
    const frontProxy = await proxyCluster.createHttpProxy({ name: 't311-front' });
    const exitProxy = await proxyCluster.createSocks5Proxy({
      name: 't311-exit',
      username: 'u11',
      password: 'p11',
      egressBinding: { server: egress, identity: { ip: '198.51.100.111', country: 'US' } },
    });

    openAi.setKeyBehavior('sk-test-t311-k1', {
      statusCode: 200,
      sseChunks: ['chunk-1', 'chunk-2', 'chunk-3'],
      chunkDelayMs: 20,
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
      yamlText: buildNodeYaml([{ name: 'Front11', type: 'http', server: frontProxy.host, port: frontProxy.port }]),
      saveToPool: true,
    });
    const resProxy = await driver.invokeOk('residential:upsert', {
      name: 'R11',
      protocol: 'socks5',
      host: exitProxy.host,
      port: exitProxy.port,
      username: 'u11',
      password: 'p11',
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '慢链式通道',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'Front11',
      chainedResidentialId: resProxy.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '慢请求供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      timeoutMs: 30000,
      streamIdleTimeoutMs: 30000,
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K11',
      key: 'sk-test-t311-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    const instBase = await driver.invokeOk('instance:create', {
      name: '慢链式实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    await driver.invokeOk('mihomo:start');
    const rt = await driver.invokeOk('instance:start', { id: inst.id });

    // 启动实例后注入双跳各 4200ms（总 >= 8400ms > 8000ms 慢请求阈值，同时规避 FakeMihomo 单跳 5000ms 握手超时）
    frontProxy.setDelayMs(4200);
    exitProxy.setDelayMs(4200);
    frontProxy.resetStats();
    exitProxy.resetStats();

    const resp = await fetch(`${rt.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 'slow-chain' }] }),
    });
    expect(resp.status).toBe(200);
    const sseBody = await resp.text();
    expect(sseBody).toContain('chunk-1');
    expect(sseBody).toContain('chunk-3');
    expect(sseBody).toContain('data: [DONE]');

    expect(frontProxy.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitProxy.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitProxy.getStats().authFailures).toBe(0);

    const slowLogs = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: inst.id,
      channelId: ch1.id,
      keyId: k1.id,
      slowOnly: true,
    });
    expect(slowLogs.total).toBe(1);
    const entry = slowLogs.items[0]!;
    expect(entry.slow).toBe(true);
    expect(entry.latencyMs!).toBeGreaterThanOrEqual(8000);
    expect(entry.instanceId).toBe(inst.id);
    expect(entry.channelId).toBe(ch1.id);
    expect(entry.providerId).toBe(provider.id);
    expect(entry.keyId).toBe(k1.id);
    expect(entry.statusCode).toBe(200);

    const series = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '1h',
      instanceId: inst.id,
    });
    const reqs = series.reduce((a, b) => a + b.requests, 0);
    const succ = series.reduce((a, b) => a + b.successes, 0);
    const nonZero = series.find((b) => b.requests > 0);
    expect(reqs).toBe(1);
    expect(succ).toBe(1);
    expect(nonZero?.avgLatencyMs ?? 0).toBeGreaterThanOrEqual(8000);
  });

  it('T3-12（D4+D10）：instance:startAll 在 strict 护栏下按序启动并精确拦截撞 IP 实例', async () => {
    const sandbox = await registerSandbox('t3-12');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 't312-p1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.77', country: 'US' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 't312-p2',
      egressBinding: { server: egress, identity: { ip: '198.51.100.77', country: 'US' } },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
      ipCollisionGuard: 'strict',
      autoProbeEgressOnStart: true,
    });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'N1', type: 'http', server: p1.host, port: p1.port },
        { name: 'N2', type: 'http', server: p2.host, port: p2.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'CH1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'CH2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'N2',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const i1Base = await driver.invokeOk('instance:create', {
      name: '实例1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
    });
    const inst1 = await driver.invokeOk('instance:update', {
      id: i1Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const i2Base = await driver.invokeOk('instance:create', {
      name: '实例2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch2.id,
    });
    const inst2 = await driver.invokeOk('instance:update', {
      id: i2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    // 注意：startAll 前绝不提前探测 ch2，确保按顺序 inst1 成功、inst2 碰撞被阻断
    await driver.invokeOk('mihomo:start');
    const results = await driver.invokeOk('instance:startAll');
    expect(results.length).toBe(2);

    const res1 = results.find((r) => r.id === inst1.id);
    const res2 = results.find((r) => r.id === inst2.id);
    expect(res1).toEqual({ id: inst1.id, ok: true });
    expect(res2?.ok).toBe(false);
    expect(res2?.error ?? '').toContain('IP 碰撞');

    const launches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 1 ? list : null;
      },
      { message: '等待实例1 FakeDsh 启动落盘超时' },
    );
    await delayMs(200);
    expect(fakeDsh.getLaunches().length).toBe(1);
    expect(launches[0]?.env.DSH_HOME).toBe(inst1.dshHome);

    const ov = await driver.invokeOk('app:getOverview');
    expect(ov.instanceRuntimes[inst1.id]?.running).toBe(true);
    expect(ov.instanceRuntimes[inst1.id]?.gatewayListening).toBe(true);
    expect(ov.instanceRuntimes[inst2.id]?.running).toBe(false);
    expect(ov.instanceRuntimes[inst2.id]?.gatewayListening).toBe(false);
    expect(ov.instanceRuntimes[inst2.id]?.ipDuplicate).toBe(true);

    const errLogs = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: inst2.id,
      onlyErrors: true,
    });
    expect(errLogs.total).toBeGreaterThanOrEqual(1);
  });

  it('T3-13（D2+D4+D9）：运行中实例所绑通道掉线切备后，实例与网关无需重启无缝续传', async () => {
    const sandbox = await registerSandbox('t3-13');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 't313-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.51', country: 'US' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 't313-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.52', country: 'US' } },
    });

    openAi.setKeyBehavior('sk-test-t313-k1', {
      statusCode: 200,
      chatContent: 't313-nonstream-ok',
      sseChunks: ['t313-stream-1', 't313-stream-2'],
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress),
        DSH_DECK_FAILOVER_TIMING: JSON.stringify({
          nodeCooldownMs: 5000,
          minSwitchIntervalMs: 200,
          degradedBackoffMs: 500,
          delayThresholdMs: 3000,
        }),
      },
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
      ]),
      saveToPool: true,
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '无缝切备通道',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'N1',
      fallbackNodeNames: ['N2'],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 2,
    });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '无缝供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-t313-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const instBase = await driver.invokeOk('instance:create', {
      name: '不断开实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    await driver.invokeOk('mihomo:start');
    const rtBefore = await driver.invokeOk('instance:start', { id: inst.id });
    const pidBefore = rtBefore.mainPid!;
    const gwBefore = rtBefore.gatewayBaseUrl;
    await waitForCondition(
      () => (fakeDsh.getLaunches().length >= 1 ? true : null),
      { message: '等待实例启动写盘超时' },
    );

    // 首次请求走 N1 建立网关 ProxyAgent 连接缓存
    const warmResp = await fetch(`${gwBefore}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'warm' }] }),
    });
    expect(warmResp.status).toBe(200);
    expect(p1.getStats().connections).toBeGreaterThanOrEqual(1);

    // 切断 N1 触发连续 2 次失败切备至 N2
    p1.setDropConnections(true);
    for (let i = 0; i < 2; i += 1) {
      const failR = await fetch(`${gwBefore}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'drop' }] }),
      });
      expect(failR.status).toBe(502);
    }

    const ovAfterSwitch = await waitForCondition(
      async () => {
        const ov = await driver.invokeOk('app:getOverview');
        if (
          ov.vpnChannels.find((c) => c.id === ch1.id)?.selectedNodeName === 'N2' &&
          ov.channelRuntimes[ch1.id]?.failoverState === 'healthy'
        ) {
          return ov;
        }
        return null;
      },
      { timeoutMs: 12000, message: '等待运行时掉线切备到 N2 超时' },
    );

    const rtAfter = ovAfterSwitch.instanceRuntimes[inst.id]!;
    expect(rtAfter.mainPid).toBe(pidBefore);
    expect(rtAfter.running).toBe(true);
    expect(rtAfter.gatewayListening).toBe(true);
    expect(rtAfter.gatewayBaseUrl).toBe(gwBefore);
    expect(isPidAlive(pidBefore)).toBe(true);
    expect(fakeDsh.getLaunches().length).toBe(1);

    p1.resetStats();
    p2.resetStats();

    // 不重启实例与网关，直接续发非流式与 SSE 流式请求
    const postNonStream = await fetch(`${gwBefore}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'after-1' }] }),
    });
    expect(postNonStream.status).toBe(200);

    const postStream = await fetch(`${gwBefore}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 'after-2' }] }),
    });
    expect(postStream.status).toBe(200);
    const streamBody = await postStream.text();
    expect(streamBody).toContain('t313-stream-1');
    expect(streamBody).toContain('data: [DONE]');

    expect(p2.getStats().connections).toBeGreaterThanOrEqual(2);
    expect(p1.getStats().connections).toBe(0);
  });

  it('T3-14（D5+D7+D10）：多上游/多 Key/多通道/多实例完整持久化 + 关窗入托盘退出重启全恢复', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t3-14');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi1 = await createMockOpenAiServer(sandbox);
    const openAi2 = await createMockOpenAiServer(sandbox);

    const keySecrets = [
      'sk-test-t314-k1',
      'sk-test-t314-k2',
      'sk-test-t314-k3',
      'sk-test-t314-k4',
    ];
    for (const sec of keySecrets) {
      openAi1.setKeyBehavior(sec, {
        statusCode: 200,
        quotaHeaders: { limit: 100, used: 10, remaining: 90, reset: '2026-12-01T00:00:00Z' },
      });
      openAi2.setKeyBehavior(sec, {
        statusCode: 200,
        quotaHeaders: { limit: 200, used: 40, remaining: 160, reset: '2026-12-01T00:00:00Z' },
      });
    }

    const driver1 = await launchTrackedDriver(sandbox, { headless: false });
    const pid1 = driver1.pid;
    await initIsolatedSettings(driver1, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
      closeToTray: true,
    });

    await driver1.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'NodeA', type: 'http', server: '127.0.0.1', port: 18011 },
        { name: 'NodeB', type: 'http', server: '127.0.0.1', port: 18012 },
      ]),
      saveToPool: true,
    });
    const ch1 = await driver1.invokeOk('vpn:upsertChannel', {
      name: '持久通道1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: await allocateSafeFreePort('127.0.0.2', usedPorts),
      selectedNodeName: 'NodeA',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    const ch2 = await driver1.invokeOk('vpn:upsertChannel', {
      name: '持久通道2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: await allocateSafeFreePort('127.0.0.3', usedPorts),
      selectedNodeName: 'NodeB',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const p1 = await driver1.invokeOk('provider:upsert', {
      name: '持久上游1',
      baseUrl: openAi1.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const p2 = await driver1.invokeOk('provider:upsert', {
      name: '持久上游2',
      baseUrl: openAi2.v1BaseUrl,
      models: [{ id: 'deepseek-reasoner', name: 'DeepSeek Reasoner' }],
      defaultModel: 'deepseek-reasoner',
      enabled: true,
    });

    const k1 = await driver1.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K1',
      key: keySecrets[0]!,
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver1.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K2',
      key: keySecrets[1]!,
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    const k3 = await driver1.invokeOk('key:upsert', {
      providerId: p2.id,
      name: 'K3',
      key: keySecrets[2]!,
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k4 = await driver1.invokeOk('key:upsert', {
      providerId: p2.id,
      name: 'K4',
      key: keySecrets[3]!,
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const i1Base = await driver1.invokeOk('instance:create', {
      name: '持久实例1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: p1.id,
      keyScheduleMode: 'failover',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id, k2.id],
    });
    const inst1 = await driver1.invokeOk('instance:update', {
      id: i1Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const i2Base = await driver1.invokeOk('instance:create', {
      name: '持久实例2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: p2.id,
      keyScheduleMode: 'round_robin',
      keyPoolIds: [k3.id, k4.id],
    });
    const inst2 = await driver1.invokeOk('instance:update', {
      id: i2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const rt1 = await driver1.invokeOk('instance:start', { id: inst1.id });
    const rt2 = await driver1.invokeOk('instance:start', { id: inst2.id });

    // 制造成功请求 + 429 切备冷却请求
    openAi1.enqueueKeyBehavior(keySecrets[0]!, [{ statusCode: 429 }]);
    const rA = await fetch(`${rt1.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'p1' }] }),
    });
    expect(rA.status).toBe(200);

    for (let i = 0; i < 2; i += 1) {
      const rB = await fetch(`${rt2.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-reasoner', messages: [{ role: 'user', content: `p2-${i}` }] }),
      });
      expect(rB.status).toBe(200);
    }

    const beforeOv = await driver1.invokeOk('app:getOverview');
    const before1h = await driver1.invokeOk('diagnostics:getUsageSeries', { range: '1h' });
    const beforeLogs = await driver1.invokeOk('diagnostics:queryLogs', { limit: 500 });

    // 先停实例与 Mihomo，关窗入托盘确认常驻，再完全退出
    await driver1.invokeOk('instance:stopAll');
    await driver1.invokeOk('mihomo:stop');
    await driver1.closeMainWindow();
    expect((await driver1.getTargets()).pages.length).toBe(0);
    expect(isPidAlive(pid1)).toBe(true);

    // 模拟二次拉起唤醒窗口后安全退出
    const wakeChild = spawn(
      resolveElectronExecutable(),
      [path.resolve(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs'), `--user-data-dir=${sandbox.electronUserData}`],
      { cwd: PROJECT_ROOT_DIR, env: buildIsolatedEnv(sandbox), stdio: 'ignore' },
    );
    if (wakeChild.pid) sandbox.trackProcess(wakeChild.pid);
    await driver1.reconnectPageTarget(10000);
    await driver1.waitForDeckReady(10000);
    if (wakeChild.pid && isPidAlive(wakeChild.pid)) killProcessTree(wakeChild.pid);

    await driver1.quitCleanly();
    expect(driver1.hasExited()).toBe(true);
    expect(isPidAlive(pid1)).toBe(false);

    // 磁盘级校验：4 个 JSON 存在且零 .tmp 残留
    for (const fileName of ['config.json', 'runtime-state.json', 'usage-stats.json', 'diagnostic-logs.json']) {
      expect(fs.existsSync(path.join(sandbox.dataDir, fileName))).toBe(true);
    }
    const tmpFilesBefore = fs.readdirSync(sandbox.dataDir).filter((f) => f.includes('.tmp'));
    expect(tmpFilesBefore).toEqual([]);

    // 同沙箱重启应用验证全量恢复
    const driver2 = await launchTrackedDriver(sandbox, { headless: true });
    const afterOv = await driver2.invokeOk('app:getOverview');

    expect(afterOv.providers.map((p) => p.id).sort()).toEqual([p1.id, p2.id].sort());
    expect(afterOv.vpnChannels.map((c) => c.id).sort()).toEqual([ch1.id, ch2.id].sort());
    expect(afterOv.instances.map((i) => i.id).sort()).toEqual([inst1.id, inst2.id].sort());
    expect(afterOv.keys.length).toBe(4);

    // Overview JSON 绝不泄露明文 Key
    const ovJson = JSON.stringify(afterOv);
    for (const sec of keySecrets) {
      expect(ovJson).not.toContain(sec);
    }

    // key:reveal 均返回完整原始明文，且运行态统计完整留存
    const keyIds = [k1.id, k2.id, k3.id, k4.id];
    for (let idx = 0; idx < keyIds.length; idx += 1) {
      const rev = await driver2.invokeOk('key:reveal', keyIds[idx]!);
      expect(rev.key).toBe(keySecrets[idx]);
      const rtBeforeKey = beforeOv.keys.find((k) => k.id === keyIds[idx])!.runtime;
      const rtAfterKey = afterOv.keys.find((k) => k.id === keyIds[idx])!.runtime;
      expect(rtAfterKey.totalRequests).toBe(rtBeforeKey.totalRequests);
      expect(rtAfterKey.successRequests).toBe(rtBeforeKey.successRequests);
      expect(rtAfterKey.errorRequests).toBe(rtBeforeKey.errorRequests);
      expect(rtAfterKey.inflight).toBe(0);
    }

    const after1h = await driver2.invokeOk('diagnostics:getUsageSeries', { range: '1h' });
    expect(after1h.reduce((a, b) => a + b.requests, 0)).toBe(
      before1h.reduce((a, b) => a + b.requests, 0),
    );
    expect(after1h.reduce((a, b) => a + b.successes, 0)).toBe(
      before1h.reduce((a, b) => a + b.successes, 0),
    );
    expect(after1h.reduce((a, b) => a + b.failures, 0)).toBe(
      before1h.reduce((a, b) => a + b.failures, 0),
    );

    const afterLogs = await driver2.invokeOk('diagnostics:queryLogs', { limit: 500 });
    expect(afterLogs.total).toBeGreaterThanOrEqual(beforeLogs.total);
    for (const oldItem of beforeLogs.items) {
      expect(afterLogs.items.some((n) => n.id === oldItem.id)).toBe(true);
    }

    await driver2.quitCleanly();
    const tmpFilesAfter = fs.readdirSync(sandbox.dataDir).filter((f) => f.includes('.tmp'));
    expect(tmpFilesAfter).toEqual([]);
  });
});
