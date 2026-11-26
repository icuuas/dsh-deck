/**
 * DSH Deck 端到端不透明盒测试 — Tier 4（真实应用场景端到端闭环，共 10 条：T4-01 ~ T4-10）
 *
 * 严格遵循：
 * - 仅导入 node:* / vitest / @shared/* / ./harness
 * - 全程使用 e2e/.sandbox/<label> 隔离沙箱与 allocateSafeFreePort 动态端口
 * - 严禁触碰真实 DSH 进程、旧版控制台及真实用户 .dsh 目录
 * - T4-08 严禁执行 npm run dist:win，仅对现有打包产物做只读与沙箱拉起校验
 */
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DSH_BASE_BUNDLES,
  DSH_ISOLATED_ENTRIES,
  DSH_PRIMARY_BACKUP_SUFFIX,
  DSH_RUNTIMES_DIR,
  DSH_SAFE_PROXY_BYPASS_LIST,
} from '@shared/constants';
import type { DshInstance } from '@shared/types';
import {
  allocateSafeFreePort,
  buildIsolatedEnv,
  buildSelfContainedMihomoStubExe,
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
  FORBIDDEN_PORTS,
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
): Promise<{ url: string; getHits: () => number }> {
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

/** 构造用于环境变量注入的本地 GitHub Release 地址配置 */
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

/** 创建带可控分块延迟的本地 GitHub Release 转发代理，确保下载稳定跨越 PushScheduler 120ms 节流窗口 */
async function startSlowGithubProxy(
  sandbox: E2ESandbox,
  ghSrv: {
    baseUrl: string;
    apiLatestUrl: string;
    releaseLatestUrl: string;
    expandedAssetsBaseUrl: string;
  },
  chunkDelayMs = 240,
): Promise<{
  baseUrl: string;
  apiLatestUrl: string;
  releaseLatestUrl: string;
  expandedAssetsBaseUrl: string;
}> {
  const upstreamBase = ghSrv.baseUrl;
  const upstreamUrl = new URL(upstreamBase);
  let proxyBaseUrl = '';
  const pendingTimers = new Set<ReturnType<typeof setTimeout>>();

  const srv = http.createServer((req, res) => {
    const forwardHeaders: Record<string, string | string[] | undefined> = {
      ...req.headers,
      host: upstreamUrl.host,
    };
    delete forwardHeaders['accept-encoding'];

    const proxyReq = http.request(
      {
        hostname: upstreamUrl.hostname,
        port: Number(upstreamUrl.port),
        method: req.method ?? 'GET',
        path: req.url ?? '/',
        headers: forwardHeaders,
      },
      (upstreamRes) => {
        const chunks: Buffer[] = [];
        upstreamRes.on('data', (chunk: Buffer) => chunks.push(chunk));
        upstreamRes.on('end', () => {
          const rawBody = Buffer.concat(chunks);
          const statusCode = upstreamRes.statusCode ?? 502;
          const outHeaders: Record<string, string | string[] | undefined> = { ...upstreamRes.headers };
          if (typeof outHeaders.location === 'string') {
            outHeaders.location = outHeaders.location.split(upstreamBase).join(proxyBaseUrl);
          }

          const ct = String(outHeaders['content-type'] ?? '').toLowerCase();
          const isTextOrJson =
            ct.includes('application/json') || ct.includes('text/html') || ct.includes('text/plain');
          const finalBody = isTextOrJson
            ? Buffer.from(rawBody.toString('utf8').split(upstreamBase).join(proxyBaseUrl), 'utf8')
            : rawBody;

          outHeaders['content-length'] = String(finalBody.length);
          delete outHeaders['transfer-encoding'];

          const reqPath = (req.url ?? '').split('?')[0];
          const shouldThrottleZip =
            statusCode === 200 && reqPath.endsWith('.zip') && finalBody.length > 1;

          res.socket?.setNoDelay(true);
          res.writeHead(statusCode, outHeaders);

          if (!shouldThrottleZip) {
            res.end(finalBody);
            return;
          }

          const splitAt = Math.max(1, Math.floor(finalBody.length / 2));
          res.write(finalBody.subarray(0, splitAt));
          const timer = setTimeout(() => {
            pendingTimers.delete(timer);
            if (!res.destroyed) {
              res.end(finalBody.subarray(splitAt));
            }
          }, chunkDelayMs);
          pendingTimers.add(timer);
          res.on('close', () => {
            if (pendingTimers.delete(timer)) {
              clearTimeout(timer);
            }
          });
        });
      },
    );
    proxyReq.on('error', (err) => {
      if (!res.headersSent) {
        res.statusCode = 502;
        res.end(String(err));
      } else if (!res.destroyed) {
        res.destroy(err);
      }
    });
    req.pipe(proxyReq);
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
    throw new Error('本地 GitHub Release 延迟转发代理启动失败');
  }
  proxyBaseUrl = `http://127.0.0.1:${addr.port}`;
  sandbox.trackCleanup(() => {
    for (const t of pendingTimers) {
      clearTimeout(t);
    }
    pendingTimers.clear();
    srv.closeAllConnections?.();
    return new Promise<void>((r) => srv.close(() => r()));
  });

  return {
    baseUrl: proxyBaseUrl,
    apiLatestUrl: ghSrv.apiLatestUrl.replace(upstreamBase, proxyBaseUrl),
    releaseLatestUrl: ghSrv.releaseLatestUrl.replace(upstreamBase, proxyBaseUrl),
    expandedAssetsBaseUrl: ghSrv.expandedAssetsBaseUrl.replace(upstreamBase, proxyBaseUrl),
  };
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

/** 递归收集目录下所有文件的相对路径与 SHA256 映射 */
function snapshotDirectoryHashes(rootDir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (curDir: string) => {
    if (!fs.existsSync(curDir)) return;
    const entries = fs.readdirSync(curDir, { withFileTypes: true });
    for (const ent of entries) {
      const abs = path.join(curDir, ent.name);
      const rel = path.relative(rootDir, abs).split(path.sep).join('/');
      if (ent.isDirectory()) {
        walk(abs);
      } else if (ent.isFile()) {
        out[rel] = sha256File(abs);
      }
    }
  };
  walk(rootDir);
  return out;
}

/** 解析 ICO 文件头部，校验魔数、目录表与图像数据字节边界 */
function parseIcoDimensions(buf: Buffer): Array<{ width: number; height: number }> {
  expect(buf.length).toBeGreaterThanOrEqual(6);
  const reserved = buf.readUInt16LE(0);
  const type = buf.readUInt16LE(2);
  const count = buf.readUInt16LE(4);
  expect(reserved).toBe(0);
  expect(type).toBe(1);
  expect(count).toBeGreaterThanOrEqual(1);
  expect(buf.length).toBeGreaterThanOrEqual(6 + count * 16);

  const dims: Array<{ width: number; height: number }> = [];
  for (let i = 0; i < count; i += 1) {
    const offset = 6 + i * 16;
    const w = buf.readUInt8(offset) || 256;
    const h = buf.readUInt8(offset + 1) || 256;
    const bytesInRes = buf.readUInt32LE(offset + 8);
    const imageOffset = buf.readUInt32LE(offset + 12);
    expect(bytesInRes).toBeGreaterThan(0);
    expect(imageOffset).toBeGreaterThanOrEqual(6 + count * 16);
    expect(imageOffset + bytesInRes).toBeLessThanOrEqual(buf.length);
    dims.push({ width: w, height: h });
  }
  return dims;
}

/** 编译带真实 Win32 窗口的 WinForms DSH 桩 */
function buildWinFormsDshStubExe(sandbox: E2ESandbox, launchRecordPath: string): string {
  const csPath = path.join(sandbox.tmpDir, 'winforms_dsh_t409.cs');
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
    form.Text = "DSH Deck T4 WinForms " + pid;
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

/** 启动打包产物 exe 并经由 CDP 验证 window.dshDeck 与 app:getAppInfo 后干净退出 */
async function smokeTestPackagedExecutable(
  sandbox: E2ESandbox,
  exePath: string,
  expectedDataDir: string,
  userDataDir: string,
  extraEnv?: Record<string, string | undefined>,
  startupTimeoutMs = 25000,
): Promise<void> {
  const child = spawn(
    exePath,
    ['--remote-debugging-port=0', `--user-data-dir=${userDataDir}`, '--headless'],
    {
      cwd: path.dirname(exePath),
      env: buildIsolatedEnv(sandbox, {
        DSH_DECK_DATA_DIR: expectedDataDir,
        ...(extraEnv ?? {}),
      }),
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  if (!child.pid) {
    throw new Error(`打包产物启动失败: ${exePath}`);
  }
  sandbox.trackProcess(child.pid);

  let stderrBuf = '';
  child.stderr?.on('data', (c: Buffer) => {
    stderrBuf += c.toString('utf8');
  });

  try {
    const devToolsActivePortPath = path.join(userDataDir, 'DevToolsActivePort');
    const dbgPort = await waitForCondition(
      () => {
        const m = stderrBuf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/);
        if (m) return Number(m[1]);
        if (fs.existsSync(devToolsActivePortPath)) {
          const firstLine = fs.readFileSync(devToolsActivePortPath, 'utf8').trim().split(/\r?\n/)[0];
          const p = Number(firstLine);
          if (Number.isInteger(p) && p > 0) return p;
        }
        return null;
      },
      { timeoutMs: startupTimeoutMs, message: `等待打包产物 DevTools 端口就绪超时: ${path.basename(exePath)}` },
    );
    expect(FORBIDDEN_PORTS.has(dbgPort)).toBe(false);

    const pageTarget = await waitForCondition(
      async () => {
        const resp = await fetch(`http://127.0.0.1:${dbgPort}/json/list`);
        if (!resp.ok) return null;
        const list = (await resp.json()) as Array<{
          type: string;
          url: string;
          webSocketDebuggerUrl?: string;
        }>;
        return (
          list.find(
            (t) =>
              t.type === 'page' &&
              !t.url.startsWith('devtools://') &&
              Boolean(t.webSocketDebuggerUrl),
          ) ?? null
        );
      },
      { timeoutMs: 15000, message: `等待打包产物页面就绪超时: ${path.basename(exePath)}` },
    );

    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl!);
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('打包产物 CDP WebSocket 连接超时')), 10000);
        ws.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
        ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('打包产物 CDP 连接失败')); }, { once: true });
      });

      let seq = 1;
      const cdpCall = (method: string, params: Record<string, unknown> = {}) =>
        new Promise<Record<string, unknown>>((resolve, reject) => {
          const id = seq++;
          const timer = setTimeout(() => {
            ws.removeEventListener('message', onMsg);
            reject(new Error(`打包产物 CDP ${method} 超时`));
          }, 10000);
          const onMsg = (ev: MessageEvent) => {
            const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data)) as {
              id?: number;
              result?: Record<string, unknown>;
              error?: { message?: string; code?: number };
            };
            if (msg.id !== id) return;
            clearTimeout(timer);
            ws.removeEventListener('message', onMsg);
            if (msg.error) reject(new Error(msg.error.message ?? String(msg.error.code)));
            else resolve(msg.result ?? {});
          };
          ws.addEventListener('message', onMsg);
          ws.send(JSON.stringify({ id, method, params }));
        });

      const evalPacked = async <T = unknown>(expression: string): Promise<T> => {
        const res = await cdpCall('Runtime.evaluate', {
          expression,
          awaitPromise: true,
          returnByValue: true,
        });
        const ex = res.exceptionDetails as { text?: string; exception?: { description?: string } } | undefined;
        if (ex) {
          throw new Error(`打包产物脚本异常: ${ex.exception?.description ?? ex.text ?? 'unknown'}`);
        }
        return (res.result as { value?: T } | undefined)?.value as T;
      };

      await cdpCall('Runtime.enable');
      await waitForCondition(
        async () => {
          const ready = await evalPacked<boolean>('Boolean(window.dshDeck) && document.readyState === "complete"');
          return ready ? true : null;
        },
        { timeoutMs: 12000, message: '打包产物 window.dshDeck 未就绪' },
      );

      const appInfo = await evalPacked<{
        ok: boolean;
        data?: { version: string; electron: string; node: string; dataDir: string };
      }>("window.dshDeck.invoke('app:getAppInfo')");
      expect(appInfo.ok).toBe(true);
      expect(appInfo.data?.version.length).toBeGreaterThan(0);
      expect(appInfo.data?.electron.length).toBeGreaterThan(0);
      expect(path.resolve(appInfo.data?.dataDir ?? '')).toBe(path.resolve(expectedDataDir));

      // 关闭 closeToTray 并触发 window.close() 校验干净退出
      await evalPacked(
        "window.dshDeck.invoke('app:updateSettings', { general: { closeToTray: false } })",
      );
      await evalPacked('window.close()');
    } finally {
      ws.close();
    }

    await waitForCondition(() => (!isPidAlive(child.pid!) ? true : null), {
      timeoutMs: 8000,
      message: `等待打包产物进程退出超时: ${path.basename(exePath)}`,
    });
  } finally {
    if (isPidAlive(child.pid)) {
      killProcessTree(child.pid);
    }
    sandbox.untrackProcess(child.pid);
  }
}

describe('Tier 4 — 真实应用场景端到端闭环测试（10 条：T4-01 ~ T4-10）', () => {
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

  it('T4-01：多分身严格隔离并发多开全链路闭环（clone+junction vs clean+copy+链式住宅）', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t4-01');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'dsh-plugin-a': '1.2.0', 'dsh-plugin-b': '2.0.0' },
      skills: { 'skill-a': '# A\n', 'skill-b': '# B\n' },
      includeIsolatedEntries: true,
    });

    const pA = await proxyCluster.createHttpProxy({
      name: 't401-node-a',
      injectHeader: { name: 'x-hop-a', value: 'ch-a' },
      egressBinding: { server: egress, identity: { ip: '198.51.100.11', country: 'JP' } },
    });
    const frontB = await proxyCluster.createHttpProxy({ name: 't401-front-b' });
    const exitB = await proxyCluster.createSocks5Proxy({
      name: 't401-exit-b',
      username: 'resU',
      password: 'resP#1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.12', country: 'US' } },
    });

    openAi.setKeyBehavior('sk-test-t401-k1', { statusCode: 200, sseChunks: ['A1', 'A2'] });
    openAi.setKeyBehavior('sk-test-t401-k2', { statusCode: 200, sseChunks: ['B1', 'B2'] });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
    });

    const detect = await driver.invokeOk('dsh:detect');
    expect(detect.found).toBe(true);
    expect(detect.primaryDshHomeExists).toBe(true);

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'NodeA', type: 'http', server: pA.host, port: pA.port },
        { name: 'FrontB', type: 'http', server: frontB.host, port: frontB.port },
      ]),
      saveToPool: true,
    });
    const resB = await driver.invokeOk('residential:upsert', {
      name: 'ResB',
      protocol: 'socks5',
      host: exitB.host,
      port: exitB.port,
      username: 'resU',
      password: 'resP#1',
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '通道A',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'NodeA',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: '通道B-链式',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'FrontB',
      chainedResidentialId: resB.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    await driver.invokeOk('mihomo:start');

    const provider = await driver.invokeOk('provider:upsert', {
      name: '多开供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-t401-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K2',
      key: 'sk-test-t401-k2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const workA = path.join(sandbox.workDir, 'workA');
    const workB = path.join(sandbox.workDir, 'workB');
    fs.mkdirSync(workA, { recursive: true });
    fs.mkdirSync(workB, { recursive: true });

    const instABase = await driver.invokeOk('instance:create', {
      name: '分身A',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
      colorBadge: '#22c55e',
      defaultWorkDir: workA,
    });
    const instA = await driver.invokeOk('instance:update', {
      id: instABase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const instBBase = await driver.invokeOk('instance:create', {
      name: '分身B',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch2.id,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k2.id,
      keyPoolIds: [k2.id],
      colorBadge: '#3b82f6',
      defaultWorkDir: workB,
    });
    const instB = await driver.invokeOk('instance:update', {
      id: instBBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    // 验证严格隔离与建库差异
    for (const inst of [instA, instB]) {
      for (const isolated of DSH_ISOLATED_ENTRIES) {
        expect(fs.existsSync(path.join(inst.dshHome, isolated))).toBe(false);
        expect(fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', isolated))).toBe(false);
        expect(fs.existsSync(path.join(inst.userDataDir, isolated))).toBe(false);
      }
    }
    expect(fs.lstatSync(path.join(instA.dshHome, 'profiles', 'desktop', 'node_modules')).isSymbolicLink()).toBe(true);
    expect(fs.lstatSync(path.join(instA.dshHome, DSH_RUNTIMES_DIR)).isSymbolicLink()).toBe(true);
    expect(fs.existsSync(path.join(instA.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-a', 'package.json'))).toBe(true);
    expect(fs.existsSync(path.join(instA.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-b', 'package.json'))).toBe(true);
    expect(fs.existsSync(path.join(instA.dshHome, 'skills', 'skill-a', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(instA.dshHome, 'skills', 'skill-b', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(instA.dshHome, '.agent-presets', 'default.json'))).toBe(true);
    expect(fs.existsSync(path.join(instA.dshHome, 'prompt-inject.md'))).toBe(true);
    const pkgB = JSON.parse(
      fs.readFileSync(path.join(instB.dshHome, 'profiles', 'desktop', 'package.json'), 'utf8'),
    ) as { dependencies: Record<string, string>; dsh: { profile: { bundles: string[] } } };
    expect(pkgB.dependencies).toEqual({});
    expect(pkgB.dsh.profile.bundles).toEqual([...DSH_BASE_BUNDLES]);
    expect(fs.existsSync(path.join(instB.dshHome, 'skills', 'skill-a'))).toBe(false);
    expect(fs.existsSync(path.join(instB.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-a'))).toBe(false);

    const startRes = await driver.invokeOk('instance:startAll');
    expect(startRes.every((r) => r.ok)).toBe(true);

    const launches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 2 ? list : null;
      },
      { message: '等待双分身 FakeDsh 启动写盘超时' },
    );

    const launchA = launches.find((l) => l.env.DSH_HOME === instA.dshHome)!;
    const launchB = launches.find((l) => l.env.DSH_HOME === instB.dshHome)!;
    expect(launchA.argv).toContain(`--proxy-server=http://127.0.0.2:${port1}`);
    expect(launchA.argv).toContain(`--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`);
    expect(launchA.argv.join(' ')).not.toContain(FORBIDDEN_LOOPBACK_MARKER);
    expect(path.resolve(launchA.cwd)).toBe(path.resolve(workA));
    expect(launchA.env.DSH_GATEWAY_BASE_URL).toBeTruthy();
    expect(launchA.env.DSH_DECK_PLACEHOLDER_KEY).toBeTruthy();

    expect(launchB.argv).toContain(`--proxy-server=http://127.0.0.3:${port2}`);
    expect(launchB.argv).toContain(`--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`);
    expect(launchB.argv.join(' ')).not.toContain(FORBIDDEN_LOOPBACK_MARKER);
    expect(path.resolve(launchB.cwd)).toBe(path.resolve(workB));

    // 并发经由各自网关发起流式 AI 请求
    pA.resetStats();
    frontB.resetStats();
    exitB.resetStats();
    const [resStreamA, resStreamB] = await Promise.all([
      fetch(`${launchA.env.DSH_GATEWAY_BASE_URL}/v1/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${launchA.env.DSH_DECK_PLACEHOLDER_KEY}`,
        },
        body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 'a' }] }),
      }),
      fetch(`${launchB.env.DSH_GATEWAY_BASE_URL}/v1/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${launchB.env.DSH_DECK_PLACEHOLDER_KEY}`,
        },
        body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 'b' }] }),
      }),
    ]);
    expect(resStreamA.status).toBe(200);
    expect(resStreamB.status).toBe(200);
    const [textA, textB] = await Promise.all([resStreamA.text(), resStreamB.text()]);
    expect(textA).toContain('A1');
    expect(textA).toContain('data: [DONE]');
    expect(textB).toContain('B1');
    expect(textB).toContain('data: [DONE]');

    expect(pA.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(pA.getStats().connectTargets).toContain(`127.0.0.1:${openAi.port}`);
    expect(frontB.getStats().connectTargets).toContain(`${exitB.host}:${exitB.port}`);
    expect(exitB.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitB.getStats().authFailures).toBe(0);
    expect(openAi.getRequests().some((r) => r.apiKey === 'sk-test-t401-k1')).toBe(true);
    expect(openAi.getRequests().some((r) => r.apiKey === 'sk-test-t401-k2')).toBe(true);

    // 分别生成桌面快捷方式并校验均位于沙箱隔离桌面目录内
    const lnkA = await driver.invokeOk('instance:createDesktopShortcut', instA.id);
    const lnkB = await driver.invokeOk('instance:createDesktopShortcut', instB.id);
    expect(lnkA.path.startsWith(path.resolve(sandbox.desktopDir))).toBe(true);
    expect(lnkB.path.startsWith(path.resolve(sandbox.desktopDir))).toBe(true);
    const infoA = await readShortcutViaElectron(sandbox, lnkA.path);
    const infoB = await readShortcutViaElectron(sandbox, lnkB.path);
    expect(infoA.args).toContain(`--launch-instance=${instA.id}`);
    expect(path.resolve(infoA.cwd)).toBe(path.resolve(workA));
    expect(infoB.args).toContain(`--launch-instance=${instB.id}`);
    expect(path.resolve(infoB.cwd)).toBe(path.resolve(workB));

    const ovBeforeStop = await driver.invokeOk('app:getOverview');
    const mihomoPidBeforeStop = ovBeforeStop.mihomo.pid!;
    expect(mihomoPidBeforeStop).toBeGreaterThan(0);

    await driver.invokeOk('instance:stopAll');
    await driver.invokeOk('mihomo:stop');
    const ovStopped = await driver.invokeOk('app:getOverview');
    expect(ovStopped.mihomo.running).toBe(false);
    expect(ovStopped.instanceRuntimes[instA.id]?.running).toBe(false);
    expect(ovStopped.instanceRuntimes[instA.id]?.gatewayListening).toBe(false);
    expect(ovStopped.instanceRuntimes[instB.id]?.running).toBe(false);
    expect(ovStopped.instanceRuntimes[instB.id]?.gatewayListening).toBe(false);
    expect(isPidAlive(launchA.pid)).toBe(false);
    expect(isPidAlive(launchA.workerPid)).toBe(false);
    expect(isPidAlive(launchB.pid)).toBe(false);
    expect(isPidAlive(launchB.workerPid)).toBe(false);
    expect(isPidAlive(mihomoPidBeforeStop)).toBe(false);
  });

  it('T4-02：出口撞 IP 严格阻断、多源降级、智能非撞选路与掉线自动切备闭环', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t4-02');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    // 模拟 4 源中前 2 源故障降级
    egress.setSourceBehavior('ip.sb', { failStatus: 500 });
    egress.setSourceBehavior('ipwho.is', { malformed: true });

    const p1 = await proxyCluster.createHttpProxy({
      name: 't402-p1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.10', country: 'JP' } },
    });
    const p2Collide = await proxyCluster.createHttpProxy({
      name: 't402-p2-collide',
      egressBinding: { server: egress, identity: { ip: '198.51.100.10', country: 'JP' } },
    });
    const p3Clean = await proxyCluster.createHttpProxy({
      name: 't402-p3-clean',
      egressBinding: { server: egress, identity: { ip: '198.51.100.20', country: 'SG' } },
    });
    const p4Backup = await proxyCluster.createHttpProxy({
      name: 't402-p4-backup',
      egressBinding: { server: egress, identity: { ip: '198.51.100.30', country: 'US' } },
    });

    openAi.setKeyBehavior('sk-test-t402-k1', { statusCode: 200, chatContent: 't402-ok' });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress),
        DSH_DECK_FAILOVER_TIMING: JSON.stringify({
          nodeCooldownMs: 5000,
          minSwitchIntervalMs: 150,
          degradedBackoffMs: 500,
          delayThresholdMs: 3000,
        }),
      },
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
        { name: 'N2Collide', type: 'http', server: p2Collide.host, port: p2Collide.port },
        { name: 'N3Clean', type: 'http', server: p3Clean.host, port: p3Clean.port },
        { name: 'N4Backup', type: 'http', server: p4Backup.host, port: p4Backup.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '稳态通道1',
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
      name: '备选通道2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'N2Collide',
      fallbackNodeNames: ['N2Collide', 'N3Clean', 'N4Backup'],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 2,
    });

    await driver.invokeOk('mihomo:start');

    const probe1 = await driver.invokeOk('vpn:probeChannelEgress', ch1.id);
    expect(probe1.egress.ok).toBe(true);
    expect(probe1.egress.ip).toBe('198.51.100.10');
    expect(['ipapi.co', 'ipify']).toContain(probe1.egress.source);

    // 尝试切往同 IP 节点必须被 strict 护栏拒绝
    const collideTry = await driver.invoke('vpn:selectChannelNode', {
      channelId: ch2.id,
      nodeName: 'N2Collide',
    });
    expect(collideTry.ok).toBe(false);
    if (!collideTry.ok) {
      expect(collideTry.error.code).toBe('IP_COLLISION');
    }

    // 一键智能非撞选路，跳过撞 IP 的 N2Collide 切换至 N3Clean (198.51.100.20)
    const nonCollide = await driver.invokeOk('vpn:selectNonCollidingFallback', ch2.id);
    expect(nonCollide.switched).toBe(true);
    expect(nonCollide.nodeName).toBe('N3Clean');
    expect(nonCollide.egress?.ip).toBe('198.51.100.20');

    const provider = await driver.invokeOk('provider:upsert', {
      name: 'T402供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-t402-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst2Base = await driver.invokeOk('instance:create', {
      name: '切备防撞实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch2.id,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
    });
    const inst2 = await driver.invokeOk('instance:update', {
      id: inst2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const rt2 = await driver.invokeOk('instance:start', { id: inst2.id });
    const okBefore = await fetch(`${rt2.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'ok' }] }),
    });
    expect(okBefore.status).toBe(200);
    expect(p3Clean.getStats().connections).toBeGreaterThanOrEqual(1);

    // 等待超过 minSwitchIntervalMs(150ms) 后再触发断连切备
    await delayMs(220);

    // 掐断 N3Clean 网络，触发连续 2 次失败后自动避开 N2Collide 切往 N4Backup (198.51.100.30)
    p3Clean.setDropConnections(true);
    for (let i = 0; i < 2; i += 1) {
      const dropResp = await fetch(`${rt2.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'drop' }] }),
      });
      expect(dropResp.status).toBe(502);
    }

    let lastCh2Debug = '';
    const ovAfter = await waitForCondition(
      async () => {
        const ov = await driver.invokeOk('app:getOverview');
        const c = ov.vpnChannels.find((x) => x.id === ch2.id);
        const cRt = ov.channelRuntimes[ch2.id];
        lastCh2Debug = `selected=${c?.selectedNodeName}, state=${cRt?.failoverState}, failures=${cRt?.consecutiveFailures}, reason=${cRt?.lastSwitchReason ?? ''}`;
        if (c?.selectedNodeName === 'N4Backup' && cRt?.failoverState === 'healthy') {
          return ov;
        }
        return null;
      },
      {
        timeoutMs: 12000,
        message: '等待通道 2 掉线自动切备至 N4Backup 超时',
      },
    ).catch((err: unknown) => {
      throw new Error(`${err instanceof Error ? err.message : String(err)} [${lastCh2Debug}]`);
    });

    expect(ovAfter.channelRuntimes[ch2.id]?.egress?.ip).toBe('198.51.100.30');
    expect(ovAfter.channelRuntimes[ch2.id]?.lastSwitchReason ?? '').toContain('N3Clean -> N4Backup');

    p4Backup.resetStats();
    const okAfter = await fetch(`${rt2.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'recovered' }] }),
    });
    expect(okAfter.status).toBe(200);
    expect(p4Backup.getStats().connections).toBeGreaterThanOrEqual(1);

    const logs = await driver.invokeOk('diagnostics:queryLogs', { channelId: ch2.id });
    expect(logs.items.some((l) => l.message.includes('切备') || l.message.includes('N4Backup'))).toBe(true);
  });

  it('T4-03：主桌面端无损备份接管、重复幂等、网关工作与一键字节级还原闭环', { timeout: 45000 }, async () => {
    const sandbox = await registerSandbox('t4-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);

    const seeded = seedCompletePrimaryDshHome(sandbox, { includeIsolatedEntries: true });
    // 补充嵌套历史会话与存储文件校验零改动
    const nestedHistPath = path.join(sandbox.primaryDshHome, 'sessions', 'hist-1.json');
    fs.writeFileSync(nestedHistPath, JSON.stringify({ sessionId: 'hist-1', messages: ['hello'] }), 'utf8');
    const storagesKvPath = path.join(sandbox.primaryDshHome, 'storages', 'kv.json');
    fs.writeFileSync(storagesKvPath, JSON.stringify({ kv: 'keep-intact' }), 'utf8');

    const origPatchSha = sha256File(seeded.cordisPatchPath);
    const origCredSha = sha256File(path.join(sandbox.primaryDshHome, '.credentials.yaml'));
    const origHistSha = sha256File(nestedHistPath);
    const origKvSha = sha256File(storagesKvPath);

    openAi.setKeyBehavior('sk-test-t403-k1', { statusCode: 200, chatContent: 'primary-gw-ok' });

    const driver1 = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver1, sandbox, { usedPorts, dshExe: fakeDsh.exePath });
    const provider = await driver1.invokeOk('provider:upsert', {
      name: '主端上游',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver1.invokeOk('key:upsert', {
      providerId: provider.id,
      name: '主端Key',
      key: 'sk-test-t403-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    await driver1.quitCleanly();

    const primaryGwPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    const cfgPath = path.join(sandbox.dataDir, 'config.json');
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { instances: DshInstance[] };
    cfg.instances.push({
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
    fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), 'utf8');

    const driver2 = await launchTrackedDriver(sandbox, { headless: true });
    const detectBefore = await driver2.invokeOk('dsh:detect');
    expect(detectBefore.found).toBe(true);
    expect(detectBefore.primaryDshHomeExists).toBe(true);
    expect(detectBefore.primaryBackedUp).toBe(false);
    expect(detectBefore.primaryTakenOver).toBe(false);

    const backupPath = `${seeded.cordisPatchPath}${DSH_PRIMARY_BACKUP_SUFFIX}`;

    const tk1 = await driver2.invokeOk('dsh:takeoverPrimary', true);
    expect(tk1.backedUp).toBe(true);
    expect(tk1.takenOver).toBe(true);
    expect(sha256File(backupPath)).toBe(origPatchSha);
    expect(fs.readFileSync(seeded.cordisPatchPath, 'utf8')).toContain(`http://127.0.0.1:${primaryGwPort}/v1`);

    // 重复接管绝不覆盖原始备份
    const tk2 = await driver2.invokeOk('dsh:takeoverPrimary', true);
    expect(tk2.backedUp).toBe(true);
    expect(tk2.takenOver).toBe(true);
    expect(sha256File(backupPath)).toBe(origPatchSha);

    const rt = await driver2.invokeOk('instance:start', { id: 'primary' });
    const launches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 1 ? list : null;
      },
      { message: '等待主端 FakeDsh 写盘超时' },
    );
    expect(launches[0]?.env.DSH_HOME).toBe(sandbox.primaryDshHome);
    expect(launches[0]?.env.DSH_GATEWAY_BASE_URL).toBe(rt.gatewayBaseUrl);

    const gwResp = await fetch(`${rt.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(gwResp.status).toBe(200);
    const body = (await gwResp.json()) as { choices: Array<{ message: { content: string } }> };
    expect(body.choices[0]?.message.content).toBe('primary-gw-ok');

    await driver2.invokeOk('instance:stop', 'primary');
    const restore = await driver2.invokeOk('dsh:takeoverPrimary', false);
    expect(restore.backedUp).toBe(false);
    expect(restore.takenOver).toBe(false);

    expect(fs.existsSync(backupPath)).toBe(false);
    expect(sha256File(seeded.cordisPatchPath)).toBe(origPatchSha);
    expect(sha256File(path.join(sandbox.primaryDshHome, '.credentials.yaml'))).toBe(origCredSha);
    expect(sha256File(nestedHistPath)).toBe(origHistSha);
    expect(sha256File(storagesKvPath)).toBe(origKvSha);
  });

  it('T4-04：多上游 Key 池三模式切换、闪电查额度、20 并发流式压测与重启趋势留存闭环', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t4-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi1 = await createMockOpenAiServer(sandbox);
    const openAi2 = await createMockOpenAiServer(sandbox);

    openAi1.setKeyBehavior('sk-test-t404-k1', {
      statusCode: 200,
      quotaHeaders: { limit: 200, used: 20, remaining: 180, reset: '2026-12-01T00:00:00Z' },
      sseChunks: ['k1-ok'],
    });
    openAi1.setKeyBehavior('sk-test-t404-k2', {
      statusCode: 200,
      quotaHeaders: null,
      sseChunks: ['k2-ok'],
    });
    openAi1.setKeyBehavior('sk-test-t404-k3', {
      statusCode: 200,
      quotaHeaders: { limit: 150, used: 10, remaining: 140, reset: '2026-12-01T00:00:00Z' },
      sseChunks: ['k3-ok'],
    });
    openAi2.setKeyBehavior('sk-test-t404-k4', {
      statusCode: 200,
      quotaHeaders: { limit: 300, used: 30, remaining: 270, reset: '2026-12-01T00:00:00Z' },
      chatContent: 'ok-p2-k4',
    });

    const driver1 = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver1, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const p1 = await driver1.invokeOk('provider:upsert', {
      name: '供应商1',
      baseUrl: openAi1.v1BaseUrl,
      userAgent: 'Deck-UA-P1/1.0',
      customHeaders: { 'x-provider-tag': 'p1' },
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      timeoutMs: 30000,
      streamIdleTimeoutMs: 30000,
      enabled: true,
    });
    const p2 = await driver1.invokeOk('provider:upsert', {
      name: '供应商2',
      baseUrl: openAi2.v1BaseUrl,
      userAgent: 'Deck-UA-P2/2.0',
      customHeaders: { 'x-provider-tag': 'p2' },
      models: [{ id: 'deepseek-reasoner', name: 'DeepSeek Reasoner' }],
      defaultModel: 'deepseek-reasoner',
      timeoutMs: 30000,
      streamIdleTimeoutMs: 30000,
      enabled: true,
    });

    const k1 = await driver1.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K1',
      key: 'sk-test-t404-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver1.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K2',
      key: 'sk-test-t404-k2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    const k3 = await driver1.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K3',
      key: 'sk-test-t404-k3',
      rpm: 0,
      concurrency: 0,
      priority: 3,
      disabled: false,
    });
    const k4 = await driver1.invokeOk('key:upsert', {
      providerId: p2.id,
      name: 'K4',
      key: 'sk-test-t404-k4',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    const probes = await driver1.invokeOk('key:probeAll');
    expect(probes.length).toBe(4);
    expect(probes.find((r) => r.keyId === k1.id)?.quotaSupported).toBe(true);
    expect(probes.find((r) => r.keyId === k1.id)?.runtime.limit).toBe(200);
    expect(probes.find((r) => r.keyId === k2.id)?.ok).toBe(true);
    expect(probes.find((r) => r.keyId === k2.id)?.quotaSupported).toBe(false);
    expect(probes.find((r) => r.keyId === k3.id)?.quotaSupported).toBe(true);
    expect(probes.find((r) => r.keyId === k4.id)?.quotaSupported).toBe(true);

    const inst1Base = await driver1.invokeOk('instance:create', {
      name: '三模式压测实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: p1.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id, k2.id, k3.id],
    });
    const inst1 = await driver1.invokeOk('instance:update', {
      id: inst1Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const inst2Base = await driver1.invokeOk('instance:create', {
      name: '慢响应实例2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: p2.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k4.id,
      keyPoolIds: [k4.id],
    });
    const inst2 = await driver1.invokeOk('instance:update', {
      id: inst2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const rt1 = await driver1.invokeOk('instance:start', { id: inst1.id });
    const rt2 = await driver1.invokeOk('instance:start', { id: inst2.id });

    // 1. exclusive 模式：K1 返回 429 直接报错不切备
    openAi1.enqueueKeyBehavior('sk-test-t404-k1', [{ statusCode: 429 }]);
    const exclResp = await fetch(`${rt1.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'excl' }] }),
    });
    expect(exclResp.status).toBe(429);
    await driver1.invokeOk('key:resetRuntime', k1.id);

    // 2. failover 模式：K1=429, K2=401 无缝切到 K3 成功
    await driver1.invokeOk('instance:update', {
      id: inst1.id,
      patch: { keyScheduleMode: 'failover' },
    });
    openAi1.enqueueKeyBehavior('sk-test-t404-k1', [{ statusCode: 429 }]);
    openAi1.enqueueKeyBehavior('sk-test-t404-k2', [{ statusCode: 401 }]);
    openAi1.enqueueKeyBehavior('sk-test-t404-k3', [{ statusCode: 200, chatContent: 'failover-k3' }]);
    const failResp = await fetch(`${rt1.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'failover' }] }),
    });
    expect(failResp.status).toBe(200);
    const failData = (await failResp.json()) as { choices: Array<{ message: { content: string } }> };
    expect(failData.choices[0]?.message.content).toBe('failover-k3');

    await driver1.invokeOk('key:resetRuntime', k1.id);
    await driver1.invokeOk('key:resetRuntime', k2.id);

    // 3. round_robin 模式：20 并发流式请求平滑分担
    await driver1.invokeOk('instance:update', {
      id: inst1.id,
      patch: { keyScheduleMode: 'round_robin' },
    });
    openAi1.clearRequests();

    const concurrentPromises = Array.from({ length: 20 }, (_, i) =>
      fetch(`${rt1.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({
          model: 'deepseek-chat',
          stream: true,
          messages: [{ role: 'user', content: `rr-${i}` }],
        }),
      }).then(async (r) => {
        expect(r.status).toBe(200);
        const txt = await r.text();
        expect(txt).toContain('data: [DONE]');
      }),
    );

    // 同步发 1 个慢请求到实例 2
    openAi2.enqueueKeyBehavior('sk-test-t404-k4', [
      { statusCode: 200, delayMs: 8200, chatContent: 'slow-p2-k4' },
    ]);
    const slowPromise = fetch(`${rt2.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-reasoner', messages: [{ role: 'user', content: 'slow' }] }),
    }).then((r) => expect(r.status).toBe(200));

    await Promise.all([...concurrentPromises, slowPromise]);

    const rrReqs = openAi1.getRequests().filter((r) => r.path.includes('chat/completions'));
    expect(rrReqs.length).toBe(20);
    expect(rrReqs.filter((r) => r.apiKey === 'sk-test-t404-k1').length).toBeGreaterThanOrEqual(4);
    expect(rrReqs.filter((r) => r.apiKey === 'sk-test-t404-k2').length).toBeGreaterThanOrEqual(4);
    expect(rrReqs.filter((r) => r.apiKey === 'sk-test-t404-k3').length).toBeGreaterThanOrEqual(4);
    expect(rrReqs.every((r) => r.userAgent === 'Deck-UA-P1/1.0' && r.headers['x-provider-tag'] === 'p1')).toBe(true);
    expect(openAi2.getRequests().some((r) => r.userAgent === 'Deck-UA-P2/2.0' && r.headers['x-provider-tag'] === 'p2')).toBe(true);

    const ovBeforeRestart = await driver1.invokeOk('app:getOverview');
    for (const kView of ovBeforeRestart.keys) {
      expect(kView.runtime.inflight).toBe(0);
    }

    await driver1.invokeOk('instance:stopAll');
    await driver1.quitCleanly();

    // 重启后验证 1h / 24h / 7d 趋势与错误/慢日志 100% 留存
    const driver2 = await launchTrackedDriver(sandbox, { headless: true });
    const s1h = await driver2.invokeOk('diagnostics:getUsageSeries', { range: '1h' });
    const s24h = await driver2.invokeOk('diagnostics:getUsageSeries', { range: '24h' });
    const s7d = await driver2.invokeOk('diagnostics:getUsageSeries', { range: '7d' });
    expect(s1h.length).toBe(60);
    expect(s24h.length).toBe(24);
    expect(s7d.length).toBe(7);

    const sum1h = s1h.reduce((a, b) => a + b.requests, 0);
    const sum24h = s24h.reduce((a, b) => a + b.requests, 0);
    const sum7d = s7d.reduce((a, b) => a + b.requests, 0);
    expect(sum1h).toBeGreaterThanOrEqual(24);
    expect(sum24h).toBe(sum1h);
    expect(sum7d).toBe(sum1h);

    const slowLogs = await driver2.invokeOk('diagnostics:queryLogs', { slowOnly: true });
    expect(slowLogs.total).toBeGreaterThanOrEqual(1);
    const errLogs = await driver2.invokeOk('diagnostics:queryLogs', { onlyErrors: true });
    expect(errLogs.total).toBeGreaterThanOrEqual(3);
  });

  it('T4-05：跨实例插件与技能精准比对同步及 Junction 安全卸载闭环', async () => {
    const sandbox = await registerSandbox('t4-05');
    const usedPorts = new Set<number>();

    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: {
        'dsh-p1': '1.0.0',
        'dsh-p2': '2.0.0',
        'dsh-p3': '3.0.0',
        'dsh-p4': '4.0.0',
      },
      skills: {
        's1': '# Skill 1\n',
        's2': '# Skill 2\n',
        's3': '# Skill 3\n',
      },
      promptInjectContent: '<!-- 源端提示词 v2 -->\n',
      includeIsolatedEntries: true,
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const srcInst = await driver.invokeOk('instance:create', {
      name: '源实例',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const tgtInst = await driver.invokeOk('instance:create', {
      name: '目标实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    // 为目标实例预置：同版本 dsh-p1(1.0.0)、旧版本 dsh-p2(0.5.0) 及独有技能 tgt-unique
    const tgtProfile = path.join(tgtInst.dshHome, 'profiles', 'desktop');
    const tgtPkg = JSON.parse(fs.readFileSync(path.join(tgtProfile, 'package.json'), 'utf8')) as {
      dependencies: Record<string, string>;
      dsh: { profile: { bundles: string[] } };
    };
    tgtPkg.dependencies['dsh-p1'] = '1.0.0';
    tgtPkg.dependencies['dsh-p2'] = '0.5.0';
    tgtPkg.dsh.profile.bundles.push('dsh-p1', 'dsh-p2');
    fs.writeFileSync(path.join(tgtProfile, 'package.json'), JSON.stringify(tgtPkg, null, 2), 'utf8');

    for (const [n, v] of [['dsh-p1', '1.0.0'], ['dsh-p2', '0.5.0']] as const) {
      const pDir = path.join(tgtProfile, 'node_modules', n);
      fs.mkdirSync(pDir, { recursive: true });
      fs.writeFileSync(path.join(pDir, 'package.json'), JSON.stringify({ name: n, version: v }), 'utf8');
    }
    const tgtUniqueDir = path.join(tgtInst.dshHome, 'skills', 'tgt-unique');
    fs.mkdirSync(tgtUniqueDir, { recursive: true });
    fs.writeFileSync(path.join(tgtUniqueDir, 'SKILL.md'), '# Target Unique\n', 'utf8');

    const diff = await driver.invokeOk('plugin:compare', {
      sourceInstanceId: srcInst.id,
      targetInstanceId: tgtInst.id,
    });
    expect(diff.plugins.find((p) => p.name === 'dsh-p1')?.status).toBe('same');
    expect(diff.plugins.find((p) => p.name === 'dsh-p2')?.status).toBe('version_diff');
    expect(diff.plugins.find((p) => p.name === 'dsh-p3')?.status).toBe('source_only');
    expect(diff.plugins.find((p) => p.name === 'dsh-p4')?.status).toBe('source_only');
    expect(diff.skills.find((s) => s.name === 's1')?.status).toBe('source_only');
    expect(diff.skills.find((s) => s.name === 'tgt-unique')?.status).toBe('target_only');
    expect(diff.assets.some((a) => a.kind === 'prompt-inject' && a.inSource)).toBe(true);

    // 勾选同步 dsh-p2、dsh-p3、s1 与 prompt-inject
    const syncRes = await driver.invokeOk('plugin:sync', {
      sourceInstanceId: srcInst.id,
      targetInstanceId: tgtInst.id,
      pluginNames: ['dsh-p2', 'dsh-p3'],
      skillNames: ['s1'],
      syncAssets: ['prompt-inject'],
      storageStrategy: 'copy',
      overwriteExisting: true,
    });
    expect(syncRes.ok).toBe(true);
    expect(syncRes.syncedPlugins).toEqual(expect.arrayContaining(['dsh-p2', 'dsh-p3']));
    expect(syncRes.syncedSkills).toContain('s1');
    expect(syncRes.syncedAssets).toContain('prompt-inject');

    const updatedTgtPkg = JSON.parse(fs.readFileSync(path.join(tgtProfile, 'package.json'), 'utf8')) as {
      dependencies: Record<string, string>;
    };
    expect(updatedTgtPkg.dependencies['dsh-p2']).toBe('2.0.0');
    expect(updatedTgtPkg.dependencies['dsh-p3']).toBe('3.0.0');
    expect(updatedTgtPkg.dependencies['dsh-p4']).toBeUndefined();
    expect(fs.existsSync(path.join(tgtInst.dshHome, 'skills', 's1', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(tgtInst.dshHome, 'skills', 's2'))).toBe(false);
    expect(fs.existsSync(path.join(tgtInst.dshHome, 'skills', 's3'))).toBe(false);
    expect(fs.existsSync(path.join(tgtUniqueDir, 'SKILL.md'))).toBe(true);
    expect(fs.readFileSync(path.join(tgtInst.dshHome, 'prompt-inject.md'), 'utf8')).toContain('源端提示词 v2');

    // 尝试同步隔离条目必须被拒绝
    const isolatedReject = await driver.invoke('plugin:sync', {
      sourceInstanceId: srcInst.id,
      targetInstanceId: tgtInst.id,
      pluginNames: ['.credentials.yaml'],
      skillNames: [],
    });
    expect(isolatedReject.ok).toBe(false);

    // 创建 junction 实例并验证安全卸载绝不伤及主端文件
    const jInst = await driver.invokeOk('instance:create', {
      name: 'Junction安全卸载实例',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'direct',
    });
    expect(fs.lstatSync(path.join(jInst.dshHome, 'profiles', 'desktop', 'node_modules')).isSymbolicLink()).toBe(true);
    expect(fs.lstatSync(path.join(jInst.dshHome, DSH_RUNTIMES_DIR)).isSymbolicLink()).toBe(true);

    const beforePrimaryModules = snapshotDirectoryHashes(
      path.join(sandbox.primaryDshHome, 'profiles', 'desktop', 'node_modules'),
    );
    const beforePrimaryRuntimes = snapshotDirectoryHashes(
      path.join(sandbox.primaryDshHome, DSH_RUNTIMES_DIR),
    );

    await driver.invokeOk('instance:delete', { id: jInst.id, removeFiles: true });
    expect(fs.existsSync(jInst.dshHome)).toBe(false);
    expect(
      snapshotDirectoryHashes(path.join(sandbox.primaryDshHome, 'profiles', 'desktop', 'node_modules')),
    ).toEqual(beforePrimaryModules);
    expect(
      snapshotDirectoryHashes(path.join(sandbox.primaryDshHome, DSH_RUNTIMES_DIR)),
    ).toEqual(beforePrimaryRuntimes);
  });

  it('T4-06：零配置下载 Mihomo 官方内核 + 9 协议 + YAML + Base64 订阅 + 测速开箱闭环', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t4-06');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const subSrv = await createMockSubscriptionServer(sandbox);
    const targetSrv = await startLocalTargetServer(sandbox, 't4-06-outbox-ok');
    const proxyCluster = createMockProxyCluster(sandbox);

    const pSlow = await proxyCluster.createHttpProxy({
      name: 't406-sub-slow',
      delayMs: 180,
      egressBinding: { server: egress, identity: { ip: '198.51.100.61', country: 'JP' } },
    });
    const pFast = await proxyCluster.createHttpProxy({
      name: 't406-sub-fast',
      delayMs: 15,
      egressBinding: { server: egress, identity: { ip: '198.51.100.62', country: 'SG' } },
    });

    subSrv.setRoute('/base64-nodes', {
      base64: true,
      body: buildNodeYaml([
        { name: 'Sub-Slow', type: 'http', server: pSlow.host, port: pSlow.port },
        { name: 'Sub-Fast', type: 'http', server: pFast.host, port: pFast.port },
      ]),
    });

    const ghStubExe = buildSelfContainedMihomoStubExe(sandbox, 'v1.19.11');
    const ghSrv = await createMockGithubReleaseServer(sandbox, {
      tagName: 'v1.19.11',
      assets: [
        {
          name: 'mihomo-windows-amd64-v3-v1.19.11.zip',
          zipEntries: [{ name: 'mihomo-windows-amd64-v3.exe', content: ghStubExe }],
        },
      ],
    });
    ghSrv.setUseDownloadRedirect(true);
    // 用本地延迟转发代理包装 ghSrv，确保 .zip 下载跨越 PushScheduler 120ms 节流窗口，稳定触发非终态下载进度事件
    const slowGhSrv = await startSlowGithubProxy(sandbox, ghSrv, 240);

    // 使用 headless: false 确保窗口立即可见以校验 event:downloadProgress 推送
    const driver = await launchTrackedDriver(sandbox, {
      headless: false,
      extraEnv: {
        DSH_DECK_MIHOMO_RELEASE_URLS: buildMihomoReleaseUrlsEnv(slowGhSrv),
        DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress),
      },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const events = await driver.subscribeEvents();
    await events.clearEvents();

    const dlRes = await driver.invokeOk('mihomo:downloadOfficial', { variant: 'v3' });
    expect(dlRes.version).toContain('v1.19.11');
    expect(fs.existsSync(dlRes.path)).toBe(true);
    expect(dlRes.sha256).toBe(ghSrv.getAssetSha256('mihomo-windows-amd64-v3-v1.19.11.zip'));

    const detected = await driver.invokeOk('mihomo:detect');
    expect(detected.found).toBe(true);
    expect(detected.version).toContain('v1.19.11');

    // 批量导入 9 协议分享链接
    const vmessPayload = Buffer.from(
      JSON.stringify({ v: '2', ps: 'VMess-9', add: '127.0.0.1', port: 18102, id: '11111111-2222-4333-8444-555555555555', aid: 0, net: 'ws', tls: '' }),
      'utf8',
    ).toString('base64');
    const nineLinks = [
      'vless://11111111-2222-4333-8444-555555555555@127.0.0.1:18101?type=tcp&security=none#VLESS-9',
      `vmess://${vmessPayload}`,
      'trojan://pass9@127.0.0.1:18103?sni=example.invalid#Trojan-9',
      'ss://YWVzLTI1Ni1nY206cGFzczk=@127.0.0.1:18104#SS-9',
      'hy2://pass9@127.0.0.1:18105?sni=example.invalid#HY2-9',
      'anytls://pass9@127.0.0.1:18106?sni=example.invalid#AnyTLS-9',
      'tuic://11111111-2222-4333-8444-555555555555:pass9@127.0.0.1:18107?sni=example.invalid#TUIC-9',
      'socks5://u:p@127.0.0.1:18108#S5-9',
      'http://u:p@127.0.0.1:18109#HTTP-9',
    ].join('\n');

    const linkRes = await driver.invokeOk('vpn:parseShareLinks', { input: nineLinks, saveToPool: true });
    expect(linkRes.errors).toEqual([]);
    expect(linkRes.added.length).toBe(9);
    const expectedNineNodes: Array<{ name: string; type: string; port: number }> = [
      { name: 'VLESS-9', type: 'vless', port: 18101 },
      { name: 'VMess-9', type: 'vmess', port: 18102 },
      { name: 'Trojan-9', type: 'trojan', port: 18103 },
      { name: 'SS-9', type: 'ss', port: 18104 },
      { name: 'HY2-9', type: 'hysteria2', port: 18105 },
      { name: 'AnyTLS-9', type: 'anytls', port: 18106 },
      { name: 'TUIC-9', type: 'tuic', port: 18107 },
      { name: 'S5-9', type: 'socks5', port: 18108 },
      { name: 'HTTP-9', type: 'http', port: 18109 },
    ];
    expect(new Set(linkRes.added.map((n) => n.type))).toEqual(
      new Set(expectedNineNodes.map((n) => n.type)),
    );
    for (const expNode of expectedNineNodes) {
      const matched = linkRes.added.find((n) => n.type === expNode.type);
      expect(matched, `缺少协议节点: ${expNode.type}`).toBeDefined();
      expect(matched!.name).toBe(expNode.name);
      expect(matched!.port).toBe(expNode.port);
    }

    const ovAfterNine = await driver.invokeOk('app:getOverview');
    for (const expNode of expectedNineNodes) {
      const inPool = ovAfterNine.clashProxies.find((p) => p.name === expNode.name);
      expect(inPool, `节点池未持久化节点: ${expNode.name}`).toBeDefined();
      expect(inPool!.type).toBe(expNode.type);
      expect(inPool!.port).toBe(expNode.port);
    }

    const yamlRes = await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([{ name: 'YAML-Extra', type: 'http', server: '127.0.0.1', port: 18110 }]),
      saveToPool: true,
    });
    expect(yamlRes.added.length).toBe(1);

    const subRes = await driver.invokeOk('vpn:addSubscription', {
      name: '开箱订阅',
      url: subSrv.url('/base64-nodes'),
    });
    expect(subRes.nodeCount).toBe(2);

    // 切换至可转发流量的 FakeMihomo 完成通道测速选最快节点并连通验证
    await driver.invokeOk('app:updateSettings', {
      paths: { mihomoExe: fakeMihomo.exePath },
    });
    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: '开箱通道',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'Sub-Slow',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    await driver.invokeOk('mihomo:start');

    const delays = await driver.invokeOk('vpn:testAllNodesDelay', {
      subscriptionId: subRes.subscription.id,
    });
    const fastest = [...delays].filter((d) => d.delayMs !== null).sort((a, b) => a.delayMs! - b.delayMs!)[0]!;
    expect(fastest.nodeName).toBe('Sub-Fast');

    await driver.invokeOk('vpn:selectChannelNode', {
      channelId: ch1.id,
      nodeName: fastest.nodeName,
    });

    pFast.resetStats();
    pSlow.resetStats();
    const viaRes = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(viaRes.statusCode).toBe(200);
    expect(viaRes.body).toBe('t4-06-outbox-ok');
    expect(pFast.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(pSlow.getStats().connections).toBe(0);

    // 严格校验 event:downloadProgress：必须同时包含中间非终态阶段与终态 done
    await delayMs(200);
    const ev = await events.getEvents();
    const stages = ev.downloadProgress.map((p) => p.stage);
    expect(stages).toContain('done');
    expect(stages.some((s) => s !== 'done' && s !== 'error')).toBe(true);
  });

  it('T4-07：真实 Electron 托盘常驻、6 页签、SVG 趋势图、焦点防打断与关窗零开销闭环', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t4-07');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);

    openAi.setKeyBehavior('sk-test-t407-k1', { statusCode: 200, chatContent: 't407-ok' });

    const driver = await launchTrackedDriver(sandbox, { headless: false });
    const mainPid = driver.pid;
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      dshExe: fakeDsh.exePath,
      closeToTray: true,
    });

    const provider = await driver.invokeOk('provider:upsert', {
      name: 'UI验证供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'UI-Key',
      key: 'sk-test-t407-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const instBase = await driver.invokeOk('instance:create', {
      name: 'UI托盘实例',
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
    const rt = await driver.invokeOk('instance:start', { id: inst.id });

    // 先发送 2 次网关请求生成用量趋势桶，确保 UsageChart 渲染 <svg>
    for (let i = 0; i < 2; i += 1) {
      const r = await fetch(`${rt.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: `ui-${i}` }] }),
      });
      expect(r.status).toBe(200);
    }

    // 在渲染器挂载 console.error 与未捕获异常采集器并遍历 6 个页签
    await driver.evaluate(() => {
      const w = window as unknown as {
        __e2ePageErrors?: string[];
        __e2eConsoleErrors?: string[];
        __e2eConsoleHooked?: boolean;
      };
      w.__e2ePageErrors = [];
      w.__e2eConsoleErrors = [];
      window.addEventListener('error', (e) => w.__e2ePageErrors!.push(e.message));
      window.addEventListener('unhandledrejection', (e) => w.__e2ePageErrors!.push(String(e.reason)));
      if (!w.__e2eConsoleHooked) {
        w.__e2eConsoleHooked = true;
        const origErr = console.error.bind(console);
        console.error = (...args: unknown[]) => {
          w.__e2eConsoleErrors!.push(args.map((a) => String(a)).join(' '));
          origErr(...args);
        };
      }
    });

    const tabSpecs = [
      { label: '实例总控台', expectedTitle: '实例总控台', expectedText: '新建实例' },
      { label: 'VPN 通道池', expectedTitle: 'VPN 通道与代理池', expectedText: 'Mihomo 副核' },
      { label: '供应商与 Key', expectedTitle: '上游供应商与全能 Key 池', expectedText: '新增供应商' },
      { label: '插件技能同步', expectedTitle: '插件与技能按项同步', expectedText: '开始扫描对比' },
      { label: '用量与诊断', expectedTitle: '用量趋势与诊断日志', expectedText: '总请求数' },
      { label: '系统设置', expectedTitle: '系统设置与环境信息', expectedText: '保存全部设置' },
    ];
    for (const spec of tabSpecs) {
      const clicked = await driver.evaluate((targetLabel: string) => {
        const btns = Array.from(document.querySelectorAll<HTMLButtonElement>('.sidebar-nav .nav-item'));
        const btn = btns.find((b) => (b.textContent ?? '').includes(targetLabel));
        if (!btn) return false;
        btn.click();
        return true;
      }, spec.label);
      expect(clicked, `未找到导航页签: ${spec.label}`).toBe(true);

      const tabDom = await waitForCondition(
        () =>
          driver.evaluate(
            ({ label, expectedTitle, expectedText }) => {
              const activeNav = document.querySelector<HTMLButtonElement>('.sidebar-nav .nav-item.active');
              const titleEl = document.querySelector('.deck-main .tab-title');
              const mainText = document.querySelector('.deck-main')?.textContent ?? '';
              const activeText = activeNav?.textContent ?? '';
              const titleText = titleEl?.textContent ?? '';
              if (
                activeText.includes(label) &&
                titleText.includes(expectedTitle) &&
                mainText.includes(expectedText)
              ) {
                return { activeText, titleText, hasMarker: true };
              }
              return null;
            },
            spec,
          ),
        { timeoutMs: 6000, message: `等待页签「${spec.label}」切换与主体 DOM 渲染超时` },
      );
      expect(tabDom.activeText).toContain(spec.label);
      expect(tabDom.titleText).toContain(spec.expectedTitle);
      expect(tabDom.hasMarker).toBe(true);
    }

    // 切到「用量与诊断」验证 SVG 趋势图渲染
    await driver.evaluate(() => {
      const btns = Array.from(document.querySelectorAll<HTMLButtonElement>('.sidebar-nav .nav-item'));
      btns.find((b) => (b.textContent ?? '').includes('用量与诊断'))?.click();
    });
    const svgInfo = await waitForCondition(
      () =>
        driver.evaluate(() => {
          const svg = document.querySelector<SVGSVGElement>('svg[viewBox="0 0 760 240"]');
          if (!svg) return null;
          return {
            paths: svg.querySelectorAll('path').length,
            circles: svg.querySelectorAll('circle').length,
          };
        }),
      { timeoutMs: 8000, message: '等待用量与诊断页签 SVG 趋势图渲染超时' },
    );
    expect(svgInfo.paths).toBeGreaterThanOrEqual(1);
    expect(svgInfo.circles).toBeGreaterThanOrEqual(1);

    // 切回「实例总控台」打开新建弹窗验证 <input> 与 <select> 焦点防打断及 stateTick 实达
    await driver.evaluate(() => {
      const btns = Array.from(document.querySelectorAll<HTMLButtonElement>('.sidebar-nav .nav-item'));
      btns.find((b) => (b.textContent ?? '').includes('实例总控台'))?.click();
    });
    await waitForCondition(
      () =>
        driver.evaluate(() => {
          const newBtn = Array.from(document.querySelectorAll('button')).find((b) =>
            (b.textContent ?? '').includes('新建实例'),
          );
          if (!newBtn) return false;
          newBtn.click();
          return true;
        }),
      { message: '等待新建实例按钮超时' },
    );

    const events = await driver.subscribeEvents();
    await events.clearEvents();

    await waitForCondition(
      () =>
        driver.evaluate(() => {
          const inp = document.querySelector<HTMLInputElement>('input[placeholder*="工作分身"]');
          if (!inp) return false;
          inp.focus();
          const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
          if (setter) {
            setter.call(inp, 'UI焦点防打断输入');
          } else {
            inp.value = 'UI焦点防打断输入';
          }
          inp.dispatchEvent(new Event('input', { bubbles: true }));
          return document.activeElement === inp;
        }),
      { message: '等待新建实例输入框聚焦超时' },
    );

    for (let i = 0; i < 6; i += 1) {
      await driver.invokeOk('key:resetRuntime', k1.id);
    }
    await delayMs(700);

    const inputTicks = await waitForCondition(
      async () => {
        const ev = await events.getEvents();
        return ev.stateTick.length >= 1 ? ev.stateTick : null;
      },
      { timeoutMs: 5000, message: '聚焦 <input> 期间未实测收到 event:stateTick' },
    );
    expect(inputTicks.length).toBeGreaterThanOrEqual(1);

    const focusResult = await driver.evaluate(() => {
      const inp = document.querySelector<HTMLInputElement>('input[placeholder*="工作分身"]');
      const w = window as unknown as {
        __e2ePageErrors?: string[];
        __e2eConsoleErrors?: string[];
      };
      return {
        focused: Boolean(inp && document.activeElement === inp),
        value: inp?.value ?? '',
        pageErrors: w.__e2ePageErrors ?? [],
        consoleErrors: w.__e2eConsoleErrors ?? [],
      };
    });
    expect(focusResult.focused).toBe(true);
    expect(focusResult.value).toBe('UI焦点防打断输入');
    expect(focusResult.pageErrors).toEqual([]);
    expect(focusResult.consoleErrors).toEqual([]);

    // 同步验证 <select> 聚焦防打断与 stateTick 实达
    await events.clearEvents();
    const selectFocused = await driver.evaluate(() => {
      const sel = document.querySelector<HTMLSelectElement>('.modal-panel select.select');
      if (!sel) return false;
      sel.focus();
      return document.activeElement === sel;
    });
    expect(selectFocused).toBe(true);

    for (let i = 0; i < 4; i += 1) {
      await driver.invokeOk('key:resetRuntime', k1.id);
    }
    await delayMs(700);
    const selectTicks = await waitForCondition(
      async () => {
        const ev = await events.getEvents();
        return ev.stateTick.length >= 1 ? ev.stateTick : null;
      },
      { timeoutMs: 5000, message: '聚焦 <select> 期间未实测收到 event:stateTick' },
    );
    expect(selectTicks.length).toBeGreaterThanOrEqual(1);

    const selectFocusStillHeld = await driver.evaluate(() => {
      const sel = document.querySelector<HTMLSelectElement>('.modal-panel select.select');
      const w = window as unknown as {
        __e2ePageErrors?: string[];
        __e2eConsoleErrors?: string[];
      };
      return {
        focused: Boolean(sel && document.activeElement === sel),
        pageErrors: w.__e2ePageErrors ?? [],
        consoleErrors: w.__e2eConsoleErrors ?? [],
      };
    });
    expect(selectFocusStillHeld.focused).toBe(true);
    expect(selectFocusStillHeld.pageErrors).toEqual([]);
    expect(selectFocusStillHeld.consoleErrors).toEqual([]);

    // 关窗进入托盘销毁渲染进程，验证网关仍可响应
    await driver.closeMainWindow();
    expect((await driver.getTargets()).pages.length).toBe(0);
    expect(isPidAlive(mainPid)).toBe(true);

    const gwWhileHidden = await fetch(`${rt.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'tray-gw' }] }),
    });
    expect(gwWhileHidden.status).toBe(200);

    // 二次拉起唤醒重建窗口，再安全停机并退出全部
    const wakeChild = spawn(
      resolveElectronExecutable(),
      [path.resolve(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs'), `--user-data-dir=${sandbox.electronUserData}`],
      { cwd: PROJECT_ROOT_DIR, env: buildIsolatedEnv(sandbox), stdio: 'ignore' },
    );
    if (wakeChild.pid) sandbox.trackProcess(wakeChild.pid);
    await driver.reconnectPageTarget(10000);
    await driver.waitForDeckReady(10000);
    expect((await driver.getTargets()).pages.length).toBeGreaterThanOrEqual(1);
    if (wakeChild.pid && isPidAlive(wakeChild.pid)) killProcessTree(wakeChild.pid);

    await driver.invokeOk('instance:stopAll');
    await driver.invokeOk('mihomo:stop');
    for (const launch of fakeDsh.getLaunches()) {
      expect(isPidAlive(launch.pid)).toBe(false);
      expect(isPidAlive(launch.workerPid)).toBe(false);
    }
    await driver.quitCleanly();
    expect(driver.hasExited()).toBe(true);
    expect(isPidAlive(mainPid)).toBe(false);
  });

  it('T4-08：开源安全红线、零隐私静态审计与 Windows 打包产物验收闭环（不触发 dist:win）', { timeout: 120000 }, async () => {
    // 1. 必须在创建本用例沙箱目录前执行全仓库只读类型检查与严格模式隐私审计（含 strictResidualDirs: true）
    const tscBin = path.join(PROJECT_ROOT_DIR, 'node_modules', 'typescript', 'bin', 'tsc');
    execFileSync(process.execPath, [tscBin, '--noEmit'], {
      cwd: PROJECT_ROOT_DIR,
      encoding: 'utf8',
      timeout: 60000,
    });

    const auditScriptUrl = pathToFileURL(path.join(PROJECT_ROOT_DIR, 'scripts', 'audit-privacy.mjs')).href;
    const auditStdout = execFileSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `import { runPrivacyAudit } from ${JSON.stringify(auditScriptUrl)}; process.stdout.write(JSON.stringify(runPrivacyAudit({ rootDir: ${JSON.stringify(PROJECT_ROOT_DIR)}, strictResidualDirs: true })));`,
      ],
      { cwd: PROJECT_ROOT_DIR, encoding: 'utf8', timeout: 30000 },
    );
    const auditResult = JSON.parse(auditStdout) as {
      ok: boolean;
      scannedFiles: number;
      violations: Array<{ ruleId: string; file: string; line: number; message: string }>;
    };
    expect(auditResult.ok).toBe(true);
    expect(auditResult.violations).toEqual([]);

    const sandbox = await registerSandbox('t4-08');

    // 2. 校验 7 份开源必需文件及核心关键字
    const requiredOpenSourceFiles: Array<{ rel: string; keywords: string[] }> = [
      { rel: 'README.md', keywords: ['DSH Deck', 'MIT', 'mermaid'] },
      { rel: 'README.en.md', keywords: ['DSH Deck', 'MIT', 'mermaid'] },
      { rel: 'LICENSE', keywords: ['MIT License'] },
      { rel: 'CONTRIBUTING.md', keywords: ['DSH Deck', 'Pull Request'] },
      { rel: '.gitignore', keywords: ['node_modules', 'release'] },
      { rel: '.github/workflows/ci.yml', keywords: ['audit:privacy', 'typecheck'] },
      { rel: '.github/workflows/release.yml', keywords: ['dist:win', 'audit:privacy'] },
    ];
    for (const item of requiredOpenSourceFiles) {
      const abs = path.join(PROJECT_ROOT_DIR, ...item.rel.split('/'));
      expect(fs.existsSync(abs), `缺少开源文件: ${item.rel}`).toBe(true);
      expect(fs.statSync(abs).size).toBeGreaterThan(0);
      const text = fs.readFileSync(abs, 'utf8');
      for (const kw of item.keywords) {
        expect(text, `开源文件 ${item.rel} 缺少关键字 ${kw}`).toContain(kw);
      }
    }

    // 3. 校验构建输出、4 帧 ICO 与 release/ 安装包和便携版产物
    expect(fs.existsSync(path.join(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs'))).toBe(true);
    expect(fs.existsSync(path.join(PROJECT_ROOT_DIR, 'dist-electron', 'preload.cjs'))).toBe(true);
    expect(fs.existsSync(path.join(PROJECT_ROOT_DIR, 'dist-renderer', 'index.html'))).toBe(true);

    for (const icoName of ['icon.ico', 'tray.ico']) {
      const dims = parseIcoDimensions(fs.readFileSync(path.join(PROJECT_ROOT_DIR, 'build', icoName)));
      const widths = dims.map((d) => d.width);
      expect(widths).toContain(16);
      expect(widths).toContain(32);
      expect(widths).toContain(48);
      expect(widths).toContain(256);
    }

    const releaseDir = path.join(PROJECT_ROOT_DIR, 'release');
    const releaseFiles = fs.readdirSync(releaseDir);
    const setupExeName = releaseFiles.find((f) => /-setup\.exe$/i.test(f));
    const portableExeName = releaseFiles.find((f) => /-portable\.exe$/i.test(f));
    expect(setupExeName).toBeDefined();
    expect(portableExeName).toBeDefined();

    const setupExe = path.join(releaseDir, setupExeName!);
    const unpackedExe = path.join(releaseDir, 'win-unpacked', 'DSH Deck.exe');
    const portableExe = path.join(releaseDir, portableExeName!);
    expect(fs.statSync(setupExe).size).toBeGreaterThan(0);
    expect(fs.existsSync(unpackedExe)).toBe(true);
    expect(fs.statSync(unpackedExe).size).toBeGreaterThan(0);
    expect(fs.statSync(portableExe).size).toBeGreaterThan(0);
    expect(fs.existsSync(path.join(releaseDir, 'win-unpacked', 'resources', 'tray.ico'))).toBe(true);
    expect(
      fs.existsSync(
        path.join(
          releaseDir,
          'win-unpacked',
          'resources',
          'app.asar.unpacked',
          'node_modules',
          '@koromix',
          'koffi-win32-x64',
          'win32_x64',
          'koffi.node',
        ),
      ),
    ).toBe(true);

    // 4. 在独立沙箱试跑 win-unpacked/DSH Deck.exe 与便携版，校验自然退出与零 .tmp 残留
    await smokeTestPackagedExecutable(
      sandbox,
      unpackedExe,
      sandbox.dataDir,
      sandbox.electronUserData,
    );
    expect(fs.readdirSync(sandbox.dataDir).filter((f) => f.includes('.tmp'))).toEqual([]);

    const portableDataDir = path.join(sandbox.rootDir, 'portable-data');
    const portableUserData = path.join(sandbox.rootDir, 'portable-user-data');
    fs.mkdirSync(portableDataDir, { recursive: true });
    fs.mkdirSync(portableUserData, { recursive: true });
    await smokeTestPackagedExecutable(
      sandbox,
      portableExe,
      portableDataDir,
      portableUserData,
      undefined,
      45000,
    );
    expect(fs.readdirSync(portableDataDir).filter((f) => f.includes('.tmp'))).toEqual([]);

    // 5. 校验 .git 与 git status --porcelain（若尚未初始化 .git 则严格如实失败）
    expect(
      fs.existsSync(path.join(PROJECT_ROOT_DIR, '.git')),
      '仓库根目录尚未初始化 .git（开源交付门禁未完成）',
    ).toBe(true);
    const gitStatus = execFileSync('git', ['status', '--porcelain'], {
      cwd: PROJECT_ROOT_DIR,
      encoding: 'utf8',
      timeout: 15000,
    }).trim();
    expect(gitStatus).toBe('');
  });

  it('T4-09：Windows 快捷方式直启指定分身（单实例锁路由）与 Win32 置顶唤醒闭环', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t4-09');
    const usedPorts = new Set<number>();
    const launchLogPath = path.join(sandbox.logsDir, 't409-winforms.log');
    const winFormsExe = buildWinFormsDshStubExe(sandbox, launchLogPath);
    const workDirInst = path.join(sandbox.workDir, 't409-cwd');
    fs.mkdirSync(workDirInst, { recursive: true });

    const driver = await launchTrackedDriver(sandbox, { headless: false });
    const mainPid = driver.pid;
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      dshExe: winFormsExe,
      closeToTray: true,
    });

    const instBase = await driver.invokeOk('instance:create', {
      name: '快捷直启分身',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      defaultWorkDir: workDirInst,
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const lnkRes = await driver.invokeOk('instance:createDesktopShortcut', inst.id);
    expect(lnkRes.ok).toBe(true);
    expect(lnkRes.path.startsWith(path.resolve(sandbox.desktopDir))).toBe(true);
    expect(fs.existsSync(lnkRes.path)).toBe(true);

    const lnkInfo = await readShortcutViaElectron(sandbox, lnkRes.path);
    expect(lnkInfo.args).toContain(`--launch-instance=${inst.id}`);
    expect(path.resolve(lnkInfo.cwd)).toBe(path.resolve(workDirInst));
    expect(fs.existsSync(lnkInfo.target)).toBe(true);

    // 关闭主窗口常驻托盘
    await driver.closeMainWindow();
    expect((await driver.getTargets()).pages.length).toBe(0);
    expect(isPidAlive(mainPid)).toBe(true);

    // 模拟用户双击桌面 .lnk：带 --launch-instance=<id> 二次拉起
    const entryPath = path.resolve(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs');
    const launchChild = spawn(
      resolveElectronExecutable(),
      [entryPath, `--user-data-dir=${sandbox.electronUserData}`, `--launch-instance=${inst.id}`],
      { cwd: PROJECT_ROOT_DIR, env: buildIsolatedEnv(sandbox), stdio: 'ignore' },
    );
    if (launchChild.pid) sandbox.trackProcess(launchChild.pid);

    const winFormsPid = await waitForCondition(
      () => {
        if (!fs.existsSync(launchLogPath)) return null;
        const firstLine = fs.readFileSync(launchLogPath, 'utf8').trim().split(/\r?\n/)[0];
        const pidNum = Number(firstLine);
        return Number.isFinite(pidNum) && pidNum > 0 ? pidNum : null;
      },
      { timeoutMs: 12000, message: '等待 --launch-instance 路由拉起 WinForms 分身窗口超时' },
    );
    sandbox.trackProcess(winFormsPid);
    if (launchChild.pid && isPidAlive(launchChild.pid)) killProcessTree(launchChild.pid);

    // 单实例静默拉起分身时不双开主进程，也不强弹主窗口
    expect(isPidAlive(mainPid)).toBe(true);
    expect((await driver.getTargets()).pages.length).toBe(0);

    // 唤醒主窗口核验状态并执行 Win32 置顶聚焦
    const wakeChild = spawn(
      resolveElectronExecutable(),
      [entryPath, `--user-data-dir=${sandbox.electronUserData}`],
      { cwd: PROJECT_ROOT_DIR, env: buildIsolatedEnv(sandbox), stdio: 'ignore' },
    );
    if (wakeChild.pid) sandbox.trackProcess(wakeChild.pid);
    await driver.reconnectPageTarget(10000);
    await driver.waitForDeckReady(10000);
    if (wakeChild.pid && isPidAlive(wakeChild.pid)) killProcessTree(wakeChild.pid);

    expect(driver.pid).toBe(mainPid);
    const ov = await driver.invokeOk('app:getOverview');
    expect(ov.instanceRuntimes[inst.id]?.running).toBe(true);
    expect(ov.instanceRuntimes[inst.id]?.mainPid).toBe(winFormsPid);

    const focusRes = await driver.invokeOk('instance:focusWindow', inst.id);
    expect(typeof focusRes.hwnd).toBe('number');
    expect(focusRes.hwnd!).toBeGreaterThan(0);
    if (!focusRes.ok) {
      expect(focusRes.reason ?? '').toContain('前台锁定');
    }

    await driver.invokeOk('instance:stop', inst.id);
  });

  it('T4-10：50 并发混合压测 + 断电 JSON 截断损坏自动备份恢复与零 .tmp 残留闭环', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t4-10');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 't410-p1',
      egressBinding: { server: egress, identity: { ip: '198.51.100.201', country: 'US' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 't410-p2',
      egressBinding: { server: egress, identity: { ip: '198.51.100.202', country: 'JP' } },
    });

    for (const sec of ['sk-test-t410-k1', 'sk-test-t410-k2', 'sk-test-t410-k3']) {
      openAi.setKeyBehavior(sec, {
        statusCode: 200,
        chatContent: `ok-${sec}`,
        sseChunks: ['c1', 'c2'],
        chunkDelayMs: 10,
      });
    }

    const driver1 = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver1, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
    });

    await driver1.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'N1', type: 'http', server: p1.host, port: p1.port },
        { name: 'N2', type: 'http', server: p2.host, port: p2.port },
      ]),
      saveToPool: true,
    });
    const ch1 = await driver1.invokeOk('vpn:upsertChannel', {
      name: '压测通道',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: await allocateSafeFreePort('127.0.0.2', usedPorts),
      selectedNodeName: 'N1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });
    await driver1.invokeOk('mihomo:start');

    const provider = await driver1.invokeOk('provider:upsert', {
      name: '压测供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      timeoutMs: 30000,
      streamIdleTimeoutMs: 30000,
      enabled: true,
    });
    const k1 = await driver1.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-t410-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver1.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K2',
      key: 'sk-test-t410-k2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    const k3 = await driver1.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K3',
      key: 'sk-test-t410-k3',
      rpm: 0,
      concurrency: 0,
      priority: 3,
      disabled: false,
    });

    const instBase = await driver1.invokeOk('instance:create', {
      name: '压测实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: provider.id,
      keyScheduleMode: 'round_robin',
      keyPoolIds: [k1.id, k2.id, k3.id],
    });
    const inst = await driver1.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });
    const rt = await driver1.invokeOk('instance:start', { id: inst.id });

    // 并发执行 50 次混合流式/非流式网关请求 + 并发配置更新与通道切换
    const gatewayTasks = Array.from({ length: 50 }, (_, idx) => {
      const isStream = idx % 2 === 0;
      return fetch(`${rt.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({
          model: 'deepseek-chat',
          stream: isStream,
          messages: [{ role: 'user', content: `stress-${idx}` }],
        }),
      }).then(async (r) => {
        expect(r.status).toBe(200);
        const body = await r.text();
        if (isStream) expect(body).toContain('data: [DONE]');
      });
    });

    const configTasks = [
      driver1.invokeOk('provider:upsert', {
        id: provider.id,
        name: '压测供应商-并发更新1',
        baseUrl: openAi.v1BaseUrl,
        models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
        defaultModel: 'deepseek-chat',
        timeoutMs: 30000,
        streamIdleTimeoutMs: 30000,
        enabled: true,
      }),
      driver1.invokeOk('vpn:selectChannelNode', { channelId: ch1.id, nodeName: 'N2' }),
      driver1.invokeOk('provider:upsert', {
        id: provider.id,
        name: '压测供应商-并发更新2',
        baseUrl: openAi.v1BaseUrl,
        models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
        defaultModel: 'deepseek-chat',
        timeoutMs: 30000,
        streamIdleTimeoutMs: 30000,
        enabled: true,
      }),
    ];

    await Promise.all([...gatewayTasks, ...configTasks]);

    const ovAfterStress = await driver1.invokeOk('app:getOverview');
    const totalUsed = ovAfterStress.keys.reduce((acc, k) => acc + k.runtime.totalRequests, 0);
    expect(totalUsed).toBe(50);
    for (const k of ovAfterStress.keys) {
      expect(k.runtime.inflight).toBe(0);
    }
    const ch1AfterStress = ovAfterStress.vpnChannels.find((c) => c.id === ch1.id);
    expect(ch1AfterStress?.selectedNodeName).toBe('N2');
    const providerAfterStress = ovAfterStress.providers.find((p) => p.id === provider.id);
    expect(['压测供应商-并发更新1', '压测供应商-并发更新2']).toContain(providerAfterStress?.name);

    await driver1.invokeOk('instance:stopAll');
    await driver1.invokeOk('mihomo:stop');
    await driver1.quitCleanly();
    expect(fs.readdirSync(sandbox.dataDir).filter((f) => f.includes('.tmp.'))).toEqual([]);

    // 模拟断电截断损坏 config.json 与 runtime-state.json
    fs.writeFileSync(path.join(sandbox.dataDir, 'config.json'), '{"version": 1, "broken": [1, 2', 'utf8');
    fs.writeFileSync(path.join(sandbox.dataDir, 'runtime-state.json'), '{"keys": {"k1": ', 'utf8');

    const driver2 = await launchTrackedDriver(sandbox, { headless: true });

    const dataFiles = fs.readdirSync(sandbox.dataDir);
    expect(dataFiles.some((f) => f.startsWith('config.json.corrupt.'))).toBe(true);
    expect(dataFiles.some((f) => f.startsWith('runtime-state.json.corrupt.'))).toBe(true);
    expect(dataFiles.filter((f) => f.includes('.tmp.'))).toEqual([]);

    const warnLogs = await driver2.invokeOk('diagnostics:queryLogs', {
      source: 'system',
      level: 'warn',
      limit: 50,
    });
    expect(warnLogs.items.some((l) => l.message.includes('配置文件损坏'))).toBe(true);
    expect(warnLogs.items.some((l) => l.message.includes('运行态缓存损坏'))).toBe(true);

    // 恢复后可正常读写配置且退出零临时文件残留
    const newProvider = await driver2.invokeOk('provider:upsert', {
      name: '灾后恢复供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    expect(newProvider.name).toBe('灾后恢复供应商');

    await driver2.quitCleanly();
    expect(fs.readdirSync(sandbox.dataDir).filter((f) => f.includes('.tmp.'))).toEqual([]);
  });
});
