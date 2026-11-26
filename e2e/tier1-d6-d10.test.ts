/**
 * DSH Deck 端到端不透明盒测试 — Tier 1（D6–D10 核心功能覆盖，共 27 条）
 *
 * 覆盖范围：
 * - D6（T1-D6-01 ~ T1-D6-05）：三种 Key 调度模式（exclusive/failover/round_robin）、SSE 流式透传与多路径占位 Key 替换
 * - D7（T1-D7-01 ~ T1-D7-05）：1h/24h/7d 用量趋势聚合与重启留存、多维日志筛选、logBatch 与 clearLogs、配额消费、慢请求标记
 * - D8（T1-D8-01 ~ T1-D8-05）：DSH 探测、主端留备份接管与字节级还原、clone 严格 8 项隔离、clean 基础核心包、实例更新删除
 * - D9（T1-D9-01 ~ T1-D9-05）：junction/copy 与 shareRuntimes、plugin:compare 与按项同步、防回环启动参数、纯内核探活
 * - D10（T1-D10-01 ~ T1-D10-07）：批量启停与工作目录、Win32 置顶与 .lnk 生成、托盘关窗零开销、550ms 节流与焦点防打断、安全桥接 CSP、开源基线与构建打包审计
 */
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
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
import type { ApiKeyView, DshInstance, UpstreamProvider } from '@shared/types';
import {
  allocateSafeFreePort,
  buildIsolatedEnv,
  createFakeDshBinary,
  createFakeMihomoBinary,
  createMockOpenAiServer,
  createMockProxyCluster,
  createSandbox,
  delayMs,
  type E2ESandbox,
  type ElectronDeckDriver,
  FORBIDDEN_PORTS,
  isPidAlive,
  killProcessTree,
  launchElectronDriver,
  type MockOpenAiServer,
  PROJECT_ROOT_DIR,
  resolveElectronExecutable,
  sha256File,
  waitForCondition,
} from './harness';

const WIN_CSC_PATH = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
const FORBIDDEN_LOOPBACK_MARKER = ['<-', 'loopback>'].join('');
const SHELL_INTERCEPT_EXE_NAME = ['power', 'shell.exe'].join('');
const WMIC_INTERCEPT_EXE_NAME = ['wm', 'ic.exe'].join('');
const TASKLIST_INTERCEPT_EXE_NAME = ['task', 'list.exe'].join('');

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

/** 初始化完全隔离的应用配置（动态 Mihomo API 端口、本地测速 URL 与沙箱主端路径） */
async function initIsolatedSettings(
  driver: ElectronDeckDriver,
  sandbox: E2ESandbox,
  opts?: {
    usedPorts?: Set<number>;
    mihomoExe?: string;
    dshExe?: string;
    delayTestUrl?: string;
    closeToTray?: boolean;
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
      autoProbeEgressOnStart: false,
    },
  });

  return { mihomoApiPort, delayTestUrl };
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

/**
 * 在 sandbox.seedPrimaryDshHome 基础上补齐 DshManager 真实读取的根目录资产与 cordis.patch.yml
 */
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

  // DshManager 从 primaryDshHome 根目录读取 skills / .agent-presets / prompt-inject.md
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

  // DshManager 接管与克隆实际操作 <primaryDshHome>/profiles/desktop/cordis.patch.yml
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

/** 构造用于 D6/D7 测试的已启动网关实例前置夹具 */
async function setupGatewayTestInstance(
  driver: ElectronDeckDriver,
  sandbox: E2ESandbox,
  usedPorts: Set<number>,
  openAi: MockOpenAiServer,
  opts: {
    name?: string;
    keyScheduleMode: 'exclusive' | 'failover' | 'round_robin';
    keys: Array<{
      name: string;
      key: string;
      priority?: number;
      rpm?: number;
      concurrency?: number;
    }>;
    providerOverrides?: Partial<{
      baseUrl: string;
      userAgent: string;
      customHeaders: Record<string, string>;
      timeoutMs: number;
      streamIdleTimeoutMs: number;
    }>;
  },
): Promise<{
  provider: UpstreamProvider;
  keys: ApiKeyView[];
  instance: DshInstance;
  gatewayBaseUrl: string;
}> {
  const provider = await driver.invokeOk('provider:upsert', {
    name: `测试供应商-${opts.name ?? 'default'}`,
    baseUrl: opts.providerOverrides?.baseUrl ?? openAi.v1BaseUrl,
    userAgent: opts.providerOverrides?.userAgent,
    models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
    defaultModel: 'deepseek-chat',
    customHeaders: opts.providerOverrides?.customHeaders,
    timeoutMs: opts.providerOverrides?.timeoutMs,
    streamIdleTimeoutMs: opts.providerOverrides?.streamIdleTimeoutMs,
    enabled: true,
  });

  const createdKeys: ApiKeyView[] = [];
  for (let i = 0; i < opts.keys.length; i += 1) {
    const item = opts.keys[i]!;
    const created = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: item.name,
      key: item.key,
      rpm: item.rpm ?? 0,
      concurrency: item.concurrency ?? 0,
      priority: item.priority ?? i + 1,
      disabled: false,
    });
    createdKeys.push(created);
  }

  const createdInst = await driver.invokeOk('instance:create', {
    name: opts.name ?? `网关实例-${Date.now()}`,
    mode: 'clean',
    storageStrategy: 'copy',
    shareRuntimes: false,
    proxyMode: 'direct',
    providerId: provider.id,
    keyScheduleMode: opts.keyScheduleMode,
    primaryKeyId: createdKeys[0]?.id,
    keyPoolIds: createdKeys.map((k) => k.id),
  });

  const gatewayPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
  const instance = await driver.invokeOk('instance:update', {
    id: createdInst.id,
    patch: { gatewayPort },
  });

  const runtime = await driver.invokeOk('instance:start', { id: instance.id });
  expect(runtime.gatewayListening).toBe(true);
  expect(runtime.gatewayBaseUrl).toBe(`http://127.0.0.1:${gatewayPort}`);

  return {
    provider,
    keys: createdKeys,
    instance,
    gatewayBaseUrl: runtime.gatewayBaseUrl,
  };
}

/** 编译沙箱内捕获外部工具调用次数的拦截可执行文件（可选透明转发至系统目录同名工具） */
function buildShellCallInterceptorExe(
  sandbox: E2ESandbox,
  exeName: string,
  logFilePath: string,
  passthroughSystemExe = false,
): string {
  const csPath = path.join(sandbox.tmpDir, `intercept_${exeName}.cs`);
  const exePath = path.join(sandbox.binDir, exeName);
  const safeLogPath = logFilePath.replace(/\\/g, '\\\\');
  const passthroughLiteral = passthroughSystemExe ? 'true' : 'false';
  const csSource = `
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

class InterceptStub {
  static string QuoteArg(string arg) {
    if (arg == null || arg.Length == 0) return "\\"\\"";
    bool needsQuotes = false;
    foreach (char c in arg) {
      if (char.IsWhiteSpace(c) || c == '"') {
        needsQuotes = true;
        break;
      }
    }
    if (!needsQuotes) return arg;
    StringBuilder sb = new StringBuilder();
    sb.Append('"');
    int backslashes = 0;
    foreach (char c in arg) {
      if (c == '\\\\') {
        backslashes++;
      } else if (c == '"') {
        sb.Append('\\\\', backslashes * 2 + 1);
        sb.Append('"');
        backslashes = 0;
      } else {
        sb.Append('\\\\', backslashes);
        sb.Append(c);
        backslashes = 0;
      }
    }
    sb.Append('\\\\', backslashes * 2);
    sb.Append('"');
    return sb.ToString();
  }

  static int Main(string[] args) {
    string selfName = Path.GetFileName(Assembly.GetExecutingAssembly().Location);
    string line = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + " " + selfName + " " + string.Join(" ", args) + Environment.NewLine;
    File.AppendAllText("${safeLogPath}", line);
    if (${passthroughLiteral}) {
      string realExe = Path.Combine(Environment.SystemDirectory, selfName);
      StringBuilder argLine = new StringBuilder();
      for (int i = 0; i < args.Length; i++) {
        if (i > 0) argLine.Append(' ');
        argLine.Append(QuoteArg(args[i]));
      }
      ProcessStartInfo psi = new ProcessStartInfo();
      psi.FileName = realExe;
      psi.Arguments = argLine.ToString();
      psi.UseShellExecute = false;
      using (Process child = Process.Start(psi)) {
        child.WaitForExit();
        return child.ExitCode;
      }
    }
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
      ['/nologo', '/optimize+', `/out:${exePath}`, csPath],
      {
        env: buildIsolatedEnv(sandbox),
        stdio: 'pipe',
      },
    );
    return exePath;
  } finally {
    fs.rmSync(csPath, { force: true });
  }
}

/** 编译沙箱单进程 WinForms 窗口版 DeepSeek Harness 桩，用于真实 Win32 focusWindow 验证 */
function buildWinFormsDshStubExe(
  sandbox: E2ESandbox,
  launchRecordPath: string,
): string {
  const csPath = path.join(sandbox.tmpDir, 'winforms_dsh_stub.cs');
  const exePath = path.join(sandbox.binDir, 'DeepSeek Harness.exe');
  const safeLogPath = launchRecordPath.replace(/\\/g, '\\\\');
  const csSource = `
using System;
using System.Diagnostics;
using System.Drawing;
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
    form.Text = "DSH Deck WinForms Probe " + pid;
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
      {
        env: buildIsolatedEnv(sandbox),
        stdio: 'pipe',
      },
    );
    return exePath;
  } finally {
    fs.rmSync(csPath, { force: true });
  }
}

/** 通过一次性隔离 Electron 子进程调用 shell.readShortcutLink 读取 .lnk 详情 */
async function readShortcutViaElectron(
  sandbox: E2ESandbox,
  lnkPath: string,
): Promise<{
  target: string;
  args: string;
  cwd: string;
  description: string;
  icon: string;
  iconIndex: number;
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
      info?: {
        target: string;
        args: string;
        cwd: string;
        description: string;
        icon: string;
        iconIndex: number;
      };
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

/** 通过子进程执行 scripts/audit-privacy.mjs 的 runPrivacyAudit */
function runPrivacyAuditInSubprocess(
  sandbox: E2ESandbox,
  options: { rootDir?: string; strictResidualDirs?: boolean },
): { ok: boolean; scannedFiles: number; violations: Array<{ ruleId: string; file: string; line: number; message: string }> } {
  const auditScriptUrl = pathToFileURL(path.join(PROJECT_ROOT_DIR, 'scripts', 'audit-privacy.mjs')).href;
  const code = [
    `import { runPrivacyAudit } from ${JSON.stringify(auditScriptUrl)};`,
    `const res = runPrivacyAudit(${JSON.stringify(options)});`,
    `process.stdout.write(JSON.stringify(res));`,
  ].join('\n');

  const stdout = execFileSync(
    process.execPath,
    ['--input-type=module', '-e', code],
    {
      cwd: PROJECT_ROOT_DIR,
      env: buildIsolatedEnv(sandbox),
      encoding: 'utf8',
      timeout: 15000,
    },
  );
  return JSON.parse(stdout) as {
    ok: boolean;
    scannedFiles: number;
    violations: Array<{ ruleId: string; file: string; line: number; message: string }>;
  };
}

/** 解析 ICO 文件头部，校验多尺寸帧信息 */
function parseIcoDimensions(buf: Buffer): Array<{ width: number; height: number }> {
  const count = buf.readUInt16LE(4);
  const dims: Array<{ width: number; height: number }> = [];
  for (let i = 0; i < count; i += 1) {
    const offset = 6 + i * 16;
    const w = buf.readUInt8(offset) || 256;
    const h = buf.readUInt8(offset + 1) || 256;
    dims.push({ width: w, height: h });
  }
  return dims;
}

describe('Tier 1 — D6–D10 核心功能端到端测试（27 条）', () => {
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

  // ==================== D6：三种 Key 调度模式与本地网关流式透传 ====================

  it('T1-D6-01：strict exclusive 模式仅使用主 Key，遇 429 不切备用 Key', async () => {
    const sandbox = await registerSandbox('t1-d6-01');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '独占模式实例',
      keyScheduleMode: 'exclusive',
      keys: [
        { name: '主Key', key: 'sk-test-d601-k1', priority: 1 },
        { name: '备Key', key: 'sk-test-d601-k2', priority: 2 },
      ],
    });

    openAi.enqueueKeyBehavior('sk-test-d601-k1', [
      { statusCode: 200, chatContent: 'ok-exclusive-k1' },
      { statusCode: 429 },
    ]);

    const r1 = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(r1.status).toBe(200);
    const d1 = (await r1.json()) as { choices: Array<{ message: { content: string } }> };
    expect(d1.choices[0]?.message.content).toBe('ok-exclusive-k1');

    const r2 = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(r2.status).toBe(429);

    // 冷却期内再次请求应被本地拦截，绝不切换至备用 Key
    const r3 = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(r3.status).toBe(429);
    const b3 = (await r3.json()) as { error?: { code?: string } };
    expect(b3.error?.code).toBe('key_cooling');

    const upstreamKeys = openAi.getRequests().map((req) => req.apiKey);
    expect(upstreamKeys.filter((k) => k === 'sk-test-d601-k2').length).toBe(0);
    expect(upstreamKeys).toEqual(['sk-test-d601-k1', 'sk-test-d601-k1']);
  });

  it('T1-D6-02：failover 主备自动接管在 429 与 401 时无缝切换至健康备用 Key', async () => {
    const sandbox = await registerSandbox('t1-d6-02');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, keys } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '主备切换实例',
      keyScheduleMode: 'failover',
      keys: [
        { name: '主Key', key: 'sk-test-d602-k1', priority: 1 },
        { name: '备Key1', key: 'sk-test-d602-k2', priority: 2 },
        { name: '备Key2', key: 'sk-test-d602-k3', priority: 3 },
      ],
    });

    openAi.setKeyBehavior('sk-test-d602-k1', { statusCode: 429 });
    openAi.setKeyBehavior('sk-test-d602-k2', { statusCode: 401 });
    openAi.setKeyBehavior('sk-test-d602-k3', { statusCode: 200, chatContent: 'ok-failover-k3' });

    const res = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(res.status).toBe(200);
    const payload = (await res.json()) as { choices: Array<{ message: { content: string } }> };
    expect(payload.choices[0]?.message.content).toBe('ok-failover-k3');

    expect(openAi.getRequests().map((r) => r.apiKey)).toEqual([
      'sk-test-d602-k1',
      'sk-test-d602-k2',
      'sk-test-d602-k3',
    ]);

    const overview = await driver.invokeOk('app:getOverview');
    const byId = new Map(overview.keys.map((k) => [k.id, k]));
    expect(byId.get(keys[0]!.id)?.runtime.status).toBe('cooling');
    expect(byId.get(keys[1]!.id)?.runtime.dead).toBe(true);
    expect(byId.get(keys[1]!.id)?.runtime.status).toBe('dead');
    expect(byId.get(keys[2]!.id)?.runtime.status).toBe('ready');
  });

  it('T1-D6-03：round_robin 共享轮换池平滑分担多 Key 请求且 inflight 归零', async () => {
    const sandbox = await registerSandbox('t1-d6-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, keys } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '轮换池实例',
      keyScheduleMode: 'round_robin',
      keys: [
        { name: '池K1', key: 'sk-test-d603-k1' },
        { name: '池K2', key: 'sk-test-d603-k2' },
        { name: '池K3', key: 'sk-test-d603-k3' },
      ],
    });

    for (let i = 0; i < 9; i += 1) {
      const resp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: `m${i}` }] }),
      });
      expect(resp.status).toBe(200);
    }

    const counts = new Map<string, number>();
    for (const req of openAi.getRequests()) {
      counts.set(req.apiKey, (counts.get(req.apiKey) ?? 0) + 1);
    }
    expect(counts.get('sk-test-d603-k1')).toBe(3);
    expect(counts.get('sk-test-d603-k2')).toBe(3);
    expect(counts.get('sk-test-d603-k3')).toBe(3);

    const overview = await driver.invokeOk('app:getOverview');
    const byId = new Map(overview.keys.map((k) => [k.id, k]));
    for (const k of keys) {
      expect(byId.get(k.id)?.runtime.totalRequests).toBe(3);
      expect(byId.get(k.id)?.runtime.inflight).toBe(0);
    }
  });

  it('T1-D6-04：/v1/chat/completions SSE 流式响应逐片实时透传并过滤逐跳头', async () => {
    const sandbox = await registerSandbox('t1-d6-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);

    const expectedChunks = ['流片1', '流片2', '流片3', '流片4', '流片5'];
    // 使用独立轻量本地 SSE 上游注入动态逐跳头与普通响应头
    const sseUpstream = http.createServer((_req, res) => {
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache',
        connection: 'x-hop-secret',
        'x-hop-secret': 'leaked-hop',
        'x-keep-header': 'keep-ok',
      });
      let idx = 0;
      const timer = setInterval(() => {
        if (idx < expectedChunks.length) {
          const payload = JSON.stringify({
            id: `chatcmpl-hop-${idx}`,
            object: 'chat.completion.chunk',
            choices: [{ index: 0, delta: { content: expectedChunks[idx] } }],
          });
          res.write(`data: ${payload}\n\n`);
          idx += 1;
        } else {
          clearInterval(timer);
          res.write('data: [DONE]\n\n');
          res.end();
        }
      }, 30);
      res.on('close', () => clearInterval(timer));
    });
    await new Promise<void>((resolve, reject) => {
      sseUpstream.once('error', reject);
      sseUpstream.listen(0, '127.0.0.1', () => {
        sseUpstream.removeListener('error', reject);
        resolve();
      });
    });
    sandbox.trackCleanup(() => new Promise<void>((r) => sseUpstream.close(() => r())));
    const sseAddr = sseUpstream.address();
    if (!sseAddr || typeof sseAddr === 'string') {
      throw new Error('轻量 SSE 上游启动失败');
    }
    const sseV1BaseUrl = `http://127.0.0.1:${sseAddr.port}/v1`;

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '流式透传实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '流式Key', key: 'sk-test-d604-k1' }],
      providerOverrides: { baseUrl: sseV1BaseUrl },
    });

    const resp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({
        model: 'deepseek-chat',
        stream: true,
        messages: [{ role: 'user', content: 'stream' }],
      }),
    });
    expect(resp.status).toBe(200);
    expect(resp.headers.get('content-type') ?? '').toContain('text/event-stream');
    expect(resp.headers.get('access-control-expose-headers')).toBeTruthy();
    expect(resp.headers.get('x-hop-secret')).toBeNull();
    expect(resp.headers.get('x-keep-header')).toBe('keep-ok');

    const reader = resp.body!.getReader();
    const decoder = new TextDecoder();
    let fullText = '';
    let readChunks = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      readChunks += 1;
      fullText += decoder.decode(value, { stream: true });
    }
    fullText += decoder.decode();

    expect(readChunks).toBeGreaterThanOrEqual(2);
    for (const part of expectedChunks) {
      expect(fullText).toContain(part);
    }
    expect(fullText).toContain('data: [DONE]');
  });

  it('T1-D6-05：多路径查询参数透传、占位 Key 替换及自定义请求头与 UA 附加', async () => {
    const sandbox = await registerSandbox('t1-d6-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '请求头透传实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '头透传Key', key: 'sk-test-d605-real-key' }],
      providerOverrides: {
        baseUrl: openAi.v1BaseUrl,
        userAgent: 'DeckAgent/9.0',
        customHeaders: { 'X-Custom-GW': 'yes-header' },
      },
    });

    const modelsResp = await fetch(`${gatewayBaseUrl}/v1/models?limit=5`, {
      method: 'GET',
      headers: { authorization: 'Bearer dsh-placeholder' },
    });
    expect(modelsResp.status).toBe(200);

    const responsesResp = await fetch(`${gatewayBaseUrl}/v1/responses?mode=sync`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', input: 'ping' }),
    });
    expect(responsesResp.status).toBe(200);

    const reqs = openAi.getRequests();
    expect(reqs.length).toBe(2);
    expect(reqs[0]!.method).toBe('GET');
    expect(reqs[0]!.url).toBe('/v1/models?limit=5');
    expect(reqs[1]!.method).toBe('POST');
    expect(reqs[1]!.url).toBe('/v1/responses?mode=sync');
    for (const req of reqs) {
      expect(req.authorization).toBe('Bearer sk-test-d605-real-key');
      expect(req.userAgent).toBe('DeckAgent/9.0');
      expect(req.headers['x-custom-gw']).toBe('yes-header');
    }
  });

  // ==================== D7：持久化用量趋势统计与多维诊断日志 ====================

  it('T1-D7-01：1h/24h/7d 多维用量趋势聚合准确且重启应用后持久化留存', async () => {
    const sandbox = await registerSandbox('t1-d7-01');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    let driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '趋势统计供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K1',
      key: 'sk-test-d701-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'K2',
      key: 'sk-test-d701-k2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const inst1Base = await driver.invokeOk('instance:create', {
      name: '趋势实例A',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k1.id,
      keyPoolIds: [k1.id],
    });
    const inst2Base = await driver.invokeOk('instance:create', {
      name: '趋势实例B',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: k2.id,
      keyPoolIds: [k2.id],
    });

    const inst1 = await driver.invokeOk('instance:update', {
      id: inst1Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });
    const inst2 = await driver.invokeOk('instance:update', {
      id: inst2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const rt1 = await driver.invokeOk('instance:start', { id: inst1.id });
    const rt2 = await driver.invokeOk('instance:start', { id: inst2.id });

    openAi.enqueueKeyBehavior('sk-test-d701-k1', [
      { statusCode: 200 },
      { statusCode: 200 },
      { statusCode: 500 },
    ]);
    openAi.enqueueKeyBehavior('sk-test-d701-k2', [{ statusCode: 401 }]);

    for (let i = 0; i < 3; i += 1) {
      await fetch(`${rt1.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'a' }] }),
      });
    }
    await fetch(`${rt2.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'b' }] }),
    });

    const s1h = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '1h',
      providerId: provider.id,
    });
    const s24h = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '24h',
      providerId: provider.id,
    });
    const s7d = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '7d',
      providerId: provider.id,
    });
    expect(s1h.length).toBe(60);
    expect(s24h.length).toBe(24);
    expect(s7d.length).toBe(7);

    const sumBuckets = (arr: typeof s1h) =>
      arr.reduce(
        (acc, b) => ({
          requests: acc.requests + b.requests,
          successes: acc.successes + b.successes,
          failures: acc.failures + b.failures,
        }),
        { requests: 0, successes: 0, failures: 0 },
      );

    expect(sumBuckets(s1h)).toEqual({ requests: 4, successes: 2, failures: 2 });
    expect(sumBuckets(s24h)).toEqual({ requests: 4, successes: 2, failures: 2 });
    expect(sumBuckets(s7d)).toEqual({ requests: 4, successes: 2, failures: 2 });

    const assertNonEmptyMetrics = (arr: typeof s1h, expectedSingleSuccessRate?: number) => {
      const nonEmpty = arr.filter((b) => b.requests > 0);
      expect(nonEmpty.length).toBeGreaterThanOrEqual(1);
      for (const b of nonEmpty) {
        expect(b.successRate).toBe(Number(((b.successes / b.requests) * 100).toFixed(2)));
        expect(b.avgLatencyMs).toBeGreaterThan(0);
      }
      if (expectedSingleSuccessRate !== undefined && nonEmpty.length === 1) {
        expect(nonEmpty[0]!.successRate).toBe(expectedSingleSuccessRate);
      }
    };
    assertNonEmptyMetrics(s1h, 50);
    assertNonEmptyMetrics(s24h, 50);
    assertNonEmptyMetrics(s7d, 50);

    const inst1Series = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '1h',
      instanceId: inst1.id,
    });
    expect(sumBuckets(inst1Series)).toEqual({ requests: 3, successes: 2, failures: 1 });
    assertNonEmptyMetrics(inst1Series, 66.67);

    // 优雅退出使 flush() 落盘，随后重启验证数据零丢失
    await driver.invokeOk('instance:stopAll');
    await driver.quitCleanly();

    driver = await launchTrackedDriver(sandbox, { headless: true });
    const afterRestartSeries = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '1h',
      keyId: k1.id,
    });
    expect(sumBuckets(afterRestartSeries)).toEqual({ requests: 3, successes: 2, failures: 1 });
    assertNonEmptyMetrics(afterRestartSeries, 66.67);
    const afterInst2Series = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '1h',
      instanceId: inst2.id,
    });
    expect(sumBuckets(afterInst2Series)).toEqual({ requests: 1, successes: 0, failures: 1 });
    assertNonEmptyMetrics(afterInst2Series, 0);
  });

  it('T1-D7-02：diagnostics:queryLogs 多维筛选与分页一致性', async () => {
    const sandbox = await registerSandbox('t1-d7-02');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const g1 = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '日志实例Alpha',
      keyScheduleMode: 'exclusive',
      keys: [{ name: 'KeyAlpha', key: 'sk-test-d702-k1' }],
    });
    const g2 = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '日志实例Beta',
      keyScheduleMode: 'exclusive',
      keys: [{ name: 'KeyBeta', key: 'sk-test-d702-k2' }],
    });

    const tStart = Date.now() - 1000;
    openAi.enqueueKeyBehavior('sk-test-d702-k1', [{ statusCode: 200 }, { statusCode: 502 }]);
    openAi.enqueueKeyBehavior('sk-test-d702-k2', [{ statusCode: 401 }]);

    await fetch(`${g1.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'ok' }] }),
    });
    await fetch(`${g1.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'err502' }] }),
    });
    await fetch(`${g2.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'err401' }] }),
    });
    await driver.invokeOk('key:probeQuota', {
      providerId: g1.provider.id,
      keyId: g1.keys[0]!.id,
      mode: 'models',
    });

    const errLogs = await driver.invokeOk('diagnostics:queryLogs', { onlyErrors: true });
    expect(errLogs.total).toBeGreaterThanOrEqual(2);
    expect(errLogs.items.every((item) => item.level === 'error' || (item.statusCode ?? 0) >= 400)).toBe(
      true,
    );

    const alphaGwLogs = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: g1.instance.id,
      source: 'gateway',
      since: tStart,
      until: Date.now() + 5000,
    });
    expect(alphaGwLogs.total).toBeGreaterThanOrEqual(2);
    expect(alphaGwLogs.items.every((item) => item.instanceId === g1.instance.id && item.source === 'gateway')).toBe(true);

    const search502 = await driver.invokeOk('diagnostics:queryLogs', {
      keyId: g1.keys[0]!.id,
      search: '502',
    });
    expect(search502.total).toBeGreaterThanOrEqual(1);
    expect(search502.items[0]?.statusCode).toBe(502);

    const page1 = await driver.invokeOk('diagnostics:queryLogs', { limit: 2, offset: 0 });
    const page2 = await driver.invokeOk('diagnostics:queryLogs', { limit: 2, offset: 2 });
    expect(page1.items.length).toBeLessThanOrEqual(2);
    expect(page1.total).toBe(page2.total);
    if (page2.items.length > 0) {
      expect(page1.items[0]?.id).not.toBe(page2.items[0]?.id);
    }
  });

  it('T1-D7-03：event:logBatch 实时批量推送与 diagnostics:clearLogs 清空持久化', async () => {
    const sandbox = await registerSandbox('t1-d7-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    let driver = await launchTrackedDriver(sandbox, { headless: false });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '批推日志实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '批推Key', key: 'sk-test-d703-k1' }],
    });

    const events = await driver.subscribeEvents();
    await events.clearEvents();

    const resp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'push' }] }),
    });
    expect(resp.status).toBe(200);

    const batches = await waitForCondition(
      async () => {
        const ev = await events.getEvents();
        return ev.logBatch.length > 0 ? ev.logBatch : null;
      },
      { timeoutMs: 6000, message: '未收到 event:logBatch 实时推送' },
    );
    expect(batches.flat().length).toBeGreaterThan(0);

    await driver.invokeOk('instance:stopAll');
    const cleared = await driver.invokeOk('diagnostics:clearLogs');
    expect(cleared.cleared).toBe(true);

    const afterClear = await driver.invokeOk('diagnostics:queryLogs', {});
    expect(afterClear.total).toBe(0);
    expect(afterClear.items).toEqual([]);

    await driver.quitCleanly();

    driver = await launchTrackedDriver(sandbox, { headless: true });
    const afterRestart = await driver.invokeOk('diagnostics:queryLogs', {});
    expect(afterRestart.total).toBe(0);
  });

  it('T1-D7-04：响应 x-quota-* 头配额消耗精确同步至 Key 运行态与 1h 趋势 quotaConsumed', async () => {
    const sandbox = await registerSandbox('t1-d7-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, keys } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '配额消费实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '配额Key', key: 'sk-test-d704-k1' }],
    });

    openAi.enqueueKeyBehavior('sk-test-d704-k1', [
      { statusCode: 200, quotaHeaders: { limit: 100, used: 10, remaining: 90 } },
      { statusCode: 200, quotaHeaders: { limit: 100, used: 15, remaining: 85 } },
      { statusCode: 200, quotaHeaders: { limit: 100, used: 23, remaining: 77 } },
    ]);

    for (let i = 0; i < 3; i += 1) {
      const resp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: `q${i}` }] }),
      });
      expect(resp.status).toBe(200);
    }

    const overview = await driver.invokeOk('app:getOverview');
    const targetKey = overview.keys.find((k) => k.id === keys[0]!.id)!;
    expect(targetKey.runtime.limit).toBe(100);
    expect(targetKey.runtime.used).toBe(23);
    expect(targetKey.runtime.remaining).toBe(77);

    const series = await driver.invokeOk('diagnostics:getUsageSeries', {
      range: '1h',
      keyId: keys[0]!.id,
    });
    const totalQuotaConsumed = series.reduce((sum, b) => sum + b.quotaConsumed, 0);
    expect(totalQuotaConsumed).toBe(23);
  });

  it('T1-D7-05：超过 8000ms 默认阈值的慢请求自动标记 slow=true 并保留上下文详情', { timeout: 30000 }, async () => {
    const sandbox = await registerSandbox('t1-d7-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, instance } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '慢请求实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '慢Key', key: 'sk-test-d705-k1' }],
      providerOverrides: { timeoutMs: 30000 },
    });

    openAi.enqueueKeyBehavior('sk-test-d705-k1', [
      { statusCode: 200, delayMs: 50, chatContent: 'fast-ok' },
      { statusCode: 200, delayMs: 8300, chatContent: 'slow-ok' },
    ]);

    const rFast = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'fast' }] }),
    });
    expect(rFast.status).toBe(200);

    const rSlow = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'slow' }] }),
    });
    expect(rSlow.status).toBe(200);

    const slowLogs = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: instance.id,
      slowOnly: true,
    });
    expect(slowLogs.total).toBe(1);
    const slowEntry = slowLogs.items[0]!;
    expect(slowEntry.slow).toBe(true);
    expect(slowEntry.statusCode).toBe(200);
    expect(slowEntry.latencyMs).toBeGreaterThanOrEqual(8000);
    expect(slowEntry.instanceId).toBe(instance.id);
    expect(slowEntry.message).toContain('/v1/chat/completions');
  });

  // ==================== D8：DSH 探测、主端备份接管还原与双模严格隔离建库 ====================

  it('T1-D8-01：dsh:detect 支持配置路径优先与传参探测并正确回报主端状态', async () => {
    const sandbox = await registerSandbox('t1-d8-01');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    seedCompletePrimaryDshHome(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const viaConfig = await driver.invokeOk('dsh:detect');
    expect(viaConfig.found).toBe(true);
    expect(viaConfig.exePath).toBe(path.resolve(fakeDsh.exePath));
    expect(viaConfig.primaryDshHome).toBe(path.resolve(sandbox.primaryDshHome));
    expect(viaConfig.primaryDshHomeExists).toBe(true);
    expect(viaConfig.primaryBackedUp).toBe(false);
    expect(viaConfig.primaryTakenOver).toBe(false);

    await driver.invokeOk('app:updateSettings', { paths: { dshExe: '' } });
    const viaCustomArg = await driver.invokeOk('dsh:detect', fakeDsh.exePath);
    expect(viaCustomArg.found).toBe(true);
    expect(viaCustomArg.exePath).toBe(path.resolve(fakeDsh.exePath));
  });

  it('T1-D8-02：主桌面端安全留备份接管网关与一键字节级还原（不破坏会话与隔离条目）', async () => {
    const sandbox = await registerSandbox('t1-d8-02');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const seeded = seedCompletePrimaryDshHome(sandbox, { includeIsolatedEntries: true });
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const originalPatchBytes = fs.readFileSync(seeded.cordisPatchPath);
    const originalPatchSha = createHash('sha256').update(originalPatchBytes).digest('hex');
    const originalSessionSha = sha256File(
      path.join(sandbox.primaryDshHome, 'sessions', 'secret-session.json'),
    );
    const originalCredSha = sha256File(path.join(sandbox.primaryDshHome, '.credentials.yaml'));

    const takeoverRes = await driver.invokeOk('dsh:takeoverPrimary', true);
    expect(takeoverRes.backedUp).toBe(true);
    expect(takeoverRes.takenOver).toBe(true);

    const backupPath = `${seeded.cordisPatchPath}${DSH_PRIMARY_BACKUP_SUFFIX}`;
    expect(fs.existsSync(backupPath)).toBe(true);
    expect(sha256File(backupPath)).toBe(originalPatchSha);

    const patchedText = fs.readFileSync(seeded.cordisPatchPath, 'utf8');
    expect(patchedText).toContain('provider: dshdeck');
    expect(patchedText).toContain('dshdeck:');
    expect(patchedText).toContain('ui-settings');

    const detectAfterTakeover = await driver.invokeOk('dsh:detect');
    expect(detectAfterTakeover.primaryBackedUp).toBe(true);
    expect(detectAfterTakeover.primaryTakenOver).toBe(true);

    // 验证敏感会话与凭据文件全程零改动
    expect(sha256File(path.join(sandbox.primaryDshHome, 'sessions', 'secret-session.json'))).toBe(
      originalSessionSha,
    );
    expect(sha256File(path.join(sandbox.primaryDshHome, '.credentials.yaml'))).toBe(originalCredSha);

    const restoreRes = await driver.invokeOk('dsh:takeoverPrimary', false);
    expect(restoreRes.backedUp).toBe(false);
    expect(restoreRes.takenOver).toBe(false);
    expect(fs.existsSync(backupPath)).toBe(false);
    expect(sha256File(seeded.cordisPatchPath)).toBe(originalPatchSha);
  });

  it('T1-D8-03：clone 克隆原版建库继承可克隆资产并严格隔离全部 8 项账号会话条目', async () => {
    const sandbox = await registerSandbox('t1-d8-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'dsh-plugin-custom': '2.3.4' },
      skills: { 'clone-skill': '# 克隆测试技能\n' },
      promptInjectContent: '<!-- 克隆测试提示词 -->\n',
      includeIsolatedEntries: true,
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const inst = await driver.invokeOk('instance:create', {
      name: '克隆分身1',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const pkgJson = JSON.parse(
      fs.readFileSync(path.join(inst.dshHome, 'profiles', 'desktop', 'package.json'), 'utf8'),
    ) as { dependencies: Record<string, string>; dsh: { profile: { bundles: string[] } } };
    expect(pkgJson.dependencies['dsh-plugin-custom']).toBe('2.3.4');
    expect(pkgJson.dsh.profile.bundles).toContain('dsh-plugin-custom');
    expect(
      fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-plugin-custom')),
    ).toBe(true);
    expect(fs.existsSync(path.join(inst.dshHome, 'skills', 'clone-skill', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(inst.dshHome, '.agent-presets', 'default.json'))).toBe(true);
    expect(fs.readFileSync(path.join(inst.dshHome, 'prompt-inject.md'), 'utf8')).toContain(
      '克隆测试提示词',
    );

    const patchText = fs.readFileSync(
      path.join(inst.dshHome, 'profiles', 'desktop', 'cordis.patch.yml'),
      'utf8',
    );
    expect(patchText).toContain('ui-settings');
    expect(patchText).toContain('provider: dshdeck');
    expect(patchText).toContain(`127.0.0.1:${inst.gatewayPort}`);
    expect(patchText).not.toContain('mock-primary-placeholder');

    // 严格检查 8 项隔离条目在分身各目录均不存在
    for (const entry of DSH_ISOLATED_ENTRIES) {
      expect(fs.existsSync(path.join(inst.dshHome, entry))).toBe(false);
      expect(fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', entry))).toBe(false);
      expect(fs.existsSync(path.join(inst.userDataDir, entry))).toBe(false);
    }
  });

  it('T1-D8-04：clean 全新干净建库仅包含官方基础核心包而不继承旧插件与技能', async () => {
    const sandbox = await registerSandbox('t1-d8-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: {
        'third-party-ext-a': '1.0.0',
        'third-party-ext-b': '2.0.0',
      },
      skills: { 'legacy-primary-skill': '# 不应出现\n' },
      includeIsolatedEntries: true,
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const inst = await driver.invokeOk('instance:create', {
      name: '干净新版分身',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const pkgJson = JSON.parse(
      fs.readFileSync(path.join(inst.dshHome, 'profiles', 'desktop', 'package.json'), 'utf8'),
    ) as { dependencies: Record<string, string>; dsh: { profile: { bundles: string[] } } };
    expect(pkgJson.dependencies).toEqual({});
    expect(pkgJson.dsh.profile.bundles).toEqual([...DSH_BASE_BUNDLES]);
    expect(
      fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', 'node_modules', 'third-party-ext-a')),
    ).toBe(false);
    expect(fs.existsSync(path.join(inst.dshHome, 'skills', 'legacy-primary-skill'))).toBe(false);

    for (const entry of DSH_ISOLATED_ENTRIES) {
      expect(fs.existsSync(path.join(inst.dshHome, entry))).toBe(false);
      expect(fs.existsSync(path.join(inst.userDataDir, entry))).toBe(false);
    }
  });

  it('T1-D8-05：instance:update 与 instance:delete({ removeFiles: true }) 正确持久化并安全清理分身目录', async () => {
    const sandbox = await registerSandbox('t1-d8-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const seeded = seedCompletePrimaryDshHome(sandbox);
    const customWorkDir = path.join(sandbox.workDir, 'inst-work-update');
    fs.mkdirSync(customWorkDir, { recursive: true });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const created = await driver.invokeOk('instance:create', {
      name: '待更新实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const updated = await driver.invokeOk('instance:update', {
      id: created.id,
      patch: {
        name: '已更新分身',
        colorBadge: '#27C485',
        note: '新版备注信息',
        defaultWorkDir: customWorkDir,
        proxyMode: 'custom',
        customProxyUrl: 'http://127.0.0.1:18080',
      },
    });
    expect(updated.name).toBe('已更新分身');
    expect(updated.colorBadge).toBe('#27C485');
    expect(updated.note).toBe('新版备注信息');
    expect(updated.defaultWorkDir).toBe(customWorkDir);
    expect(updated.proxyMode).toBe('custom');

    const overviewAfterUpdate = await driver.invokeOk('app:getOverview');
    const found = overviewAfterUpdate.instances.find((i) => i.id === created.id);
    expect(found?.name).toBe('已更新分身');
    expect(found?.colorBadge).toBe('#27C485');

    const delRes = await driver.invokeOk('instance:delete', {
      id: created.id,
      removeFiles: true,
    });
    expect(delRes.deleted).toBe(true);
    expect(fs.existsSync(created.dshHome)).toBe(false);
    expect(fs.existsSync(created.userDataDir)).toBe(false);

    const overviewAfterDelete = await driver.invokeOk('app:getOverview');
    expect(overviewAfterDelete.instances.find((i) => i.id === created.id)).toBeUndefined();
    expect(fs.existsSync(seeded.packageJsonPath)).toBe(true);
  });

  // ==================== D9：存储策略、按项插件同步、纯内核探活与防回环参数 ====================

  it('T1-D9-01：junction 零空间联接与 copy 独立副本语义及 shareRuntimes 安全卸载', async () => {
    const sandbox = await registerSandbox('t1-d9-01');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const seeded = seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'shared-plugin': '1.0.0' },
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const instJunction = await driver.invokeOk('instance:create', {
      name: '联接分身A',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'direct',
    });
    const instCopy = await driver.invokeOk('instance:create', {
      name: '副本分身B',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const jNodeModules = path.join(instJunction.dshHome, 'profiles', 'desktop', 'node_modules');
    const jRuntimes = path.join(instJunction.dshHome, DSH_RUNTIMES_DIR);
    expect(fs.lstatSync(jNodeModules).isSymbolicLink()).toBe(true);
    expect(fs.lstatSync(jRuntimes).isSymbolicLink()).toBe(true);

    // 主端新增模块文件，Junction 分身立即可见
    const liveMarkerPath = path.join(seeded.profileDir, 'node_modules', 'shared-plugin', 'live.txt');
    fs.writeFileSync(liveMarkerPath, 'synced-live', 'utf8');
    expect(fs.existsSync(path.join(jNodeModules, 'shared-plugin', 'live.txt'))).toBe(true);

    // 独立副本修改文件不影响主端
    const copyPluginFile = path.join(
      instCopy.dshHome,
      'profiles',
      'desktop',
      'node_modules',
      'shared-plugin',
      'index.js',
    );
    const primaryPluginFile = path.join(seeded.profileDir, 'node_modules', 'shared-plugin', 'index.js');
    const primaryOrig = fs.readFileSync(primaryPluginFile, 'utf8');
    fs.writeFileSync(copyPluginFile, '// modified in copy only\n', 'utf8');
    expect(fs.readFileSync(primaryPluginFile, 'utf8')).toBe(primaryOrig);

    const primaryRuntimeManifest = path.join(
      sandbox.primaryDshHome,
      DSH_RUNTIMES_DIR,
      'runtime-manifest.json',
    );
    const runtimeShaBefore = sha256File(primaryRuntimeManifest);

    // 先动态卸载 shareRuntimes：安全移除分身下的 dsh-runtimes 联接，主端文件 100% 完好
    const unshared = await driver.invokeOk('instance:update', {
      id: instJunction.id,
      patch: { shareRuntimes: false },
    });
    expect(unshared.shareRuntimes).toBe(false);
    expect(fs.existsSync(jRuntimes)).toBe(false);
    expect(sha256File(primaryRuntimeManifest)).toBe(runtimeShaBefore);

    // 删除 Junction 实例，源端 node_modules 与 dsh-runtimes 100% 完好
    await driver.invokeOk('instance:delete', { id: instJunction.id, removeFiles: true });
    expect(fs.existsSync(instJunction.dshHome)).toBe(false);
    expect(fs.existsSync(liveMarkerPath)).toBe(true);
    expect(fs.existsSync(primaryRuntimeManifest)).toBe(true);
    expect(sha256File(primaryRuntimeManifest)).toBe(runtimeShaBefore);
  });

  it('T1-D9-02：plugin:compare 精确对比 dependencies、bundles 与 skills 差异状态', async () => {
    const sandbox = await registerSandbox('t1-d9-02');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'plugin-p1': '1.0.0', 'plugin-p2': '2.0.0' },
      skills: { 'skill-s1': '# S1 来源版本\n' },
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const instA = await driver.invokeOk('instance:create', {
      name: '对比源实例A',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const instB = await driver.invokeOk('instance:create', {
      name: '对比目标实例B',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    // 为目标实例 B 手动放置 P1@1.0.0、P2@1.1.0、P3@1.0.0 与技能 S2
    const bProfileDir = path.join(instB.dshHome, 'profiles', 'desktop');
    const bPkgPath = path.join(bProfileDir, 'package.json');
    const bPkg = JSON.parse(fs.readFileSync(bPkgPath, 'utf8')) as {
      dependencies: Record<string, string>;
      dsh: { profile: { bundles: string[] } };
    };
    bPkg.dependencies = { 'plugin-p1': '1.0.0', 'plugin-p2': '1.1.0', 'plugin-p3': '1.0.0' };
    bPkg.dsh.profile.bundles = [...DSH_BASE_BUNDLES, 'plugin-p1', 'plugin-p2', 'plugin-p3'];
    fs.writeFileSync(bPkgPath, JSON.stringify(bPkg, null, 2), 'utf8');
    for (const pName of ['plugin-p1', 'plugin-p2', 'plugin-p3']) {
      const pDir = path.join(bProfileDir, 'node_modules', pName);
      fs.mkdirSync(pDir, { recursive: true });
      fs.writeFileSync(
        path.join(pDir, 'package.json'),
        JSON.stringify({ name: pName, version: bPkg.dependencies[pName] }),
        'utf8',
      );
    }
    const bSkillS2 = path.join(instB.dshHome, 'skills', 'skill-s2');
    fs.mkdirSync(bSkillS2, { recursive: true });
    fs.writeFileSync(path.join(bSkillS2, 'SKILL.md'), '# S2 独有技能\n', 'utf8');

    const diff = await driver.invokeOk('plugin:compare', {
      sourceInstanceId: instA.id,
      targetInstanceId: instB.id,
    });
    const pluginMap = new Map(diff.plugins.map((p) => [p.name, p]));
    const skillMap = new Map(diff.skills.map((s) => [s.name, s]));

    expect(pluginMap.get('plugin-p1')?.status).toBe('same');
    expect(pluginMap.get('plugin-p2')?.status).toBe('version_diff');
    expect(pluginMap.get('plugin-p2')?.sourceVersion).toBe('2.0.0');
    expect(pluginMap.get('plugin-p2')?.targetVersion).toBe('1.1.0');
    expect(pluginMap.get('plugin-p3')?.status).toBe('target_only');
    expect(skillMap.get('skill-s1')?.status).toBe('source_only');
    expect(skillMap.get('skill-s2')?.status).toBe('target_only');
    expect(diff.assets.find((a) => a.kind === 'agent-presets')?.inSource).toBe(true);
  });

  it('T1-D9-03：plugin:sync 勾选式按项精准同步插件、技能与预设资产', async () => {
    const sandbox = await registerSandbox('t1-d9-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'plugin-p2': '2.0.0', 'plugin-p4': '4.0.0' },
      skills: { 'skill-s1': '# S1', 'skill-s3': '# S3' },
      promptInjectContent: '<!-- 来自源实例的提示词 -->\n',
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const instA = await driver.invokeOk('instance:create', {
      name: '同步源A',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const instB = await driver.invokeOk('instance:create', {
      name: '同步目标B',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    // 目标预先保留 P3 与旧版 P2
    const bProfileDir = path.join(instB.dshHome, 'profiles', 'desktop');
    const bPkgPath = path.join(bProfileDir, 'package.json');
    const bPkg = JSON.parse(fs.readFileSync(bPkgPath, 'utf8')) as {
      dependencies: Record<string, string>;
      dsh: { profile: { bundles: string[] } };
    };
    bPkg.dependencies = { 'plugin-p2': '1.1.0', 'plugin-p3': '1.0.0' };
    bPkg.dsh.profile.bundles = [...DSH_BASE_BUNDLES, 'plugin-p2', 'plugin-p3'];
    fs.writeFileSync(bPkgPath, JSON.stringify(bPkg, null, 2), 'utf8');
    fs.mkdirSync(path.join(bProfileDir, 'node_modules', 'plugin-p3'), { recursive: true });

    const syncRes = await driver.invokeOk('plugin:sync', {
      sourceInstanceId: instA.id,
      targetInstanceId: instB.id,
      pluginNames: ['plugin-p2'],
      skillNames: ['skill-s1'],
      syncAssets: ['prompt-inject'],
      storageStrategy: 'copy',
      overwriteExisting: true,
    });
    expect(syncRes.ok).toBe(true);
    expect(syncRes.syncedPlugins).toContain('plugin-p2');
    expect(syncRes.syncedSkills).toContain('skill-s1');
    expect(syncRes.syncedAssets).toContain('prompt-inject');

    const bPkgAfter = JSON.parse(fs.readFileSync(bPkgPath, 'utf8')) as {
      dependencies: Record<string, string>;
    };
    expect(bPkgAfter.dependencies['plugin-p2']).toBe('2.0.0');
    expect(bPkgAfter.dependencies['plugin-p3']).toBe('1.0.0');
    expect(bPkgAfter.dependencies['plugin-p4']).toBeUndefined();
    expect(fs.existsSync(path.join(instB.dshHome, 'skills', 'skill-s1', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(instB.dshHome, 'skills', 'skill-s3'))).toBe(false);
    expect(fs.readFileSync(path.join(instB.dshHome, 'prompt-inject.md'), 'utf8')).toContain(
      '来自源实例的提示词',
    );
  });

  it('T1-D9-04：代理模式与直连模式防回环启动参数、网关变量及代理环境变量红线', async () => {
    const sandbox = await registerSandbox('t1-d9-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const proxyCluster = await createMockProxyCluster(sandbox);
    const httpProxyNode = await proxyCluster.createHttpProxy({ name: 'NodeProxy' });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        HTTP_PROXY: 'http://127.0.0.1:9999',
        HTTPS_PROXY: 'http://127.0.0.1:9998',
        ALL_PROXY: 'socks5://127.0.0.1:9997',
        http_proxy: 'http://127.0.0.1:9996',
        https_proxy: 'http://127.0.0.1:9995',
        all_proxy: 'socks5://127.0.0.1:9994',
        Http_Proxy: 'http://127.0.0.1:9993',
        Https_Proxy: 'http://127.0.0.1:9992',
        All_Proxy: 'socks5://127.0.0.1:9991',
      },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      dshExe: fakeDsh.exePath,
      mihomoExe: fakeMihomo.exePath,
    });

    const nodePort = httpProxyNode.port;
    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: `proxies:\n  - name: NodeProxy\n    type: http\n    server: 127.0.0.1\n    port: ${nodePort}\n`,
      saveToPool: true,
    });

    const chPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    const ch = await driver.invokeOk('vpn:upsertChannel', {
      name: '代理通道1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: chPort,
      selectedNodeName: 'NodeProxy',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const instProxy = await driver.invokeOk('instance:create', {
      name: '代理防回环实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch.id,
    });
    const instProxyUpd = await driver.invokeOk('instance:update', {
      id: instProxy.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const instDirect = await driver.invokeOk('instance:create', {
      name: '直连清变量实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const instDirectUpd = await driver.invokeOk('instance:update', {
      id: instDirect.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const rtProxy = await driver.invokeOk('instance:start', { id: instProxyUpd.id });
    const launchesAfter1 = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 1 ? list : null;
      },
      { message: '等待代理实例 FakeDsh 写盘超时' },
    );

    const rtDirect = await driver.invokeOk('instance:start', { id: instDirectUpd.id });
    const launchesAfter2 = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 2 ? list : null;
      },
      { message: '等待直连实例 FakeDsh 写盘超时' },
    );

    const launchProxy = launchesAfter1[0]!;
    const expectedProxyHttp = `http://127.0.0.2:${chPort}`;
    const expectedProxyAll = `socks5://127.0.0.2:${chPort}`;
    expect(launchProxy.argv).toContain(`--proxy-server=${expectedProxyHttp}`);
    expect(launchProxy.argv).toContain(`--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`);
    expect(launchProxy.argv.join(' ')).not.toContain(FORBIDDEN_LOOPBACK_MARKER);
    const getCaseInsensitiveEnv = (envObj: Record<string, string | undefined>, targetKey: string) => {
      const lower = targetKey.toLowerCase();
      const hit = Object.entries(envObj).find(([k]) => k.toLowerCase() === lower);
      return hit?.[1];
    };
    expect(getCaseInsensitiveEnv(launchProxy.env, 'HTTP_PROXY')).toBe(expectedProxyHttp);
    expect(getCaseInsensitiveEnv(launchProxy.env, 'HTTPS_PROXY')).toBe(expectedProxyHttp);
    expect(getCaseInsensitiveEnv(launchProxy.env, 'ALL_PROXY')).toBe(expectedProxyAll);
    expect(getCaseInsensitiveEnv(launchProxy.env, 'NO_PROXY')).toBe('127.0.0.0/8,localhost,::1');
    expect(launchProxy.env.DSH_HOME).toBe(instProxyUpd.dshHome);
    expect(launchProxy.env.DSH_GATEWAY_BASE_URL).toBe(rtProxy.gatewayBaseUrl);
    expect(launchProxy.env.DSH_DECK_PLACEHOLDER_KEY).toBeTruthy();

    const launchDirect = launchesAfter2[1]!;
    expect(launchDirect.argv).toContain('--no-proxy-server');
    expect(launchDirect.argv.join(' ')).not.toContain(FORBIDDEN_LOOPBACK_MARKER);
    // 大小写不敏感遍历全部环境变量，确认除 no_proxy 与 npx 注入的 npm_config_* 外无任何 proxy 变量残留
    const isNonNoProxyVar = ([k, v]: [string, string | undefined]) => {
      const lower = k.toLowerCase();
      return (
        v !== undefined &&
        lower.includes('proxy') &&
        lower !== 'no_proxy' &&
        !lower.startsWith('npm_config_')
      );
    };
    const leakedProxyEnvEntries = Object.entries(launchDirect.env)
      .filter(isNonNoProxyVar)
      .map(([k, v]) => `${k}=${v}`);
    expect(leakedProxyEnvEntries).toEqual([]);
    expect(launchDirect.env.NO_PROXY ?? launchDirect.env.no_proxy).toBe('127.0.0.0/8,localhost,::1');
    expect(launchDirect.env.DSH_HOME).toBe(instDirectUpd.dshHome);
    expect(launchDirect.env.DSH_GATEWAY_BASE_URL).toBe(rtDirect.gatewayBaseUrl);

    // 独立验证 Windows 混合大小写代理环境变量（Http_Proxy/Https_Proxy/All_Proxy）不被遗漏穿透
    await driver.invokeOk('instance:stopAll');
    await driver.quitCleanly();
    fakeDsh.clearLaunches();

    const driverMixed = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        Http_Proxy: 'http://127.0.0.1:9993',
        Https_Proxy: 'http://127.0.0.1:9992',
        All_Proxy: 'socks5://127.0.0.1:9991',
      },
    });
    await driverMixed.invokeOk('instance:start', { id: instDirectUpd.id });
    const mixedLaunches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 1 ? list : null;
      },
      { message: '等待混合大小写直连实例 FakeDsh 写盘超时' },
    );
    const leakedMixedEntries = Object.entries(mixedLaunches[0]!.env)
      .filter(isNonNoProxyVar)
      .map(([k, v]) => `${k}=${v}`);
    expect(leakedMixedEntries).toEqual([]);
  });

  it('T1-D9-05：纯内核 process.kill(pid, 0) 稳态探活 0 次拉起外部脚本且掉线收敛', { timeout: 30000 }, async () => {
    const sandbox = await registerSandbox('t1-d9-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const shellCallLog = path.join(sandbox.logsDir, 'shell-calls.log');

    buildShellCallInterceptorExe(sandbox, SHELL_INTERCEPT_EXE_NAME, shellCallLog);
    buildShellCallInterceptorExe(sandbox, WMIC_INTERCEPT_EXE_NAME, shellCallLog);
    buildShellCallInterceptorExe(sandbox, TASKLIST_INTERCEPT_EXE_NAME, shellCallLog, true);

    const driver = await launchTrackedDriver(sandbox, {
      headless: false,
      extraEnv: {
        PATH: `${sandbox.binDir}${path.delimiter}${process.env.PATH ?? ''}`,
      },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const i1Base = await driver.invokeOk('instance:create', {
      name: '探活实例1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const i2Base = await driver.invokeOk('instance:create', {
      name: '探活实例2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const i1 = await driver.invokeOk('instance:update', {
      id: i1Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });
    const i2 = await driver.invokeOk('instance:update', {
      id: i2Base.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const events = await driver.subscribeEvents();
    const rt1 = await driver.invokeOk('instance:start', { id: i1.id });
    const rt2 = await driver.invokeOk('instance:start', { id: i2.id });
    expect(rt1.mainPid).toBeGreaterThan(0);
    expect(rt2.mainPid).toBeGreaterThan(0);

    await waitForCondition(() => (fakeDsh.getLaunches().length >= 2 ? true : null), {
      message: '等待 2 个 FakeDsh 实例启动日志超时',
    });
    await events.clearEvents();

    // 稳态等待 3 个 StateTick 探活周期（~8.5 秒），校验 0 次外部进程探活调用
    await delayMs(8500);
    const shellCallsDuringSteady = fs.existsSync(shellCallLog)
      ? fs
          .readFileSync(shellCallLog, 'utf8')
          .split(/\r?\n/)
          .filter((l) => l.trim().length > 0)
      : [];
    expect(shellCallsDuringSteady.length).toBe(0);

    // 外部精确杀死实例 1 桩进程，验证下一个探活周期自动收敛为 running=false 且绝不误抹存活实例 2
    fakeDsh.killProcess(rt1.mainPid!);
    await waitForCondition(
      async () => {
        const ov = await driver.invokeOk('app:getOverview');
        const r1 = ov.instanceRuntimes[i1.id];
        return r1 && !r1.running && r1.pids.length === 0 ? true : null;
      },
      { timeoutMs: 8000, message: '外部终止实例 1 后运行态未及时收敛为 running=false' },
    );

    // 额外等待 600ms 让异步 scanRunningProcesses 完全收尾后再复检，防竞态漏检
    await delayMs(600);
    expect(isPidAlive(rt2.mainPid!)).toBe(true);
    const ovSettled = await driver.invokeOk('app:getOverview');
    const r1Settled = ovSettled.instanceRuntimes[i1.id];
    const r2Settled = ovSettled.instanceRuntimes[i2.id];
    expect(r1Settled?.running).toBe(false);
    expect(r1Settled?.pids).toEqual([]);
    expect(r2Settled?.running).toBe(true);
  });

  // ==================== D10：多开体验、托盘零开销、节流推流与开源安全/打包基线 ====================

  it('T1-D10-01：多开颜色角标、备注、默认工作目录与一键 startAll / stopAll', async () => {
    const sandbox = await registerSandbox('t1-d10-01');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const workDirA = path.join(sandbox.workDir, 'project-alpha');
    const workDirB = path.join(sandbox.workDir, 'project-beta');
    fs.mkdirSync(workDirA, { recursive: true });
    fs.mkdirSync(workDirB, { recursive: true });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const aBase = await driver.invokeOk('instance:create', {
      name: '全控分身A',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      colorBadge: '#22c55e',
      note: 'Alpha 备注',
      defaultWorkDir: workDirA,
    });
    const bBase = await driver.invokeOk('instance:create', {
      name: '全控分身B',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      colorBadge: '#3b82f6',
      note: 'Beta 备注',
      defaultWorkDir: workDirB,
    });
    const a = await driver.invokeOk('instance:update', {
      id: aBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });
    const b = await driver.invokeOk('instance:update', {
      id: bBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    expect(a.colorBadge).toBe('#22c55e');
    expect(b.note).toBe('Beta 备注');

    const startResults = await driver.invokeOk('instance:startAll');
    expect(startResults.length).toBe(2);
    expect(startResults.every((r) => r.ok)).toBe(true);

    const launches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 2 ? list : null;
      },
      { message: '等待 startAll 两个 FakeDsh 写盘超时' },
    );
    const cwds = launches.map((l) => path.resolve(l.cwd));
    expect(cwds).toContain(path.resolve(workDirA));
    expect(cwds).toContain(path.resolve(workDirB));

    const ovRunning = await driver.invokeOk('app:getOverview');
    expect(ovRunning.instanceRuntimes[a.id]?.gatewayListening).toBe(true);
    expect(ovRunning.instanceRuntimes[b.id]?.gatewayListening).toBe(true);

    const stopResults = await driver.invokeOk('instance:stopAll');
    expect(stopResults.every((r) => r.ok)).toBe(true);

    const ovStopped = await driver.invokeOk('app:getOverview');
    expect(ovStopped.instanceRuntimes[a.id]?.running).toBe(false);
    expect(ovStopped.instanceRuntimes[b.id]?.running).toBe(false);
    expect(ovStopped.instanceRuntimes[a.id]?.gatewayListening).toBe(false);
  });

  it('T1-D10-02：Win32 instance:focusWindow 置顶唤醒可见窗口与桌面 .lnk 快捷方式生成校验', { timeout: 30000 }, async () => {
    const sandbox = await registerSandbox('t1-d10-02');
    const usedPorts = new Set<number>();
    const launchLogPath = path.join(sandbox.logsDir, 'winforms-dsh.log');
    const winFormsExe = buildWinFormsDshStubExe(sandbox, launchLogPath);
    const workDirInst = path.join(sandbox.workDir, 'shortcut-cwd');
    fs.mkdirSync(workDirInst, { recursive: true });

    // 启动非 headless Electron 以支持真实 Win32 窗口和聚焦交互
    const driver = await launchTrackedDriver(sandbox, { headless: false });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: winFormsExe });

    const instBase = await driver.invokeOk('instance:create', {
      name: '置顶与快捷分身',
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

    const rt = await driver.invokeOk('instance:start', { id: inst.id });
    expect(rt.mainPid).toBeGreaterThan(0);
    sandbox.trackProcess(rt.mainPid!);

    await waitForCondition(() => (fs.existsSync(launchLogPath) ? true : null), {
      timeoutMs: 10000,
      message: '等待 WinForms DSH 桩窗口显示超时',
    });

    const focusRes = await driver.invokeOk('instance:focusWindow', inst.id);
    expect(typeof focusRes.hwnd).toBe('number');
    expect(focusRes.hwnd!).toBeGreaterThan(0);
    if (!focusRes.ok) {
      expect(focusRes.reason ?? '').toContain('前台锁定');
    }

    const lnkRes = await driver.invokeOk('instance:createDesktopShortcut', inst.id);
    expect(lnkRes.ok).toBe(true);
    expect(lnkRes.path.startsWith(path.resolve(sandbox.desktopDir))).toBe(true);
    expect(fs.existsSync(lnkRes.path)).toBe(true);

    const lnkInfo = await readShortcutViaElectron(sandbox, lnkRes.path);
    expect(lnkInfo.args).toContain(`--launch-instance=${inst.id}`);
    expect(path.resolve(lnkInfo.cwd)).toBe(path.resolve(workDirInst));
    expect(fs.existsSync(lnkInfo.target)).toBe(true);

    await driver.invokeOk('instance:stop', inst.id);
  });

  it('T1-D10-03：系统托盘常驻与关闭主窗口零渲染开销（网关存活且可二次唤醒重建）', { timeout: 30000 }, async () => {
    const sandbox = await registerSandbox('t1-d10-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: false });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      dshExe: fakeDsh.exePath,
      closeToTray: true,
    });

    const { gatewayBaseUrl } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '托盘常驻网关实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '托盘Key', key: 'sk-test-d1003-k1' }],
    });

    // 关闭主窗口进入托盘常驻，验证渲染页面销毁（零渲染开销）而网关继续可用
    await driver.closeMainWindow();
    const targetsAfterClose = await driver.getTargets();
    expect(targetsAfterClose.pages.length).toBe(0);
    expect(isPidAlive(driver.pid)).toBe(true);

    const gwResp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'tray' }] }),
    });
    expect(gwResp.status).toBe(200);

    // 模拟点击托盘或二次启动单实例唤醒窗口重建
    const electronExe = resolveElectronExecutable();
    const entryPath = path.resolve(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs');
    const wakeChild = spawn(
      electronExe,
      [entryPath, `--user-data-dir=${sandbox.electronUserData}`],
      {
        cwd: PROJECT_ROOT_DIR,
        env: buildIsolatedEnv(sandbox),
        stdio: 'ignore',
      },
    );
    if (wakeChild.pid) {
      sandbox.trackProcess(wakeChild.pid);
    }

    await driver.reconnectPageTarget(10000);
    await driver.waitForDeckReady(10000);
    const targetsAfterWake = await driver.getTargets();
    expect(targetsAfterWake.pages.length).toBeGreaterThanOrEqual(1);

    if (wakeChild.pid && isPidAlive(wakeChild.pid)) {
      killProcessTree(wakeChild.pid);
    }
  });

  it('T1-D10-04：event:stateTick 550ms 节流精简负载与输入框聚焦防打断渲染', async () => {
    const sandbox = await registerSandbox('t1-d10-04');
    const usedPorts = new Set<number>();
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: false });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '节流供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: '节流Key',
      key: 'sk-test-d1004-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    await delayMs(400);

    const events = await driver.subscribeEvents();
    await events.clearEvents();

    // 连续快速触发 20 次不改变配置结构的运行时状态变更
    for (let i = 0; i < 20; i += 1) {
      await driver.invokeOk('key:resetRuntime', k1.id);
    }
    await delayMs(1150);

    const collected = await events.getEvents();
    expect(collected.stateTick.length).toBeGreaterThanOrEqual(1);
    expect(collected.stateTick.length).toBeLessThanOrEqual(4);

    const sampleTick = collected.stateTick[0] as unknown as Record<string, unknown>;
    expect(sampleTick.instanceRuntimes).toBeDefined();
    expect(sampleTick.keyRuntimes).toBeDefined();
    expect(sampleTick.clashProxies).toBeUndefined();
    expect(sampleTick.recentLogs).toBeUndefined();
    expect(sampleTick.keys).toBeUndefined();
    expect(sampleTick.providers).toBeUndefined();

    // 验证前端打开新建实例弹窗聚焦 <input> 时，接收推流不打断焦点与输入值
    const inputFocused = await driver.evaluate(() => {
      const buttons = Array.from(document.querySelectorAll('button'));
      const newBtn = buttons.find((b) => (b.textContent ?? '').includes('新建实例'));
      if (!newBtn) return false;
      newBtn.click();
      return true;
    });
    expect(inputFocused).toBe(true);

    await waitForCondition(
      () =>
        driver.evaluate(() => {
          const inp = document.querySelector<HTMLInputElement>('input[placeholder*="工作分身"]');
          if (!inp) return false;
          inp.focus();
          inp.value = '聚焦输入保留测试';
          return document.activeElement === inp;
        }),
      { message: '等待新建实例弹窗输入框聚焦超时' },
    );

    // 聚焦期间触发多次 stateTick
    for (let i = 0; i < 5; i += 1) {
      await driver.invokeOk('key:resetRuntime', k1.id);
    }
    await delayMs(700);

    const focusKept = await driver.evaluate(() => {
      const inp = document.querySelector<HTMLInputElement>('input[placeholder*="工作分身"]');
      return {
        isSameActive: Boolean(inp && document.activeElement === inp),
        value: inp?.value ?? '',
      };
    });
    expect(focusKept.isSameActive).toBe(true);
    expect(focusKept.value).toBe('聚焦输入保留测试');
  });

  it('T1-D10-05：Preload 白名单拦截、上下文隔离、window.open 阻断与严格 CSP', async () => {
    const sandbox = await registerSandbox('t1-d10-05');
    const usedPorts = new Set<number>();
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const probe = await driver.evaluate(async () => {
      const w = window as unknown as {
        require?: unknown;
        process?: unknown;
        Buffer?: unknown;
        dshDeck: { invoke: (ch: string, ...a: unknown[]) => Promise<{ ok: boolean; error?: { code: string } }> };
      };
      const forbiddenRes = await w.dshDeck.invoke('shell:exec', 'calc');
      const popup = window.open('about:blank', '_blank');
      const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.getAttribute('content') ?? '';
      return {
        hasRequire: w.require !== undefined,
        hasProcess: w.process !== undefined,
        hasBuffer: w.Buffer !== undefined,
        forbiddenRes,
        popupNull: popup === null,
        cspMeta,
      };
    });

    expect(probe.hasRequire).toBe(false);
    expect(probe.hasProcess).toBe(false);
    expect(probe.hasBuffer).toBe(false);
    expect(probe.forbiddenRes.ok).toBe(false);
    expect(probe.forbiddenRes.error?.code).toBe('FORBIDDEN_CHANNEL');
    expect(probe.popupNull).toBe(true);
    expect(probe.cspMeta).toContain("default-src 'self'");
    expect(probe.cspMeta).toContain("script-src 'self'");
    expect(probe.cspMeta).toContain("object-src 'none'");

    const pagesCount = (await driver.getTargets()).pages.length;
    expect(pagesCount).toBe(1);
  });

  it('T1-D10-06：开源工程必需文档与 CI/Release 工作流完整性校验', async () => {
    const requiredFiles = [
      'README.md',
      'README.en.md',
      'LICENSE',
      'CONTRIBUTING.md',
      '.gitignore',
      '.github/workflows/ci.yml',
      '.github/workflows/release.yml',
    ];

    for (const rel of requiredFiles) {
      const abs = path.join(PROJECT_ROOT_DIR, ...rel.split('/'));
      expect(fs.existsSync(abs), `缺少开源工程文件: ${rel}`).toBe(true);
      expect(fs.statSync(abs).size).toBeGreaterThan(0);
    }

    const readmeZh = fs.readFileSync(path.join(PROJECT_ROOT_DIR, 'README.md'), 'utf8');
    expect(readmeZh).toContain('```mermaid');
    expect(readmeZh).toContain('MIT');
    expect(readmeZh).toContain('免责');

    const readmeEn = fs.readFileSync(path.join(PROJECT_ROOT_DIR, 'README.en.md'), 'utf8');
    expect(readmeEn).toContain('```mermaid');
    expect(readmeEn).toContain('MIT');

    const licenseText = fs.readFileSync(path.join(PROJECT_ROOT_DIR, 'LICENSE'), 'utf8');
    expect(licenseText).toContain('MIT License');
    expect(licenseText).toContain('Permission is hereby granted, free of charge');

    const ciYml = fs.readFileSync(path.join(PROJECT_ROOT_DIR, '.github', 'workflows', 'ci.yml'), 'utf8');
    expect(ciYml).toContain('audit:privacy');
    expect(ciYml).toContain('npm run build');

    const releaseYml = fs.readFileSync(
      path.join(PROJECT_ROOT_DIR, '.github', 'workflows', 'release.yml'),
      'utf8',
    );
    expect(releaseYml).toContain('dist:win');
  });

  it('T1-D10-07：已有构建与打包产物完整性、ICO 4 帧、打包端沙箱冒烟与零隐私审计', async () => {
    const sandbox = await registerSandbox('t1-d10-07');

    // 1. 校验核心构建输出与多尺寸真 ICO
    expect(fs.existsSync(path.join(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs'))).toBe(true);
    expect(fs.existsSync(path.join(PROJECT_ROOT_DIR, 'dist-electron', 'preload.cjs'))).toBe(true);
    expect(fs.existsSync(path.join(PROJECT_ROOT_DIR, 'dist-renderer', 'index.html'))).toBe(true);

    for (const icoName of ['icon.ico', 'tray.ico']) {
      const icoBuf = fs.readFileSync(path.join(PROJECT_ROOT_DIR, 'build', icoName));
      const dims = parseIcoDimensions(icoBuf);
      expect(dims.length).toBeGreaterThanOrEqual(4);
      const sizes = dims.map((d) => d.width);
      expect(sizes).toContain(16);
      expect(sizes).toContain(32);
      expect(sizes).toContain(48);
      expect(sizes).toContain(256);
    }

    // 2. 校验已有 Windows 打包产物（只读校验，绝不在 E2E 内运行 dist:win）
    const releaseDir = path.join(PROJECT_ROOT_DIR, 'release');
    const releaseEntries = fs.readdirSync(releaseDir);
    expect(releaseEntries.some((f) => /-setup\.exe$/i.test(f))).toBe(true);
    expect(releaseEntries.some((f) => /-portable\.exe$/i.test(f))).toBe(true);

    const packedExe = path.join(releaseDir, 'win-unpacked', 'DSH Deck.exe');
    expect(fs.existsSync(packedExe)).toBe(true);
    const packedTrayIco = path.join(releaseDir, 'win-unpacked', 'resources', 'tray.ico');
    expect(fs.existsSync(packedTrayIco)).toBe(true);
    expect(fs.statSync(packedTrayIco).size).toBeGreaterThan(0);
    const koffiNode = path.join(
      releaseDir,
      'win-unpacked',
      'resources',
      'app.asar.unpacked',
      'node_modules',
      '@koromix',
      'koffi-win32-x64',
      'win32_x64',
      'koffi.node',
    );
    expect(fs.existsSync(koffiNode)).toBe(true);

    // 3. 启动 win-unpacked/DSH Deck.exe 在隔离沙箱下执行只读冒烟启动与 CDP IPC 验证
    const packedChild = spawn(
      packedExe,
      ['--remote-debugging-port=0', `--user-data-dir=${sandbox.electronUserData}`, '--headless'],
      {
        cwd: path.dirname(packedExe),
        env: buildIsolatedEnv(sandbox),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    if (!packedChild.pid) {
      throw new Error('打包版 DSH Deck.exe 启动失败');
    }
    sandbox.trackProcess(packedChild.pid);

    let packedStderr = '';
    packedChild.stderr?.on('data', (c: Buffer) => {
      packedStderr += c.toString('utf8');
    });

    try {
      const dbgPort = await waitForCondition(
        () => {
          const m = packedStderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/);
          return m ? Number(m[1]) : null;
        },
        { timeoutMs: 20000, message: '打包版 DSH Deck.exe DevTools 端口未就绪' },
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
        { timeoutMs: 15000, message: '打包版 DSH Deck.exe 页面未就绪' },
      );

      const ws = new WebSocket(pageTarget.webSocketDebuggerUrl!);
      try {
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('打包版 CDP WebSocket 连接超时')), 10000);
          ws.addEventListener(
            'open',
            () => {
              clearTimeout(timer);
              resolve();
            },
            { once: true },
          );
          ws.addEventListener(
            'error',
            (err) => {
              clearTimeout(timer);
              reject(
                new Error(
                  `打包版 CDP WebSocket 连接失败: ${String((err as ErrorEvent).message ?? 'unknown')}`,
                ),
              );
            },
            { once: true },
          );
        });

        let cdpSeq = 1;
        const cdpCall = (method: string, params: Record<string, unknown> = {}) =>
          new Promise<Record<string, unknown>>((resolve, reject) => {
            const id = cdpSeq++;
            const timer = setTimeout(() => {
              ws.removeEventListener('message', onMessage);
              reject(new Error(`打包版 CDP ${method} 超时`));
            }, 10000);
            const onMessage = (event: MessageEvent) => {
              const msg = JSON.parse(
                typeof event.data === 'string' ? event.data : String(event.data),
              ) as {
                id?: number;
                result?: Record<string, unknown>;
                error?: { code?: number; message?: string };
              };
              if (msg.id !== id) return;
              clearTimeout(timer);
              ws.removeEventListener('message', onMessage);
              if (msg.error) {
                reject(
                  new Error(`打包版 CDP ${method} 错误: ${msg.error.message ?? msg.error.code}`),
                );
              } else {
                resolve(msg.result ?? {});
              }
            };
            ws.addEventListener('message', onMessage);
            ws.send(JSON.stringify({ id, method, params }));
          });

        const evalPacked = async <T = unknown>(expression: string): Promise<T> => {
          const res = await cdpCall('Runtime.evaluate', {
            expression,
            awaitPromise: true,
            returnByValue: true,
          });
          const ex = res.exceptionDetails as
            | { text?: string; exception?: { description?: string } }
            | undefined;
          if (ex) {
            throw new Error(
              `打包版页面脚本异常: ${ex.exception?.description ?? ex.text ?? 'unknown'}`,
            );
          }
          return (res.result as { value?: T } | undefined)?.value as T;
        };

        await cdpCall('Runtime.enable');
        await waitForCondition(
          async () => {
            const ready = await evalPacked<boolean>(
              'Boolean(window.dshDeck) && document.readyState === "complete"',
            );
            return ready ? true : null;
          },
          { timeoutMs: 10000, message: '打包版 window.dshDeck 未就绪' },
        );

        const appInfoRes = await evalPacked<{
          ok: boolean;
          data?: { version: string; electron: string; node: string; dataDir: string };
        }>("window.dshDeck.invoke('app:getAppInfo')");
        expect(appInfoRes.ok).toBe(true);
        expect(typeof appInfoRes.data?.version).toBe('string');
        expect(appInfoRes.data?.version.length).toBeGreaterThan(0);
        expect(typeof appInfoRes.data?.electron).toBe('string');
        expect(appInfoRes.data?.electron.length).toBeGreaterThan(0);
        expect(typeof appInfoRes.data?.node).toBe('string');
        expect(path.resolve(appInfoRes.data?.dataDir ?? '')).toBe(path.resolve(sandbox.dataDir));

        const missingFocusRes = await evalPacked<{
          ok: boolean;
          error?: { code?: string };
        }>("window.dshDeck.invoke('instance:focusWindow', 'non-existent-packed-id')");
        expect(missingFocusRes.ok).toBe(false);
        expect(missingFocusRes.error?.code).toBe('NOT_FOUND');

        const createdPackedInst = await evalPacked<{
          ok: boolean;
          data?: { id: string };
        }>(
          `window.dshDeck.invoke('instance:create', ${JSON.stringify({
            name: '打包态冒烟实例',
            mode: 'clean',
            storageStrategy: 'copy',
            shareRuntimes: false,
            proxyMode: 'direct',
          })})`,
        );
        expect(createdPackedInst.ok).toBe(true);

        const stoppedFocusRes = await evalPacked<{
          ok: boolean;
          data?: { ok: boolean; reason?: string };
        }>(
          `window.dshDeck.invoke('instance:focusWindow', ${JSON.stringify(
            createdPackedInst.data!.id,
          )})`,
        );
        expect(stoppedFocusRes.ok).toBe(true);
        expect(stoppedFocusRes.data?.ok).toBe(false);
        expect(stoppedFocusRes.data?.reason ?? '').toContain('未运行');
      } finally {
        ws.close();
      }
    } finally {
      if (isPidAlive(packedChild.pid)) {
        killProcessTree(packedChild.pid);
      }
      sandbox.untrackProcess(packedChild.pid);
    }

    // 4. 在跳过活跃 e2e/.sandbox 目录检查的前提下执行静态隐私审计
    const auditRes = runPrivacyAuditInSubprocess(sandbox, {
      rootDir: PROJECT_ROOT_DIR,
      strictResidualDirs: false,
    });
    expect(auditRes.ok).toBe(true);
    expect(auditRes.violations).toEqual([]);
  });
});
