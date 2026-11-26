/**
 * DSH Deck 端到端不透明盒测试 — Tier 2（D6–D10 边界与异常注入覆盖，共 27 条）
 *
 * 覆盖范围：
 * - D6（T2-D6-01 ~ T2-D6-05）：客户端断流、SSE 流空闲超时、并发/RPM 限流、畸形请求与超长头、failover 全耗尽
 * - D7（T2-D7-01 ~ T2-D7-05）：空窗与损坏桶、slowOnly+minLatencyMs 交集与分页边界、500 日志上限截断、文件损坏恢复、维度键隔离
 * - D8（T2-D8-01 ~ T2-D8-05）：无效/非可执行 DSH、重复接管不覆写原始备份、缺可选文件 clone、重名/非法名称校验、无备份还原
 * - D9（T2-D9-01 ~ T2-D9-05）：junction 删除保护源端、自同步与不存在实例、隔离条目拦截与不覆盖跳过、无效/禁用通道不降级直连、启停幂等
 * - D10（T2-D10-01 ~ T2-D10-07）：startAll 混合失败不阻断、focusWindow 无窗口/未运行、中文空格桌面 .lnk、closeToTray=false 与单实例路由、Preload 原型与克隆防御、隐私审计负样本对抗、多次重建窗口监听器不叠加
 */
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { DSH_ISOLATED_ENTRIES, DSH_PRIMARY_BACKUP_SUFFIX, DSH_RUNTIMES_DIR } from '@shared/constants';
import type { ApiKeyView, DshInstance, UpstreamProvider } from '@shared/types';
import {
  allocateSafeFreePort,
  buildIsolatedEnv,
  createFakeDshBinary,
  createFakeMihomoBinary,
  createMockOpenAiServer,
  createSandbox,
  delayMs,
  type E2ESandbox,
  type ElectronDeckDriver,
  isPidAlive,
  killProcessTree,
  launchElectronDriver,
  type MockOpenAiServer,
  PROJECT_ROOT_DIR,
  resolveElectronExecutable,
  sha256File,
  waitForCondition,
} from './harness';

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

/** 创建 FakeDsh 并注册进程清理 */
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

/** 启动 Electron 并注册安全逆序停机清理 */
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

/** 补齐 DshManager 真实读取的根目录资产与 cordis.patch.yml */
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
    '',
  ].join('\n');
  fs.writeFileSync(cordisPatchPath, opts?.cordisPatchYaml ?? defaultPatchYaml, 'utf8');

  return {
    ...seeded,
    cordisPatchPath,
    rootSkillsDir,
    rootPresetsDir,
  };
}

/** 构造已启动本地网关实例夹具 */
async function setupGatewayTestInstance(
  driver: ElectronDeckDriver,
  _sandbox: E2ESandbox,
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
    name: `T2供应商-${opts.name ?? 'default'}`,
    baseUrl: opts.providerOverrides?.baseUrl ?? openAi.v1BaseUrl,
    models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
    defaultModel: 'deepseek-chat',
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
    name: opts.name ?? `T2网关实例-${Date.now()}`,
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

  return {
    provider,
    keys: createdKeys,
    instance,
    gatewayBaseUrl: runtime.gatewayBaseUrl,
  };
}

/** 通过一次性隔离 Electron 子进程调用 shell.readShortcutLink 读取 .lnk */
async function readShortcutViaElectron(
  sandbox: E2ESandbox,
  lnkPath: string,
): Promise<{ target: string; args: string; cwd: string }> {
  const electronExe = resolveElectronExecutable();
  const scriptPath = path.join(sandbox.tmpDir, `t2_read_lnk_${Date.now()}.cjs`);
  const udDir = path.join(sandbox.tmpDir, `t2_read_lnk_ud_${Date.now()}`);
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
    const line = stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.startsWith('{'));
    if (!line) throw new Error(`未能解析 readShortcutLink 输出: ${stdout}`);
    const parsed = JSON.parse(line) as {
      ok: boolean;
      info?: { target: string; args: string; cwd: string };
      error?: string;
    };
    if (!parsed.ok || !parsed.info) {
      throw new Error(`readShortcutLink 失败: ${parsed.error ?? 'unknown'}`);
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
): {
  ok: boolean;
  scannedFiles: number;
  violations: Array<{ ruleId: string; file: string; line: number; message: string }>;
} {
  const auditScriptUrl = pathToFileURL(path.join(PROJECT_ROOT_DIR, 'scripts', 'audit-privacy.mjs')).href;
  const code = [
    `import { runPrivacyAudit } from ${JSON.stringify(auditScriptUrl)};`,
    `const res = runPrivacyAudit(${JSON.stringify(options)});`,
    `process.stdout.write(JSON.stringify(res));`,
  ].join('\n');

  const stdout = execFileSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd: PROJECT_ROOT_DIR,
    env: buildIsolatedEnv(sandbox),
    encoding: 'utf8',
    timeout: 15000,
  });
  return JSON.parse(stdout) as {
    ok: boolean;
    scannedFiles: number;
    violations: Array<{ ruleId: string; file: string; line: number; message: string }>;
  };
}

describe('Tier 2 — D6–D10 边界与异常注入端到端测试（27 条）', () => {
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

  // ==================== D6：网关异常、断流、限流与耗尽边界 ====================

  it('T2-D6-01：客户端 AbortController 中断进行中的 SSE 流，Key inflight 准确归零不泄漏', async () => {
    const sandbox = await registerSandbox('t2-d6-01');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, keys, instance } = await setupGatewayTestInstance(
      driver,
      sandbox,
      usedPorts,
      openAi,
      {
        name: '客户端断流实例',
        keyScheduleMode: 'exclusive',
        keys: [{ name: '断流Key', key: 'sk-test-t2d601-k1' }],
      },
    );

    openAi.setKeyBehavior('sk-test-t2d601-k1', {
      sseChunks: ['chunk-1', 'chunk-2', 'chunk-3', 'chunk-4', 'chunk-5'],
      chunkDelayMs: 250,
    });

    const controller = new AbortController();
    const resp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({
        model: 'deepseek-chat',
        stream: true,
        messages: [{ role: 'user', content: 'abort-me' }],
      }),
      signal: controller.signal,
    });
    expect(resp.status).toBe(200);

    const reader = resp.body!.getReader();
    const first = await reader.read();
    expect(first.done).toBe(false);
    controller.abort();
    await reader.read().catch(() => undefined);

    const keyAfterAbort = await waitForCondition(
      async () => {
        const ov = await driver.invokeOk('app:getOverview');
        const k = ov.keys.find((x) => x.id === keys[0]!.id);
        return k && k.runtime.inflight === 0 && k.runtime.lastStatus === 499 ? k : null;
      },
      { message: '客户端断流后 inflight 未归零或 lastStatus 未记录为 499' },
    );
    expect(keyAfterAbort.runtime.lastError).toBe('client_aborted');

    const logs = await waitForCondition(
      async () => {
        const res = await driver.invokeOk('diagnostics:queryLogs', { instanceId: instance.id });
        return res.items.some((i) => i.message.includes('客户端中途取消流式请求')) ? res : null;
      },
      { message: '客户端断流未记录取消流式请求诊断日志' },
    );
    expect(logs.items.some((i) => i.message.includes('客户端中途取消流式请求'))).toBe(true);
  });

  it('T2-D6-02：上游 SSE 响应挂起触发 streamIdleTimeoutMs 超时并释放 inflight', async () => {
    const sandbox = await registerSandbox('t2-d6-02');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, keys, instance } = await setupGatewayTestInstance(
      driver,
      sandbox,
      usedPorts,
      openAi,
      {
        name: '空闲超时实例',
        keyScheduleMode: 'exclusive',
        keys: [{ name: '超时Key', key: 'sk-test-t2d602-k1' }],
        providerOverrides: { timeoutMs: 5000, streamIdleTimeoutMs: 600 },
      },
    );

    openAi.setKeyBehavior('sk-test-t2d602-k1', {
      sseChunks: ['first', 'second'],
      chunkDelayMs: 20,
      hangAfterChunks: 1,
    });

    const resp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({
        model: 'deepseek-chat',
        stream: true,
        messages: [{ role: 'user', content: 'hang' }],
      }),
    });
    expect(resp.status).toBe(200);

    const reader = resp.body!.getReader();
    const decoder = new TextDecoder();
    let received = '';
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        received += decoder.decode(value, { stream: true });
      }
    } catch {
      // 超时断开下游流属预期行为
    }
    expect(received).toContain('first');

    await waitForCondition(
      async () => {
        const ov = await driver.invokeOk('app:getOverview');
        const k = ov.keys.find((x) => x.id === keys[0]!.id);
        return k && k.runtime.inflight === 0 ? k : null;
      },
      { message: '流空闲超时后 inflight 未释放' },
    );

    const errLogs = await waitForCondition(
      async () => {
        const res = await driver.invokeOk('diagnostics:queryLogs', {
          instanceId: instance.id,
          level: 'error',
        });
        return res.items.some((i) => i.message.includes('空闲超时')) ? res : null;
      },
      { message: '未记录 SSE 流空闲超时诊断日志' },
    );
    expect(errLogs.items.some((i) => i.message.includes('600ms'))).toBe(true);
  });

  it('T2-D6-03：round_robin 并发满载与 RPM 限流保护及 inflight 归零不溢出', async () => {
    const sandbox = await registerSandbox('t2-d6-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const g1 = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '并发限流实例',
      keyScheduleMode: 'round_robin',
      keys: [
        { name: '限并发K1', key: 'sk-test-t2d603-k1', concurrency: 1, rpm: 0 },
        { name: '限并发K2', key: 'sk-test-t2d603-k2', concurrency: 1, rpm: 0 },
      ],
    });

    openAi.setKeyBehavior('sk-test-t2d603-k1', { statusCode: 200, delayMs: 500 });
    openAi.setKeyBehavior('sk-test-t2d603-k2', { statusCode: 200, delayMs: 500 });

    const concurrentResps = await Promise.all(
      [1, 2, 3, 4].map((idx) =>
        fetch(`${g1.gatewayBaseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
          body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: `c${idx}` }] }),
        }),
      ),
    );

    const statuses = concurrentResps.map((r) => r.status).sort();
    expect(statuses).toEqual([200, 200, 429, 429]);

    for (const r of concurrentResps) {
      if (r.status === 429) {
        expect(r.headers.get('retry-after')).toBeTruthy();
        const errJson = (await r.json()) as { error?: { code?: string } };
        expect(errJson.error?.code).toBe('pool_keys_rate_limited');
      }
    }

    const ovAfterConcurrent = await driver.invokeOk('app:getOverview');
    for (const k of g1.keys) {
      const found = ovAfterConcurrent.keys.find((x) => x.id === k.id)!;
      expect(found.runtime.inflight).toBe(0);
    }

    // 再验证 RPM=1 边界
    const g2 = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: 'RPM限流实例',
      keyScheduleMode: 'round_robin',
      keys: [{ name: 'RPM1Key', key: 'sk-test-t2d603-rpm1', concurrency: 0, rpm: 1 }],
    });
    const rpmR1 = await fetch(`${g2.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'r1' }] }),
    });
    expect(rpmR1.status).toBe(200);

    const rpmR2 = await fetch(`${g2.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'r2' }] }),
    });
    expect(rpmR2.status).toBe(429);
    const rpmErr = (await rpmR2.json()) as { error?: { code?: string } };
    expect(rpmErr.error?.code).toBe('pool_keys_rate_limited');
  });

  it('T2-D6-04：非标准 JSON、空请求体、非 /v1/ 未知路径及超长请求头后网关持续可用', async () => {
    const sandbox = await registerSandbox('t2-d6-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);

    // 额外启动一个对 /unknown/path 精确返回 404 的轻量上游桩
    const customUpstream = http.createServer((req, res) => {
      if ((req.url ?? '').startsWith('/unknown/path')) {
        res.statusCode = 404;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'not_found' }));
        return;
      }
      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
    await new Promise<void>((resolve, reject) => {
      customUpstream.once('error', reject);
      customUpstream.listen(0, '127.0.0.1', () => resolve());
    });
    sandbox.trackCleanup(() => new Promise<void>((r) => customUpstream.close(() => r())));
    const customAddr = customUpstream.address();
    const customBaseUrl =
      customAddr && typeof customAddr !== 'string' ? `http://127.0.0.1:${customAddr.port}` : '';

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '畸形请求实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '稳健Key', key: 'sk-test-t2d604-k1' }],
      providerOverrides: { baseUrl: customBaseUrl },
    });

    const badJsonResp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: '{bad-json',
    });
    expect(badJsonResp.status).toBe(200);

    const emptyBodyResp = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: 'Bearer dsh-placeholder' },
      body: '',
    });
    expect(emptyBodyResp.status).toBe(200);

    const unknownResp = await fetch(`${gatewayBaseUrl}/unknown/path?x=1`, {
      method: 'GET',
      headers: { authorization: 'Bearer dsh-placeholder' },
    });
    expect(unknownResp.status).toBe(404);

    // 发送 > 16KB 超长请求头验证 Node 431 拒收且进程不崩溃
    const gwUrl = new URL(gatewayBaseUrl);
    const overHeaderStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: gwUrl.hostname,
          port: Number(gwUrl.port),
          path: '/v1/chat/completions',
          method: 'POST',
          headers: {
            'x-huge-header': 'A'.repeat(18000),
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on('error', reject);
      req.end('{}');
    });
    expect(overHeaderStatus).toBe(431);

    // 验证网关仍然健康可用
    const finalOk = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'still-alive' }] }),
    });
    expect(finalOk.status).toBe(200);
  });

  it('T2-D6-05：failover 模式全部备用 Key 依次返回 429/401 耗尽后的状态与本地兜底', async () => {
    const sandbox = await registerSandbox('t2-d6-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, keys } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '全耗尽实例',
      keyScheduleMode: 'failover',
      keys: [
        { name: 'F1', key: 'sk-test-t2d605-k1', priority: 1 },
        { name: 'F2', key: 'sk-test-t2d605-k2', priority: 2 },
        { name: 'F3', key: 'sk-test-t2d605-k3', priority: 3 },
      ],
    });

    openAi.setKeyBehavior('sk-test-t2d605-k1', { statusCode: 429 });
    openAi.setKeyBehavior('sk-test-t2d605-k2', { statusCode: 401 });
    openAi.setKeyBehavior('sk-test-t2d605-k3', { statusCode: 429 });

    const r1 = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'exhaust' }] }),
    });
    expect(r1.status).toBe(429);
    expect(openAi.getRequests().map((r) => r.apiKey)).toEqual([
      'sk-test-t2d605-k1',
      'sk-test-t2d605-k2',
      'sk-test-t2d605-k3',
    ]);

    const ov = await driver.invokeOk('app:getOverview');
    const byId = new Map(ov.keys.map((k) => [k.id, k]));
    expect(byId.get(keys[0]!.id)?.runtime.status).toBe('cooling');
    expect(byId.get(keys[1]!.id)?.runtime.status).toBe('dead');
    expect(byId.get(keys[2]!.id)?.runtime.status).toBe('cooling');
    for (const k of keys) {
      expect(byId.get(k.id)?.runtime.inflight).toBe(0);
    }

    openAi.clearRequests();
    const r2 = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'after-exhaust' }] }),
    });
    expect(r2.status).toBe(429);
    const r2Json = (await r2.json()) as { error?: { code?: string } };
    expect(r2Json.error?.code).toBe('all_keys_rate_limited');
    expect(openAi.getRequests().length).toBe(0);
  });

  // ==================== D7：趋势聚合边界、日志拦截、上限与损坏恢复 ====================

  it('T2-D7-01：空窗口零值桶、非法 range 拦截及畸形时间戳用量桶清洗恢复', async () => {
    const sandbox = await registerSandbox('t2-d7-01');
    let driver = await launchTrackedDriver(sandbox, { headless: true });

    for (const [range, expectedLen] of [
      ['1h', 60],
      ['24h', 24],
      ['7d', 7],
    ] as const) {
      const series = await driver.invokeOk('diagnostics:getUsageSeries', { range });
      expect(series.length).toBe(expectedLen);
      for (const b of series) {
        expect(b.requests).toBe(0);
        expect(b.successRate).toBe(0);
        expect(b.avgLatencyMs).toBe(0);
        expect(b.label).not.toContain('NaN');
      }
    }

    const badRangeRes = await driver.invoke('diagnostics:getUsageSeries', {
      range: '99d' as '1h',
    });
    expect(badRangeRes.ok).toBe(false);
    if (!badRangeRes.ok) {
      expect(badRangeRes.error.code).toBe('VALIDATION_ERROR');
    }

    // 退出后写入符合 ConfigStore UsageStatsDocument 真实结构的畸形 minuteBuckets 与 hourBuckets 验证重启清洗
    await driver.quitCleanly();
    const curMin = Math.floor(Date.now() / 60_000) * 60_000;
    const curHour = Math.floor(Date.now() / 3_600_000) * 3_600_000;
    fs.writeFileSync(
      path.join(sandbox.dataDir, 'usage-stats.json'),
      JSON.stringify({
        schemaVersion: 1,
        minuteBuckets: {
          '-1': {
            bucketStart: -1,
            dimensions: {
              d1: {
                instanceId: 'bad',
                keyId: 'bad',
                providerId: 'bad',
                requests: 10,
                successes: 10,
                failures: 0,
                totalLatencyMs: 100,
                maxLatencyMs: 10,
                quotaConsumed: 0,
              },
            },
          },
          'invalid-key': {
            bucketStart: null,
            dimensions: {
              d2: {
                instanceId: 'bad2',
                keyId: 'bad2',
                providerId: 'bad2',
                requests: 5,
                successes: 5,
                failures: 0,
                totalLatencyMs: 50,
                maxLatencyMs: 10,
                quotaConsumed: 0,
              },
            },
          },
          [String(curMin)]: {
            bucketStart: curMin,
            dimensions: {
              d3: {
                instanceId: 'bad3',
                keyId: 'bad3',
                providerId: 'bad3',
                requests: -9,
                successes: 'not-a-num',
                failures: Number.NaN,
                totalLatencyMs: -50,
                maxLatencyMs: 'NaN',
                quotaConsumed: -1,
              },
            },
          },
        },
        hourBuckets: {
          '-3600000': {
            bucketStart: -3600000,
            dimensions: {
              h1: {
                instanceId: 'bad',
                keyId: 'bad',
                providerId: 'bad',
                requests: 8,
                successes: 8,
                failures: 0,
                totalLatencyMs: 80,
                maxLatencyMs: 10,
                quotaConsumed: 0,
              },
            },
          },
          'invalid-key': {
            bucketStart: null,
            dimensions: {
              h2: {
                instanceId: 'bad2',
                keyId: 'bad2',
                providerId: 'bad2',
                requests: 4,
              },
            },
          },
          [String(curHour)]: {
            bucketStart: curHour,
            dimensions: {
              h3: {
                instanceId: 'bad3',
                keyId: 'bad3',
                providerId: 'bad3',
                requests: -3,
                successes: 'not-a-num',
                failures: 'NaN',
                totalLatencyMs: -20,
                maxLatencyMs: Number.NaN,
                quotaConsumed: -2,
              },
            },
          },
        },
      }),
      'utf8',
    );

    driver = await launchTrackedDriver(sandbox, { headless: true });
    // 确认未走 JSON 语法损坏备份分支，而是由 sanitizeUsageBucketMap 正常清洗恢复
    const filesAfterLoad = fs.readdirSync(sandbox.dataDir);
    expect(filesAfterLoad.some((f) => f.startsWith('usage-stats.json.corrupt.'))).toBe(false);

    for (const [range, expectedLen] of [
      ['1h', 60],
      ['24h', 24],
      ['7d', 7],
    ] as const) {
      const afterSeries = await driver.invokeOk('diagnostics:getUsageSeries', { range });
      expect(afterSeries.length).toBe(expectedLen);
      for (const b of afterSeries) {
        expect(b.requests).toBe(0);
        expect(b.successes).toBe(0);
        expect(b.failures).toBe(0);
        expect(b.successRate).toBe(0);
        expect(b.avgLatencyMs).toBe(0);
        expect(b.quotaConsumed).toBe(0);
        expect(Number.isFinite(b.requests)).toBe(true);
        expect(Number.isFinite(b.successRate)).toBe(true);
        expect(Number.isFinite(b.avgLatencyMs)).toBe(true);
        expect(b.label).not.toContain('NaN');
      }
    }
  });

  it('T2-D7-02：slowOnly 与 minLatencyMs 严格交集及分页参数校验边界', { timeout: 30000 }, async () => {
    const sandbox = await registerSandbox('t2-d7-02');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, instance } = await setupGatewayTestInstance(
      driver,
      sandbox,
      usedPorts,
      openAi,
      {
        name: '交集筛选实例',
        keyScheduleMode: 'round_robin',
        keys: [
          { name: '慢8300', key: 'sk-test-t2d702-k1' },
          { name: '慢9500', key: 'sk-test-t2d702-k2' },
          { name: '快100', key: 'sk-test-t2d702-k3' },
        ],
        providerOverrides: { timeoutMs: 30000 },
      },
    );

    openAi.setKeyBehavior('sk-test-t2d702-k1', { delayMs: 8300, chatContent: 'slow-8300' });
    openAi.setKeyBehavior('sk-test-t2d702-k2', { delayMs: 9500, chatContent: 'slow-9500' });
    openAi.setKeyBehavior('sk-test-t2d702-k3', { delayMs: 100, chatContent: 'fast-100' });

    // 并发发出 3 次请求总耗时约 9.5 秒
    const resps = await Promise.all(
      [1, 2, 3].map(() =>
        fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
          body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'mix' }] }),
        }),
      ),
    );
    expect(resps.every((r) => r.status === 200)).toBe(true);

    const strictBoth = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: instance.id,
      slowOnly: true,
      minLatencyMs: 9000,
    });
    expect(strictBoth.total).toBe(1);
    expect(strictBoth.items[0]?.latencyMs).toBeGreaterThanOrEqual(9000);

    const bothSlow = await driver.invokeOk('diagnostics:queryLogs', {
      instanceId: instance.id,
      slowOnly: true,
      minLatencyMs: 50,
    });
    expect(bothSlow.total).toBe(2);

    // IPC 层分页越界校验拦截 limit <= 0 / offset < 0，而 offset > total 返回空切片与真实 total
    const lim0 = await driver.invoke('diagnostics:queryLogs', { limit: 0 });
    expect(lim0.ok).toBe(false);
    if (!lim0.ok) expect(lim0.error.code).toBe('VALIDATION_ERROR');

    const limNeg = await driver.invoke('diagnostics:queryLogs', { limit: -1 });
    expect(limNeg.ok).toBe(false);
    if (!limNeg.ok) expect(limNeg.error.code).toBe('VALIDATION_ERROR');

    const offNeg = await driver.invoke('diagnostics:queryLogs', { offset: -1 });
    expect(offNeg.ok).toBe(false);
    if (!offNeg.ok) expect(offNeg.error.code).toBe('VALIDATION_ERROR');

    const overOffset = await driver.invokeOk('diagnostics:queryLogs', { offset: 9999, limit: 10 });
    expect(overOffset.items).toEqual([]);
    expect(overOffset.total).toBeGreaterThanOrEqual(3);
  });

  it('T2-D7-03：诊断日志遵循 maxLogEntries=20 上限滚动截断并淘汰最旧特征日志', { timeout: 30000 }, async () => {
    const sandbox = await registerSandbox('t2-d7-03');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl } = await setupGatewayTestInstance(driver, sandbox, usedPorts, openAi, {
      name: '日志溢出实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: '溢出Key', key: 'sk-test-t2d703-k1' }],
    });

    // 1. 先写入 1 条带唯一特征词的日志并确认可被检索，随后等待 >15ms 保证时间戳严格早于后续批次
    const oldestMarkerResp = await fetch(`${gatewayBaseUrl}/v1/chat/completions?marker=unique-oldest-marker`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'oldest' }] }),
    });
    expect(oldestMarkerResp.status).toBe(200);
    const beforeOverflow = await driver.invokeOk('diagnostics:queryLogs', { search: 'unique-oldest-marker' });
    expect(beforeOverflow.total).toBeGreaterThanOrEqual(1);

    await delayMs(25);

    // 2. 设定 maxLogEntries 为 20，随后写入 50 条新日志验证严格截断与最旧日志淘汰
    const upd = await driver.invokeOk('app:updateSettings', { general: { maxLogEntries: 20 } });
    expect(upd.general.maxLogEntries).toBe(20);

    for (let b = 0; b < 2; b += 1) {
      const resps = await Promise.all(
        Array.from({ length: 25 }, (_unused, idx) =>
          fetch(`${gatewayBaseUrl}/v1/chat/completions?seq=${b * 25 + idx}`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
            body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'flood' }] }),
          }),
        ),
      );
      expect(resps.every((r) => r.status === 200)).toBe(true);
    }

    const queried = await driver.invokeOk('diagnostics:queryLogs', { limit: 500 });
    expect(queried.total).toBeLessThanOrEqual(20);
    expect(queried.items.length).toBeLessThanOrEqual(20);

    const evictedCheck = await driver.invokeOk('diagnostics:queryLogs', { search: 'unique-oldest-marker' });
    expect(evictedCheck.total).toBe(0);
  });

  it('T2-D7-04：磁盘 usage-stats.json 与 diagnostic-logs.json 截断损坏重启容错备份恢复', async () => {
    const sandbox = await registerSandbox('t2-d7-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    let driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const { gatewayBaseUrl, instance } = await setupGatewayTestInstance(
      driver,
      sandbox,
      usedPorts,
      openAi,
      {
        name: '损坏恢复实例',
        keyScheduleMode: 'exclusive',
        keys: [{ name: '恢复Key', key: 'sk-test-t2d704-k1' }],
      },
    );

    const r = await fetch(`${gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'seed' }] }),
    });
    expect(r.status).toBe(200);

    await driver.invokeOk('instance:stopAll');
    await driver.quitCleanly();

    fs.writeFileSync(path.join(sandbox.dataDir, 'usage-stats.json'), '{"keys": {"broken": ', 'utf8');
    fs.writeFileSync(path.join(sandbox.dataDir, 'diagnostic-logs.json'), '[{"id":"trunc"', 'utf8');

    driver = await launchTrackedDriver(sandbox, { headless: true });

    const files = fs.readdirSync(sandbox.dataDir);
    expect(files.some((f) => f.startsWith('usage-stats.json.corrupt.'))).toBe(true);
    expect(files.some((f) => f.startsWith('diagnostic-logs.json.corrupt.'))).toBe(true);

    const series = await driver.invokeOk('diagnostics:getUsageSeries', { range: '1h' });
    expect(series.length).toBe(60);
    expect(series.every((b) => b.requests === 0)).toBe(true);

    const logs = await driver.invokeOk('diagnostics:queryLogs', { level: 'warn', source: 'system' });
    expect(logs.items.some((i) => i.message.includes('用量统计文件损坏'))).toBe(true);
    expect(logs.items.some((i) => i.message.includes('诊断日志文件损坏'))).toBe(true);

    // 验证配置保留完整，实例可重新启动
    const rtRestarted = await driver.invokeOk('instance:start', { id: instance.id });
    expect(rtRestarted.gatewayListening).toBe(true);
  });

  it('T2-D7-05：多实例与多 Key 交叉统计维度严格隔离互不串数', async () => {
    const sandbox = await registerSandbox('t2-d7-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '维度隔离供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'Dim_K1',
      key: 'sk-test-t2d705-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'Dim_K2',
      key: 'sk-test-t2d705-k2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const createInst = async (name: string, keyId: string) => {
      const base = await driver.invokeOk('instance:create', {
        name,
        mode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        proxyMode: 'direct',
        providerId: provider.id,
        keyScheduleMode: 'exclusive',
        primaryKeyId: keyId,
        keyPoolIds: [keyId],
      });
      return driver.invokeOk('instance:update', {
        id: base.id,
        patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
      });
    };

    const instA = await createInst('Inst_A_1', k1.id);
    const instB = await createInst('Inst_B_2', k1.id);
    const rtA = await driver.invokeOk('instance:start', { id: instA.id });
    const rtB = await driver.invokeOk('instance:start', { id: instB.id });

    // (InstA, K1) 发 3 次
    for (let i = 0; i < 3; i += 1) {
      await fetch(`${rtA.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'ak1' }] }),
      });
    }
    // (InstB, K1) 发 2 次
    for (let i = 0; i < 2; i += 1) {
      await fetch(`${rtB.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'bk1' }] }),
      });
    }
    // 将 InstA 切到 K2 后发 1 次
    await driver.invokeOk('instance:update', {
      id: instA.id,
      patch: { primaryKeyId: k2.id, keyPoolIds: [k2.id] },
    });
    await fetch(`${rtA.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer dsh-placeholder' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'ak2' }] }),
    });

    const sumReqs = async (filter: { instanceId?: string; keyId?: string; providerId?: string }) => {
      const s = await driver.invokeOk('diagnostics:getUsageSeries', { range: '1h', ...filter });
      return s.reduce((acc, b) => acc + b.requests, 0);
    };

    expect(await sumReqs({ instanceId: instA.id, keyId: k1.id })).toBe(3);
    expect(await sumReqs({ instanceId: instB.id, keyId: k1.id })).toBe(2);
    expect(await sumReqs({ instanceId: instA.id, keyId: k2.id })).toBe(1);
    expect(await sumReqs({ providerId: provider.id })).toBe(6);
    expect(await sumReqs({ instanceId: 'inst_never_used' })).toBe(0);
  });

  // ==================== D8：DSH 探测、备份接管与建库边界异常 ====================

  it('T2-D8-01：DeepSeek Harness.exe 缺失、目录路径或非可执行文本文件拦截', async () => {
    const sandbox = await registerSandbox('t2-d8-01');
    const usedPorts = new Set<number>();
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const missingExe = path.join(sandbox.binDir, 'not-exist-dsh.exe');
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: missingExe });

    const detMissing = await driver.invokeOk('dsh:detect', missingExe);
    expect(detMissing.found).toBe(false);
    expect(detMissing.exePath).toBe('');

    const detDir = await driver.invokeOk('dsh:detect', sandbox.binDir);
    expect(detDir.found).toBe(false);

    const inst = await driver.invokeOk('instance:create', {
      name: '缺可执行实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const instWithPort = await driver.invokeOk('instance:update', {
      id: inst.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const startMissing = await driver.invoke('instance:start', { id: instWithPort.id });
    expect(startMissing.ok).toBe(false);
    if (!startMissing.ok) {
      expect(startMissing.error.code).toBe('DSH_ERROR');
    }

    // 指向非可执行文本文件时，spawn 失败并回滚停止网关
    const nonExeFile = path.join(sandbox.tmpDir, 'invalid_dsh.txt');
    fs.writeFileSync(nonExeFile, 'plain text not an executable', 'utf8');
    await driver.invokeOk('app:updateSettings', { paths: { dshExe: nonExeFile } });

    const startInvalid = await driver.invoke('instance:start', { id: instWithPort.id });
    expect(startInvalid.ok).toBe(false);
    const ov = await driver.invokeOk('app:getOverview');
    expect(ov.instanceRuntimes[instWithPort.id]?.running).toBe(false);
    expect(ov.instanceRuntimes[instWithPort.id]?.gatewayListening).toBe(false);
  });

  it('T2-D8-02：重复执行 takeoverPrimary(true) 绝不覆盖已有原始 .bak-dsh-deck 备份', async () => {
    const sandbox = await registerSandbox('t2-d8-02');
    const usedPorts = new Set<number>();
    const originalYaml = [
      '- id: ui-settings',
      '  name: ui-settings',
      '  config:',
      '    theme: dark',
      '- id: agent-default-model',
      '  name: agent-default-model',
      '  config:',
      '    provider: original-v1',
      '    model: deepseek-reasoner',
      '',
    ].join('\n');

    const seeded = seedCompletePrimaryDshHome(sandbox, { cordisPatchYaml: originalYaml });
    const origSha = createHash('sha256').update(originalYaml, 'utf8').digest('hex');

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    await driver.invokeOk('dsh:takeoverPrimary', true);
    const backupPath = `${seeded.cordisPatchPath}${DSH_PRIMARY_BACKUP_SUFFIX}`;
    expect(sha256File(backupPath)).toBe(origSha);

    // 模拟接管期间 patch 被改动，再调用第二次 takeoverPrimary(true)
    fs.appendFileSync(seeded.cordisPatchPath, '\n# temporary edit\n', 'utf8');
    await driver.invokeOk('dsh:takeoverPrimary', true);
    expect(sha256File(backupPath)).toBe(origSha);

    await driver.invokeOk('dsh:takeoverPrimary', false);
    expect(sha256File(seeded.cordisPatchPath)).toBe(origSha);
  });

  it('T2-D8-03：clone 源目录缺失可选资产（skills/presets/prompt-inject/cordis.patch.yml）不抛 ENOENT', async () => {
    const sandbox = await registerSandbox('t2-d8-03');
    const usedPorts = new Set<number>();
    // 仅保留最简空的 primaryDshHome + profiles/desktop 目录
    const minimalProfile = path.join(sandbox.primaryDshHome, 'profiles', 'desktop');
    fs.mkdirSync(minimalProfile, { recursive: true });
    fs.writeFileSync(
      path.join(minimalProfile, 'package.json'),
      JSON.stringify({ name: 'minimal-primary', dependencies: {} }),
      'utf8',
    );

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const inst = await driver.invokeOk('instance:create', {
      name: '残缺源克隆实例',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    expect(fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', 'package.json'))).toBe(true);
    expect(fs.existsSync(path.join(inst.dshHome, 'profiles', 'desktop', 'cordis.patch.yml'))).toBe(true);
    expect(fs.existsSync(path.join(inst.dshHome, 'skills'))).toBe(true);
  });

  it('T2-D8-04：重名实例返 CONFLICT、控制字符返 VALIDATION_ERROR、特殊符号名称隔离在沙箱内', async () => {
    const sandbox = await registerSandbox('t2-d8-04');
    const usedPorts = new Set<number>();
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    await driver.invokeOk('instance:create', {
      name: '重名检测实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const dupRes = await driver.invoke('instance:create', {
      name: '  重名检测实例  ',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    expect(dupRes.ok).toBe(false);
    if (!dupRes.ok) {
      expect(dupRes.error.code).toBe('CONFLICT');
    }

    const ctrlRes = await driver.invoke('instance:create', {
      name: 'bad\nname',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    expect(ctrlRes.ok).toBe(false);
    if (!ctrlRes.ok) {
      expect(ctrlRes.error.code).toBe('VALIDATION_ERROR');
    }

    // 路径穿越字符名称：实例目录固定使用 inst-<N> 且绝不逃逸沙箱
    const traversalInst = await driver.invokeOk('instance:create', {
      name: '../escape<>:"/\\|?*',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const relHome = path.relative(sandbox.userProfile, traversalInst.dshHome);
    const relUserData = path.relative(sandbox.appData, traversalInst.userDataDir);
    expect(relHome.startsWith('..')).toBe(false);
    expect(relUserData.startsWith('..')).toBe(false);
  });

  it('T2-D8-05：未接管且无 .bak-dsh-deck 备份时直接还原返回 NOT_FOUND 且不破坏现有配置', async () => {
    const sandbox = await registerSandbox('t2-d8-05');
    const usedPorts = new Set<number>();
    const origYaml = '- id: custom-keep\n  name: custom-keep\n';
    const seeded = seedCompletePrimaryDshHome(sandbox, { cordisPatchYaml: origYaml });
    const origSha = sha256File(seeded.cordisPatchPath);

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const restoreRes = await driver.invoke('dsh:takeoverPrimary', false);
    expect(restoreRes.ok).toBe(false);
    if (!restoreRes.ok) {
      expect(restoreRes.error.code).toBe('NOT_FOUND');
    }
    expect(sha256File(seeded.cordisPatchPath)).toBe(origSha);
  });

  // ==================== D9：Junction 安全、按项同步拦截与启动幂等 ====================

  it('T2-D9-01：删除 junction + shareRuntimes 实例（removeFiles=true）时 100% 保护源端内容', async () => {
    const sandbox = await registerSandbox('t2-d9-01');
    const usedPorts = new Set<number>();
    const seeded = seedCompletePrimaryDshHome(sandbox, {
      extraPlugins: { 'keep-safe-plugin': '1.2.3' },
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const inst = await driver.invokeOk('instance:create', {
      name: '联接删除测试',
      mode: 'clone',
      storageStrategy: 'junction',
      shareRuntimes: true,
      proxyMode: 'direct',
    });

    const pluginJs = path.join(seeded.profileDir, 'node_modules', 'keep-safe-plugin', 'index.js');
    const runtimeManifest = path.join(sandbox.primaryDshHome, DSH_RUNTIMES_DIR, 'runtime-manifest.json');
    const pluginShaBefore = sha256File(pluginJs);
    const runtimeShaBefore = sha256File(runtimeManifest);

    expect(
      fs.lstatSync(path.join(inst.dshHome, 'profiles', 'desktop', 'node_modules')).isSymbolicLink(),
    ).toBe(true);
    expect(fs.lstatSync(path.join(inst.dshHome, DSH_RUNTIMES_DIR)).isSymbolicLink()).toBe(true);

    await driver.invokeOk('instance:delete', { id: inst.id, removeFiles: true });
    expect(fs.existsSync(inst.dshHome)).toBe(false);
    expect(fs.existsSync(inst.userDataDir)).toBe(false);
    expect(sha256File(pluginJs)).toBe(pluginShaBefore);
    expect(sha256File(runtimeManifest)).toBe(runtimeShaBefore);
  });

  it('T2-D9-02：plugin:sync 拒绝自同步且 plugin:compare/sync 校验不存在实例返回 NOT_FOUND', async () => {
    const sandbox = await registerSandbox('t2-d9-02');
    const usedPorts = new Set<number>();
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const inst = await driver.invokeOk('instance:create', {
      name: '自同步检查实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const selfSync = await driver.invoke('plugin:sync', {
      sourceInstanceId: inst.id,
      targetInstanceId: inst.id,
      pluginNames: [],
      skillNames: [],
    });
    expect(selfSync.ok).toBe(false);
    if (!selfSync.ok) expect(selfSync.error.code).toBe('VALIDATION_ERROR');

    const selfCompare = await driver.invokeOk('plugin:compare', {
      sourceInstanceId: inst.id,
      targetInstanceId: inst.id,
    });
    expect(selfCompare.plugins.every((p) => p.status === 'same')).toBe(true);

    const cmpNotFound = await driver.invoke('plugin:compare', {
      sourceInstanceId: inst.id,
      targetInstanceId: 'inst-not-exist',
    });
    expect(cmpNotFound.ok).toBe(false);
    if (!cmpNotFound.ok) expect(cmpNotFound.error.code).toBe('NOT_FOUND');

    const syncNotFound = await driver.invoke('plugin:sync', {
      sourceInstanceId: inst.id,
      targetInstanceId: 'inst-not-exist',
      pluginNames: [],
      skillNames: [],
    });
    expect(syncNotFound.ok).toBe(false);
    if (!syncNotFound.ok) expect(syncNotFound.error.code).toBe('NOT_FOUND');
  });

  it('T2-D9-03：plugin:sync 拦截 8 项隔离条目且 overwriteExisting=false 跳过目标已有技能', async () => {
    const sandbox = await registerSandbox('t2-d9-03');
    const usedPorts = new Set<number>();
    seedCompletePrimaryDshHome(sandbox, {
      skills: { 'shared-skill': '# 来自源端的新内容\n' },
    });
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const src = await driver.invokeOk('instance:create', {
      name: '源端实例',
      mode: 'clone',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const dst = await driver.invokeOk('instance:create', {
      name: '目标端实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    for (const isolatedName of [DSH_ISOLATED_ENTRIES[0], DSH_ISOLATED_ENTRIES[1]]) {
      const badPluginSync = await driver.invoke('plugin:sync', {
        sourceInstanceId: src.id,
        targetInstanceId: dst.id,
        pluginNames: [isolatedName],
        skillNames: [],
      });
      expect(badPluginSync.ok).toBe(false);
      if (!badPluginSync.ok) expect(badPluginSync.error.code).toBe('VALIDATION_ERROR');

      const badSkillSync = await driver.invoke('plugin:sync', {
        sourceInstanceId: src.id,
        targetInstanceId: dst.id,
        pluginNames: [],
        skillNames: [isolatedName],
      });
      expect(badSkillSync.ok).toBe(false);
      if (!badSkillSync.ok) expect(badSkillSync.error.code).toBe('VALIDATION_ERROR');
    }

    // 目标已有同名技能，设 overwriteExisting: false 时应跳过且保留目标原内容
    const dstSkillDir = path.join(dst.dshHome, 'skills', 'shared-skill');
    fs.mkdirSync(dstSkillDir, { recursive: true });
    fs.writeFileSync(path.join(dstSkillDir, 'SKILL.md'), 'keep-target-content', 'utf8');

    const skipRes = await driver.invokeOk('plugin:sync', {
      sourceInstanceId: src.id,
      targetInstanceId: dst.id,
      pluginNames: [],
      skillNames: ['shared-skill'],
      overwriteExisting: false,
    });
    expect(skipRes.ok).toBe(true);
    expect(skipRes.skipped).toContain('skill:shared-skill');
    expect(fs.readFileSync(path.join(dstSkillDir, 'SKILL.md'), 'utf8')).toBe('keep-target-content');
  });

  it('T2-D9-04：实例绑定不存在或禁用 vpnChannelId 时启动拦截，绝不静默降级直连', async () => {
    const sandbox = await registerSandbox('t2-d9-04');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      dshExe: fakeDsh.exePath,
      mihomoExe: fakeMihomo.exePath,
    });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: 'proxies:\n  - name: N1\n    type: http\n    server: 127.0.0.1\n    port: 18081\n',
      saveToPool: true,
    });
    const disabledCh = await driver.invokeOk('vpn:upsertChannel', {
      name: '禁用通道',
      enabled: false,
      listenHost: '127.0.0.2',
      listenPort: await allocateSafeFreePort('127.0.0.1', usedPorts),
      selectedNodeName: 'N1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: false,
      failoverThreshold: 3,
    });

    const instMissingCh = await driver.invokeOk('instance:create', {
      name: '缺失通道实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-not-exist',
    });
    const instMissingUpd = await driver.invokeOk('instance:update', {
      id: instMissingCh.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const instDisabledCh = await driver.invokeOk('instance:create', {
      name: '禁用通道实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: disabledCh.id,
    });
    const instDisabledUpd = await driver.invokeOk('instance:update', {
      id: instDisabledCh.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const rMissing = await driver.invoke('instance:start', { id: instMissingUpd.id });
    expect(rMissing.ok).toBe(false);
    if (!rMissing.ok) expect(rMissing.error.code).toBe('MIHOMO_ERROR');

    const rDisabled = await driver.invoke('instance:start', { id: instDisabledUpd.id });
    expect(rDisabled.ok).toBe(false);
    if (!rDisabled.ok) expect(rDisabled.error.code).toBe('MIHOMO_ERROR');

    expect(fakeDsh.getLaunches().length).toBe(0);
    const ov = await driver.invokeOk('app:getOverview');
    expect(ov.instanceRuntimes[instMissingUpd.id]?.gatewayListening).toBe(false);
    expect(ov.instanceRuntimes[instDisabledUpd.id]?.gatewayListening).toBe(false);
  });

  it('T2-D9-05：重复调用 instance:start 与 instance:stop 具备严格幂等性', async () => {
    const sandbox = await registerSandbox('t2-d9-05');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const instBase = await driver.invokeOk('instance:create', {
      name: '幂等实例',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const rt1 = await driver.invokeOk('instance:start', { id: inst.id });
    await waitForCondition(() => (fakeDsh.getLaunches().length >= 1 ? true : null), {
      message: '等待首次启动日志超时',
    });

    const rt2 = await driver.invokeOk('instance:start', { id: inst.id });
    expect(rt2.mainPid).toBe(rt1.mainPid);
    await delayMs(200);
    expect(fakeDsh.getLaunches().length).toBe(1);

    const stop1 = await driver.invokeOk('instance:stop', inst.id);
    expect(stop1.running).toBe(false);
    expect(stop1.pids).toEqual([]);

    const stop2 = await driver.invokeOk('instance:stop', inst.id);
    expect(stop2.running).toBe(false);
    expect(stop2.pids).toEqual([]);
  });

  // ==================== D10：批量容错、异常弹窗/路径、安全、负样本审计与监听防叠加 ====================

  it('T2-D10-01：startAll 混合 2 有效 + 1 无效实例互不阻断', async () => {
    const sandbox = await registerSandbox('t2-d10-01');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const ok1 = await driver.invokeOk('instance:create', {
      name: '混合有效1',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const ok2 = await driver.invokeOk('instance:create', {
      name: '混合有效2',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const bad = await driver.invokeOk('instance:create', {
      name: '混合无效3',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-missing-for-startall',
    });

    for (const item of [ok1, ok2, bad]) {
      await driver.invokeOk('instance:update', {
        id: item.id,
        patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
      });
    }

    const results = await driver.invokeOk('instance:startAll');
    const byId = new Map(results.map((r) => [r.id, r]));
    expect(byId.get(ok1.id)?.ok).toBe(true);
    expect(byId.get(ok2.id)?.ok).toBe(true);
    expect(byId.get(bad.id)?.ok).toBe(false);
    expect(byId.get(bad.id)?.error).toBeTruthy();

    await waitForCondition(() => (fakeDsh.getLaunches().length >= 2 ? true : null), {
      message: '有效实例未全部启动',
    });
  });

  it('T2-D10-02：未启动实例或无可见窗口 FakeDsh 调用 focusWindow 安全返回 ok=false', async () => {
    const sandbox = await registerSandbox('t2-d10-02');
    const usedPorts = new Set<number>();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, dshExe: fakeDsh.exePath });

    const instBase = await driver.invokeOk('instance:create', {
      name: '无窗聚焦测试',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });
    const inst = await driver.invokeOk('instance:update', {
      id: instBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPorts) },
    });

    const stoppedFocus = await driver.invokeOk('instance:focusWindow', inst.id);
    expect(stoppedFocus.ok).toBe(false);
    expect(stoppedFocus.reason).toBeTruthy();

    await driver.invokeOk('instance:start', { id: inst.id });
    const headlessFocus = await driver.invokeOk('instance:focusWindow', inst.id);
    expect(headlessFocus.ok).toBe(false);
    expect(headlessFocus.reason).toBeTruthy();
  });

  it('T2-D10-03：createDesktopShortcut 对不存在实例返回 NOT_FOUND，含中文空格桌面路径正确生成 .lnk', async () => {
    const sandbox = await registerSandbox('t2-d10-03');
    const usedPorts = new Set<number>();
    const cnProfile = path.join(sandbox.rootDir, '中文 用户目录');
    const cnDesktop = path.join(cnProfile, 'Desktop');
    // 先物理创建 Desktop 目录，防止 Electron app.getPath('desktop') 抛异常
    fs.mkdirSync(cnDesktop, { recursive: true });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        USERPROFILE: cnProfile,
        HOME: cnProfile,
      },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const missingRes = await driver.invoke('instance:createDesktopShortcut', 'inst-missing-id');
    expect(missingRes.ok).toBe(false);
    if (!missingRes.ok) {
      expect(missingRes.error.code).toBe('NOT_FOUND');
    }

    const inst = await driver.invokeOk('instance:create', {
      name: '中文桌面 分身',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
    });

    const lnkRes = await driver.invokeOk('instance:createDesktopShortcut', inst.id);
    expect(lnkRes.ok).toBe(true);
    expect(lnkRes.path.startsWith(path.resolve(cnDesktop))).toBe(true);
    expect(fs.existsSync(lnkRes.path)).toBe(true);

    const lnkInfo = await readShortcutViaElectron(sandbox, lnkRes.path);
    expect(lnkInfo.args).toContain(`--launch-instance=${inst.id}`);
    expect(fs.existsSync(lnkInfo.target)).toBe(true);
  });

  it('T2-D10-04：closeToTray=false 关窗退出主进程及网关 + 二次启动 --launch-instance 路由单实例', { timeout: 30000 }, async () => {
    // 场景 A：closeToTray=false 关窗退出主进程与网关
    const sandboxA = await registerSandbox('t2-d10-04-a');
    const usedPortsA = new Set<number>();
    const fakeDshA = createTrackedFakeDsh(sandboxA);
    const openAiA = await createMockOpenAiServer(sandboxA);

    const driverA = await launchTrackedDriver(sandboxA, { headless: true });
    await initIsolatedSettings(driverA, sandboxA, {
      usedPorts: usedPortsA,
      dshExe: fakeDshA.exePath,
      closeToTray: false,
    });
    const gwA = await setupGatewayTestInstance(driverA, sandboxA, usedPortsA, openAiA, {
      name: '关窗全退实例',
      keyScheduleMode: 'exclusive',
      keys: [{ name: 'ExitKey', key: 'sk-test-t2d1004-a' }],
    });

    await driverA.closeMainWindow();
    await waitForCondition(() => (driverA.hasExited() ? true : null), {
      timeoutMs: 8000,
      message: 'closeToTray=false 时主进程未退出',
    });
    await expect(fetch(`${gwA.gatewayBaseUrl}/v1/models`)).rejects.toThrow();

    // 场景 B：托盘常驻下通过 --launch-instance=<id> 二次拉起不双开主进程并直接启动目标分身
    const sandboxB = await registerSandbox('t2-d10-04-b');
    const usedPortsB = new Set<number>();
    const fakeDshB = createTrackedFakeDsh(sandboxB);
    const openAiB = await createMockOpenAiServer(sandboxB);

    const driverB = await launchTrackedDriver(sandboxB, { headless: false });
    await initIsolatedSettings(driverB, sandboxB, {
      usedPorts: usedPortsB,
      dshExe: fakeDshB.exePath,
      closeToTray: true,
    });

    const provB = await driverB.invokeOk('provider:upsert', {
      name: '路由唤醒供应商',
      baseUrl: openAiB.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const keyB = await driverB.invokeOk('key:upsert', {
      providerId: provB.id,
      name: '路由Key',
      key: 'sk-test-t2d1004-b',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    const targetInstBase = await driverB.invokeOk('instance:create', {
      name: '快捷唤醒分身',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'direct',
      providerId: provB.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: keyB.id,
      keyPoolIds: [keyB.id],
    });
    const targetInst = await driverB.invokeOk('instance:update', {
      id: targetInstBase.id,
      patch: { gatewayPort: await allocateSafeFreePort('127.0.0.1', usedPortsB) },
    });

    await driverB.closeMainWindow();
    expect((await driverB.getTargets()).pages.length).toBe(0);

    const electronExe = resolveElectronExecutable();
    const entryPath = path.resolve(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs');
    const secondLaunch = spawn(
      electronExe,
      [
        entryPath,
        `--user-data-dir=${sandboxB.electronUserData}`,
        `--launch-instance=${targetInst.id}`,
      ],
      {
        cwd: PROJECT_ROOT_DIR,
        env: buildIsolatedEnv(sandboxB),
        stdio: 'ignore',
      },
    );
    if (secondLaunch.pid) {
      sandboxB.trackProcess(secondLaunch.pid);
    }

    // 二次进程应把命令路由给主进程并迅速自动退出
    await waitForCondition(() => (!isPidAlive(secondLaunch.pid!) ? true : null), {
      timeoutMs: 8000,
      message: '二次拉起进程未按单实例锁自动退出',
    });

    // 目标分身应在主进程中被启动且网关与 FakeDsh 均上线
    await waitForCondition(() => (fakeDshB.getLaunches().length >= 1 ? true : null), {
      timeoutMs: 10000,
      message: '主进程未通过 --launch-instance 启动目标分身',
    });
    const gwCheck = await fetch(`http://127.0.0.1:${targetInst.gatewayPort}/v1/models`, {
      headers: { authorization: 'Bearer dsh-placeholder' },
    });
    expect(gwCheck.status).toBe(200);
    expect(isPidAlive(driverB.pid)).toBe(true);
    expect(driverB.hasExited()).toBe(false);
  });

  it('T2-D10-05：Preload 防御无原型通道对象、Symbol 通道、不可克隆参数与缺失通用 on', async () => {
    const sandbox = await registerSandbox('t2-d10-05');
    const usedPorts = new Set<number>();
    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts });

    const probe = await driver.evaluate(async () => {
      const api = (window as unknown as {
        dshDeck: Record<string, unknown> & {
          invoke: (ch: unknown, ...a: unknown[]) => Promise<{ ok: boolean; error?: { code: string } }>;
        };
      }).dshDeck;

      const nullProtoRes = await api.invoke(Object.create(null));
      const symbolChRes = await api.invoke(Symbol('evil'));
      const unclonableArgRes = await api.invoke('app:copyText', () => 'unclonable');

      return {
        nullProtoRes,
        symbolChRes,
        unclonableArgRes,
        hasGenericOn: typeof api.on === 'function',
        hasSend: typeof api.send === 'function',
      };
    });

    expect(probe.nullProtoRes.ok).toBe(false);
    expect(probe.nullProtoRes.error?.code).toBe('FORBIDDEN_CHANNEL');
    expect(probe.symbolChRes.ok).toBe(false);
    expect(probe.symbolChRes.error?.code).toBe('FORBIDDEN_CHANNEL');
    expect(probe.unclonableArgRes.ok).toBe(false);
    expect(probe.unclonableArgRes.error?.code).toBe('INTERNAL_ERROR');
    expect(probe.hasGenericOn).toBe(false);
    expect(probe.hasSend).toBe(false);
  });

  it('T2-D10-06：静态隐私审计脚本负样本对抗验证（捕获违规）与真实仓库零违规校验', async () => {
    const sandbox = await registerSandbox('t2-d10-06');
    const badRepoDir = path.join(sandbox.tmpDir, 'bad-repo-sample');
    fs.mkdirSync(path.join(badRepoDir, 'src'), { recursive: true });

    // 动态拼接各类红线特征，确保本测试文件源码本身不含明文违禁字面量
    const badSamples = [
      `const userSeg = ${JSON.stringify(['317', '45'].join(''))};`,
      `const badDrive = ${JSON.stringify(['D:', '\\secret-work\\file.txt'].join(''))};`,
      `const secret = ${JSON.stringify(['sk-', 'AbCdEfGhIjKlMnOpQrSt'].join(''))};`,
      `const badFlag = ${JSON.stringify(['<-', 'loopback>'].join(''))};`,
      `const legacyName = ${JSON.stringify(['dsh', '-', 'controller'].join(''))};`,
      `const badTmp = ${JSON.stringify(['$env:', 'TEMP'].join(''))};`,
      `const badShell = ${JSON.stringify(['power', 'shell.exe'].join(''))};`,
      `const badDshHome = ${JSON.stringify(['~/', '.dsh'].join(''))};`,
      `const badUrl = ${JSON.stringify(['https://', 'private-upstream', '.vip/v1'].join(''))};`,
      `const badProxy = ${JSON.stringify(['vless://', 'uuid-123@', 'node.private-airport', '.net:443'].join(''))};`,
    ].join('\n');

    fs.writeFileSync(path.join(badRepoDir, 'src', 'bad-sample.ts'), badSamples, 'utf8');

    const badResult = runPrivacyAuditInSubprocess(sandbox, { rootDir: badRepoDir });
    expect(badResult.ok).toBe(false);
    const ruleIds = new Set(badResult.violations.map((v) => v.ruleId));
    expect(ruleIds.has('R-ABS-USER-PATH')).toBe(true);
    expect(ruleIds.has('R-DRIVE-ABS-PATH')).toBe(true);
    expect(ruleIds.has('R-API-KEY-SECRET')).toBe(true);
    expect(ruleIds.has('R-LOOPBACK-FLAG')).toBe(true);
    expect(ruleIds.has('R-LEGACY-NAME')).toBe(true);
    expect(ruleIds.has('R-DANGEROUS-TEMP')).toBe(true);
    expect(ruleIds.has('R-DSH-REAL-HOME')).toBe(true);
    expect(ruleIds.has('R-EXTERNAL-URL')).toBe(true);
    expect(ruleIds.has('R-REAL-PROXY-SERVER')).toBe(true);

    // 对真实仓库校验（跳过活跃沙箱残留检查）应 0 违规
    const realRepoResult = runPrivacyAuditInSubprocess(sandbox, {
      rootDir: PROJECT_ROOT_DIR,
      strictResidualDirs: false,
    });
    expect(realRepoResult.ok).toBe(true);
    expect(realRepoResult.violations).toEqual([]);
  });

  it('T2-D10-07：连续 5 次销毁并唤醒重建 BrowserWindow 后推送事件监听器不叠加', { timeout: 30000 }, async () => {
    const sandbox = await registerSandbox('t2-d10-07');
    const usedPorts = new Set<number>();
    const openAi = await createMockOpenAiServer(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: false });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      closeToTray: true,
    });

    const provider = await driver.invokeOk('provider:upsert', {
      name: '防叠加供应商',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: '防叠加Key',
      key: 'sk-test-t2d1007-k1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    const electronExe = resolveElectronExecutable();
    const entryPath = path.resolve(PROJECT_ROOT_DIR, 'dist-electron', 'main.cjs');

    for (let round = 0; round < 5; round += 1) {
      await driver.closeMainWindow();
      expect((await driver.getTargets()).pages.length).toBe(0);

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
      if (wakeChild.pid && isPidAlive(wakeChild.pid)) {
        killProcessTree(wakeChild.pid);
      }
    }

    // 窗口稳定后注册监听器并清空积压事件，随后触发单次状态变更
    await delayMs(400);
    const events = await driver.subscribeEvents();
    await events.clearEvents();

    await driver.invokeOk('key:resetRuntime', k1.id);
    await delayMs(900);

    const collected = await events.getEvents();
    expect(collected.stateTick.length).toBe(1);
  });
});
