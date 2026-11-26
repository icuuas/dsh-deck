/**
 * E2E 测试夹具自检测试套件
 *
 * 核验全部测试基础设施：沙箱隔离与清理、Electron + CDP 黑盒驱动、
 * 本地订阅/GitHub/出口/OpenAI/代理服务桩、FakeMihomo（含 dialer-proxy 链式转发）与 FakeDsh 探活。
 */
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import AdmZip from 'adm-zip';
import { ProxyAgent, request as undiciRequest } from 'undici';
import { afterEach, describe, expect, it } from 'vitest';
import { DSH_ISOLATED_ENTRIES, DSH_SAFE_PROXY_BYPASS_LIST } from '@shared/constants';
import {
  allocateSafeFreePort,
  buildIsolatedEnv,
  buildSelfContainedMihomoStubExe,
  createFakeDshBinary,
  createFakeMihomoBinary,
  createMiniZip,
  createMockEgressServer,
  createMockGithubReleaseServer,
  createMockOpenAiServer,
  createMockProxyCluster,
  createMockSubscriptionServer,
  createSandbox,
  E2E_SANDBOX_BASE_DIR,
  type E2ESandbox,
  FORBIDDEN_PORTS,
  httpRequestViaProxy,
  isPidAlive,
  launchElectronDriver,
  launchProbeWindow,
  sha256Buffer,
  waitForCondition,
} from './harness';

const execFileAsync = promisify(execFile);

describe('E2E 不透明盒测试夹具自检', () => {
  const sandboxes: E2ESandbox[] = [];

  afterEach(async () => {
    while (sandboxes.length > 0) {
      const sb = sandboxes.pop();
      if (sb) {
        await sb.cleanup();
      }
    }
  });

  it('1. 沙箱创建、目录与环境变量隔离不触碰系统 TEMP，且幂等 cleanup 彻底清除目录', async () => {
    const sandbox = await createSandbox('self-isolation');
    sandboxes.push(sandbox);

    const normalizedRoot = path.resolve(sandbox.rootDir);
    const normalizedBase = path.resolve(E2E_SANDBOX_BASE_DIR);
    expect(normalizedRoot.startsWith(normalizedBase)).toBe(true);

    const hostTemp = process.env.TEMP ? path.resolve(process.env.TEMP) : '';
    if (hostTemp) {
      expect(normalizedRoot.startsWith(hostTemp)).toBe(false);
    }

    // 预置模拟主端目录与 Clash Verge 配置（仅写入沙箱内部）
    const seeded = sandbox.seedPrimaryDshHome({
      extraPlugins: { 'dsh-plugin-demo': '1.2.3' },
      skills: { 'my-skill': '# 沙箱技能' },
    });
    expect(fs.existsSync(seeded.packageJsonPath)).toBe(true);
    expect(fs.existsSync(seeded.cordisPath)).toBe(true);
    for (const entry of DSH_ISOLATED_ENTRIES) {
      expect(fs.existsSync(path.join(sandbox.primaryDshHome, entry))).toBe(true);
    }

    const cvSeeded = sandbox.seedClashVergeProfiles();
    expect(fs.existsSync(cvSeeded.profilesYamlPath)).toBe(true);
    expect(fs.existsSync(cvSeeded.selectedProfilePath)).toBe(true);

    // 验证环境变量隔离效果
    const isoEnv = buildIsolatedEnv(sandbox, { HTTP_PROXY: undefined });
    expect(isoEnv.DSH_DECK_DATA_DIR).toBe(sandbox.dataDir);
    expect(isoEnv.APPDATA).toBe(sandbox.appData);
    expect(isoEnv.LOCALAPPDATA).toBe(sandbox.localAppData);
    expect(isoEnv.USERPROFILE).toBe(sandbox.userProfile);
    expect(isoEnv.HOME).toBe(sandbox.userProfile);
    expect(isoEnv.TEMP).toBe(sandbox.tmpDir);
    expect(isoEnv.TMP).toBe(sandbox.tmpDir);

    // 验证幂等清理
    await sandbox.cleanup();
    await sandbox.cleanup();
    expect(fs.existsSync(sandbox.rootDir)).toBe(false);
    sandboxes.pop();
  });

  it('2. Electron + CDP 黑盒驱动可启动 dist-electron/main.cjs、调通 app:getAppInfo 并优雅退出无残留', async () => {
    const sandbox = await createSandbox('self-electron');
    sandboxes.push(sandbox);

    const driver = await launchElectronDriver(sandbox, { headless: true });
    expect(driver.pid).toBeGreaterThan(0);
    expect(driver.debugPort).toBeGreaterThan(0);

    const targets = await driver.getTargets();
    expect(targets.pages.length).toBeGreaterThanOrEqual(1);

    const appInfo = await driver.invokeOk('app:getAppInfo');
    expect(appInfo.electron).toBeTruthy();
    expect(appInfo.node).toBeTruthy();
    expect(path.resolve(appInfo.dataDir).startsWith(path.resolve(sandbox.rootDir))).toBe(true);

    // 验证事件收集器与非法通道白名单拦截
    const eventsHandle = await driver.subscribeEvents();
    const collected = await eventsHandle.getEvents();
    expect(Array.isArray(collected.stateTick)).toBe(true);

    const forbiddenRes = await driver.evaluate(async () => {
      const api = (window as unknown as {
        dshDeck: { invoke: (c: string) => Promise<{ ok: boolean; error?: { code: string } }> };
      }).dshDeck;
      return api.invoke('shell:not-allowed');
    });
    expect(forbiddenRes.ok).toBe(false);
    expect(forbiddenRes.error?.code).toBe('FORBIDDEN_CHANNEL');

    // 回归验证：evaluate 参数中的显式 undefined 必须保持为 'undefined'，而非被 JSON.stringify 转为 null
    const evalTypes = await driver.evaluate(
      (a: unknown, b: unknown, arr: unknown[]) => [typeof a, b, arr.map((x) => typeof x)],
      undefined,
      'kept',
      [undefined, 42],
    );
    expect(evalTypes).toEqual(['undefined', 'kept', ['undefined', 'number']]);

    await driver.quitCleanly();
    expect(driver.hasExited()).toBe(true);
    expect(isPidAlive(driver.pid)).toBe(false);
  });

  it('3. MockSubscriptionServer 与 MockGithubReleaseServer（纯 JS ZIP 经 adm-zip 解压与 SHA256 校验）', async () => {
    const sandbox = await createSandbox('self-sub-github');
    sandboxes.push(sandbox);

    // 订阅服务端测试
    const subSrv = await createMockSubscriptionServer(sandbox);
    subSrv.setRoute('/base64-sub', {
      body: 'proxies:\n  - name: DemoNode\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n',
      base64: true,
      userInfo: { upload: 100, download: 200, total: 1000, expire: 1999999999 },
      profileUpdateIntervalHours: 12,
    });

    const subRes = await fetch(subSrv.url('/base64-sub'), {
      headers: { 'user-agent': 'clash.meta/v1.19.0' },
    });
    expect(subRes.status).toBe(200);
    expect(subRes.headers.get('subscription-userinfo')).toContain('total=1000');
    expect(subRes.headers.get('profile-update-interval')).toBe('12');
    const decodedText = Buffer.from(await subRes.text(), 'base64').toString('utf8');
    expect(decodedText).toContain('DemoNode');
    expect(subSrv.getRequests()[0]?.userAgent).toBe('clash.meta/v1.19.0');

    // GitHub Release 服务端 + 最小 ZIP + adm-zip 真解压测试
    const ghSrv = await createMockGithubReleaseServer(sandbox);
    const apiRes = await fetch(ghSrv.apiLatestUrl);
    expect(apiRes.status).toBe(200);
    const releaseJson = (await apiRes.json()) as {
      tag_name: string;
      assets: Array<{ name: string; browser_download_url: string }>;
    };
    const zipAsset = releaseJson.assets.find((a) => a.name.endsWith('.zip'));
    expect(zipAsset).toBeDefined();

    // 切换 403 RateLimit 并验证 302 -> tag -> expanded_assets 回退链路
    ghSrv.setRateLimitApi(true);
    const rateLimited = await fetch(ghSrv.apiLatestUrl);
    expect(rateLimited.status).toBe(403);

    const htmlRes = await fetch(ghSrv.releaseLatestUrl);
    expect(htmlRes.status).toBe(200);
    const expandedRes = await fetch(`${ghSrv.expandedAssetsBaseUrl}/${releaseJson.tag_name}`);
    const expandedHtml = await expandedRes.text();
    expect(expandedHtml).toContain(zipAsset!.name);

    // 开启 302 下载重定向并下载验证 sha256 与 adm-zip 解压
    ghSrv.setUseDownloadRedirect(true);
    const zipBuf = Buffer.from(await (await fetch(zipAsset!.browser_download_url)).arrayBuffer());
    const shaRes = await fetch(`${zipAsset!.browser_download_url}.sha256`);
    const shaLine = (await shaRes.text()).trim();
    expect(shaLine.startsWith(sha256Buffer(zipBuf))).toBe(true);

    const zip = new AdmZip(zipBuf);
    const zipEntries = zip.getEntries();
    expect(zipEntries.length).toBeGreaterThan(0);
    expect(zipEntries[0].getData().toString('utf8')).toContain('MOCK_MIHOMO_BINARY');

    // 也单独测试 createMiniZip 多文件打包
    const customZip = new AdmZip(
      createMiniZip([
        { name: 'dir/hello.txt', content: '你好，世界' },
        { name: 'bin.dat', content: Buffer.from([1, 2, 3, 4]) },
      ]),
    );
    expect(customZip.readAsText('dir/hello.txt')).toBe('你好，世界');
    expect(customZip.getEntry('bin.dat')?.getData()).toEqual(Buffer.from([1, 2, 3, 4]));
  });

  it('4. MockOpenAiServer（x-quota-* 头、SSE 流式分片与队列切备）与 MockEgressServer（4 源降级）', async () => {
    const sandbox = await createSandbox('self-openai-egress');
    sandboxes.push(sandbox);

    const openAi = await createMockOpenAiServer(sandbox);
    openAi.setKeyBehavior('sk-test-quota', {
      quotaHeaders: { limit: 500, used: 120, remaining: 380, reset: '2026-12-31T00:00:00Z' },
      sseChunks: ['第1片', '第2片', '第3片'],
      chunkDelayMs: 10,
    });
    openAi.enqueueKeyBehavior('sk-test-failover', [
      { statusCode: 429 },
      { statusCode: 200, chatContent: 'recovered-after-429' },
    ]);

    const modelsRes = await fetch(`${openAi.v1BaseUrl}/models`, {
      headers: { authorization: 'Bearer sk-test-quota', 'user-agent': 'OpenAI/Python 1.68.0' },
    });
    expect(modelsRes.status).toBe(200);
    expect(modelsRes.headers.get('x-quota-limit')).toBe('500');
    expect(modelsRes.headers.get('x-quota-remaining')).toBe('380');

    const streamRes = await fetch(`${openAi.v1BaseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer sk-test-quota',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [] }),
    });
    expect(streamRes.headers.get('content-type')).toContain('text/event-stream');
    const sseText = await streamRes.text();
    expect(sseText).toContain('第1片');
    expect(sseText).toContain('第3片');
    expect(sseText).toContain('data: [DONE]');

    // 队列顺序行为：先 429 后 200
    const firstTry = await fetch(`${openAi.v1BaseUrl}/chat/completions`, {
      method: 'POST',
      headers: { authorization: 'Bearer sk-test-failover', 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
    });
    expect(firstTry.status).toBe(429);

    const secondTry = await fetch(`${openAi.v1BaseUrl}/chat/completions`, {
      method: 'POST',
      headers: { authorization: 'Bearer sk-test-failover', 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
    });
    expect(secondTry.status).toBe(200);
    const secondJson = (await secondTry.json()) as {
      choices: Array<{ message: { content: string } }>;
    };
    expect(secondJson.choices[0].message.content).toBe('recovered-after-429');

    // MockEgressServer 4 源独立故障控制
    const egress = await createMockEgressServer(sandbox);
    egress.setSourceBehavior('ip.sb', { failStatus: 503 });
    const urls = egress.getUrls();
    const r1 = await fetch(urls['ip.sb']);
    expect(r1.status).toBe(503);
    const r2 = await fetch(urls['ipwho.is']);
    expect(r2.status).toBe(200);
    const r2Json = (await r2.json()) as { success: boolean; ip: string; country_code: string };
    expect(r2Json.success).toBe(true);
    expect(r2Json.ip).toBe('198.51.100.1');
  });

  it('5. FakeMihomo 解析 mihomo.yaml 并通过 MockProxyCluster（含 dialer-proxy 双跳链路）真实转发与热切', async () => {
    const sandbox = await createSandbox('self-mihomo-chain');
    sandboxes.push(sandbox);

    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    // 节点 A（前置 HTTP 代理）、节点 B（直出 SOCKS5 代理）、落地节点 R（带认证 SOCKS5）
    const frontHttp = await proxyCluster.createHttpProxy({
      name: 'front-http',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.10', country: 'Singapore', countryCode: 'SG', isp: 'FrontISP' },
      },
    });
    const backupSocks = await proxyCluster.createSocks5Proxy({
      name: 'backup-socks',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.20', country: 'Japan', countryCode: 'JP', isp: 'BackupISP' },
      },
    });
    const exitSocks = await proxyCluster.createSocks5Proxy({
      name: 'exit-residential',
      username: 'resuser',
      password: 'respass-secret',
      egressBinding: {
        server: egress,
        identity: { ip: '192.0.2.88', country: 'United States', countryCode: 'US', isp: 'ResISP' },
      },
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox, {
      initialDelays: { NodeFront: 25, NodeBackup: 90 },
    });

    const apiPort = await allocateSafeFreePort();
    const listenPort1 = await allocateSafeFreePort();
    const listenPort2 = await allocateSafeFreePort();

    const mihomoWorkDir = path.join(sandbox.workDir, 'mihomo-work');
    fs.mkdirSync(mihomoWorkDir, { recursive: true });
    const yamlPath = path.join(mihomoWorkDir, 'mihomo.yaml');

    fs.writeFileSync(
      yamlPath,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: NodeFront',
        '    type: http',
        `    server: ${frontHttp.host}`,
        `    port: ${frontHttp.port}`,
        '  - name: NodeBackup',
        '    type: socks5',
        `    server: ${backupSocks.host}`,
        `    port: ${backupSocks.port}`,
        '  - name: DSH-EXIT-ch1',
        '    type: socks5',
        `    server: ${exitSocks.host}`,
        `    port: ${exitSocks.port}`,
        '    username: resuser',
        '    password: respass-secret',
        '    dialer-proxy: DSH-PRE-ch1',
        'proxy-groups:',
        '  - name: DSH-PRE-ch1',
        '    type: select',
        '    proxies:',
        '      - NodeFront',
        '      - NodeBackup',
        '  - name: DSH-ch1',
        '    type: select',
        '    proxies:',
        '      - DSH-EXIT-ch1',
        '  - name: DSH-ch2',
        '    type: select',
        '    proxies:',
        '      - NodeFront',
        '      - NodeBackup',
        'listeners:',
        '  - name: mixed-ch1',
        '    type: mixed',
        `    listen: 127.0.0.2:${listenPort1}`,
        '    proxy: DSH-ch1',
        '  - name: mixed-ch2',
        '    type: mixed',
        `    listen: 127.0.0.3:${listenPort2}`,
        '    proxy: DSH-ch2',
        '',
      ].join('\n'),
      'utf8',
    );

    const child = spawn(fakeMihomo.exePath, ['-d', mihomoWorkDir, '-f', yamlPath], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    // 等待 REST Controller 就绪
    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    const egressUrls = egress.getUrls();

    // 通道 1 走链式代理：mixed-ch1 -> NodeFront -> DSH-EXIT-ch1 -> MockEgressServer
    const ch1Res = await httpRequestViaProxy(`http://127.0.0.2:${listenPort1}`, egressUrls['ip.sb']);
    expect(ch1Res.statusCode).toBe(200);
    const ch1Data = JSON.parse(ch1Res.body) as { ip: string; country_code: string };
    expect(ch1Data.ip).toBe('192.0.2.88');
    expect(ch1Data.country_code).toBe('US');
    expect(frontHttp.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitSocks.getStats().connections).toBeGreaterThanOrEqual(1);

    // 通道 2 热切换到 NodeBackup 并验证出口 IP 变化
    const switchRes = await fetch(`http://127.0.0.1:${apiPort}/proxies/DSH-ch2`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'NodeBackup' }),
    });
    expect(switchRes.status).toBe(204);

    const ch2Res = await httpRequestViaProxy(`http://127.0.0.3:${listenPort2}`, egressUrls['ip.sb']);
    expect(ch2Res.statusCode).toBe(200);
    const ch2Data = JSON.parse(ch2Res.body) as { ip: string; country_code: string };
    expect(ch2Data.ip).toBe('203.0.113.20');
    expect(ch2Data.country_code).toBe('JP');

    // 验证测速 REST API
    const delayRes = await fetch(`http://127.0.0.1:${apiPort}/proxies/NodeFront/delay`);
    expect(delayRes.status).toBe(200);
    expect(((await delayRes.json()) as { delay: number }).delay).toBe(25);

    const snap = fakeMihomo.readSnapshot();
    expect(snap).not.toBeNull();
    expect(snap?.selectedNodes['DSH-ch2']).toBe('NodeBackup');
    expect(snap?.forwards.some((f) => f.chain.join('->') === 'NodeFront->DSH-EXIT-ch1')).toBe(true);
  });

  it('6. FakeDsh 参数与环境变量捕获、防回环校验及 process.kill(pid, 0) 纯内核探活清理', async () => {
    const sandbox = await createSandbox('self-fake-dsh');
    sandboxes.push(sandbox);

    const fakeDsh = createFakeDshBinary(sandbox);
    const instanceWorkDir = path.join(sandbox.workDir, 'inst-1');
    fs.mkdirSync(instanceWorkDir, { recursive: true });

    const args = [
      `--user-data-dir=${path.join(sandbox.rootDir, 'inst1-ud')}`,
      '--proxy-server=http://127.0.0.2:17892',
      `--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`,
    ];

    const child = spawn(fakeDsh.exePath, args, {
      cwd: instanceWorkDir,
      env: buildIsolatedEnv(sandbox, {
        DEEPSEEK_HARNESS_HOME: path.join(sandbox.rootDir, 'inst1-home'),
        OPENAI_BASE_URL: 'http://127.0.0.1:19100/v1',
      }),
      stdio: 'ignore',
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    const launch = await waitForCondition(() => fakeDsh.getLatestLaunch());
    expect(launch.argv).toContain('--proxy-server=http://127.0.0.2:17892');
    expect(launch.argv).toContain(`--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`);
    expect(launch.argv.join(' ')).not.toContain('<-loopback>');
    expect(launch.env.HTTP_PROXY).toBeUndefined();
    expect(launch.env.OPENAI_BASE_URL).toBe('http://127.0.0.1:19100/v1');
    expect(path.resolve(launch.cwd)).toBe(path.resolve(instanceWorkDir));

    // 纯内核探活确认子进程存活
    expect(fakeDsh.isProcessAlive(launch.pid)).toBe(true);

    // 清理真实运行的节点进程后探活为 false
    fakeDsh.killProcess(launch.pid);
    await waitForCondition(() => !fakeDsh.isProcessAlive(launch.pid));
    expect(fakeDsh.isProcessAlive(launch.pid)).toBe(false);
  });

  it('7. 回归验证：FakeMihomo SOCKS5 入站（ATYP=0x01/0x03 及粘包）经 dialer-proxy 双跳转发与 REST 路由', async () => {
    const sandbox = await createSandbox('self-mihomo-socks5-inbound');
    sandboxes.push(sandbox);

    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const frontSocks = await proxyCluster.createSocks5Proxy({
      name: 'front-socks',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.41', country: 'Japan', countryCode: 'JP', isp: 'FrontSocksISP' },
      },
    });
    const exitHttp = await proxyCluster.createHttpProxy({
      name: 'exit-http',
      username: 'u1',
      password: 'p1:special@#',
      egressBinding: {
        server: egress,
        identity: { ip: '192.0.2.99', country: 'United States', countryCode: 'US', isp: 'ExitHttpISP' },
      },
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const apiPort = await allocateSafeFreePort();
    const listenPort = await allocateSafeFreePort();
    const mihomoWorkDir = path.join(sandbox.workDir, 'mihomo-socks5-work');
    fs.mkdirSync(mihomoWorkDir, { recursive: true });
    const yamlPath = path.join(mihomoWorkDir, 'mihomo.yaml');

    fs.writeFileSync(
      yamlPath,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: FrontSocks',
        '    type: socks5',
        `    server: ${frontSocks.host}`,
        `    port: ${frontSocks.port}`,
        '  - name: DSH-EXIT-s1',
        '    type: http',
        `    server: ${exitHttp.host}`,
        `    port: ${exitHttp.port}`,
        '    username: u1',
        '    password: p1:special@#',
        '    dialer-proxy: FrontSocks',
        'proxy-groups:',
        '  - name: DSH-s1',
        '    type: select',
        '    proxies:',
        '      - DSH-EXIT-s1',
        'listeners:',
        '  - name: mixed-s1',
        '    type: mixed',
        `    listen: 127.0.0.2:${listenPort}`,
        '    proxy: DSH-s1',
        '',
      ].join('\n'),
      'utf8',
    );

    const child = spawn(fakeMihomo.exePath, ['-d', mihomoWorkDir, '-f', yamlPath], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    // 验证 GET /proxies/:name 与 PATCH /configs 路由
    const singleProxyRes = await fetch(`http://127.0.0.1:${apiPort}/proxies/DSH-s1`);
    expect(singleProxyRes.status).toBe(200);
    const singleProxyJson = (await singleProxyRes.json()) as { name: string; now: string };
    expect(singleProxyJson.name).toBe('DSH-s1');
    expect(singleProxyJson.now).toBe('DSH-EXIT-s1');

    const patchCfgRes = await fetch(`http://127.0.0.1:${apiPort}/configs`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ mode: 'global' }),
    });
    expect(patchCfgRes.status).toBe(204);

    const targetUrl = new URL(egress.getUrls()['ip.sb']);

    const sendSocks5HttpRequest = (mode: 'ipv4' | 'domain' | 'coalesced-ipv4'): Promise<string> =>
      new Promise((resolve, reject) => {
        const sock = net.connect({ host: '127.0.0.2', port: listenPort });
        const timer = setTimeout(() => {
          sock.destroy();
          reject(new Error(`SOCKS5 入站请求超时 (${mode})`));
        }, 6000);

        const buildConnectPacket = (): Buffer => {
          const portBuf = Buffer.alloc(2);
          portBuf.writeUInt16BE(Number(targetUrl.port || 80), 0);
          if (mode === 'domain') {
            const hostBuf = Buffer.from(targetUrl.hostname, 'utf8');
            return Buffer.concat([
              Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
              hostBuf,
              portBuf,
            ]);
          }
          const octets = targetUrl.hostname.split('.').map(Number);
          return Buffer.concat([
            Buffer.from([0x05, 0x01, 0x00, 0x01, octets[0], octets[1], octets[2], octets[3]]),
            portBuf,
          ]);
        };

        const greeting = Buffer.from([0x05, 0x01, 0x00]);
        const connectPkt = buildConnectPacket();
        const httpReq = `GET ${targetUrl.pathname}${targetUrl.search} HTTP/1.1\r\nHost: ${targetUrl.host}\r\nConnection: close\r\n\r\n`;

        let stage: 'greeting' | 'connect' | 'http' = 'greeting';
        let rxBuf = Buffer.alloc(0);

        sock.on('connect', () => {
          if (mode === 'coalesced-ipv4') {
            sock.write(Buffer.concat([greeting, connectPkt, Buffer.from(httpReq, 'utf8')]));
          } else {
            sock.write(greeting);
          }
        });

        sock.on('data', (chunk: Buffer) => {
          rxBuf = Buffer.concat([rxBuf, chunk]);
          if (stage === 'greeting') {
            if (rxBuf.length < 2) return;
            expect(rxBuf[0]).toBe(0x05);
            expect(rxBuf[1]).toBe(0x00);
            rxBuf = rxBuf.subarray(2);
            stage = 'connect';
            if (mode !== 'coalesced-ipv4') {
              sock.write(connectPkt);
            }
          }
          if (stage === 'connect') {
            if (rxBuf.length < 10) return;
            expect(rxBuf[0]).toBe(0x05);
            expect(rxBuf[1]).toBe(0x00);
            rxBuf = rxBuf.subarray(10);
            stage = 'http';
            if (mode !== 'coalesced-ipv4') {
              sock.write(httpReq);
            }
          }
        });

        sock.on('end', () => {
          clearTimeout(timer);
          resolve(rxBuf.toString('utf8'));
        });
        sock.on('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });
      });

    for (const mode of ['ipv4', 'domain', 'coalesced-ipv4'] as const) {
      const rawResp = await sendSocks5HttpRequest(mode);
      const bodyStart = rawResp.indexOf('\r\n\r\n');
      expect(bodyStart).toBeGreaterThan(-1);
      const body = JSON.parse(rawResp.slice(bodyStart + 4)) as { ip: string; country_code: string };
      expect(body.ip).toBe('192.0.2.99');
      expect(body.country_code).toBe('US');
    }

    // 验证不支持 0x00 认证方法时返回 [0x05, 0xff] 并关闭连接
    const rejectedMethodResp = await new Promise<Buffer>((resolve, reject) => {
      const sock = net.connect({ host: '127.0.0.2', port: listenPort });
      const chunks: Buffer[] = [];
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error('等待 SOCKS5 方法拒绝帧超时'));
      }, 4000);
      sock.on('connect', () => {
        sock.write(Buffer.from([0x05, 0x01, 0x02]));
      });
      sock.on('data', (c: Buffer) => chunks.push(c));
      sock.on('close', () => {
        clearTimeout(timer);
        resolve(Buffer.concat(chunks));
      });
      sock.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    expect(Array.from(rejectedMethodResp.subarray(0, 2))).toEqual([0x05, 0xff]);
  });

  it('8. 回归验证：FakeMihomo 连续明文 HTTP 代理不串流、CONNECT IPv6 [::1] 隧道成功、MockHttpProxy 切换出口身份生效', async () => {
    const sandbox = await createSandbox('self-keepalive-ipv6-egress');
    sandboxes.push(sandbox);

    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    // 1. 验证 MockHttpProxy 在 Keep-Alive 客户端下切换 egressBinding 后精确切换出口身份
    const httpProxy = await proxyCluster.createHttpProxy({
      name: 'switchable-http-proxy',
      egressBinding: {
        server: egress,
        identity: { ip: '198.51.100.11', country: 'Singapore', countryCode: 'SG', isp: 'FirstISP' },
      },
    });

    const keepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    const requestWithAgent = (proxyPort: number, proxyHost: string, targetUrl: string): Promise<string> =>
      new Promise((resolve, reject) => {
        const target = new URL(targetUrl);
        const req = http.request(
          {
            agent: keepAliveAgent,
            hostname: proxyHost,
            port: proxyPort,
            method: 'GET',
            path: targetUrl,
            headers: {
              host: target.host,
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
          },
        );
        req.on('error', reject);
        req.end();
      });

    try {
      const egressUrl = egress.getUrls()['ip.sb'];
      const firstBody = JSON.parse(await requestWithAgent(httpProxy.port, httpProxy.host, egressUrl)) as {
        ip: string;
      };
      expect(firstBody.ip).toBe('198.51.100.11');

      httpProxy.setEgressBinding({
        server: egress,
        identity: { ip: '198.51.100.22', country: 'Germany', countryCode: 'DE', isp: 'SecondISP' },
      });

      const secondBody = JSON.parse(await requestWithAgent(httpProxy.port, httpProxy.host, egressUrl)) as {
        ip: string;
      };
      expect(secondBody.ip).toBe('198.51.100.22');
    } finally {
      keepAliveAgent.destroy();
    }

    // 2. 启动两个独立目标 HTTP 服务 + 一个 IPv6 ::1 TCP 回显服务，测试 FakeMihomo 隔离与 IPv6 CONNECT
    const startTargetServer = (label: string): Promise<{ url: string; close: () => Promise<void> }> =>
      new Promise((resolve, reject) => {
        const srv = http.createServer((_req, res) => {
          res.setHeader('content-type', 'text/plain');
          res.end(label);
        });
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
          const addr = srv.address();
          if (!addr || typeof addr === 'string') {
            reject(new Error('目标 HTTP 服务启动失败'));
            return;
          }
          const close = () => new Promise<void>((r) => srv.close(() => r()));
          sandbox.trackCleanup(close);
          resolve({ url: `http://127.0.0.1:${addr.port}/ping`, close });
        });
      });

    const targetA = await startTargetServer('target-alpha');
    const targetB = await startTargetServer('target-beta');

    const ipv6Port = await new Promise<number>((resolve, reject) => {
      const srv = net.createServer((sock) => {
        sock.on('data', (chunk) => {
          if (chunk.toString('utf8').includes('ping-ipv6')) {
            sock.write('pong-ipv6');
            sock.end();
          }
        });
      });
      srv.once('error', reject);
      srv.listen(0, '::1', () => {
        const addr = srv.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('IPv6 ::1 回显服务启动失败'));
          return;
        }
        sandbox.trackCleanup(() => new Promise<void>((r) => srv.close(() => r())));
        resolve(addr.port);
      });
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const apiPort = await allocateSafeFreePort();
    const listenPort = await allocateSafeFreePort();
    const mihomoWorkDir = path.join(sandbox.workDir, 'mihomo-http-ipv6-work');
    fs.mkdirSync(mihomoWorkDir, { recursive: true });
    const yamlPath = path.join(mihomoWorkDir, 'mihomo.yaml');

    fs.writeFileSync(
      yamlPath,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: UpstreamHttp',
        '    type: http',
        `    server: ${httpProxy.host}`,
        `    port: ${httpProxy.port}`,
        'proxy-groups:',
        '  - name: DSH-h1',
        '    type: select',
        '    proxies:',
        '      - UpstreamHttp',
        'listeners:',
        '  - name: mixed-h1',
        '    type: mixed',
        `    listen: 127.0.0.2:${listenPort}`,
        '    proxy: DSH-h1',
        '',
      ].join('\n'),
      'utf8',
    );

    const child = spawn(fakeMihomo.exePath, ['-d', mihomoWorkDir, '-f', yamlPath], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    const mihomoKeepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    const requestViaHttpProxy = (
      proxyPort: number,
      targetUrl: string,
      opts?: {
        agent?: http.Agent;
        method?: 'GET' | 'POST';
        body?: string;
        headers?: Record<string, string>;
      },
    ): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> =>
      new Promise((resolve, reject) => {
        const parsed = new URL(targetUrl);
        const req = http.request(
          {
            ...(opts?.agent ? { agent: opts.agent } : {}),
            hostname: '127.0.0.2',
            port: proxyPort,
            method: opts?.method ?? 'GET',
            path: targetUrl,
            headers: {
              host: parsed.host,
              ...(opts?.headers ?? {}),
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () =>
              resolve({
                statusCode: res.statusCode ?? 0,
                headers: res.headers,
                body: Buffer.concat(chunks).toString('utf8'),
              }),
            );
          },
        );
        req.on('error', reject);
        req.end(opts?.body);
      });

    try {
      const reqMihomo = async (targetUrl: string): Promise<string> => {
        const res = await requestViaHttpProxy(listenPort, targetUrl, {
          agent: mihomoKeepAliveAgent,
          headers: { connection: 'keep-alive' },
        });
        expect(res.statusCode).toBe(200);
        return res.body;
      };

      expect(await reqMihomo(targetA.url)).toBe('target-alpha');
      expect(await reqMihomo(targetB.url)).toBe('target-beta');
      expect(await reqMihomo(targetA.url)).toBe('target-alpha');

      // 回归验证：MockOpenAiServer 遵守 Connection: close，且 FakeMihomo -> MockHttpProxy 在 SSE 后 Keep-Alive 复用不报 400
      const openAi = await createMockOpenAiServer(sandbox);
      openAi.setKeyBehavior('sk-ka-regression', {
        sseChunks: ['片A', '片B'],
        chunkDelayMs: 5,
      });

      // 直连验证 MockOpenAiServer SSE 对 Connection: close 与默认 keep-alive 的响应头语义
      const directCloseRes = await new Promise<{
        statusCode: number;
        connectionHeader: string | string[] | undefined;
        body: string;
      }>((resolve, reject) => {
        const u = new URL(`${openAi.v1BaseUrl}/chat/completions`);
        const req = http.request(
          {
            hostname: u.hostname,
            port: u.port,
            path: u.pathname,
            method: 'POST',
            headers: {
              authorization: 'Bearer sk-ka-regression',
              'content-type': 'application/json',
              connection: 'close',
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () =>
              resolve({
                statusCode: res.statusCode ?? 0,
                connectionHeader: res.headers.connection,
                body: Buffer.concat(chunks).toString('utf8'),
              }),
            );
          },
        );
        req.on('error', reject);
        req.end(JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [] }));
      });
      expect(directCloseRes.statusCode).toBe(200);
      expect(String(directCloseRes.connectionHeader ?? '').toLowerCase()).toBe('close');
      expect(directCloseRes.body).toContain('data: [DONE]');

      const directKeepAliveRes = await fetch(`${openAi.v1BaseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          authorization: 'Bearer sk-ka-regression',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [] }),
      });
      expect(directKeepAliveRes.status).toBe(200);
      expect(directKeepAliveRes.headers.get('connection')).toBe('keep-alive');
      expect(await directKeepAliveRes.text()).toContain('data: [DONE]');

      // 切换 MockHttpProxy 出口身份用于验证完整链路
      httpProxy.setEgressBinding({
        server: egress,
        identity: { ip: '198.51.100.33', country: 'Japan', countryCode: 'JP', isp: 'ThirdISP' },
      });

      const verifySseThenEgressThenSse = async (
        proxyPort: number,
        expectedIp: string,
        agent?: http.Agent,
      ): Promise<void> => {
        const sseBody = JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [] });
        const sse1 = await requestViaHttpProxy(proxyPort, `${openAi.v1BaseUrl}/chat/completions`, {
          agent,
          method: 'POST',
          headers: {
            authorization: 'Bearer sk-ka-regression',
            'content-type': 'application/json',
          },
          body: sseBody,
        });
        expect(sse1.statusCode).toBe(200);
        expect(sse1.body).toContain('片A');
        expect(sse1.body).toContain('data: [DONE]');

        const egressCountBefore = egress.getRequests().length;
        const egressRes = await requestViaHttpProxy(proxyPort, egress.getUrls()['ip.sb'], {
          agent,
        });
        expect(egressRes.statusCode).toBe(200);
        expect((JSON.parse(egressRes.body) as { ip: string }).ip).toBe(expectedIp);
        expect(egress.getRequests().length).toBe(egressCountBefore + 1);

        const sse2 = await requestViaHttpProxy(proxyPort, `${openAi.v1BaseUrl}/chat/completions`, {
          agent,
          method: 'POST',
          headers: {
            authorization: 'Bearer sk-ka-regression',
            'content-type': 'application/json',
          },
          body: sseBody,
        });
        expect(sse2.statusCode).toBe(200);
        expect(sse2.body).toContain('片B');
        expect(sse2.body).toContain('data: [DONE]');
      };

      // 链路 1（经 FakeMihomo -> MockHttpProxy）：分别测试 maxSockets: 1 Keep-Alive Agent 与 Node 默认 http.globalAgent
      await verifySseThenEgressThenSse(listenPort, '198.51.100.33', mihomoKeepAliveAgent);
      await verifySseThenEgressThenSse(listenPort, '198.51.100.33');
    } finally {
      mihomoKeepAliveAgent.destroy();
      http.globalAgent.destroy();
    }

    // 验证 CONNECT [::1]:<port> 隧道转发成功
    const ipv6Reply = await new Promise<string>((resolve, reject) => {
      const sock = net.connect({ host: '127.0.0.2', port: listenPort });
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error('CONNECT [::1] 隧道超时'));
      }, 6000);
      let established = false;
      let buf = Buffer.alloc(0);

      sock.on('connect', () => {
        sock.write(`CONNECT [::1]:${ipv6Port} HTTP/1.1\r\nHost: [::1]:${ipv6Port}\r\n\r\n`);
      });
      sock.on('data', (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (!established) {
          const text = buf.toString('utf8');
          const sep = text.indexOf('\r\n\r\n');
          if (sep !== -1) {
            expect(text.slice(0, sep)).toContain('200');
            established = true;
            buf = buf.subarray(sep + 4);
            sock.write('ping-ipv6');
          }
        }
      });
      sock.on('end', () => {
        clearTimeout(timer);
        resolve(buf.toString('utf8'));
      });
      sock.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });

    expect(ipv6Reply).toBe('pong-ipv6');

    // 验证 FakeMihomo SOCKS5 ATYP=0x04 (IPv6 ::1) 入站直连转发成功（切换 DSH-h1 到 DIRECT 或直连测试）
    // 先启动一个不经过上游代理的 DIRECT listener 验证直连 SOCKS5 ATYP=0x04
    const directListenPort = await allocateSafeFreePort();
    const directYamlPath = path.join(mihomoWorkDir, 'mihomo-direct.yaml');
    fs.writeFileSync(
      directYamlPath,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies: []',
        'proxy-groups: []',
        'listeners:',
        '  - name: mixed-direct',
        '    type: mixed',
        `    listen: 127.0.0.2:${directListenPort}`,
        '    proxy: DIRECT',
        '',
      ].join('\n'),
      'utf8',
    );
    const putCfgRes = await fetch(`http://127.0.0.1:${apiPort}/configs`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: directYamlPath }),
    });
    expect(putCfgRes.status).toBe(204);

    const socks5Ipv6Reply = await new Promise<string>((resolve, reject) => {
      const sock = net.connect({ host: '127.0.0.2', port: directListenPort });
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error('SOCKS5 ATYP=0x04 隧道超时'));
      }, 6000);
      let stage: 'greeting' | 'connect' | 'tunnel' = 'greeting';
      let buf = Buffer.alloc(0);
      const portBuf = Buffer.alloc(2);
      portBuf.writeUInt16BE(ipv6Port, 0);
      const ipv6Addr = Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
      const connectPkt = Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x04]), ipv6Addr, portBuf]);

      sock.on('connect', () => {
        sock.write(Buffer.from([0x05, 0x01, 0x00]));
      });
      sock.on('data', (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (stage === 'greeting' && buf.length >= 2) {
          expect(Array.from(buf.subarray(0, 2))).toEqual([0x05, 0x00]);
          buf = buf.subarray(2);
          stage = 'connect';
          sock.write(connectPkt);
        }
        if (stage === 'connect' && buf.length >= 10) {
          expect(buf[1]).toBe(0x00);
          buf = buf.subarray(10);
          stage = 'tunnel';
          sock.write('ping-ipv6');
        }
      });
      sock.on('end', () => {
        clearTimeout(timer);
        resolve(buf.toString('utf8'));
      });
      sock.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    expect(socks5Ipv6Reply).toBe('pong-ipv6');

    // 链路 2（FakeMihomo DIRECT）：验证 Keep-Alive Agent（maxSockets: 1）与默认 http.globalAgent 在 SSE 后连续请求均 200
    const directOpenAi = await createMockOpenAiServer(sandbox);
    directOpenAi.setKeyBehavior('sk-direct-ka', {
      sseChunks: ['直连1', '直连2'],
      chunkDelayMs: 5,
    });
    const directKeepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    const reqDirectViaMihomo = (
      targetUrl: string,
      opts?: {
        agent?: http.Agent;
        method?: 'GET' | 'POST';
        body?: string;
        headers?: Record<string, string>;
      },
    ): Promise<{ statusCode: number; body: string }> =>
      new Promise((resolve, reject) => {
        const parsed = new URL(targetUrl);
        const req = http.request(
          {
            ...(opts?.agent ? { agent: opts.agent } : {}),
            hostname: '127.0.0.2',
            port: directListenPort,
            method: opts?.method ?? 'GET',
            path: targetUrl,
            headers: {
              host: parsed.host,
              ...(opts?.headers ?? {}),
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () =>
              resolve({
                statusCode: res.statusCode ?? 0,
                body: Buffer.concat(chunks).toString('utf8'),
              }),
            );
          },
        );
        req.on('error', reject);
        req.end(opts?.body);
      });

    try {
      const verifyDirectFlow = async (agent?: http.Agent): Promise<void> => {
        const sseBody = JSON.stringify({ model: 'deepseek-chat', stream: true, messages: [] });
        const sse1 = await reqDirectViaMihomo(`${directOpenAi.v1BaseUrl}/chat/completions`, {
          agent,
          method: 'POST',
          headers: {
            authorization: 'Bearer sk-direct-ka',
            'content-type': 'application/json',
          },
          body: sseBody,
        });
        expect(sse1.statusCode).toBe(200);
        expect(sse1.body).toContain('直连1');
        expect(sse1.body).toContain('data: [DONE]');

        const egressCountBefore = egress.getRequests().length;
        const egressRes = await reqDirectViaMihomo(egress.getUrls()['ip.sb'], { agent });
        expect(egressRes.statusCode).toBe(200);
        expect((JSON.parse(egressRes.body) as { ip: string }).ip).toBe('198.51.100.1');
        expect(egress.getRequests().length).toBe(egressCountBefore + 1);

        const sse2 = await reqDirectViaMihomo(`${directOpenAi.v1BaseUrl}/chat/completions`, {
          agent,
          method: 'POST',
          headers: {
            authorization: 'Bearer sk-direct-ka',
            'content-type': 'application/json',
          },
          body: sseBody,
        });
        expect(sse2.statusCode).toBe(200);
        expect(sse2.body).toContain('直连2');
        expect(sse2.body).toContain('data: [DONE]');
      };

      await verifyDirectFlow(directKeepAliveAgent);
      await verifyDirectFlow();
    } finally {
      directKeepAliveAgent.destroy();
      http.globalAgent.destroy();
    }
  });

  it('9. 回归验证：并发启动多个 launchProbeWindow 各自隔离 probe-window-main.cjs 且 Win32 窗口标题不互相覆写', async () => {
    const sandbox = await createSandbox('self-probe-window-concurrent');
    sandboxes.push(sandbox);

    const titleA = 'Probe-Alpha-111';
    const titleB = 'Probe-Beta-222';
    const [p1, p2] = await Promise.all([
      launchProbeWindow(sandbox, titleA),
      launchProbeWindow(sandbox, titleB),
    ]);

    expect(p1.pid).toBeGreaterThan(0);
    expect(p2.pid).toBeGreaterThan(0);
    expect(p1.pid).not.toBe(p2.pid);
    expect(isPidAlive(p1.pid)).toBe(true);
    expect(isPidAlive(p2.pid)).toBe(true);

    // 确认不再向共享 binDir 写入脚本，每个窗口拥有独立的 probe-win-* 目录与主脚本
    expect(fs.existsSync(path.join(sandbox.binDir, 'probe-window-main.cjs'))).toBe(false);
    const probeDirs = fs
      .readdirSync(sandbox.rootDir)
      .filter((name) => name.startsWith('probe-win-'));
    expect(probeDirs.length).toBe(2);
    const scriptContents = probeDirs.map((dir) =>
      fs.readFileSync(path.join(sandbox.rootDir, dir, 'probe-window-main.cjs'), 'utf8'),
    );
    expect(scriptContents.some((c) => c.includes(titleA) && !c.includes(titleB))).toBe(true);
    expect(scriptContents.some((c) => c.includes(titleB) && !c.includes(titleA))).toBe(true);

    if (process.platform === 'win32') {
      const koffiMod = await import('koffi');
      const koffi = koffiMod.default ?? koffiMod;
      const getOrDefine = <T>(name: string, defineFn: () => T): T => {
        try {
          return koffi.type(name) as unknown as T;
        } catch {
          return defineFn();
        }
      };

      const HWND = getOrDefine('E2E_SELF_HWND', () =>
        koffi.pointer('E2E_SELF_HWND', koffi.opaque()),
      );
      const DWORD = getOrDefine('E2E_SELF_DWORD', () => koffi.alias('E2E_SELF_DWORD', 'uint32_t'));
      const BOOL = getOrDefine('E2E_SELF_BOOL', () => koffi.alias('E2E_SELF_BOOL', 'int32_t'));
      const LPARAM = getOrDefine('E2E_SELF_LPARAM', () =>
        koffi.alias('E2E_SELF_LPARAM', 'intptr_t'),
      );
      const WNDENUMPROC = getOrDefine('E2E_SELF_WNDENUMPROC', () =>
        koffi.proto('__stdcall', 'E2E_SELF_WNDENUMPROC', BOOL, [HWND, LPARAM]),
      );
      const user32 = koffi.load('user32.dll');
      const enumWindows = user32.func('__stdcall', 'EnumWindows', BOOL, [
        koffi.pointer(WNDENUMPROC),
        LPARAM,
      ]);
      const getWindowThreadProcessId = user32.func(
        '__stdcall',
        'GetWindowThreadProcessId',
        DWORD,
        [HWND, koffi.out(koffi.pointer(DWORD))],
      );
      const isWindowVisible = user32.func('__stdcall', 'IsWindowVisible', BOOL, [HWND]);
      const getWindowTextW = user32.func('__stdcall', 'GetWindowTextW', 'int32_t', [
        HWND,
        'void *',
        'int32_t',
      ]);

      const listVisibleTitlesByPid = (targetPid: number): string[] => {
        const titles: string[] = [];
        const cbToken = koffi.register((hwnd: unknown) => {
          const pidOut = [0];
          getWindowThreadProcessId(hwnd, pidOut);
          if (pidOut[0] === targetPid && isWindowVisible(hwnd) !== 0) {
            const buf = Buffer.alloc(512);
            const len = getWindowTextW(hwnd, buf, 256) as number;
            if (len > 0) {
              titles.push(buf.subarray(0, len * 2).toString('utf16le'));
            }
          }
          return 1;
        }, koffi.pointer(WNDENUMPROC));
        try {
          enumWindows(cbToken, 0);
        } finally {
          koffi.unregister(cbToken);
        }
        return titles;
      };

      const matched = await waitForCondition(
        () => {
          const t1 = listVisibleTitlesByPid(p1.pid);
          const t2 = listVisibleTitlesByPid(p2.pid);
          if (t1.includes(titleA) && t2.includes(titleB)) {
            return { t1, t2 };
          }
          return null;
        },
        { timeoutMs: 6000 },
      );
      expect(matched.t1).toContain(titleA);
      expect(matched.t1).not.toContain(titleB);
      expect(matched.t2).toContain(titleB);
      expect(matched.t2).not.toContain(titleA);
    }

    await Promise.all([p1.close(), p2.close()]);
    expect(isPidAlive(p1.pid)).toBe(false);
    expect(isPidAlive(p2.pid)).toBe(false);
  });

  it('10. 回归验证：上游 CONNECT 同包粘附 HTTP 响应字节（tunnel.leftover 非空）经 FakeMihomo 明文 HTTP 代理毫秒级返回不死锁', async () => {
    const sandbox = await createSandbox('self-tunnel-leftover');
    sandboxes.push(sandbox);

    let connectCount = 0;
    const leftoverProxyPort = await new Promise<number>((resolve, reject) => {
      const proxySockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        proxySockets.add(sock);
        sock.once('close', () => proxySockets.delete(sock));
        let buf = Buffer.alloc(0);
        let handshaked = false;
        sock.on('data', (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (!handshaked) {
            const sep = buf.indexOf('\r\n\r\n');
            if (sep !== -1) {
              handshaked = true;
              connectCount += 1;
              buf = buf.subarray(sep + 4);
              // 在同一 TCP 数据包内同时发送 CONNECT 200 与紧随其后的真实 HTTP 响应字节，触发 tunnel.leftover 非空
              const combined = Buffer.from(
                'HTTP/1.1 200 Connection Established\r\n\r\n' +
                  'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nleftover-body',
                'utf8',
              );
              sock.write(combined);
              setTimeout(() => {
                if (!sock.destroyed) sock.end();
              }, 80);
            }
          } else if (buf.includes('\r\n\r\n')) {
            sock.end();
          }
        });
        sock.on('error', () => {
          if (!sock.destroyed) sock.destroy();
        });
      });
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('leftover 上游代理启动失败'));
          return;
        }
        sandbox.trackCleanup(() => new Promise<void>((r) => {
          for (const s of proxySockets) s.destroy();
          srv.close(() => r());
        }));
        resolve(addr.port);
      });
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const apiPort = await allocateSafeFreePort();
    const listenPort = await allocateSafeFreePort();
    const mihomoWorkDir = path.join(sandbox.workDir, 'mihomo-leftover-work');
    fs.mkdirSync(mihomoWorkDir, { recursive: true });
    const yamlPath = path.join(mihomoWorkDir, 'mihomo.yaml');

    fs.writeFileSync(
      yamlPath,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: UpstreamLeftover',
        '    type: http',
        '    server: 127.0.0.1',
        `    port: ${leftoverProxyPort}`,
        'proxy-groups:',
        '  - name: DSH-lo',
        '    type: select',
        '    proxies:',
        '      - UpstreamLeftover',
        'listeners:',
        '  - name: mixed-lo',
        '    type: mixed',
        `    listen: 127.0.0.2:${listenPort}`,
        '    proxy: DSH-lo',
        '',
      ].join('\n'),
      'utf8',
    );

    const child = spawn(fakeMihomo.exePath, ['-d', mihomoWorkDir, '-f', yamlPath], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    const startedAt = Date.now();
    const result = await new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.2',
          port: listenPort,
          method: 'GET',
          path: 'http://leftover.example.invalid/ping',
          headers: {
            host: 'leftover.example.invalid',
            'keep-alive': 'timeout=5',
          },
          timeout: 3000,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () =>
            resolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString('utf8'),
            }),
          );
        },
      );
      req.on('timeout', () => {
        req.destroy(new Error('tunnel.leftover 请求超时挂起'));
      });
      req.on('error', reject);
      req.end();
    });
    const elapsedMs = Date.now() - startedAt;

    expect(result.statusCode).toBe(200);
    expect(result.body).toBe('leftover-body');
    expect(elapsedMs).toBeLessThan(2500);
    expect(connectCount).toBe(1);
    expect(isPidAlive(child.pid!)).toBe(true);
  });

  it('11. 回归验证：慢速隧道建连窗口期间主动中止 HTTP 与 CONNECT 请求，不泄漏上游连接且 FakeMihomo 后续请求与配置重载正常', async () => {
    const sandbox = await createSandbox('self-abort-during-tunnel');
    sandboxes.push(sandbox);

    let handshakeDelayMs = 180;
    let openedUpstreamCount = 0;
    let closedUpstreamCount = 0;

    const slowProxyPort = await new Promise<number>((resolve, reject) => {
      const proxySockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        proxySockets.add(sock);
        openedUpstreamCount += 1;
        sock.once('close', () => {
          proxySockets.delete(sock);
          closedUpstreamCount += 1;
        });
        let buf = Buffer.alloc(0);
        let established = false;
        sock.on('data', (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (!established) {
            const sep = buf.indexOf('\r\n\r\n');
            if (sep !== -1) {
              buf = buf.subarray(sep + 4);
              const currentDelay = handshakeDelayMs;
              const finishHandshake = () => {
                if (sock.destroyed) return;
                established = true;
                sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
              };
              if (currentDelay > 0) {
                setTimeout(finishHandshake, currentDelay);
              } else {
                finishHandshake();
              }
            }
          } else if (buf.includes('\r\n\r\n')) {
            sock.write(
              'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrecovered!',
            );
            sock.end();
          }
        });
        sock.on('error', () => {
          if (!sock.destroyed) sock.destroy();
        });
      });
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('慢速上游代理启动失败'));
          return;
        }
        sandbox.trackCleanup(() => new Promise<void>((r) => {
          for (const s of proxySockets) s.destroy();
          srv.close(() => r());
        }));
        resolve(addr.port);
      });
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const apiPort = await allocateSafeFreePort();
    const listenPort1 = await allocateSafeFreePort();
    const listenPort2 = await allocateSafeFreePort();
    const mihomoWorkDir = path.join(sandbox.workDir, 'mihomo-abort-work');
    fs.mkdirSync(mihomoWorkDir, { recursive: true });
    const yamlPath1 = path.join(mihomoWorkDir, 'mihomo-1.yaml');
    const yamlPath2 = path.join(mihomoWorkDir, 'mihomo-2.yaml');

    const buildYaml = (port: number) =>
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: SlowProxy',
        '    type: http',
        '    server: 127.0.0.1',
        `    port: ${slowProxyPort}`,
        'proxy-groups:',
        '  - name: DSH-ab',
        '    type: select',
        '    proxies:',
        '      - SlowProxy',
        'listeners:',
        '  - name: mixed-ab',
        '    type: mixed',
        `    listen: 127.0.0.2:${port}`,
        '    proxy: DSH-ab',
        '',
      ].join('\n');

    fs.writeFileSync(yamlPath1, buildYaml(listenPort1), 'utf8');
    fs.writeFileSync(yamlPath2, buildYaml(listenPort2), 'utf8');

    const child = spawn(fakeMihomo.exePath, ['-d', mihomoWorkDir, '-f', yamlPath1], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    // 1. 明文 HTTP 请求在慢速握手窗口期内主动 req.destroy() 中止
    await new Promise<void>((resolve) => {
      const req = http.request(
        {
          hostname: '127.0.0.2',
          port: listenPort1,
          method: 'POST',
          path: 'http://abort-http.example.invalid/slow',
          headers: {
            host: 'abort-http.example.invalid',
            'content-length': '7',
          },
        },
        () => {
          resolve();
        },
      );
      req.on('error', () => resolve());
      req.write('payload');
      setTimeout(() => {
        req.destroy();
      }, 35);
    });

    await waitForCondition(
      () => openedUpstreamCount === 1 && closedUpstreamCount === 1,
      { timeoutMs: 4000 },
    );
    expect(isPidAlive(child.pid!)).toBe(true);

    // 2. CONNECT 隧道请求在慢速握手窗口期内主动 clientSocket.destroy() 中止
    await new Promise<void>((resolve) => {
      const sock = net.connect({ host: '127.0.0.2', port: listenPort1 });
      sock.on('connect', () => {
        sock.write('CONNECT abort-connect.example.invalid:80 HTTP/1.1\r\nHost: abort-connect.example.invalid:80\r\n\r\n');
        setTimeout(() => {
          sock.destroy();
          resolve();
        }, 35);
      });
      sock.on('error', () => resolve());
    });

    await waitForCondition(
      () => openedUpstreamCount === 2 && closedUpstreamCount === 2,
      { timeoutMs: 4000 },
    );
    expect(isPidAlive(child.pid!)).toBe(true);

    // 3. 恢复握手速度并测试 PUT /configs 热重载（验证 closeListeners 关闭 httpServer）后正常请求仍成功
    handshakeDelayMs = 0;
    const reloadRes = await fetch(`http://127.0.0.1:${apiPort}/configs`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: yamlPath2 }),
    });
    expect(reloadRes.status).toBe(204);

    const okRes = await new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.2',
          port: listenPort2,
          method: 'GET',
          path: 'http://recover.example.invalid/ok',
          headers: { host: 'recover.example.invalid' },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () =>
            resolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString('utf8'),
            }),
          );
        },
      );
      req.on('error', reject);
      req.end();
    });

    expect(okRes.statusCode).toBe(200);
    expect(okRes.body).toBe('recovered!');
    expect(isPidAlive(child.pid!)).toBe(true);
  });

  it('12. 回归验证：上游 CONNECT 握手完成瞬间同步及 1ms 后注入 ECONNRESET 时，FakeMihomo 立即回写 502 不挂死且恢复后返回 200', async () => {
    const sandbox = await createSandbox('self-post-handshake-econnreset');
    sandboxes.push(sandbox);

    let mode: 'sync' | 'delay1ms' | 'healthy' = 'sync';
    const upstreamPort = await new Promise<number>((resolve, reject) => {
      const proxySockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        proxySockets.add(sock);
        sock.once('close', () => proxySockets.delete(sock));
        let buf = Buffer.alloc(0);
        let handshaked = false;
        sock.on('data', (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (!handshaked) {
            const sep = buf.indexOf('\r\n\r\n');
            if (sep !== -1) {
              buf = buf.subarray(sep + 4);
              setTimeout(() => {
                if (sock.destroyed) return;
                handshaked = true;
                sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
                if (mode === 'sync') {
                  sock.resetAndDestroy();
                } else if (mode === 'delay1ms') {
                  setTimeout(() => {
                    if (!sock.destroyed) sock.resetAndDestroy();
                  }, 1);
                }
              }, 25);
            }
          } else if (mode === 'healthy' && buf.includes('\r\n\r\n')) {
            sock.write(
              'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 16\r\nConnection: close\r\n\r\nupstream-healthy',
            );
            sock.end();
          }
        });
        sock.on('error', () => {
          if (!sock.destroyed) sock.destroy();
        });
      });
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('测试上游代理启动失败'));
          return;
        }
        sandbox.trackCleanup(() => new Promise<void>((r) => {
          for (const s of proxySockets) s.destroy();
          srv.close(() => r());
        }));
        resolve(addr.port);
      });
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const apiPort = await allocateSafeFreePort();
    const listenPort = await allocateSafeFreePort();
    const mihomoWorkDir = path.join(sandbox.workDir, 'mihomo-rst-work');
    fs.mkdirSync(mihomoWorkDir, { recursive: true });
    const yamlPath = path.join(mihomoWorkDir, 'mihomo.yaml');

    fs.writeFileSync(
      yamlPath,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: RstProxy',
        '    type: http',
        '    server: 127.0.0.1',
        `    port: ${upstreamPort}`,
        'proxy-groups:',
        '  - name: DSH-rst',
        '    type: select',
        '    proxies:',
        '      - RstProxy',
        'listeners:',
        '  - name: mixed-rst',
        '    type: mixed',
        `    listen: 127.0.0.2:${listenPort}`,
        '    proxy: DSH-rst',
        '',
      ].join('\n'),
      'utf8',
    );

    const child = spawn(fakeMihomo.exePath, ['-d', mihomoWorkDir, '-f', yamlPath], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    let mihomoStderr = '';
    child.stderr?.on('data', (chunk: Buffer) => {
      mihomoStderr += chunk.toString('utf8');
    });

    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    const sendPlainHttp = (
      method: 'GET' | 'POST',
      url: string,
      body?: string,
    ): Promise<{ statusCode: number; body: string; elapsedMs: number }> =>
      new Promise((resolve, reject) => {
        const startedAt = Date.now();
        const parsed = new URL(url);
        const req = http.request(
          {
            hostname: '127.0.0.2',
            port: listenPort,
            method,
            path: url,
            headers: {
              host: parsed.host,
              ...(body !== undefined ? { 'content-length': String(Buffer.byteLength(body)) } : {}),
            },
            timeout: 1500,
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () =>
              resolve({
                statusCode: res.statusCode ?? 0,
                body: Buffer.concat(chunks).toString('utf8'),
                elapsedMs: Date.now() - startedAt,
              }),
            );
          },
        );
        req.on('timeout', () => {
          req.destroy(new Error(`HTTP 代理请求超时 (1500ms): ${url}`));
        });
        req.on('error', reject);
        req.end(body);
      });

    // 1. 握手返回 200 Connection Established 后同步 resetAndDestroy()，明文 GET 必须在 1500ms 内明确返回 502
    mode = 'sync';
    const syncGetRes = await sendPlainHttp('GET', 'http://rst.invalid/sync-get');
    expect(syncGetRes.statusCode).toBe(502);
    expect(syncGetRes.elapsedMs).toBeLessThan(1500);

    // 2. 握手返回 200 Connection Established 后延迟 1ms resetAndDestroy()，明文 GET 与小体 POST 均必须在 1500ms 内明确返回 502
    mode = 'delay1ms';
    const delayGetRes = await sendPlainHttp('GET', 'http://rst.invalid/delay1ms-get');
    expect(delayGetRes.statusCode).toBe(502);
    expect(delayGetRes.elapsedMs).toBeLessThan(1500);

    const delayPostRes = await sendPlainHttp('POST', 'http://rst.invalid/delay1ms-post', 'tiny-body');
    expect(delayPostRes.statusCode).toBe(502);
    expect(delayPostRes.elapsedMs).toBeLessThan(1500);

    // 3. 验证 FakeMihomo 进程存活且无异常 stderr 日志
    expect(isPidAlive(child.pid!)).toBe(true);
    expect(mihomoStderr).toBe('');

    // 4. 恢复正常上游响应，健康请求立即返回 200
    mode = 'healthy';
    const okRes = await sendPlainHttp('GET', 'http://rst.invalid/healthy');
    expect(okRes.statusCode).toBe(200);
    expect(okRes.body).toBe('upstream-healthy');
    expect(okRes.elapsedMs).toBeLessThan(1500);
    expect(isPidAlive(child.pid!)).toBe(true);
    expect(mihomoStderr).toBe('');
  });

  it('13. 对齐核验：FakeMihomo 与 FakeDsh 的 -v/--version/-t 经 execFile 管道连续输出非空版本串', async () => {
    const sandbox = await createSandbox('self-version-flush');
    sandboxes.push(sandbox);

    const fakeMihomo = createFakeMihomoBinary(sandbox, { version: 'v1.19.12-self' });
    const fakeDsh = createFakeDshBinary(sandbox, { version: '2.4.0-self-dsh' });
    const isoEnv = buildIsolatedEnv(sandbox);

    for (let i = 0; i < 3; i += 1) {
      const m1 = await execFileAsync(fakeMihomo.exePath, ['-v'], {
        env: isoEnv,
        encoding: 'utf8',
        timeout: 5000,
        windowsHide: true,
      });
      expect(m1.stdout.trim()).toBe('Mihomo Meta v1.19.12-self windows amd64');
      expect(m1.stderr).toBe('');

      const m2 = await execFileAsync(fakeMihomo.exePath, ['--version'], {
        env: isoEnv,
        encoding: 'utf8',
        timeout: 5000,
        windowsHide: true,
      });
      expect(m2.stdout.trim()).toBe('Mihomo Meta v1.19.12-self windows amd64');
      expect(m2.stderr).toBe('');

      const d1 = await execFileAsync(fakeDsh.exePath, ['-v'], {
        env: isoEnv,
        encoding: 'utf8',
        timeout: 5000,
        windowsHide: true,
      });
      expect(d1.stdout.trim()).toBe('2.4.0-self-dsh');
      expect(d1.stderr).toBe('');

      const d2 = await execFileAsync(fakeDsh.exePath, ['--version'], {
        env: isoEnv,
        encoding: 'utf8',
        timeout: 5000,
        windowsHide: true,
      });
      expect(d2.stdout.trim()).toBe('2.4.0-self-dsh');
      expect(d2.stderr).toBe('');
    }

    // 同时核验 -t 配置校验同步刷新 stdout
    const workDir = path.join(sandbox.workDir, 'test-only-work');
    fs.mkdirSync(workDir, { recursive: true });
    const validYamlPath = path.join(workDir, 'mihomo.yaml');
    const port = await allocateSafeFreePort();
    fs.writeFileSync(
      validYamlPath,
      [
        'mode: rule',
        'listeners:',
        '  - name: in-test',
        '    type: mixed',
        '    listen: 127.0.0.2',
        `    port: ${port}`,
        '    proxy: DIRECT',
        '',
      ].join('\n'),
      'utf8',
    );
    const testRes = await execFileAsync(fakeMihomo.exePath, ['-t', '-d', workDir, '-f', validYamlPath], {
      env: isoEnv,
      encoding: 'utf8',
      timeout: 5000,
      windowsHide: true,
    });
    expect(testRes.stdout.trim()).toBe('configuration file test is successful');
    expect(testRes.stderr).toBe('');
  });

  it('14. 对齐核验：FakeMihomo listeners[].port 分离解析（含裸 IPv6）、禁止退化为 0 与 PUT /configs payload/path 双模热重载', async () => {
    const sandbox = await createSandbox('self-listeners-port-payload');
    sandboxes.push(sandbox);

    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 'p1',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.61', country: 'Singapore', countryCode: 'SG', isp: 'ISP1' },
      },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 'p2',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.62', country: 'Japan', countryCode: 'JP', isp: 'ISP2' },
      },
    });
    const p3 = await proxyCluster.createSocks5Proxy({
      name: 'p3',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.63', country: 'Germany', countryCode: 'DE', isp: 'ISP3' },
      },
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const workDir = path.join(sandbox.workDir, 'mihomo-split-port-work');
    fs.mkdirSync(workDir, { recursive: true });

    // 1. 缺少有效端口时严禁退化为 0（启动必须失败退出）
    const invalidYamlPath = path.join(workDir, 'invalid-missing-port.yaml');
    const badApiPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    fs.writeFileSync(
      invalidYamlPath,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${badApiPort}`,
        'listeners:',
        '  - name: bad-no-port',
        '    type: mixed',
        '    listen: 127.0.0.2',
        '    proxy: DIRECT',
        '',
      ].join('\n'),
      'utf8',
    );
    await expect(
      execFileAsync(fakeMihomo.exePath, ['-d', workDir, '-f', invalidYamlPath], {
        env: buildIsolatedEnv(sandbox),
        encoding: 'utf8',
        timeout: 5000,
        windowsHide: true,
      }),
    ).rejects.toThrow();

    // 1b. listen 显式携带非法负端口/零端口时，即使同时配置了有效 port 也必须拒绝启动（禁止回退采用 port）
    const fallbackValidPort = await allocateSafeFreePort('127.0.0.2', usedPorts);
    for (const badListen of ['127.0.0.2:-1', '127.0.0.2:0', '127.0.0.2:abc']) {
      const badListenYamlPath = path.join(workDir, `invalid-${badListen.replace(/[^a-z0-9]/gi, '_')}.yaml`);
      fs.writeFileSync(
        badListenYamlPath,
        [
          'mode: rule',
          `external-controller: 127.0.0.1:${badApiPort}`,
          'listeners:',
          '  - name: bad-inline-port',
          '    type: mixed',
          `    listen: "${badListen}"`,
          `    port: ${fallbackValidPort}`,
          '    proxy: DIRECT',
          '',
        ].join('\n'),
        'utf8',
      );
      await expect(
        execFileAsync(fakeMihomo.exePath, ['-d', workDir, '-f', badListenYamlPath], {
          env: buildIsolatedEnv(sandbox),
          encoding: 'utf8',
          timeout: 5000,
          windowsHide: true,
        }),
      ).rejects.toThrow();
    }

    // 2. 启动配置：使用 listen + port 分离形式（含 IPv4 127.0.0.2/127.0.0.3 与裸 IPv6 ::1）
    const apiPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    const listenPort1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const listenPort2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ipv6ListenPort = await allocateSafeFreePort('::1', usedPorts);
    const yamlPathA = path.join(workDir, 'mihomo-a.yaml');
    const yamlA = [
      'mode: rule',
      `external-controller: 127.0.0.1:${apiPort}`,
      'proxies:',
      '  - name: Proxy1',
      '    type: http',
      `    server: ${p1.host}`,
      `    port: ${p1.port}`,
      '  - name: Proxy2',
      '    type: http',
      `    server: ${p2.host}`,
      `    port: ${p2.port}`,
      '  - name: Proxy3',
      '    type: socks5',
      `    server: ${p3.host}`,
      `    port: ${p3.port}`,
      'proxy-groups:',
      '  - name: DSH-ch1',
      '    type: select',
      '    proxies:',
      '      - Proxy1',
      '  - name: DSH-ch2',
      '    type: select',
      '    proxies:',
      '      - Proxy2',
      'listeners:',
      '  - name: in-ch1',
      '    type: mixed',
      '    listen: 127.0.0.2',
      `    port: ${listenPort1}`,
      '    proxy: DSH-ch1',
      '  - name: in-ch2',
      '    type: mixed',
      '    listen: 127.0.0.3',
      `    port: ${listenPort2}`,
      '    proxy: DSH-ch2',
      '  - name: in-v6',
      '    type: mixed',
      '    listen: "::1"',
      `    port: ${ipv6ListenPort}`,
      '    proxy: DSH-ch1',
      '',
    ].join('\n');
    fs.writeFileSync(yamlPathA, yamlA, 'utf8');

    const child = spawn(fakeMihomo.exePath, ['-d', workDir, '-f', yamlPathA], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    const egressUrl = egress.getUrls()['ip.sb'];
    const r1 = await httpRequestViaProxy(`http://127.0.0.2:${listenPort1}`, egressUrl);
    expect(r1.statusCode).toBe(200);
    expect((JSON.parse(r1.body) as { ip: string }).ip).toBe('203.0.113.61');

    const r2 = await httpRequestViaProxy(`http://127.0.0.3:${listenPort2}`, egressUrl);
    expect(r2.statusCode).toBe(200);
    expect((JSON.parse(r2.body) as { ip: string }).ip).toBe('203.0.113.62');

    const rV6 = await httpRequestViaProxy(`http://[::1]:${ipv6ListenPort}`, egressUrl);
    expect(rV6.statusCode).toBe(200);
    expect((JSON.parse(rV6.body) as { ip: string }).ip).toBe('203.0.113.61');

    const snapA = fakeMihomo.readSnapshot();
    expect(snapA?.listeners.find((l) => l.name === 'in-ch1')?.port).toBe(listenPort1);
    expect(snapA?.listeners.find((l) => l.name === 'in-v6')?.listen).toBe(`[::1]:${ipv6ListenPort}`);

    // 3. PUT /configs 传非法 payload 必须返回 400 且保留原有监听正常运行
    const badReloadRes = await fetch(`http://127.0.0.1:${apiPort}/configs?force=true`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        payload: [
          'mode: rule',
          'listeners:',
          '  - name: broken',
          '    listen: 127.0.0.2',
          '    port: 0',
          '    proxy: DIRECT',
        ].join('\n'),
      }),
    });
    expect(badReloadRes.status).toBe(400);
    const badReloadJson = (await badReloadRes.json()) as { message: string };
    expect(badReloadJson.message.length).toBeGreaterThan(0);

    const stillAliveRes = await httpRequestViaProxy(`http://127.0.0.2:${listenPort1}`, egressUrl);
    expect(stillAliveRes.statusCode).toBe(200);

    // 4. PUT /configs { payload: yamlB } 内存热重载（不修改磁盘 yamlPathA），切换端口到 listenPort3 并切到 Proxy2
    const listenPort3 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const yamlB = [
      'mode: rule',
      `external-controller: 127.0.0.1:${apiPort}`,
      'proxies:',
      '  - name: Proxy2',
      '    type: http',
      `    server: ${p2.host}`,
      `    port: ${p2.port}`,
      '  - name: Proxy3',
      '    type: socks5',
      `    server: ${p3.host}`,
      `    port: ${p3.port}`,
      'proxy-groups:',
      '  - name: DSH-ch1',
      '    type: select',
      '    proxies:',
      '      - Proxy2',
      'listeners:',
      '  - name: in-ch1',
      '    type: mixed',
      '    listen: 127.0.0.2',
      `    port: ${listenPort3}`,
      '    proxy: DSH-ch1',
      '',
    ].join('\n');

    const payloadReloadRes = await fetch(`http://127.0.0.1:${apiPort}/configs?force=true`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ payload: yamlB }),
    });
    expect(payloadReloadRes.status).toBe(204);

    await expect(httpRequestViaProxy(`http://127.0.0.2:${listenPort1}`, egressUrl)).rejects.toThrow();
    const r3 = await httpRequestViaProxy(`http://127.0.0.2:${listenPort3}`, egressUrl);
    expect(r3.statusCode).toBe(200);
    expect((JSON.parse(r3.body) as { ip: string }).ip).toBe('203.0.113.62');
    expect(fakeMihomo.readSnapshot()?.rawYaml).toBe(yamlB);
    expect(fs.readFileSync(yamlPathA, 'utf8')).toBe(yamlA);

    // 5. PUT /configs { path: yamlPathC } 磁盘热重载切换至 Proxy3 与 listenPort4
    const listenPort4 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const yamlPathC = path.join(workDir, 'mihomo-c.yaml');
    fs.writeFileSync(
      yamlPathC,
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: Proxy3',
        '    type: socks5',
        `    server: ${p3.host}`,
        `    port: ${p3.port}`,
        'proxy-groups:',
        '  - name: DSH-ch1',
        '    type: select',
        '    proxies:',
        '      - Proxy3',
        'listeners:',
        '  - name: in-ch1',
        '    type: mixed',
        '    listen: 127.0.0.2',
        `    port: ${listenPort4}`,
        '    proxy: DSH-ch1',
        '',
      ].join('\n'),
      'utf8',
    );
    const pathReloadRes = await fetch(`http://127.0.0.1:${apiPort}/configs`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: yamlPathC }),
    });
    expect(pathReloadRes.status).toBe(204);

    await expect(httpRequestViaProxy(`http://127.0.0.2:${listenPort3}`, egressUrl)).rejects.toThrow();
    const r4 = await httpRequestViaProxy(`http://127.0.0.2:${listenPort4}`, egressUrl);
    expect(r4.statusCode).toBe(200);
    expect((JSON.parse(r4.body) as { ip: string }).ip).toBe('203.0.113.63');
  });

  it('15. 对齐核验：createMixedHttpServer 建连阶段失败直接销毁 socket（undici ProxyAgent reject），握手后复位仍回写 502', async () => {
    const sandbox = await createSandbox('self-tunnel-vs-post-handshake');
    sandboxes.push(sandbox);

    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const upstreamHttp = await proxyCluster.createHttpProxy({
      name: 'drop-check-proxy',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.77', country: 'Japan', countryCode: 'JP', isp: 'DropTestISP' },
      },
    });

    // 局部“握手返回 200 Connection Established 后立刻 resetAndDestroy”桩
    const postHandshakeRstPort = await new Promise<number>((resolve, reject) => {
      const socks = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        socks.add(sock);
        sock.once('close', () => socks.delete(sock));
        let buf = Buffer.alloc(0);
        sock.on('data', (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (buf.includes('\r\n\r\n')) {
            sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            sock.resetAndDestroy();
          }
        });
        sock.on('error', () => {
          if (!sock.destroyed) sock.destroy();
        });
      });
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('局部 RST 代理桩启动失败'));
          return;
        }
        sandbox.trackCleanup(() => new Promise<void>((r) => {
          for (const s of socks) s.destroy();
          srv.close(() => r());
        }));
        resolve(addr.port);
      });
    });

    const deadPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    const apiPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    const listenPort = await allocateSafeFreePort('127.0.0.2', usedPorts);

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const workDir = path.join(sandbox.workDir, 'mihomo-drop-work');
    fs.mkdirSync(workDir, { recursive: true });
    const yamlPath = path.join(workDir, 'mihomo.yaml');

    const buildYaml = (proxyHost: string, proxyPort: number) =>
      [
        'mode: rule',
        `external-controller: 127.0.0.1:${apiPort}`,
        'proxies:',
        '  - name: TargetProxy',
        '    type: http',
        `    server: ${proxyHost}`,
        `    port: ${proxyPort}`,
        'proxy-groups:',
        '  - name: DSH-drop',
        '    type: select',
        '    proxies:',
        '      - TargetProxy',
        'listeners:',
        '  - name: mixed-drop',
        '    type: mixed',
        '    listen: 127.0.0.2',
        `    port: ${listenPort}`,
        '    proxy: DSH-drop',
        '',
      ].join('\n');

    fs.writeFileSync(yamlPath, buildYaml(upstreamHttp.host, upstreamHttp.port), 'utf8');
    const child = spawn(fakeMihomo.exePath, ['-d', workDir, '-f', yamlPath], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    await waitForCondition(async () => {
      const r = await fetch(`http://127.0.0.1:${apiPort}/version`);
      return r.ok;
    });

    const proxyAgent = new ProxyAgent(`http://127.0.0.2:${listenPort}`);
    try {
      const targetUrl = egress.getUrls()['ip.sb'];

      // 1. 健康基线返回 200
      const okResp = await undiciRequest(targetUrl, { dispatcher: proxyAgent });
      expect(okResp.statusCode).toBe(200);
      const okJson = (await okResp.body.json()) as { ip: string };
      expect(okJson.ip).toBe('203.0.113.77');

      // 2. setDropConnections(true)：建连阶段握手被拒，FakeMihomo 直接销毁客户端 socket，undici 必须 reject（而非收到 502）
      upstreamHttp.setDropConnections(true);
      await expect(undiciRequest(targetUrl, { dispatcher: proxyAgent })).rejects.toThrow();
      await expect(httpRequestViaProxy(`http://127.0.0.2:${listenPort}`, targetUrl)).rejects.toThrow();

      // 3. 热重载切到未监听死端口（ECONNREFUSED）：同样在建连阶段失败，undici 必须 reject
      const deadReload = await fetch(`http://127.0.0.1:${apiPort}/configs?force=true`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ payload: buildYaml('127.0.0.1', deadPort) }),
      });
      expect(deadReload.status).toBe(204);
      await expect(undiciRequest(targetUrl, { dispatcher: proxyAgent })).rejects.toThrow();

      // 4. 热重载切到“握手后立刻 resetAndDestroy”桩：openChainTunnel 已成功完成，继续回写 502
      const rstReload = await fetch(`http://127.0.0.1:${apiPort}/configs?force=true`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ payload: buildYaml('127.0.0.1', postHandshakeRstPort) }),
      });
      expect(rstReload.status).toBe(204);

      const postHandshakeUndici = await undiciRequest(targetUrl, { dispatcher: proxyAgent });
      expect(postHandshakeUndici.statusCode).toBe(502);
      await postHandshakeUndici.body.dump();

      const postHandshakeHttp = await httpRequestViaProxy(`http://127.0.0.2:${listenPort}`, targetUrl);
      expect(postHandshakeHttp.statusCode).toBe(502);

      expect(isPidAlive(child.pid!)).toBe(true);
    } finally {
      await proxyAgent.close();
    }
  });

  it('16. 对齐核验：MockGithubReleaseServer API digest、expanded_assets 绝对路径与 sha256:、双向篡改同步与镜像前缀路由', async () => {
    const sandbox = await createSandbox('self-github-mirror-digest');
    sandboxes.push(sandbox);

    const assetV3Name = 'mihomo-windows-amd64-v3-v1.19.15.zip';
    const assetCompatName = 'mihomo-windows-amd64-compatible-v1.19.15.zip';
    const ghSrv = await createMockGithubReleaseServer(sandbox, {
      tagName: 'v1.19.15',
      assets: [
        {
          name: assetV3Name,
          zipEntries: [{ name: 'mihomo.exe', content: 'PAYLOAD_V3_CONTENT' }],
        },
        {
          name: assetCompatName,
          zipEntries: [{ name: 'mihomo.exe', content: 'PAYLOAD_COMPAT_CONTENT' }],
        },
      ],
    });

    const realV3Sha = ghSrv.getAssetSha256(assetV3Name)!;
    const realCompatSha = ghSrv.getAssetSha256(assetCompatName)!;
    expect(realV3Sha).toMatch(/^[0-9a-f]{64}$/);
    expect(realCompatSha).toMatch(/^[0-9a-f]{64}$/);

    // 1. 验证 API JSON 包含 digest: "sha256:<hex>"
    const apiJson = (await (await fetch(ghSrv.apiLatestUrl)).json()) as {
      tag_name: string;
      assets: Array<{ name: string; digest?: string; browser_download_url: string }>;
    };
    const apiV3 = apiJson.assets.find((a) => a.name === assetV3Name);
    const apiCompat = apiJson.assets.find((a) => a.name === assetCompatName);
    expect(apiV3?.digest).toBe(`sha256:${realV3Sha}`);
    expect(apiCompat?.digest).toBe(`sha256:${realCompatSha}`);

    // 2. 验证 expanded_assets HTML 同时包含完整本地绝对 URL 与 <span>sha256:...</span>
    const expandedUrl = `${ghSrv.expandedAssetsBaseUrl}/v1.19.15`;
    const html1 = await (await fetch(expandedUrl)).text();
    expect(html1).toContain(
      `<li><a href="${ghSrv.baseUrl}/MetaCubeX/mihomo/releases/download/v1.19.15/${assetV3Name}">${assetV3Name}</a> <span>sha256:${realV3Sha}</span></li>`,
    );
    expect(html1).toContain(`href="${ghSrv.baseUrl}/MetaCubeX/mihomo/releases/download/v1.19.15/${assetV3Name}.sha256"`);
    expect(html1).toContain(`href="${ghSrv.baseUrl}/MetaCubeX/mihomo/releases/download/v1.19.15/checksums.txt"`);

    // 3. setTamperSha256 必须同步篡改 API digest、HTML sha256:、.sha256 与 checksums.txt，且不影响其他资产与实际 ZIP 字节
    const badHash = 'a'.repeat(64);
    ghSrv.setTamperSha256(assetV3Name, badHash);

    const tamperedApiJson = (await (await fetch(ghSrv.apiLatestUrl)).json()) as typeof apiJson;
    expect(tamperedApiJson.assets.find((a) => a.name === assetV3Name)?.digest).toBe(`sha256:${badHash}`);
    expect(tamperedApiJson.assets.find((a) => a.name === assetCompatName)?.digest).toBe(`sha256:${realCompatSha}`);

    const tamperedHtml = await (await fetch(expandedUrl)).text();
    expect(tamperedHtml).toContain(`<span>sha256:${badHash}</span>`);
    expect(tamperedHtml).toContain(`<span>sha256:${realCompatSha}</span>`);

    const shaFileText = await (await fetch(apiV3!.browser_download_url + '.sha256')).text();
    expect(shaFileText.trim()).toBe(`${badHash}  ${assetV3Name}`);

    const checksumsText = await (
      await fetch(`${ghSrv.baseUrl}/MetaCubeX/mihomo/releases/download/v1.19.15/checksums.txt`)
    ).text();
    expect(checksumsText).toContain(`${badHash}  ${assetV3Name}`);
    expect(checksumsText).toContain(`${realCompatSha}  ${assetCompatName}`);

    const rawZipAfterTamper = Buffer.from(await (await fetch(apiV3!.browser_download_url)).arrayBuffer());
    expect(sha256Buffer(rawZipAfterTamper)).toBe(realV3Sha);

    // 恢复篡改（同时验证 API JSON digest、expanded_assets HTML、.sha256 与 checksums.txt 四处均精确还原）
    ghSrv.setTamperSha256(assetV3Name, null);
    const restoredApiJson = (await (await fetch(ghSrv.apiLatestUrl)).json()) as typeof apiJson;
    expect(restoredApiJson.assets.find((a) => a.name === assetV3Name)?.digest).toBe(`sha256:${realV3Sha}`);
    const restoredHtml = await (await fetch(expandedUrl)).text();
    expect(restoredHtml).toContain(`<span>sha256:${realV3Sha}</span>`);
    const restoredShaFileText = await (await fetch(apiV3!.browser_download_url + '.sha256')).text();
    expect(restoredShaFileText.trim()).toBe(`${realV3Sha}  ${assetV3Name}`);
    const restoredChecksumsText = await (
      await fetch(`${ghSrv.baseUrl}/MetaCubeX/mihomo/releases/download/v1.19.15/checksums.txt`)
    ).text();
    expect(restoredChecksumsText).toContain(`${realV3Sha}  ${assetV3Name}`);
    expect(restoredChecksumsText).toContain(`${realCompatSha}  ${assetCompatName}`);

    // 4. 验证镜像前缀路由（/${rawUrl} 与 /mirror/${rawUrl}，含 302 下载重定向）
    ghSrv.clearRequests();
    const mirrorApiRes = await fetch(`${ghSrv.baseUrl}/${ghSrv.apiLatestUrl}`);
    expect(mirrorApiRes.status).toBe(200);
    expect(((await mirrorApiRes.json()) as { tag_name: string }).tag_name).toBe('v1.19.15');

    ghSrv.setRateLimitApi(true);
    const mirrorSubApiRes = await fetch(`${ghSrv.baseUrl}/mirror/${ghSrv.apiLatestUrl}`);
    expect(mirrorSubApiRes.status).toBe(403);

    const mirrorLatestRedirect = await fetch(`${ghSrv.baseUrl}/mirror/${ghSrv.releaseLatestUrl}`, {
      redirect: 'manual',
    });
    expect(mirrorLatestRedirect.status).toBe(302);
    expect(mirrorLatestRedirect.headers.get('location')).toBe(
      `${ghSrv.baseUrl}/MetaCubeX/mihomo/releases/tag/v1.19.15`,
    );

    const mirrorExpandedHtml = await (await fetch(`${ghSrv.baseUrl}/mirror/${expandedUrl}`)).text();
    expect(mirrorExpandedHtml).toContain(`<span>sha256:${realV3Sha}</span>`);

    ghSrv.setUseDownloadRedirect(true);
    const mirrorZipBuf = Buffer.from(
      await (await fetch(`${ghSrv.baseUrl}/mirror/${apiV3!.browser_download_url}`)).arrayBuffer(),
    );
    expect(sha256Buffer(mirrorZipBuf)).toBe(realV3Sha);
    const zip = new AdmZip(mirrorZipBuf);
    expect(zip.readAsText('mihomo.exe')).toBe('PAYLOAD_V3_CONTENT');

    // 验证请求日志保留了原始带镜像前缀的路径
    const recordedPaths = ghSrv.getRequests().map((r) => r.path);
    expect(recordedPaths.some((p) => p.startsWith('/mirror/http'))).toBe(true);
    expect(recordedPaths.some((p) => p.startsWith('/cdn/v1.19.15/'))).toBe(true);
  });

  it('17. 对齐核验：buildSelfContainedMihomoStubExe 与 MockGithubReleaseConfig.useSelfContainedStub 可独立执行 -v', async () => {
    const sandbox = await createSandbox('self-contained-stub');
    sandboxes.push(sandbox);

    const stubBuf = buildSelfContainedMihomoStubExe(sandbox, 'v1.19.99-stub');
    expect(stubBuf.length).toBeGreaterThan(0);

    // 独立写入隔离工作目录（无任何 .launcher.txt），直接调用 execFile 验证 -v
    const standaloneName = process.platform === 'win32' ? 'mihomo-standalone.exe' : 'mihomo-standalone';
    const standalonePath = path.join(sandbox.workDir, standaloneName);
    fs.writeFileSync(standalonePath, stubBuf);
    if (process.platform !== 'win32') {
      fs.chmodSync(standalonePath, 0o755);
    }

    const isoEnv = buildIsolatedEnv(sandbox);
    const directRun = await execFileAsync(standalonePath, ['-v'], {
      env: isoEnv,
      encoding: 'utf8',
      timeout: 5000,
      windowsHide: true,
    });
    expect(directRun.stdout).toContain('Mihomo Meta v1.19.99-stub');
    expect(directRun.stderr).toBe('');

    // 验证 useSelfContainedStub 开关打包的 ZIP 解压后可直接运行 -v
    const assetName = 'mihomo-windows-amd64-v3-v1.19.88.zip';
    const ghSrv = await createMockGithubReleaseServer(sandbox, {
      tagName: 'v1.19.88',
      useSelfContainedStub: true,
      assets: [{ name: assetName }],
    });
    const apiJson = (await (await fetch(ghSrv.apiLatestUrl)).json()) as {
      assets: Array<{ name: string; browser_download_url: string }>;
    };
    const zipUrl = apiJson.assets.find((a) => a.name === assetName)!.browser_download_url;
    const zipBuf = Buffer.from(await (await fetch(zipUrl)).arrayBuffer());
    const zip = new AdmZip(zipBuf);
    const entries = zip.getEntries();
    expect(entries.length).toBe(1);
    const extractedPath = path.join(sandbox.workDir, 'extracted-stub.exe');
    fs.writeFileSync(extractedPath, entries[0].getData());
    if (process.platform !== 'win32') {
      fs.chmodSync(extractedPath, 0o755);
    }
    const extractedRun = await execFileAsync(extractedPath, ['--version'], {
      env: isoEnv,
      encoding: 'utf8',
      timeout: 5000,
      windowsHide: true,
    });
    expect(extractedRun.stdout).toContain('Mihomo Meta v1.19.88');
    expect(extractedRun.stderr).toBe('');
  });

  it('18. 对齐核验：FORBIDDEN_PORTS 与 allocateSafeFreePort 避让红线、去重、真实可监听及非法 host 拒绝', async () => {
    const expectedForbidden = [9799, 8791, 8792, 17891, 17892, 19097, 7897, 19098];
    expect(FORBIDDEN_PORTS.size).toBe(expectedForbidden.length);
    for (const p of expectedForbidden) {
      expect(FORBIDDEN_PORTS.has(p)).toBe(true);
    }

    const reservedPort = await allocateSafeFreePort('127.0.0.1');
    const usedPorts = new Set<number>([reservedPort]);
    const allocated: Array<{ host: string; port: number }> = [];

    for (const host of ['127.0.0.1', '127.0.0.2']) {
      for (let i = 0; i < 5; i += 1) {
        const port = await allocateSafeFreePort(host, usedPorts);
        expect(Number.isInteger(port)).toBe(true);
        expect(port).toBeGreaterThan(0);
        expect(port).toBeLessThanOrEqual(65535);
        expect(FORBIDDEN_PORTS.has(port)).toBe(false);
        expect(port).not.toBe(reservedPort);
        allocated.push({ host, port });
      }
    }

    expect(usedPorts.size).toBe(11);
    expect(new Set(allocated.map((a) => a.port)).size).toBe(10);

    // 验证全部分配的端口（含 127.0.0.1 与 127.0.0.2）均可真实绑定监听并正常关闭
    for (const { host, port } of allocated) {
      await new Promise<void>((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(port, host, () => {
          srv.close((err) => {
            if (err) reject(err);
            else resolve();
          });
        });
      });
    }

    // 非法地址必须拒绝
    await expect(allocateSafeFreePort('256.256.256.256')).rejects.toThrow();
  });

  it('19. 回归核验：IPv6 external-controller、热重载端口冲突原子回滚、失败不污染 configPath 与非空非法 JSON 返回 400', async () => {
    const sandbox = await createSandbox('self-mihomo-hardening-r2');
    sandboxes.push(sandbox);

    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 'p1',
      egressBinding: {
        server: egress,
        identity: { ip: '203.0.113.88', country: 'Singapore', countryCode: 'SG', isp: 'RollbackISP' },
      },
    });

    const v6ApiPort = await allocateSafeFreePort('::1', usedPorts);
    const listenPort = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const freeAltPort = await allocateSafeFreePort('127.0.0.2', usedPorts);

    // 外部占用一个 127.0.0.2 端口用于制造热重载 EADDRINUSE 冲突
    const occupiedPort = await new Promise<number>((resolve, reject) => {
      const blocker = net.createServer();
      blocker.once('error', reject);
      blocker.listen(0, '127.0.0.2', () => {
        const addr = blocker.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('占用端口服务器启动失败'));
          return;
        }
        sandbox.trackCleanup(() => new Promise<void>((r) => blocker.close(() => r())));
        resolve(addr.port);
      });
    });

    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const workDir = path.join(sandbox.workDir, 'mihomo-r2-work');
    fs.mkdirSync(workDir, { recursive: true });
    const yamlPath = path.join(workDir, 'mihomo.yaml');

    const buildCfg = (ports: number[]) =>
      [
        'mode: rule',
        `external-controller: "[::1]:${v6ApiPort}"`,
        'proxies:',
        '  - name: Proxy1',
        '    type: http',
        `    server: ${p1.host}`,
        `    port: ${p1.port}`,
        'proxy-groups:',
        '  - name: DSH-r2',
        '    type: select',
        '    proxies:',
        '      - Proxy1',
        'listeners:',
        ...ports.flatMap((pt, idx) => [
          `  - name: in-${idx}`,
          '    type: mixed',
          '    listen: 127.0.0.2',
          `    port: ${pt}`,
          '    proxy: DSH-r2',
        ]),
        '',
      ].join('\n');

    fs.writeFileSync(yamlPath, buildCfg([listenPort]), 'utf8');

    const child = spawn(fakeMihomo.exePath, ['-d', workDir, '-f', yamlPath], {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(child.pid).toBeGreaterThan(0);
    sandbox.trackProcess(child.pid!);

    let stderrText = '';
    child.stderr?.on('data', (c: Buffer) => {
      stderrText += c.toString('utf8');
    });

    const apiBase = `http://[::1]:${v6ApiPort}`;
    await waitForCondition(async () => {
      const r = await fetch(`${apiBase}/version`);
      return r.ok;
    });

    // 1. 验证 IPv6 external-controller GET /version 正常返回 200 且进程无崩溃
    const verRes = await fetch(`${apiBase}/version`);
    expect(verRes.status).toBe(200);
    const verJson = (await verRes.json()) as { meta?: boolean };
    expect(verJson.meta).toBe(true);

    const egressUrl = egress.getUrls()['ip.sb'];
    const okBefore = await httpRequestViaProxy(`http://127.0.0.2:${listenPort}`, egressUrl);
    expect(okBefore.statusCode).toBe(200);
    expect((JSON.parse(okBefore.body) as { ip: string }).ip).toBe('203.0.113.88');

    // 2. PUT /configs 传入绑定到已被外部占用端口的 payload：必须返回 400 且原子恢复原有监听端口返回 200
    const conflictRes = await fetch(`${apiBase}/configs?force=true`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ payload: buildCfg([freeAltPort, occupiedPort]) }),
    });
    expect(conflictRes.status).toBe(400);

    const okAfterConflict = await httpRequestViaProxy(`http://127.0.0.2:${listenPort}`, egressUrl);
    expect(okAfterConflict.statusCode).toBe(200);
    expect((JSON.parse(okAfterConflict.body) as { ip: string }).ip).toBe('203.0.113.88');
    // 部分绑定失败的 freeAltPort 也必须已释放
    await expect(httpRequestViaProxy(`http://127.0.0.2:${freeAltPort}`, egressUrl)).rejects.toThrow();

    // 3. PUT /configs 传入同配置内重复监听端口：必须在关闭旧监听前拒绝并返回 400，原监听正常返回 200
    const dupRes = await fetch(`${apiBase}/configs?force=true`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ payload: buildCfg([freeAltPort, freeAltPort]) }),
    });
    expect(dupRes.status).toBe(400);
    const okAfterDup = await httpRequestViaProxy(`http://127.0.0.2:${listenPort}`, egressUrl);
    expect(okAfterDup.statusCode).toBe(200);

    // 4. PUT /configs 与 PATCH /configs 传入不存在 path 返回 400 后，紧接着 PUT /configs {} 仍返回 204
    const missingPath = path.join(workDir, 'does-not-exist.yaml');
    const badPutPathRes = await fetch(`${apiBase}/configs`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: missingPath }),
    });
    expect(badPutPathRes.status).toBe(400);

    const reloadEmptyAfterPutRes = await fetch(`${apiBase}/configs`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    expect(reloadEmptyAfterPutRes.status).toBe(204);

    const badPatchPathRes = await fetch(`${apiBase}/configs`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: missingPath }),
    });
    expect(badPatchPathRes.status).toBe(400);

    const reloadEmptyAfterPatchRes = await fetch(`${apiBase}/configs`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    expect(reloadEmptyAfterPatchRes.status).toBe(204);

    // 5. PUT /configs 与 PATCH /configs 传入非空非法 JSON 必须显式返回 400
    const badJsonPut = await fetch(`${apiBase}/configs`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: '{invalid-json',
    });
    expect(badJsonPut.status).toBe(400);

    const badJsonPatch = await fetch(`${apiBase}/configs`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: '{invalid-json',
    });
    expect(badJsonPatch.status).toBe(400);

    // 最终代理仍健康且无崩溃日志
    const okFinal = await httpRequestViaProxy(`http://127.0.0.2:${listenPort}`, egressUrl);
    expect(okFinal.statusCode).toBe(200);
    expect(isPidAlive(child.pid!)).toBe(true);
    expect(stderrText).toBe('');
  });
});
