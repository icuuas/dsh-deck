/**
 * Mihomo 副核引擎单元测试（内核探测、Release 下载校验、三段式 YAML、4 源探测、防撞护栏与切备状态机）
 */
import AdmZip from 'adm-zip';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import type { fetch as undiciFetch } from 'undici';
import { ConfigStore } from '../../src/main/config-store';
import {
  applyMirrorPrefix,
  buildMihomoConfigObject,
  buildMihomoConfigYaml,
  computeIpCollisionState,
  isProxyTransportFailure,
  MihomoError,
  MihomoManager,
  parseExpandedAssetsHtml,
  parseUninstallRegistryLocations,
  selectMihomoAsset,
} from '../../src/main/mihomo-manager';
import { buildClashProxyNodes } from '../../src/main/vpn-parser';
import type { DownloadProgress, VpnChannel } from '../../src/shared/types';

const activeStores: ConfigStore[] = [];
const activeManagers: MihomoManager[] = [];
const createdSandboxes: string[] = [];

function createSandboxStore(): { sandboxDir: string; store: ConfigStore } {
  const sandboxDir = path.resolve(
    process.cwd(),
    'data',
    `.test-sandbox-mihomo-unit-${randomBytes(4).toString('hex')}`,
  );
  fs.mkdirSync(sandboxDir, { recursive: true });
  createdSandboxes.push(sandboxDir);
  const store = new ConfigStore({
    dataDir: sandboxDir,
    runtimePersistDebounceMs: 10,
    usagePersistDebounceMs: 10,
    logPersistDebounceMs: 10,
  });
  activeStores.push(store);
  return { sandboxDir, store };
}

function makeFakeZipBuffer(exeName = 'mihomo-windows-amd64-v3.exe', content = 'MZ-FAKE-BIN'): {
  zipBuf: Buffer;
  sha256: string;
} {
  const zip = new AdmZip();
  zip.addFile(exeName, Buffer.from(content, 'utf8'));
  const zipBuf = zip.toBuffer();
  const sha256 = createHash('sha256').update(zipBuf).digest('hex');
  return { zipBuf, sha256 };
}

afterEach(async () => {
  while (activeManagers.length > 0) {
    await activeManagers.pop()!.dispose();
  }
  while (activeStores.length > 0) {
    await activeStores.pop()!.dispose();
  }
  while (createdSandboxes.length > 0) {
    const dir = createdSandboxes.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const dataRoot = path.resolve(process.cwd(), 'data');
  try {
    if (fs.existsSync(dataRoot) && fs.readdirSync(dataRoot).length === 0) {
      fs.rmdirSync(dataRoot);
    }
  } catch {
    // 忽略并发测试仍在占用目录时的 ENOTEMPTY/ENOENT
  }
});

describe('mihomo-manager 单元测试', () => {
  describe('1. 5 级零硬编码内核探测', () => {
    it('应按 config -> bundled -> path -> common_dir -> registry 优先级探测并跳过无效文件且零调用 powershell', async () => {
      const { sandboxDir, store } = createSandboxStore();
      const binDir = path.join(sandboxDir, 'bin');
      const pathDir = path.join(sandboxDir, 'sys-path');
      const localAppData = path.join(sandboxDir, 'local-app');
      const regAppDir = path.join(sandboxDir, 'reg-verge');
      fs.mkdirSync(binDir, { recursive: true });
      fs.mkdirSync(pathDir, { recursive: true });
      fs.mkdirSync(path.join(localAppData, 'Programs', 'Clash Verge'), { recursive: true });
      fs.mkdirSync(regAppDir, { recursive: true });

      const badExe = path.join(sandboxDir, 'bad-mihomo.exe');
      const bundledExe = path.join(binDir, 'mihomo.exe');
      const pathExe = path.join(pathDir, 'verge-mihomo.exe');
      const commonExe = path.join(localAppData, 'Programs', 'Clash Verge', 'verge-mihomo.exe');
      const regExe = path.join(regAppDir, 'verge-mihomo.exe');

      for (const f of [badExe, bundledExe, pathExe, commonExe, regExe]) {
        fs.writeFileSync(f, 'placeholder', 'utf8');
      }

      const calledTools: string[] = [];
      const regStdout = `
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ClashVerge
    DisplayName    REG_SZ    Clash Verge Rev
    InstallLocation    REG_SZ    "${regAppDir}"
`;

      const execFileFn = vi.fn(async (file: string, args: string[]) => {
        calledTools.push(file);
        if (file === 'reg.exe') {
          return { stdout: regStdout, stderr: '' };
        }
        if (path.resolve(file) === path.resolve(badExe)) {
          throw new Error('corrupted binary');
        }
        return { stdout: `Mihomo Meta v1.19.34 windows amd64 (${args.join(' ')})`, stderr: '' };
      });

      const mgr = new MihomoManager(store, {
        execFileFn,
        platform: 'win32',
        env: { PATH: pathDir, LOCALAPPDATA: localAppData },
      });
      activeManagers.push(mgr);

      // 场景 A：customPath 无效时自动跳过并命中 bundled
      const resA = await mgr.detectMihomoBinary(badExe);
      expect(resA.found).toBe(true);
      expect(resA.source).toBe('bundled');
      expect(resA.exePath).toBe(path.resolve(bundledExe));
      expect(resA.version).toBe('v1.19.34');
      expect(resA.candidates.length).toBeGreaterThanOrEqual(3);
      expect(calledTools.some((t) => /powershell/i.test(t))).toBe(false);

      // 场景 B：前 4 级均无有效文件时按需单次 reg.exe 命中 registry
      fs.unlinkSync(bundledExe);
      fs.unlinkSync(pathExe);
      fs.unlinkSync(commonExe);
      const resB = await mgr.detectMihomoBinary();
      expect(resB.found).toBe(true);
      expect(resB.source).toBe('registry');
      expect(resB.exePath).toBe(path.resolve(regExe));
      expect(calledTools.some((t) => t === 'reg.exe')).toBe(true);
      expect(calledTools.some((t) => /powershell/i.test(t))).toBe(false);
    });

    it('parseUninstallRegistryLocations 应支持 InstallLocation 与 DisplayIcon 兜底', () => {
      const sample = `
HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App1
    DisplayName    REG_SZ    Other App
    InstallLocation    REG_SZ    C:\\Program Files\\Other

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Nyanpasu
    DisplayName    REG_SZ    Clash Nyanpasu
    DisplayIcon    REG_SZ    "D:\\Apps\\Nyanpasu\\Clash Nyanpasu.exe",0
`;
      expect(parseUninstallRegistryLocations(sample)).toEqual(['D:\\Apps\\Nyanpasu']);
    });
  });

  describe('2. GitHub Release 解析、403 回退下载与 SHA256 强制校验', () => {
    it('selectMihomoAsset 与 parseExpandedAssetsHtml 应按 v3 > v2 > v1 > compatible 精准筛选', () => {
      const html = `
<ul>
  <li>
    <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v3-go124-v1.19.34.zip">go124</a>
    <span>sha256:${'a'.repeat(64)}</span>
  </li>
  <li>
    <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-compatible-v1.19.34.zip">compat</a>
    <span>sha256:${'b'.repeat(64)}</span>
  </li>
  <li>
    <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v2-v1.19.34.zip">v2</a>
    <span>sha256:${'c'.repeat(64)}</span>
  </li>
  <li>
    <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v3-v1.19.34.zip">v3</a>
    <span>sha256:${'d'.repeat(64)}</span>
  </li>
</ul>`;
      const assets = parseExpandedAssetsHtml(html);
      expect(assets).toHaveLength(4);
      expect(selectMihomoAsset(assets, 'auto').name).toBe('mihomo-windows-amd64-v3-v1.19.34.zip');
      expect(selectMihomoAsset(assets, 'compatible').name).toBe(
        'mihomo-windows-amd64-compatible-v1.19.34.zip',
      );
      expect(applyMirrorPrefix('https://github.com/a/b.zip', 'https://mirror.example.com///')).toBe(
        'https://mirror.example.com/https://github.com/a/b.zip',
      );
    });

    it('API 返回 403 时应自动回退 302 + expanded_assets 并验证 SHA256 与原子安装', async () => {
      const { sandboxDir, store } = createSandboxStore();
      const { zipBuf, sha256 } = makeFakeZipBuffer();
      const requestedUrls: string[] = [];

      const html = `<ul><li><a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v3-v1.19.34.zip">v3</a><span>sha256:${sha256}</span></li></ul>`;

      const fetchFn = vi.fn(async (input: string | URL) => {
        const u = String(input);
        requestedUrls.push(u);
        if (u.includes('api.github.com')) {
          return new Response('rate limit', { status: 403 });
        }
        if (u.endsWith('/releases/latest')) {
          return new Response(null, {
            status: 302,
            headers: { location: 'https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34' },
          });
        }
        if (u.includes('/releases/expanded_assets/v1.19.34')) {
          return new Response(html, { status: 200 });
        }
        if (u.endsWith('.zip')) {
          return new Response(new Uint8Array(zipBuf), {
            status: 200,
            headers: { 'content-length': String(zipBuf.byteLength) },
          });
        }
        return new Response('not found', { status: 404 });
      });

      const mgr = new MihomoManager(store, {
        fetchFn: fetchFn as unknown as typeof undiciFetch,
        execFileFn: async () => ({ stdout: 'Mihomo Meta v1.19.34 windows amd64', stderr: '' }),
      });
      activeManagers.push(mgr);

      const stages: DownloadProgress['stage'][] = [];
      const res = await mgr.downloadOfficialMihomo({
        mirrorPrefix: 'https://ghproxy.example/',
        onProgress: (p) => stages.push(p.stage),
      });

      expect(res.path).toBe(path.join(sandboxDir, 'bin', 'mihomo.exe'));
      expect(res.sha256).toBe(sha256);
      expect(res.version).toBe('v1.19.34');
      expect(fs.existsSync(res.path)).toBe(true);
      expect(stages).toContain('resolving');
      expect(stages).toContain('verifying');
      expect(stages).toContain('extracting');
      expect(stages[stages.length - 1]).toBe('done');
      expect(
        requestedUrls.some((u) => u.startsWith('https://ghproxy.example/https://github.com/')),
      ).toBe(true);
      // 确认无临时文件残留
      const leftover = fs.readdirSync(path.join(sandboxDir, 'bin'));
      expect(leftover).toEqual(['mihomo.exe']);
    });

    it('SHA256 不匹配时应中止安装并清理临时文件', async () => {
      const { sandboxDir, store } = createSandboxStore();
      const { zipBuf } = makeFakeZipBuffer();
      const wrongSha = 'f'.repeat(64);

      const fetchFn = vi.fn(async (input: string | URL) => {
        const u = String(input);
        if (u.includes('api.github.com')) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.19.34',
              assets: [
                {
                  name: 'mihomo-windows-amd64-v3-v1.19.34.zip',
                  browser_download_url: 'https://github.com/x/y/v3.zip',
                  digest: `sha256:${wrongSha}`,
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(new Uint8Array(zipBuf), { status: 200 });
      });

      const mgr = new MihomoManager(store, {
        fetchFn: fetchFn as unknown as typeof undiciFetch,
      });
      activeManagers.push(mgr);

      await expect(mgr.downloadOfficialMihomo()).rejects.toThrow(/SHA256 校验失败/);
      expect(fs.existsSync(path.join(sandboxDir, 'bin', 'mihomo.exe'))).toBe(false);
      expect(fs.readdirSync(path.join(sandboxDir, 'bin'))).toEqual([]);
    });
  });

  describe('3. 三段式无冲突 YAML 生成与安全清洗', () => {
    it('应为普通通道与共用同一住宅代理的多链式通道生成隔离的 DSH-PRE / DSH-EXIT / DSH 组', async () => {
      const { store } = createSandboxStore();
      const nodes = buildClashProxyNodes(
        [
          {
            name: 'JP-01',
            type: 'vless',
            server: 'jp.example.com',
            port: 443,
            uuid: 'u1',
            'dialer-proxy': 'dirty-old',
            'interface-name': 'eth0',
            'routing-mark': 123,
          },
          {
            name: 'US-01',
            type: 'trojan',
            server: 'us.example.com',
            port: 443,
            password: 'p1',
          },
        ],
        'link',
      );

      const cfg = await store.updateConfig((d) => {
        d.clashProxies = nodes;
        d.residentialProxies = [
          {
            id: 'res-1',
            name: 'US-Res-S5',
            protocol: 'socks5',
            host: '198.51.100.20',
            port: 10800,
            username: 'ruser',
            password: 'rpass',
            udp: true,
            createdAt: Date.now(),
          },
        ];
        d.vpnChannels = [
          {
            id: 'ch-plain',
            index: 1,
            name: '普通通道',
            enabled: true,
            listenHost: '127.0.0.2',
            listenPort: 17892,
            selectedNodeName: 'US-01',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
          {
            id: 'ch-chain-a',
            index: 2,
            name: '链式A',
            enabled: true,
            listenHost: '127.0.0.3',
            listenPort: 17893,
            selectedNodeName: 'JP-01',
            chainedResidentialId: 'res-1',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
          {
            id: 'ch-chain-b',
            index: 3,
            name: '链式B',
            enabled: true,
            listenHost: '127.0.0.4',
            listenPort: 17894,
            selectedNodeName: 'US-01',
            chainedResidentialId: 'res-1',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
        ];
      });

      const doc = buildMihomoConfigObject(cfg, {
        apiHost: '127.0.0.1',
        apiPort: 19098,
        secret: 'testsecret',
      });
      const proxies = doc.proxies as Array<Record<string, unknown>>;
      const groups = doc['proxy-groups'] as Array<Record<string, unknown>>;
      const listeners = doc.listeners as Array<Record<string, unknown>>;

      // 前置危险字段已被彻底清除
      const jpProxy = proxies.find((p) => p.name === 'JP-01')!;
      expect(jpProxy['dialer-proxy']).toBeUndefined();
      expect(jpProxy['interface-name']).toBeUndefined();
      expect(jpProxy['routing-mark']).toBeUndefined();

      // 链式通道各自拥有独立 DSH-EXIT 与 DSH-PRE
      const exitA = proxies.find((p) => p.name === 'DSH-EXIT-ch-chain-a')!;
      const exitB = proxies.find((p) => p.name === 'DSH-EXIT-ch-chain-b')!;
      expect(exitA['dialer-proxy']).toBe('DSH-PRE-ch-chain-a');
      expect(exitB['dialer-proxy']).toBe('DSH-PRE-ch-chain-b');
      expect(exitA.username).toBe('ruser');
      expect(exitA.password).toBe('rpass');

      const preA = groups.find((g) => g.name === 'DSH-PRE-ch-chain-a')!;
      expect((preA.proxies as string[])[0]).toBe('JP-01');
      const mainA = groups.find((g) => g.name === 'DSH-ch-chain-a')!;
      expect(mainA.proxies).toEqual(['DSH-EXIT-ch-chain-a']);

      const plainGroup = groups.find((g) => g.name === 'DSH-ch-plain')!;
      expect((plainGroup.proxies as string[])[0]).toBe('US-01');
      expect(listeners).toHaveLength(3);

      // 节点池为空时兜底 DIRECT
      const emptyCfg = await store.updateConfig((d) => {
        d.clashProxies = [];
      });
      const yamlOut = buildMihomoConfigYaml(emptyCfg, {
        apiHost: '127.0.0.1',
        apiPort: 19098,
        secret: 's',
      });
      const parsedEmpty = yaml.load(yamlOut) as {
        'proxy-groups': Array<{ name: string; proxies: string[] }>;
      };
      expect(parsedEmpty['proxy-groups'][0].proxies).toEqual(['DIRECT']);
    });
  });

  describe('4. 4 源出口探测与飞行中去重锁', () => {
    it('前 3 源失败/success=false 时应自动回退到第 4 源并保证并发去重', async () => {
      const { store } = createSandboxStore();
      await store.updateConfig((d) => {
        d.vpnChannels = [
          {
            id: 'ch-1',
            index: 1,
            name: 'Ch1',
            enabled: true,
            listenHost: '127.0.0.2',
            listenPort: 17892,
            selectedNodeName: 'N1',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
        ];
      });

      let ipifyCount = 0;
      const fetchFn = vi.fn(async (url: string | URL) => {
        const s = String(url);
        if (s.includes('ip.sb')) {
          throw new Error('timeout');
        }
        if (s.includes('ipwho.is')) {
          return new Response(JSON.stringify({ success: false, message: 'rate limited' }), {
            status: 200,
          });
        }
        if (s.includes('ipapi.co')) {
          return new Response('err', { status: 503 });
        }
        ipifyCount += 1;
        await new Promise((r) => setTimeout(r, 30));
        return new Response(JSON.stringify({ ip: '203.0.113.88' }), { status: 200 });
      });

      const mgr = new MihomoManager(store, { fetchFn: fetchFn as unknown as typeof undiciFetch });
      activeManagers.push(mgr);

      const [r1, r2] = await Promise.all([
        mgr.probeChannelEgress('ch-1'),
        mgr.probeChannelEgress('ch-1'),
      ]);

      expect(r1.ok).toBe(true);
      expect(r1.ip).toBe('203.0.113.88');
      expect(r1.source).toBe('ipify');
      expect(r2).toEqual(r1);
      // 并发去重确保只走了一轮探测
      expect(ipifyCount).toBe(1);
    });
  });

  describe('5. 防撞 IP 护栏与切备状态机', () => {
    it('computeIpCollisionState 应正确区分 conflict 与 allowSharedDirectIp 降级', () => {
      const s1 = computeIpCollisionState({
        guardMode: 'strict',
        allowSharedDirectIp: true,
        owners: [
          { id: 'd1', name: '直连1', ip: '198.51.100.1', kind: 'direct' },
          { id: 'd2', name: '直连2', ip: '198.51.100.1', kind: 'direct' },
        ],
      });
      expect(s1.hasConflict).toBe(false);
      expect(s1.collisions[0].severity).toBe('shared_direct_notice');

      const s2 = computeIpCollisionState({
        guardMode: 'strict',
        allowSharedDirectIp: true,
        owners: [
          { id: 'd1', name: '直连1', ip: '198.51.100.1', kind: 'direct' },
          { id: 'v1', name: 'VPN1', ip: '198.51.100.1', kind: 'vpn' },
        ],
      });
      expect(s2.hasConflict).toBe(true);
      expect(s2.collisions[0].severity).toBe('conflict');
    });

    it('strict 模式切点撞 IP 应自动回滚并抛出 IP_COLLISION；warn 模式应记录日志并放行', async () => {
      const { store } = createSandboxStore();
      const ch1: VpnChannel = {
        id: 'ch-1',
        index: 1,
        name: '通道1',
        enabled: true,
        listenHost: '127.0.0.2',
        listenPort: 17892,
        selectedNodeName: 'Node-A',
        fallbackNodeNames: ['Node-B'],
        autoRegionFallback: false,
        autoFailoverEnabled: true,
        failoverThreshold: 3,
      };
      const ch2: VpnChannel = {
        id: 'ch-2',
        index: 2,
        name: '通道2',
        enabled: true,
        listenHost: '127.0.0.3',
        listenPort: 17893,
        selectedNodeName: 'Node-C',
        fallbackNodeNames: [],
        autoRegionFallback: false,
        autoFailoverEnabled: true,
        failoverThreshold: 3,
      };
      await store.updateConfig((d) => {
        d.network.ipCollisionGuard = 'strict';
        d.vpnChannels = [ch1, ch2];
      });

      store.setChannelEgress('ch-1', {
        ok: true,
        ip: '198.51.100.10',
        source: 'ipify',
        latencyMs: 10,
        via: 'http://127.0.0.2:17892',
        probedAt: Date.now(),
      });
      store.setChannelEgress('ch-2', {
        ok: true,
        ip: '198.51.100.20',
        source: 'ipify',
        latencyMs: 10,
        via: 'http://127.0.0.3:17893',
        probedAt: Date.now(),
      });

      const mgr = new MihomoManager(store);
      activeManagers.push(mgr);

      // 模拟通道1切换到 Node-B 后探测出与通道2相同的 IP
      vi.spyOn(mgr, 'probeChannelEgress').mockImplementation(async (id: string) => {
        const cur = store.getConfig().vpnChannels.find((c) => c.id === id)!;
        const ip = cur.selectedNodeName === 'Node-B' ? '198.51.100.20' : '198.51.100.10';
        const egress = {
          ok: true,
          ip,
          source: 'ipify',
          latencyMs: 5,
          via: `http://${cur.listenHost}:${cur.listenPort}`,
          probedAt: Date.now(),
        };
        store.setChannelEgress(id, egress);
        return egress;
      });
      // 手动触发运行态为启动态以测试切点探测（跳过真实 spawn）
      const { EventEmitter } = await import('node:events');
      const fakeChild = Object.assign(new EventEmitter(), {
        pid: process.pid,
        exitCode: null,
        killed: false,
        kill: () => {
          fakeChild.killed = true;
          fakeChild.emit('exit', 0, null);
          return true;
        },
      });
      (mgr as unknown as { processStatus: { running: boolean; pid: number } }).processStatus = {
        running: true,
        pid: process.pid,
      };
      (mgr as unknown as { childProcess: unknown }).childProcess = fakeChild;
      (mgr as unknown as { currentApiBase: string }).currentApiBase = 'http://127.0.0.1:19999';
      const putMock = vi.fn(async () => new Response(null, { status: 204 }));
      (mgr as unknown as { deps: { fetchFn: typeof undiciFetch } }).deps.fetchFn =
        putMock as unknown as typeof undiciFetch;

      await expect(
        mgr.selectChannelNode('ch-1', 'Node-B'),
      ).rejects.toMatchObject({ code: 'IP_COLLISION' });
      // 验证已自动回滚到 Node-A
      expect(store.getConfig().vpnChannels[0].selectedNodeName).toBe('Node-A');

      // 切为 warn 模式应放行并写入 warn 日志
      await store.updateConfig((d) => {
        d.network.ipCollisionGuard = 'warn';
      });
      const warnRes = await mgr.selectChannelNode('ch-1', 'Node-B');
      expect(warnRes.collision.hasConflict).toBe(true);
      expect(store.getConfig().vpnChannels[0].selectedNodeName).toBe('Node-B');
      const warnLogs = store.queryDiagnosticLogs({ level: 'warn' });
      expect(warnLogs.some((l) => l.message.includes('撞车警告'))).toBe(true);
    });

    it('切备状态机应仅统计代理传输故障，绝不将 401/429/400/500 计入掉线，并支持并发锁与降级退避', async () => {
      // 纯函数错误分类验证
      expect(isProxyTransportFailure({ status: 401, message: 'Unauthorized' })).toBe(false);
      expect(isProxyTransportFailure({ status: 429, message: 'Too Many Requests' })).toBe(false);
      expect(isProxyTransportFailure({ status: 400, message: 'Bad Request' })).toBe(false);
      expect(isProxyTransportFailure({ status: 500, message: 'Internal Server Error' })).toBe(false);
      expect(isProxyTransportFailure({ code: 'ECONNRESET' })).toBe(true);
      expect(isProxyTransportFailure({ code: 'UND_ERR_CONNECT_TIMEOUT' })).toBe(true);

      const { store } = createSandboxStore();
      const nodes = buildClashProxyNodes(
        [
          { name: '🇭🇰 HK-Main', type: 'ss', server: '1.1.1.1', port: 443, cipher: 'aes-256-gcm', password: 'p' },
          { name: '🇭🇰 HK-Fast', type: 'ss', server: '1.1.1.2', port: 443, cipher: 'aes-256-gcm', password: 'p' },
          { name: '🇭🇰 HK-Slow', type: 'ss', server: '1.1.1.3', port: 443, cipher: 'aes-256-gcm', password: 'p' },
        ],
        'link',
      );
      nodes[1].lastDelayMs = 80;
      nodes[2].lastDelayMs = 450;

      await store.updateConfig((d) => {
        d.clashProxies = nodes;
        d.vpnChannels = [
          {
            id: 'ch-1',
            index: 1,
            name: '香港主线',
            enabled: true,
            listenHost: '127.0.0.2',
            listenPort: 17892,
            selectedNodeName: '🇭🇰 HK-Main',
            fallbackNodeNames: [],
            autoRegionFallback: true,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
        ];
      });

      const now = 1_700_000_000_000;
      const mgr = new MihomoManager(store, {
        nowFn: () => now,
        failoverTiming: {
          nodeCooldownMs: 120_000,
          minSwitchIntervalMs: 15_000,
          degradedBackoffMs: 60_000,
        },
      });
      activeManagers.push(mgr);

      // 连续 10 次 HTTP 401/429 业务错误绝不计入故障计数
      for (let i = 0; i < 10; i += 1) {
        await mgr.reportChannelNetworkFailure('ch-1', { status: i % 2 === 0 ? 401 : 429 });
      }
      expect(mgr.getChannelRuntimes()['ch-1'].consecutiveFailures).toBe(0);

      // Mock 探测成功，验证连续 3 次 ECONNRESET 自动切至延迟最低的同地区备选 HK-Fast
      vi.spyOn(mgr, 'probeChannelEgress').mockImplementation(async (id: string) => {
        const res = {
          ok: true,
          ip: '203.0.113.55',
          source: 'ipify',
          latencyMs: 25,
          via: 'http://127.0.0.2:17892',
          probedAt: now,
        };
        store.setChannelEgress(id, res);
        return res;
      });

      expect(await mgr.reportChannelNetworkFailure('ch-1', { code: 'ECONNRESET' })).toBe(false);
      expect(await mgr.reportChannelNetworkFailure('ch-1', { code: 'ETIMEDOUT' })).toBe(false);
      expect(await mgr.reportChannelNetworkFailure('ch-1', { code: 'ECONNREFUSED' })).toBe(true);

      const rt = mgr.getChannelRuntimes()['ch-1'];
      expect(rt.failoverState).toBe('healthy');
      expect(rt.consecutiveFailures).toBe(0);
      expect(store.getConfig().vpnChannels[0].selectedNodeName).toBe('🇭🇰 HK-Fast');
      expect(rt.blacklistedNodes['🇭🇰 HK-Main']).toBe(now + 120_000);

      // 测试并发触发切备互斥锁与全部失败进入 degraded
      vi.spyOn(mgr, 'probeChannelEgress').mockResolvedValue({
        ok: false,
        ip: '',
        source: 'none',
        latencyMs: 0,
        via: 'http://127.0.0.2:17892',
        probedAt: now,
        error: 'down',
      });
      const [f1, f2] = await Promise.all([
        mgr.triggerChannelFailover('ch-1', 'manual'),
        mgr.triggerChannelFailover('ch-1', 'manual'),
      ]);
      expect(f1.switched).toBe(false);
      expect(f2.switched).toBe(false);
      expect(mgr.getChannelRuntimes()['ch-1'].failoverState).toBe('degraded');
    });
  });

  describe('6. 第 2 轮对抗缺陷与并发回归测试（BUG-1–BUG-9 & F1–F3）', () => {
    it('BUG-1/F1: 其他通道撞 IP 时，无冲突通道切换至独占 IP 绝不应被连坐回滚或误写告警', async () => {
      const { store } = createSandboxStore();
      await store.updateConfig((d) => {
        d.network.ipCollisionGuard = 'strict';
        d.vpnChannels = [
          {
            id: 'ch-1',
            index: 1,
            name: '通道1',
            enabled: true,
            listenHost: '127.0.0.2',
            listenPort: 17892,
            selectedNodeName: 'Node-A',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
          {
            id: 'ch-2',
            index: 2,
            name: '通道2',
            enabled: true,
            listenHost: '127.0.0.3',
            listenPort: 17893,
            selectedNodeName: 'Node-X',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
          {
            id: 'ch-3',
            index: 3,
            name: '通道3',
            enabled: true,
            listenHost: '127.0.0.4',
            listenPort: 17894,
            selectedNodeName: 'Node-Y',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
        ];
      });

      store.setChannelEgress('ch-1', {
        ok: true,
        ip: '198.51.100.10',
        source: 'ipify',
        latencyMs: 10,
        via: 'http://127.0.0.2:17892',
        probedAt: Date.now(),
      });
      store.setChannelEgress('ch-2', {
        ok: true,
        ip: '198.51.100.99',
        source: 'ipify',
        latencyMs: 10,
        via: 'http://127.0.0.3:17893',
        probedAt: Date.now(),
      });
      store.setChannelEgress('ch-3', {
        ok: true,
        ip: '198.51.100.99',
        source: 'ipify',
        latencyMs: 10,
        via: 'http://127.0.0.4:17894',
        probedAt: Date.now(),
      });

      const mgr = new MihomoManager(store);
      activeManagers.push(mgr);

      vi.spyOn(mgr, 'probeChannelEgress').mockImplementation(async (id: string) => {
        const res = {
          ok: true,
          ip: '198.51.100.88',
          source: 'ipify',
          latencyMs: 5,
          via: 'http://127.0.0.2:17892',
          probedAt: Date.now(),
        };
        store.setChannelEgress(id, res);
        return res;
      });

      const { EventEmitter } = await import('node:events');
      const fakeChild = Object.assign(new EventEmitter(), {
        pid: process.pid,
        exitCode: null as number | null,
        killed: false,
        kill: () => {
          fakeChild.killed = true;
          fakeChild.exitCode = 0;
          fakeChild.emit('exit', 0, null);
          return true;
        },
      });
      (mgr as unknown as { processStatus: { running: boolean; pid: number } }).processStatus = {
        running: true,
        pid: process.pid,
      };
      (mgr as unknown as { childProcess: unknown }).childProcess = fakeChild;
      (mgr as unknown as { currentApiBase: string }).currentApiBase = 'http://127.0.0.1:19999';
      (mgr as unknown as { deps: { fetchFn: typeof undiciFetch } }).deps.fetchFn = vi.fn(
        async () => new Response(null, { status: 204 }),
      ) as unknown as typeof undiciFetch;

      // strict 模式下 ch-2 与 ch-3 碰撞时，ch-1 切至独占 IP 应成功
      const resStrict = await mgr.selectChannelNode('ch-1', 'Node-Clean');
      expect(resStrict.collision.hasConflict).toBe(true);
      expect(store.getConfig().vpnChannels[0].selectedNodeName).toBe('Node-Clean');

      // warn 模式下也不应向 ch-1 误写撞车警告日志
      await store.updateConfig((d) => {
        d.network.ipCollisionGuard = 'warn';
      });
      await mgr.selectChannelNode('ch-1', 'Node-Clean-2');
      const warnLogs = store.queryDiagnosticLogs({ level: 'warn', channelId: 'ch-1' });
      expect(warnLogs.some((l) => l.message.includes('撞车警告'))).toBe(false);
    });

    it('BUG-2: isProxyTransportFailure 应递归识别 AggregateError 与深层 cause 且排除 401/429/400/500', () => {
      const aggDirect = new AggregateError(
        [Object.assign(new Error('connect refused'), { code: 'ECONNREFUSED' })],
        '',
      );
      expect(isProxyTransportFailure(aggDirect)).toBe(true);

      const nestedCause = new Error('fetch failed', {
        cause: new AggregateError(
          [new Error('inner', { cause: Object.assign(new Error(), { code: 'ETIMEDOUT' }) })],
          '',
        ),
      });
      expect(isProxyTransportFailure(nestedCause)).toBe(true);

      const biz429 = Object.assign(new Error('rate limited'), {
        status: 429,
        cause: aggDirect,
      });
      expect(isProxyTransportFailure(biz429)).toBe(false);
      expect(isProxyTransportFailure({ status: 401 })).toBe(false);
    });

    it('BUG-3: parseExpandedAssetsHtml 无 <li> 兜底滑窗应在下一个下载链接处截断，避免 SHA256 跨界串号', () => {
      const html = `
<div>
  <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v3-v1.19.34.zip">v3</a>
  <span>暂无校验值</span>
</div>
<div>
  <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v2-v1.19.34.zip">v2</a>
  <code>sha256:${'e'.repeat(64)}</code>
</div>`;
      const assets = parseExpandedAssetsHtml(html);
      const v3 = assets.find((a) => a.name.includes('-v3-'))!;
      const v2 = assets.find((a) => a.name.includes('-v2-'))!;
      expect(v3.sha256).toBe('');
      expect(v2.sha256).toBe('e'.repeat(64));
    });

    it('F2: 飞行中旧节点探测未完成时切点，selectChannelNode 必须发起新鲜探测且不被旧结果覆盖', async () => {
      const { store } = createSandboxStore();
      await store.updateConfig((d) => {
        d.network.ipCollisionGuard = 'strict';
        d.vpnChannels = [
          {
            id: 'ch-1',
            index: 1,
            name: '通道1',
            enabled: true,
            listenHost: '127.0.0.2',
            listenPort: 17892,
            selectedNodeName: 'Node-Old',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
          {
            id: 'ch-2',
            index: 2,
            name: '通道2',
            enabled: true,
            listenHost: '127.0.0.3',
            listenPort: 17893,
            selectedNodeName: 'Node-C',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
        ];
      });
      store.setChannelEgress('ch-2', {
        ok: true,
        ip: '203.0.113.200',
        source: 'ipify',
        latencyMs: 5,
        via: 'http://127.0.0.3:17893',
        probedAt: Date.now(),
      });

      let resolveOldProbe!: (res: Response) => void;
      let probeCalls = 0;
      const fetchFn = vi.fn(async (input: string | URL, init?: RequestInit) => {
        const u = String(input);
        if (init?.method === 'PUT' && u.includes('/proxies/')) {
          return new Response(null, { status: 204 });
        }
        probeCalls += 1;
        if (probeCalls === 1) {
          // 第一次探测故意挂起，模拟旧节点慢速在途探测
          return await new Promise<Response>((resolve) => {
            resolveOldProbe = resolve;
          });
        }
        // 新节点（Node-New）探测发现与 ch-2 撞 IP
        return new Response(JSON.stringify({ ip: '203.0.113.200' }), { status: 200 });
      });

      const mgr = new MihomoManager(store, {
        fetchFn: fetchFn as unknown as typeof undiciFetch,
        egressSources: [{ id: 'ipify', url: 'https://api.ipify.org?format=json', timeoutMs: 3000 }],
      });
      activeManagers.push(mgr);

      const { EventEmitter } = await import('node:events');
      const fakeChild = Object.assign(new EventEmitter(), {
        pid: process.pid,
        exitCode: null as number | null,
        killed: false,
        kill: () => {
          fakeChild.killed = true;
          fakeChild.exitCode = 0;
          fakeChild.emit('exit', 0, null);
          return true;
        },
      });
      (mgr as unknown as { processStatus: { running: boolean; pid: number } }).processStatus = {
        running: true,
        pid: process.pid,
      };
      (mgr as unknown as { childProcess: unknown }).childProcess = fakeChild;
      (mgr as unknown as { currentApiBase: string }).currentApiBase = 'http://127.0.0.1:19999';

      const staleInFlight = mgr.probeChannelEgress('ch-1');
      // 稍等让 staleInFlight 进入 fetchFn
      await new Promise((r) => setTimeout(r, 15));

      // 在旧探测尚未完成时切至 Node-New（会触发新探测并返回撞车 IP，从而被严格模式拦截回滚）
      await expect(mgr.selectChannelNode('ch-1', 'Node-New')).rejects.toMatchObject({
        code: 'IP_COLLISION',
      });
      expect(store.getConfig().vpnChannels[0].selectedNodeName).toBe('Node-Old');

      // 此时让旧探测返回，不应该报错也不会把新世代状态乱覆盖
      resolveOldProbe(new Response(JSON.stringify({ ip: '198.51.100.11' }), { status: 200 }));
      const oldRes = await staleInFlight;
      expect(oldRes.ip).toBe('198.51.100.11');
      // 确认曾发起了新鲜探测（至少 2 次 geoip 请求 + 2 次 PUT）
      expect(probeCalls).toBeGreaterThanOrEqual(2);
    });

    it('F3: detectMihomoBinary 无效 customPath 应回退 config.paths.mihomoExe 且 reg.exe 配置足够 maxBuffer', async () => {
      const { sandboxDir, store } = createSandboxStore();
      const validCfgExe = path.join(sandboxDir, 'cfg-mihomo.exe');
      const badCustomExe = path.join(sandboxDir, 'non-existent.exe');
      fs.writeFileSync(validCfgExe, 'placeholder', 'utf8');
      await store.updateConfig((d) => {
        d.paths.mihomoExe = validCfgExe;
      });

      const observedRegOpts: Array<{ timeout?: number; maxBuffer?: number }> = [];
      const mgr1 = new MihomoManager(store, {
        platform: 'win32',
        env: {},
        execFileFn: async (file) => {
          if (path.resolve(file) === path.resolve(validCfgExe)) {
            return { stdout: 'Mihomo Meta v1.19.34 windows amd64', stderr: '' };
          }
          throw new Error('not found');
        },
      });
      activeManagers.push(mgr1);

      const detected = await mgr1.detectMihomoBinary(badCustomExe);
      expect(detected.found).toBe(true);
      expect(detected.exePath).toBe(path.resolve(validCfgExe));

      // 无任何可用内核时触发第 5 级 reg.exe 并验证传入 maxBuffer >= 16MB 与 timeout >= 6000
      await store.updateConfig((d) => {
        d.paths.mihomoExe = '';
      });
      const mgr2 = new MihomoManager(store, {
        platform: 'win32',
        env: {},
        execFileFn: async (file, _args, opts) => {
          if (file === 'reg.exe') {
            observedRegOpts.push(opts);
          }
          throw new Error('empty');
        },
      });
      activeManagers.push(mgr2);
      await mgr2.detectMihomoBinary();
      expect(observedRegOpts.length).toBeGreaterThanOrEqual(1);
      expect(observedRegOpts[0].maxBuffer).toBeGreaterThanOrEqual(16 * 1024 * 1024);
      expect(observedRegOpts[0].timeout).toBeGreaterThanOrEqual(6000);
    });

    it('BUG-4 & BUG-9: degraded 冷却期拦截、回滚恢复 egress 快照及并发切换期间不膨胀失败计数', async () => {
      const { store } = createSandboxStore();
      const nodes = buildClashProxyNodes(
        [
          { name: 'Main', type: 'ss', server: '1.1.1.1', port: 443, cipher: 'aes-256-gcm', password: 'p' },
          { name: 'Bak1', type: 'ss', server: '1.1.1.2', port: 443, cipher: 'aes-256-gcm', password: 'p' },
        ],
        'link',
      );
      await store.updateConfig((d) => {
        d.network.ipCollisionGuard = 'strict';
        d.clashProxies = nodes;
        d.vpnChannels = [
          {
            id: 'ch-1',
            index: 1,
            name: '主线',
            enabled: true,
            listenHost: '127.0.0.2',
            listenPort: 17892,
            selectedNodeName: 'Main',
            fallbackNodeNames: ['Bak1'],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
          {
            id: 'ch-2',
            index: 2,
            name: '他线',
            enabled: true,
            listenHost: '127.0.0.3',
            listenPort: 17893,
            selectedNodeName: 'Other',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
        ];
      });

      const now = 1_700_000_000_000;
      const origEgress = {
        ok: true,
        ip: '198.51.100.10',
        source: 'ipify',
        latencyMs: 12,
        via: 'http://127.0.0.2:17892',
        probedAt: now,
      };
      store.setChannelEgress('ch-1', origEgress);
      store.setChannelEgress('ch-2', {
        ok: true,
        ip: '198.51.100.99',
        source: 'ipify',
        latencyMs: 12,
        via: 'http://127.0.0.3:17893',
        probedAt: now,
      });

      const mgr = new MihomoManager(store, {
        nowFn: () => now,
        failoverTiming: {
          nodeCooldownMs: 120_000,
          minSwitchIntervalMs: 15_000,
          degradedBackoffMs: 60_000,
        },
      });
      activeManagers.push(mgr);

      let probeCount = 0;
      vi.spyOn(mgr, 'probeChannelEgress').mockImplementation(async (id: string) => {
        probeCount += 1;
        await new Promise((r) => setTimeout(r, 20));
        // 试切 Bak1 时探测出与 ch-2 撞车的 IP
        const colliding = {
          ok: true,
          ip: '198.51.100.99',
          source: 'ipify',
          latencyMs: 8,
          via: 'http://127.0.0.2:17892',
          probedAt: now,
        };
        store.setChannelEgress(id, colliding);
        return colliding;
      });

      // 并发 5 次触发故障（threshold=3），应仅累加到 3 并在全部失败后进入 degraded 且恢复原 egress 快照
      await Promise.all([
        mgr.reportChannelNetworkFailure('ch-1', { code: 'ECONNRESET' }),
        mgr.reportChannelNetworkFailure('ch-1', { code: 'ECONNRESET' }),
        mgr.reportChannelNetworkFailure('ch-1', { code: 'ECONNRESET' }),
        mgr.reportChannelNetworkFailure('ch-1', { code: 'ECONNRESET' }),
        mgr.reportChannelNetworkFailure('ch-1', { code: 'ECONNRESET' }),
      ]);

      const rt = mgr.getChannelRuntimes()['ch-1'];
      expect(rt.failoverState).toBe('degraded');
      expect(rt.consecutiveFailures).toBe(3);
      expect(store.getConfig().vpnChannels[0].selectedNodeName).toBe('Main');
      expect(store.getRuntimeState().channelEgress['ch-1'].ip).toBe('198.51.100.10');

      // 处于 degraded 冷却期时（即使 lastSwitchedAt 为 undefined）非 manual 调用应直接拦截，零额外探活
      const probesBefore = probeCount;
      const blocked = await mgr.triggerChannelFailover('ch-1', 'network_failure');
      expect(blocked.switched).toBe(false);
      expect(probeCount).toBe(probesBefore);
    });

    it('BUG-5/6/7: 镜像抛网络异常回退直连、盘符绝对路径拦截及多 .exe 优先匹配 mihomo*.exe', async () => {
      const { sandboxDir, store } = createSandboxStore();

      const zip = new AdmZip();
      zip.addFile('C:/evil.exe', Buffer.from('EVIL-ABS', 'utf8'));
      zip.addFile('helper-tool.exe', Buffer.from('WRONG-HELPER', 'utf8'));
      zip.addFile('mihomo-windows-amd64-v3.exe', Buffer.from('REAL-MIHOMO-PAYLOAD', 'utf8'));
      const zipBuf = zip.toBuffer();
      const sha256 = createHash('sha256').update(zipBuf).digest('hex');

      const fetchFn = vi.fn(async (input: string | URL) => {
        const u = String(input);
        if (u.startsWith('https://broken-mirror.example/')) {
          throw Object.assign(new Error('Mirror ETIMEDOUT'), { code: 'ETIMEDOUT' });
        }
        if (u.includes('api.github.com')) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.19.35',
              assets: [
                {
                  name: 'mihomo-windows-amd64-v3-v1.19.35.zip',
                  browser_download_url: 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-v3-v1.19.35.zip',
                  digest: `sha256:${sha256}`,
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(new Uint8Array(zipBuf), {
          status: 200,
          headers: { 'content-length': String(zipBuf.byteLength) },
        });
      });

      const mgr = new MihomoManager(store, {
        fetchFn: fetchFn as unknown as typeof undiciFetch,
        execFileFn: async () => ({ stdout: 'Mihomo Meta v1.19.35 windows amd64', stderr: '' }),
      });
      activeManagers.push(mgr);

      const res = await mgr.downloadOfficialMihomo({
        mirrorPrefix: 'https://broken-mirror.example/',
      });
      expect(res.version).toBe('v1.19.35');
      expect(fs.readFileSync(res.path, 'utf8')).toBe('REAL-MIHOMO-PAYLOAD');
      expect(fs.existsSync(path.join(sandboxDir, 'bin', 'mihomo.exe'))).toBe(true);

      // 纯盘符路径 ZIP 应被全部拦截报错
      const evilZip = new AdmZip();
      evilZip.addFile('C:\\evil.exe', Buffer.from('EVIL', 'utf8'));
      const evilBuf = evilZip.toBuffer();
      const evilSha = createHash('sha256').update(evilBuf).digest('hex');
      const mgrEvil = new MihomoManager(store, {
        fetchFn: (async (input: string | URL) => {
          if (String(input).includes('api.github.com')) {
            return new Response(
              JSON.stringify({
                tag_name: 'v1.19.35',
                assets: [
                  {
                    name: 'mihomo-windows-amd64-v3-v1.19.35.zip',
                    browser_download_url: 'https://github.com/x/y/v3.zip',
                    digest: `sha256:${evilSha}`,
                  },
                ],
              }),
              { status: 200 },
            );
          }
          return new Response(new Uint8Array(evilBuf), { status: 200 });
        }) as unknown as typeof undiciFetch,
      });
      activeManagers.push(mgrEvil);
      await expect(mgrEvil.downloadOfficialMihomo()).rejects.toThrow(/未找到 \.exe 可执行文件/);
    });

    it('BUG-8: 节点池包含 DSH-{id} / DSH-PRE-{id} 重名节点时自动去重防策略组冲突', async () => {
      const { store } = createSandboxStore();
      const nodes = buildClashProxyNodes(
        [
          { name: 'DSH-ch1', type: 'ss', server: '1.1.1.1', port: 443, cipher: 'aes-256-gcm', password: 'p' },
          { name: 'DSH-PRE-ch1', type: 'ss', server: '1.1.1.2', port: 443, cipher: 'aes-256-gcm', password: 'p' },
        ],
        'link',
      );
      const cfg = await store.updateConfig((d) => {
        d.clashProxies = nodes;
        d.vpnChannels = [
          {
            id: 'ch1',
            index: 1,
            name: '通道1',
            enabled: true,
            listenHost: '127.0.0.2',
            listenPort: 17892,
            selectedNodeName: 'DSH-ch1 #2',
            fallbackNodeNames: [],
            autoRegionFallback: false,
            autoFailoverEnabled: true,
            failoverThreshold: 3,
          },
        ];
      });

      const doc = buildMihomoConfigObject(cfg, {
        apiHost: '127.0.0.1',
        apiPort: 19098,
        secret: 's',
      });
      const proxyNames = new Set((doc.proxies as Array<{ name: string }>).map((p) => p.name));
      const groupNames = new Set((doc['proxy-groups'] as Array<{ name: string }>).map((g) => g.name));
      expect(proxyNames.has('DSH-ch1')).toBe(false);
      expect(proxyNames.has('DSH-PRE-ch1')).toBe(false);
      expect(proxyNames.has('DSH-ch1 #2')).toBe(true);
      expect(groupNames.has('DSH-ch1')).toBe(true);
    });

    it('SHA256 匹配但载荷为损坏 ZIP 时应抛出 MihomoError(MIHOMO_ERROR)、保留既有内核且零临时文件残留', async () => {
      const { sandboxDir, store } = createSandboxStore();
      const binDir = path.join(sandboxDir, 'bin');
      fs.mkdirSync(binDir, { recursive: true });
      const targetExe = path.join(binDir, 'mihomo.exe');
      fs.writeFileSync(targetExe, 'EXISTING-VALID-CORE', 'utf8');

      const badZipBuf = Buffer.from('CORRUPTED_NOT_A_ZIP', 'utf8');
      const badSha = createHash('sha256').update(badZipBuf).digest('hex');

      const fetchFn = async (input: string | URL) => {
        if (String(input).includes('api.github.com')) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.19.40',
              assets: [
                {
                  name: 'mihomo-windows-amd64-v3-v1.19.40.zip',
                  browser_download_url: 'https://github.com/x/y/v3.zip',
                  digest: `sha256:${badSha}`,
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(new Uint8Array(badZipBuf), {
          status: 200,
          headers: { 'content-length': String(badZipBuf.byteLength) },
        });
      };

      const mgr = new MihomoManager(store, {
        fetchFn: fetchFn as unknown as typeof undiciFetch,
      });
      activeManagers.push(mgr);

      const stages: DownloadProgress['stage'][] = [];
      await expect(
        mgr.downloadOfficialMihomo({
          onProgress: (p) => stages.push(p.stage),
        }),
      ).rejects.toSatisfy(
        (err: unknown) => err instanceof MihomoError && err.code === 'MIHOMO_ERROR',
      );

      expect(stages).toContain('resolving');
      expect(stages).toContain('verifying');
      expect(stages).toContain('extracting');
      expect(stages[stages.length - 1]).toBe('error');
      expect(fs.readFileSync(targetExe, 'utf8')).toBe('EXISTING-VALID-CORE');
      expect(fs.readdirSync(binDir)).toEqual(['mihomo.exe']);
    });

    it('ZIP 与 SHA256 合法但新 .exe 无法通过 -v 校验时应抛出 MihomoError(MIHOMO_ERROR)、100% 保留既有内核且零临时文件残留', async () => {
      const { sandboxDir, store } = createSandboxStore();
      const binDir = path.join(sandboxDir, 'bin');
      fs.mkdirSync(binDir, { recursive: true });
      const targetExe = path.join(binDir, 'mihomo.exe');
      const existingBytes = Buffer.from('OLD_WORKING_MIHOMO_BINARY_V1', 'utf8');
      fs.writeFileSync(targetExe, existingBytes);

      const { zipBuf, sha256 } = makeFakeZipBuffer(
        'mihomo-windows-amd64-v3.exe',
        'CORRUPT_NON_RUNNABLE_EXE',
      );

      const fetchFn = async (input: string | URL) => {
        if (String(input).includes('api.github.com')) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.19.41',
              assets: [
                {
                  name: 'mihomo-windows-amd64-v3-v1.19.41.zip',
                  browser_download_url: 'https://github.com/x/y/v3.zip',
                  digest: `sha256:${sha256}`,
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(new Uint8Array(zipBuf), {
          status: 200,
          headers: { 'content-length': String(zipBuf.byteLength) },
        });
      };

      const verifiedPaths: string[] = [];
      const mgr = new MihomoManager(store, {
        fetchFn: fetchFn as unknown as typeof undiciFetch,
        execFileFn: async (file) => {
          verifiedPaths.push(file);
          throw new Error('spawn EBADF / invalid executable');
        },
      });
      activeManagers.push(mgr);

      await expect(mgr.downloadOfficialMihomo()).rejects.toSatisfy(
        (err: unknown) => err instanceof MihomoError && err.code === 'MIHOMO_ERROR',
      );

      // 必须在临时 .exe 上完成 -v 校验，不得提前覆写既有 targetExe
      expect(verifiedPaths.some((p) => p.endsWith('.exe') && path.resolve(p) !== path.resolve(targetExe))).toBe(true);
      expect(Buffer.compare(fs.readFileSync(targetExe), existingBytes)).toBe(0);
      expect(fs.readdirSync(binDir)).toEqual(['mihomo.exe']);
    });
  });
});
