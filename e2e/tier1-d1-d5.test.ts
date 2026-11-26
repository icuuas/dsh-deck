/**
 * DSH Deck 端到端不透明盒测试 — Tier 1（D1–D5 核心功能覆盖，共 25 条）
 *
 * 覆盖范围：
 * - D1（T1-D1-01 ~ T1-D1-05）：VPN 9 协议分享链接、YAML 节点清洗、4 格式订阅导入与刷新删除、Clash Verge 只读导入
 * - D2（T1-D2-01 ~ T1-D2-05）：Mihomo 内核探测与配置、官方下载与 SHA256 校验、多通道独立端口转发、热切换与延迟测速
 * - D3（T1-D3-01 ~ T1-D3-05）：住宅落地代理脱敏、dialer-proxy 三段式链式转发、多通道复用、连通性探测与动态解绑
 * - D4（T1-D4-01 ~ T1-D4-05）：4 源出口探测聚合、warn/strict 防撞护栏、一键非碰撞备选与掉线/同地区切备
 * - D5（T1-D5-01 ~ T1-D5-05）：多上游供应商 CRUD 与请求头、Key 池脱敏启停读取、闪电查额度、批量探测与状态重置
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type {
  AppConfig,
  EgressProbeResult,
  RuntimeState,
  VpnChannel,
} from '@shared/types';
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
  type E2ESandbox,
  type ElectronDeckDriver,
  httpRequestViaProxy,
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

/** 初始化完全隔离的应用配置（动态 Mihomo API 端口、本地测速 URL 与沙箱主端路径） */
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

/** 创建带固定结构节点的 Clash YAML 文本 */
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

describe('Tier 1 — D1–D5 核心功能端到端测试（25 条）', () => {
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

  // ==================== D1：VPN 9 协议链接、YAML 与订阅导入 ====================

  it('T1-D1-01：9 协议批量分享链接解析并持久化到节点池', async () => {
    const sandbox = await registerSandbox('t1-d1-01');
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const vmessPayload = Buffer.from(
      JSON.stringify({
        v: '2',
        ps: 'N-VMess',
        add: '198.51.100.12',
        port: 443,
        id: 'b831381d-6324-4d53-ad4f-8cda48b30812',
        aid: 0,
        net: 'ws',
        type: 'none',
        host: 'ws.example.com',
        path: '/ws',
        tls: 'tls',
      }),
      'utf8',
    ).toString('base64');

    const ssSip002Auth = Buffer.from('aes-256-gcm:ssPass1', 'utf8').toString('base64');
    const ssLegacyAuth = Buffer.from(
      'chacha20-ietf-poly1305:ssPass2@198.51.100.15:8389',
      'utf8',
    ).toString('base64');

    const input = [
      'vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.11:443?security=reality&sni=example.com&fp=chrome&pbk=pubKeyTest123&sid=abcd&flow=xtls-rprx-vision&type=tcp#N-VLESS',
      `vmess://${vmessPayload}`,
      'trojan://trPass123@198.51.100.13:443?sni=tr.example.com&type=grpc&serviceName=trGrpc#N-Trojan',
      `ss://${ssSip002Auth}@198.51.100.14:8388#N-SS-SIP002`,
      `ss://${ssLegacyAuth}#N-SS-Legacy`,
      'hysteria2://hyPass@198.51.100.16:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&upmbps=100&downmbps=200#N-HY2',
      'hy2://hy2Pass@198.51.100.17:8443?insecure=1#N-HY2-Alias',
      'anytls://anyPass@198.51.100.18:443?sni=any.example.com&fp=firefox#N-AnyTLS',
      'tuic://b831381d-6324-4d53-ad4f-8cda48b30819:tuicPass@198.51.100.19:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3#N-TUIC',
      'socks5://sUser:sPass@198.51.100.20:1080#N-SOCKS5',
      'http://hUser:hPass@198.51.100.21:8080#N-HTTP',
    ].join('\n');

    const res = await driver.invokeOk('vpn:parseShareLinks', { input, saveToPool: true });
    expect(res.errors).toEqual([]);
    expect(res.parsed.length).toBe(11);
    expect(res.added.length).toBe(11);

    const byName = new Map(res.added.map((n) => [n.name, n]));
    const vless = byName.get('N-VLESS');
    expect(vless?.type).toBe('vless');
    expect(vless?.server).toBe('198.51.100.11');
    expect(vless?.port).toBe(443);
    expect(vless?.raw.uuid).toBe('b831381d-6324-4d53-ad4f-8cda48b30811');
    expect(vless?.raw.tls).toBe(true);
    expect(vless?.raw.servername).toBe('example.com');
    expect(vless?.raw['client-fingerprint']).toBe('chrome');
    expect(vless?.raw['reality-opts']?.['public-key']).toBe('pubKeyTest123');
    expect(vless?.raw['reality-opts']?.['short-id']).toBe('abcd');
    expect(vless?.raw.flow).toBe('xtls-rprx-vision');

    const vmess = byName.get('N-VMess');
    expect(vmess?.type).toBe('vmess');
    expect(vmess?.server).toBe('198.51.100.12');
    expect(vmess?.port).toBe(443);
    expect(vmess?.raw.uuid).toBe('b831381d-6324-4d53-ad4f-8cda48b30812');
    expect(vmess?.raw.tls).toBe(true);
    expect(vmess?.raw.servername).toBe('ws.example.com');
    expect(vmess?.raw['ws-opts']?.path).toBe('/ws');

    const trojan = byName.get('N-Trojan');
    expect(trojan?.type).toBe('trojan');
    expect(trojan?.server).toBe('198.51.100.13');
    expect(trojan?.port).toBe(443);
    expect(trojan?.raw.password).toBe('trPass123');
    expect(trojan?.raw.sni).toBe('tr.example.com');
    expect(trojan?.raw['grpc-opts']?.['grpc-service-name']).toBe('trGrpc');

    const ssSip = byName.get('N-SS-SIP002');
    expect(ssSip?.type).toBe('ss');
    expect(ssSip?.server).toBe('198.51.100.14');
    expect(ssSip?.port).toBe(8388);
    expect(ssSip?.raw.cipher).toBe('aes-256-gcm');
    expect(ssSip?.raw.password).toBe('ssPass1');

    const ssLegacy = byName.get('N-SS-Legacy');
    expect(ssLegacy?.type).toBe('ss');
    expect(ssLegacy?.server).toBe('198.51.100.15');
    expect(ssLegacy?.port).toBe(8389);
    expect(ssLegacy?.raw.cipher).toBe('chacha20-ietf-poly1305');
    expect(ssLegacy?.raw.password).toBe('ssPass2');

    const hy2 = byName.get('N-HY2');
    expect(hy2?.type).toBe('hysteria2');
    expect(hy2?.server).toBe('198.51.100.16');
    expect(hy2?.port).toBe(443);
    expect(hy2?.raw.password).toBe('hyPass');
    expect(hy2?.raw.sni).toBe('hy.example.com');
    expect(hy2?.raw.obfs).toBe('salamander');
    expect(hy2?.raw['obfs-password']).toBe('obfspw');
    expect(hy2?.raw.up).toBe('100 Mbps');
    expect(hy2?.raw.down).toBe('200 Mbps');

    const hy2Alias = byName.get('N-HY2-Alias');
    expect(hy2Alias?.type).toBe('hysteria2');
    expect(hy2Alias?.server).toBe('198.51.100.17');
    expect(hy2Alias?.port).toBe(8443);
    expect(hy2Alias?.raw.password).toBe('hy2Pass');
    expect(hy2Alias?.raw['skip-cert-verify']).toBe(true);

    const anytls = byName.get('N-AnyTLS');
    expect(anytls?.type).toBe('anytls');
    expect(anytls?.server).toBe('198.51.100.18');
    expect(anytls?.port).toBe(443);
    expect(anytls?.raw.password).toBe('anyPass');
    expect(anytls?.raw.sni).toBe('any.example.com');
    expect(anytls?.raw['client-fingerprint']).toBe('firefox');

    const tuic = byName.get('N-TUIC');
    expect(tuic?.type).toBe('tuic');
    expect(tuic?.server).toBe('198.51.100.19');
    expect(tuic?.port).toBe(443);
    expect(tuic?.raw.uuid).toBe('b831381d-6324-4d53-ad4f-8cda48b30819');
    expect(tuic?.raw.password).toBe('tuicPass');
    expect(tuic?.raw['congestion-controller']).toBe('bbr');
    expect(tuic?.raw['udp-relay-mode']).toBe('native');
    expect(tuic?.raw.alpn).toEqual(['h3']);

    const socks5 = byName.get('N-SOCKS5');
    expect(socks5?.type).toBe('socks5');
    expect(socks5?.server).toBe('198.51.100.20');
    expect(socks5?.port).toBe(1080);
    expect(socks5?.raw.username).toBe('sUser');
    expect(socks5?.raw.password).toBe('sPass');

    const httpNode = byName.get('N-HTTP');
    expect(httpNode?.type).toBe('http');
    expect(httpNode?.server).toBe('198.51.100.21');
    expect(httpNode?.port).toBe(8080);
    expect(httpNode?.raw.username).toBe('hUser');
    expect(httpNode?.raw.password).toBe('hPass');

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.clashProxies.length).toBe(11);

    const cfgPath = path.join(sandbox.dataDir, 'config.json');
    const savedCfg = await waitForCondition(() => {
      if (!fs.existsSync(cfgPath)) return null;
      const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as AppConfig;
      return parsed.clashProxies.length === 11 ? parsed : null;
    });
    expect(savedCfg.clashProxies.length).toBe(11);

    const savedByName = new Map(savedCfg.clashProxies.map((n) => [n.name, n]));
    expect(savedByName.get('N-VLESS')?.raw['reality-opts']?.['public-key']).toBe('pubKeyTest123');
    expect(savedByName.get('N-VMess')?.raw['ws-opts']?.path).toBe('/ws');
    expect(savedByName.get('N-Trojan')?.raw['grpc-opts']?.['grpc-service-name']).toBe('trGrpc');
    expect(savedByName.get('N-SS-SIP002')?.server).toBe('198.51.100.14');
    expect(savedByName.get('N-SS-SIP002')?.port).toBe(8388);
    expect(savedByName.get('N-SS-SIP002')?.raw.cipher).toBe('aes-256-gcm');
    expect(savedByName.get('N-SS-SIP002')?.raw.password).toBe('ssPass1');
    expect(savedByName.get('N-SS-Legacy')?.server).toBe('198.51.100.15');
    expect(savedByName.get('N-SS-Legacy')?.port).toBe(8389);
    expect(savedByName.get('N-SS-Legacy')?.raw.cipher).toBe('chacha20-ietf-poly1305');
    expect(savedByName.get('N-SS-Legacy')?.raw.password).toBe('ssPass2');
    expect(savedByName.get('N-HY2')?.server).toBe('198.51.100.16');
    expect(savedByName.get('N-HY2')?.port).toBe(443);
    expect(savedByName.get('N-HY2')?.raw.password).toBe('hyPass');
    expect(savedByName.get('N-HY2')?.raw.obfs).toBe('salamander');
    expect(savedByName.get('N-HY2')?.raw['obfs-password']).toBe('obfspw');
    expect(savedByName.get('N-HY2-Alias')?.server).toBe('198.51.100.17');
    expect(savedByName.get('N-HY2-Alias')?.port).toBe(8443);
    expect(savedByName.get('N-HY2-Alias')?.raw['skip-cert-verify']).toBe(true);
    expect(savedByName.get('N-AnyTLS')?.server).toBe('198.51.100.18');
    expect(savedByName.get('N-AnyTLS')?.port).toBe(443);
    expect(savedByName.get('N-AnyTLS')?.raw.password).toBe('anyPass');
    expect(savedByName.get('N-AnyTLS')?.raw['client-fingerprint']).toBe('firefox');
    expect(savedByName.get('N-TUIC')?.server).toBe('198.51.100.19');
    expect(savedByName.get('N-TUIC')?.raw['congestion-controller']).toBe('bbr');
    expect(savedByName.get('N-SOCKS5')?.server).toBe('198.51.100.20');
    expect(savedByName.get('N-SOCKS5')?.port).toBe(1080);
    expect(savedByName.get('N-SOCKS5')?.raw.username).toBe('sUser');
    expect(savedByName.get('N-SOCKS5')?.raw.password).toBe('sPass');
    expect(savedByName.get('N-HTTP')?.server).toBe('198.51.100.21');
    expect(savedByName.get('N-HTTP')?.port).toBe(8080);
    expect(savedByName.get('N-HTTP')?.raw.username).toBe('hUser');
    expect(savedByName.get('N-HTTP')?.raw.password).toBe('hPass');
  });

  it('T1-D1-02：Clash YAML 节点片段导入时剥离危险字段并保留传输层配置', async () => {
    const sandbox = await registerSandbox('t1-d1-02');
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const yamlText = [
      'proxies:',
      '  - name: Yaml-VLESS',
      '    type: vless',
      '    server: 198.51.100.31',
      '    port: 443',
      '    uuid: b831381d-6324-4d53-ad4f-8cda48b30811',
      '    tls: true',
      '    dialer-proxy: EvilHop',
      '    interface-name: eth0',
      '    routing-mark: 255',
      '    reality-opts:',
      '      public-key: pubKeyYaml',
      '      short-id: ab12',
      '  - name: Yaml-VMess',
      '    type: vmess',
      '    server: 198.51.100.32',
      '    port: 443',
      '    uuid: b831381d-6324-4d53-ad4f-8cda48b30812',
      '    alterId: 0',
      '    cipher: auto',
      '    network: ws',
      '    dialer-proxy: EvilHop2',
      '    ws-opts:',
      '      path: /v2ws',
      '  - name: Yaml-Trojan',
      '    type: trojan',
      '    server: 198.51.100.33',
      '    port: 443',
      '    password: trSecret',
      '    network: grpc',
      '    routing-mark: 999',
      '    grpc-opts:',
      '      grpc-service-name: grpcSvc',
      '',
    ].join('\n');

    const res = await driver.invokeOk('vpn:parseYamlNodes', { yamlText, saveToPool: true });
    expect(res.errors).toEqual([]);
    expect(res.parsed.length).toBe(3);
    expect(res.added.length).toBe(3);

    for (const node of res.added) {
      expect('dialer-proxy' in node.raw).toBe(false);
      expect('interface-name' in node.raw).toBe(false);
      expect('routing-mark' in node.raw).toBe(false);
    }

    const overview = await driver.invokeOk('app:getOverview');
    const byName = new Map(overview.clashProxies.map((n) => [n.name, n]));
    expect(byName.get('Yaml-VLESS')?.raw['reality-opts']?.['public-key']).toBe('pubKeyYaml');
    expect(byName.get('Yaml-VMess')?.raw['ws-opts']?.path).toBe('/v2ws');
    expect(byName.get('Yaml-Trojan')?.raw['grpc-opts']?.['grpc-service-name']).toBe('grpcSvc');
    for (const node of overview.clashProxies) {
      expect('dialer-proxy' in node.raw).toBe(false);
      expect('interface-name' in node.raw).toBe(false);
      expect('routing-mark' in node.raw).toBe(false);
    }
  });

  it('T1-D1-03：远程订阅 4 种格式识别、提示节点过滤、UA 与流量头解析', async () => {
    const sandbox = await registerSandbox('t1-d1-03');
    const subSrv = await createMockSubscriptionServer(sandbox);

    subSrv.setRoute('/clash-yaml', {
      body: [
        'proxies:',
        '  - name: 剩余流量：999 GB',
        '    type: socks5',
        '    server: 127.0.0.1',
        '    port: 1080',
        '  - name: YamlSub-HK',
        '    type: socks5',
        '    server: 198.51.100.41',
        '    port: 1080',
        '  - name: YamlSub-JP',
        '    type: http',
        '    server: 198.51.100.42',
        '    port: 8080',
      ].join('\n'),
      userInfo: { upload: 100, download: 200, total: 10000, expire: 1893456000 },
      profileUpdateIntervalHours: 12,
      headers: { 'content-disposition': 'attachment; filename="MySub.yaml"' },
    });

    subSrv.setRoute('/base64-yaml', {
      base64: true,
      body: [
        'proxies:',
        '  - name: 套餐到期：2099-01-01',
        '    type: socks5',
        '    server: 127.0.0.1',
        '    port: 1080',
        '  - name: B64Yaml-SG',
        '    type: socks5',
        '    server: 198.51.100.43',
        '    port: 1080',
        '  - name: B64Yaml-US',
        '    type: http',
        '    server: 198.51.100.44',
        '    port: 8080',
      ].join('\n'),
    });

    subSrv.setRoute('/base64-links', {
      base64: true,
      body: [
        'socks5://127.0.0.1:1080#官网：https://example.invalid',
        'socks5://198.51.100.45:1080#B64Link-1',
        'http://198.51.100.46:8080#B64Link-2',
      ].join('\n'),
    });

    subSrv.setRoute('/plain-links', {
      body: [
        'socks5://127.0.0.1:1080#Traffic: 100GB',
        'socks5://198.51.100.47:1080#Plain-1',
        'http://198.51.100.48:8080#Plain-2',
      ].join('\n'),
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const r1 = await driver.invokeOk('vpn:addSubscription', {
      url: subSrv.url('/clash-yaml'),
      userAgent: 'CustomDeckUA/1.0',
    });
    expect(r1.errors).toEqual([]);
    expect(r1.nodeCount).toBe(2);
    expect(r1.subscription.name).toBe('MySub.yaml');
    expect(r1.subscription.autoUpdateHours).toBe(12);
    expect(r1.subscription.userInfo).toEqual({
      upload: 100,
      download: 200,
      total: 10000,
      expire: 1893456000,
    });

    const r2 = await driver.invokeOk('vpn:addSubscription', {
      name: 'Sub-B64-Yaml',
      url: subSrv.url('/base64-yaml'),
      userAgent: 'CustomDeckUA/1.0',
    });
    const r3 = await driver.invokeOk('vpn:addSubscription', {
      name: 'Sub-B64-Links',
      url: subSrv.url('/base64-links'),
      userAgent: 'CustomDeckUA/1.0',
    });
    const r4 = await driver.invokeOk('vpn:addSubscription', {
      name: 'Sub-Plain',
      url: subSrv.url('/plain-links'),
      userAgent: 'CustomDeckUA/1.0',
    });

    expect(r2.nodeCount).toBe(2);
    expect(r3.nodeCount).toBe(2);
    expect(r4.nodeCount).toBe(2);

    const reqs = subSrv.getRequests();
    expect(reqs.length).toBe(4);
    for (const req of reqs) {
      expect(req.userAgent).toBe('CustomDeckUA/1.0');
    }

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.clashProxies.length).toBe(8);
    const actualNames = overview.clashProxies.map((n) => n.name).sort();
    expect(actualNames).toEqual([
      'B64Link-1',
      'B64Link-2',
      'B64Yaml-SG',
      'B64Yaml-US',
      'Plain-1',
      'Plain-2',
      'YamlSub-HK',
      'YamlSub-JP',
    ]);
    for (const infoName of [
      '剩余流量：999 GB',
      '套餐到期：2099-01-01',
      '官网：https://example.invalid',
      'Traffic: 100GB',
    ]) {
      expect(actualNames).not.toContain(infoName);
    }
  });

  it('T1-D1-04：订阅刷新同步新增淘汰节点与删除订阅清理关联节点', async () => {
    const sandbox = await registerSandbox('t1-d1-04');
    const subSrv = await createMockSubscriptionServer(sandbox);

    subSrv.setRoute('/sub', {
      body: [
        'socks5://198.51.100.51:1080#SubNode-A',
        'socks5://198.51.100.52:1080#SubNode-B',
        'socks5://198.51.100.53:1080#SubNode-C',
      ].join('\n'),
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    const added = await driver.invokeOk('vpn:addSubscription', {
      name: 'RefreshSub',
      url: subSrv.url('/sub'),
    });
    expect(added.nodeCount).toBe(3);

    // 变更远端订阅节点列表为 B 与 D
    subSrv.setRoute('/sub', {
      body: [
        'socks5://198.51.100.52:1080#SubNode-B',
        'socks5://198.51.100.54:1080#SubNode-D',
      ].join('\n'),
    });

    const refreshed = await driver.invokeOk('vpn:refreshSubscription', added.subscription.id);
    expect(refreshed.nodeCount).toBe(2);

    const afterRefresh = await driver.invokeOk('app:getOverview');
    const subNodeNames = afterRefresh.clashProxies
      .filter((n) => n.subscriptionId === added.subscription.id)
      .map((n) => n.name)
      .sort();
    expect(subNodeNames).toEqual(['SubNode-B', 'SubNode-D']);

    const delRes = await driver.invokeOk('vpn:deleteSubscription', {
      id: added.subscription.id,
      removeNodes: true,
    });
    expect(delRes.deleted).toBe(true);

    const afterDel = await driver.invokeOk('app:getOverview');
    expect(afterDel.subscriptions.some((s) => s.id === added.subscription.id)).toBe(false);
    expect(afterDel.clashProxies.some((n) => n.subscriptionId === added.subscription.id)).toBe(
      false,
    );
  });

  it('T1-D1-05：只读导入 Clash Verge Rev 节点且原配置文件零改动', async () => {
    const sandbox = await registerSandbox('t1-d1-05');
    const seeded = sandbox.seedClashVergeProfiles();
    const profilesHashBefore = sha256File(seeded.profilesYamlPath);
    const profilesMtimeBefore = fs.statSync(seeded.profilesYamlPath).mtimeMs;
    const selectedHashBefore = sha256File(seeded.selectedProfilePath);
    const selectedMtimeBefore = fs.statSync(seeded.selectedProfilePath).mtimeMs;

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    const res = await driver.invokeOk('vpn:importLocalClient', {
      client: 'clash-verge-rev',
      saveToPool: true,
    });

    expect(res.result.client).toBe('clash-verge-rev');
    expect(res.result.filteredInfoCount).toBe(2);
    expect(res.added.map((n) => n.name)).toEqual(['Mock-HK-Node-01', 'Mock-JP-Node-02']);
    expect(path.resolve(res.result.sourcePath)).toBe(path.resolve(seeded.selectedProfilePath));

    expect(sha256File(seeded.profilesYamlPath)).toBe(profilesHashBefore);
    expect(fs.statSync(seeded.profilesYamlPath).mtimeMs).toBe(profilesMtimeBefore);
    expect(sha256File(seeded.selectedProfilePath)).toBe(selectedHashBefore);
    expect(fs.statSync(seeded.selectedProfilePath).mtimeMs).toBe(selectedMtimeBefore);
  });

  // ==================== D2：Mihomo 内核探测/下载、独立多端口与热切测速 ====================

  it('T1-D2-01：Mihomo 内核路径手配生效与 PATH 回退自动探测', async () => {
    const sandbox = await registerSandbox('t1-d2-01');
    const fakeMihomo = createFakeMihomoBinary(sandbox, {
      exeFileName: 'mihomo.exe',
      version: 'v1.19.11-fake',
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: {
        PATH: `${sandbox.binDir};${process.env.PATH ?? process.env.Path ?? ''}`,
      },
    });

    await driver.invokeOk('app:updateSettings', {
      paths: {
        autoDetectMihomo: false,
        autoDetectDsh: false,
        mihomoExe: fakeMihomo.exePath,
        primaryDshHome: sandbox.primaryDshHome,
        primaryUserDataDir: sandbox.primaryUserDataDir,
      },
    });

    const cfgDetect = await driver.invokeOk('mihomo:detect');
    expect(cfgDetect.found).toBe(true);
    expect(cfgDetect.source).toBe('config');
    expect(path.resolve(cfgDetect.exePath)).toBe(path.resolve(fakeMihomo.exePath));
    expect(cfgDetect.version).toContain('v1.19.11-fake');

    // 清空手配路径后应回退命中沙箱 PATH 中的 mihomo.exe
    await driver.invokeOk('app:updateSettings', { paths: { mihomoExe: '' } });
    const pathDetect = await driver.invokeOk('mihomo:detect');
    expect(pathDetect.found).toBe(true);
    expect(pathDetect.source).toBe('path');
    expect(path.resolve(pathDetect.exePath)).toBe(path.resolve(fakeMihomo.exePath));
    expect(pathDetect.version).toContain('v1.19.11-fake');
  });

  it(
    'T1-D2-02：从 GitHub Release 下载 Mihomo、校验 SHA256 并推送进度事件',
    { timeout: 60000 },
    async () => {
      const sandbox = await registerSandbox('t1-d2-02');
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

      const driver = await launchTrackedDriver(sandbox, {
        headless: true,
        extraEnv: {
          DSH_DECK_MIHOMO_RELEASE_URLS: buildMihomoReleaseUrlsEnv(ghSrv),
        },
      });
      await initIsolatedSettings(driver, sandbox, { mihomoExe: '' });

      const events = await driver.subscribeEvents();
      const dlRes = await driver.invokeOk('mihomo:downloadOfficial', {
        variant: 'v3',
      });

      expect(ghSrv.getRequests().length).toBeGreaterThan(0);
      expect(path.resolve(dlRes.path)).toBe(
        path.resolve(path.join(sandbox.dataDir, 'bin', 'mihomo.exe')),
      );
      expect(fs.existsSync(dlRes.path)).toBe(true);
      expect(dlRes.version).toContain('v1.19.11');
      expect(dlRes.sha256).toBe(ghSrv.getAssetSha256(assetName));

      const collected = await events.getEvents();
      const stages = collected.downloadProgress.map((p) => p.stage);
      expect(stages).toContain('resolving');
      expect(stages).toContain('downloading');
      expect(stages).toContain('verifying');
      expect(stages).toContain('extracting');
      expect(stages).toContain('done');

      const overview = await driver.invokeOk('app:getOverview');
      expect(path.resolve(overview.paths.mihomoExe)).toBe(path.resolve(dlRes.path));
    },
  );

  it('T1-D2-03：单副核多通道独立本地端口监听与流量隔离转发', async () => {
    const sandbox = await registerSandbox('t1-d2-03');
    const usedPorts = new Set<number>();
    const targetSrv = await startLocalTargetServer(sandbox, 'multi-port-ok');
    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({ name: 'd2-p1' });
    const p2 = await proxyCluster.createSocks5Proxy({ name: 'd2-p2' });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'Node1', type: 'http', server: p1.host, port: p1.port },
        { name: 'Node2', type: 'socks5', server: p2.host, port: p2.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);

    await driver.invokeOk('vpn:upsertChannel', {
      name: 'CH-1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'Node1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    await driver.invokeOk('vpn:upsertChannel', {
      name: 'CH-2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'Node2',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    const startStatus = await driver.invokeOk('mihomo:start');
    expect(startStatus.running).toBe(true);
    expect(startStatus.pid).toBeGreaterThan(0);

    const [res1, res2] = await Promise.all([
      httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url),
      httpRequestViaProxy(`http://127.0.0.3:${port2}`, targetSrv.url),
    ]);
    expect(res1.statusCode).toBe(200);
    expect(res1.body).toBe('multi-port-ok');
    expect(res2.statusCode).toBe(200);
    expect(res2.body).toBe('multi-port-ok');

    expect(p1.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(p2.getStats().connections).toBeGreaterThanOrEqual(1);
    const snap = fakeMihomo.readSnapshot();
    expect(snap?.listeners.length).toBe(2);
  });

  it('T1-D2-04：通道节点毫秒级热切换（保持副核 PID 不重启并切换出站）', async () => {
    const sandbox = await registerSandbox('t1-d2-04');
    const usedPorts = new Set<number>();
    const targetSrv = await startLocalTargetServer(sandbox, 'hot-switch-ok');
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 'hs-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.101', countryCode: 'HK' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 'hs-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.102', countryCode: 'JP' } },
    });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'Node1', type: 'http', server: p1.host, port: p1.port },
        { name: 'Node2', type: 'http', server: p2.host, port: p2.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'HS-CH1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'Node1',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    const startRes = await driver.invokeOk('mihomo:start');
    const pidBefore = startRes.pid!;
    expect(pidBefore).toBeGreaterThan(0);

    const r1 = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(r1.statusCode).toBe(200);
    expect(p1.getStats().connections).toBe(1);
    expect(p2.getStats().connections).toBe(0);

    p1.resetStats();
    p2.resetStats();

    const switchStartedAt = Date.now();
    await driver.invokeOk('vpn:selectChannelNode', {
      channelId: ch1.id,
      nodeName: 'Node2',
    });
    const elapsedMs = Date.now() - switchStartedAt;
    expect(elapsedMs).toBeLessThan(1000);

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.mihomo.running).toBe(true);
    expect(overview.mihomo.pid).toBe(pidBefore);
    expect(fakeMihomo.readSnapshot()?.selectedNodes[`DSH-${ch1.id}`]).toBe('Node2');

    const r2 = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(r2.statusCode).toBe(200);
    expect(p2.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(p1.getStats().connections).toBe(0);
  });

  it('T1-D2-05：单节点延迟测速与批量延迟测速及持久化更新', async () => {
    const sandbox = await registerSandbox('t1-d2-05');
    const usedPorts = new Set<number>();
    const proxyCluster = createMockProxyCluster(sandbox);
    const pFast = await proxyCluster.createHttpProxy({ name: 'fast-p', delayMs: 10 });
    const pSlow = await proxyCluster.createHttpProxy({ name: 'slow-p', delayMs: 120 });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'NodeFast', type: 'http', server: pFast.host, port: pFast.port },
        { name: 'NodeSlow', type: 'http', server: pSlow.host, port: pSlow.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Delay-CH',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'NodeFast',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');

    const singleRes = await driver.invokeOk('vpn:testNodeDelay', {
      nodeName: 'NodeFast',
      channelId: ch1.id,
    });
    expect(singleRes.nodeName).toBe('NodeFast');
    expect(singleRes.delayMs).toBeGreaterThan(0);

    const allRes = await driver.invokeOk('vpn:testAllNodesDelay', {});
    expect(allRes.length).toBe(2);
    const fastItem = allRes.find((x) => x.nodeName === 'NodeFast');
    const slowItem = allRes.find((x) => x.nodeName === 'NodeSlow');
    expect(fastItem?.delayMs).toBeGreaterThan(0);
    expect(slowItem?.delayMs).toBeGreaterThan(0);
    expect(slowItem!.delayMs!).toBeGreaterThan(fastItem!.delayMs!);
    expect(pFast.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(pSlow.getStats().connections).toBeGreaterThanOrEqual(1);

    const overview = await driver.invokeOk('app:getOverview');
    for (const node of overview.clashProxies) {
      expect(node.lastDelayMs).toBeGreaterThan(0);
      expect(node.lastTestedAt).toBeGreaterThan(0);
    }
  });

  // ==================== D3：真实 dialer-proxy 链式住宅落地代理 ====================

  it('T1-D3-01：住宅落地代理增改查、密码脱敏与按需明文读取', async () => {
    const sandbox = await registerSandbox('t1-d3-01');
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const r1 = await driver.invokeOk('residential:upsert', {
      name: '住宅S5',
      protocol: 'socks5',
      host: '127.0.0.1',
      port: 24001,
      username: 'u1',
      password: 'secret-pass-1',
    });
    const r2 = await driver.invokeOk('residential:upsert', {
      name: '住宅HTTP',
      protocol: 'http',
      host: '127.0.0.1',
      port: 24002,
    });

    expect('password' in r1).toBe(false);
    expect(r1.hasPassword).toBe(true);
    expect(r2.hasPassword).toBe(false);

    // 编辑态传入空密码不应覆盖清空已有密码
    const r1Updated = await driver.invokeOk('residential:upsert', {
      id: r1.id,
      name: '住宅S5-已更新',
      protocol: 'socks5',
      host: '127.0.0.1',
      port: 24001,
      username: 'u1',
      password: '',
    });
    expect(r1Updated.name).toBe('住宅S5-已更新');
    expect(r1Updated.hasPassword).toBe(true);

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.residentialProxies.length).toBe(2);
    expect(JSON.stringify(overview)).not.toContain('secret-pass-1');

    const revealed = await driver.invokeOk('residential:revealPassword', r1.id);
    expect(revealed.password).toBe('secret-pass-1');
  });

  it('T1-D3-02：dialer-proxy 三段式 YAML 生成与双跳转发实测', async () => {
    const sandbox = await registerSandbox('t1-d3-02');
    const usedPorts = new Set<number>();
    const targetSrv = await startLocalTargetServer(sandbox, 'chain-ok');
    const proxyCluster = createMockProxyCluster(sandbox);
    const frontProxy = await proxyCluster.createHttpProxy({ name: 'chain-front' });
    const exitProxy = await proxyCluster.createSocks5Proxy({
      name: 'chain-exit',
      username: 'resU',
      password: 'resP',
    });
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
      name: 'ExitRes',
      protocol: 'socks5',
      host: exitProxy.host,
      port: exitProxy.port,
      username: 'resU',
      password: 'resP',
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Chain-CH1',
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
    const resp = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(resp.statusCode).toBe(200);
    expect(resp.body).toBe('chain-ok');

    const snap = fakeMihomo.readSnapshot();
    expect(snap).not.toBeNull();
    const proxies = (snap!.config.proxies as Array<Record<string, unknown>>) ?? [];
    const groups = (snap!.config['proxy-groups'] as Array<Record<string, unknown>>) ?? [];
    const exitNode = proxies.find((p) => p.name === `DSH-EXIT-${ch1.id}`);
    expect(exitNode).toBeDefined();
    expect(exitNode?.['dialer-proxy']).toBe(`DSH-PRE-${ch1.id}`);
    expect(exitNode?.username).toBe('resU');
    expect(exitNode?.password).toBe('resP');

    const preGroup = groups.find((g) => g.name === `DSH-PRE-${ch1.id}`);
    const mainGroup = groups.find((g) => g.name === `DSH-${ch1.id}`);
    expect(preGroup?.proxies).toEqual(['FrontN']);
    expect(mainGroup?.proxies).toEqual([`DSH-EXIT-${ch1.id}`]);

    expect(frontProxy.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(frontProxy.getStats().connectTargets).toContain(`${exitProxy.host}:${exitProxy.port}`);
    expect(exitProxy.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitProxy.getStats().authFailures).toBe(0);
    expect(
      snap!.forwards.some((f) => f.chain.join('->') === `FrontN->DSH-EXIT-${ch1.id}`),
    ).toBe(true);
  });

  it('T1-D3-03：多通道复用同一住宅落地代理互不覆盖且并发双跳正常', async () => {
    const sandbox = await registerSandbox('t1-d3-03');
    const usedPorts = new Set<number>();
    const targetSrv = await startLocalTargetServer(sandbox, 'shared-exit-ok');
    const proxyCluster = createMockProxyCluster(sandbox);
    const front1 = await proxyCluster.createHttpProxy({ name: 'shared-f1' });
    const front2 = await proxyCluster.createHttpProxy({ name: 'shared-f2' });
    const exitProxy = await proxyCluster.createSocks5Proxy({
      name: 'shared-exit',
      username: 'uShared',
      password: 'pShared',
    });
    const fakeMihomo = createFakeMihomoBinary(sandbox);

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

    await driver.invokeOk('vpn:parseYamlNodes', {
      yamlText: buildNodeYaml([
        { name: 'FrontN1', type: 'http', server: front1.host, port: front1.port },
        { name: 'FrontN2', type: 'http', server: front2.host, port: front2.port },
      ]),
      saveToPool: true,
    });

    const r1 = await driver.invokeOk('residential:upsert', {
      name: 'SharedRes',
      protocol: 'socks5',
      host: exitProxy.host,
      port: exitProxy.port,
      username: 'uShared',
      password: 'pShared',
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);

    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Shared-CH1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'FrontN1',
      chainedResidentialId: r1.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Shared-CH2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'FrontN2',
      chainedResidentialId: r1.id,
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    const [res1, res2] = await Promise.all([
      httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url),
      httpRequestViaProxy(`http://127.0.0.3:${port2}`, targetSrv.url),
    ]);
    expect(res1.statusCode).toBe(200);
    expect(res2.statusCode).toBe(200);

    const snap = fakeMihomo.readSnapshot()!;
    const proxies = snap.config.proxies as Array<Record<string, unknown>>;
    expect(proxies.find((p) => p.name === `DSH-EXIT-${ch1.id}`)?.['dialer-proxy']).toBe(
      `DSH-PRE-${ch1.id}`,
    );
    expect(proxies.find((p) => p.name === `DSH-EXIT-${ch2.id}`)?.['dialer-proxy']).toBe(
      `DSH-PRE-${ch2.id}`,
    );

    expect(front1.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(front2.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitProxy.getStats().connections).toBeGreaterThanOrEqual(2);
    expect(
      snap.forwards.some((f) => f.chain.join('->') === `FrontN1->DSH-EXIT-${ch1.id}`),
    ).toBe(true);
    expect(
      snap.forwards.some((f) => f.chain.join('->') === `FrontN2->DSH-EXIT-${ch2.id}`),
    ).toBe(true);
  });

  it('T1-D3-04：住宅代理连通性与出口 IP 探测（SOCKS5 与 HTTP）', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t1-d3-04');
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);
    const exitS5 = await proxyCluster.createSocks5Proxy({
      name: 'res-test-s5',
      username: 'uS5',
      password: 'pS5',
      egressBinding: {
        server: egress,
        identity: { ip: '192.0.2.101', country: 'United States', countryCode: 'US', isp: 'S5ISP' },
      },
    });
    const exitHttp = await proxyCluster.createHttpProxy({
      name: 'res-test-http',
      username: 'uHttp',
      password: 'pHttp',
      egressBinding: {
        server: egress,
        identity: { ip: '192.0.2.102', country: 'Germany', countryCode: 'DE', isp: 'HttpISP' },
      },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });

    const r1 = await driver.invokeOk('residential:upsert', {
      name: 'Res-S5',
      protocol: 'socks5',
      host: exitS5.host,
      port: exitS5.port,
      username: 'uS5',
      password: 'pS5',
    });
    const r2 = await driver.invokeOk('residential:upsert', {
      name: 'Res-HTTP',
      protocol: 'http',
      host: exitHttp.host,
      port: exitHttp.port,
      username: 'uHttp',
      password: 'pHttp',
    });

    const t1 = await driver.invokeOk('residential:test', r1.id);
    const t2 = await driver.invokeOk('residential:test', r2.id);

    expect(egress.getRequests().length).toBeGreaterThanOrEqual(2);
    expect(t1.ok).toBe(true);
    expect(t1.latencyMs).toBeGreaterThanOrEqual(0);
    expect(t1.egress?.ip).toBe('192.0.2.101');
    expect(t1.egress?.countryCode).toBe('US');

    expect(t2.ok).toBe(true);
    expect(t2.latencyMs).toBeGreaterThanOrEqual(0);
    expect(t2.egress?.ip).toBe('192.0.2.102');
    expect(t2.egress?.countryCode).toBe('DE');

    const overview = await driver.invokeOk('app:getOverview');
    const v1 = overview.residentialProxies.find((r) => r.id === r1.id);
    const v2 = overview.residentialProxies.find((r) => r.id === r2.id);
    expect(v1?.lastEgress?.ip).toBe('192.0.2.101');
    expect(v2?.lastEgress?.ip).toBe('192.0.2.102');
  });

  it('T1-D3-05：动态解除通道住宅落地代理绑定后自动热重载直出', async () => {
    const sandbox = await registerSandbox('t1-d3-05');
    const usedPorts = new Set<number>();
    const targetSrv = await startLocalTargetServer(sandbox, 'unbind-ok');
    const proxyCluster = createMockProxyCluster(sandbox);
    const frontProxy = await proxyCluster.createHttpProxy({ name: 'unbind-front' });
    const exitProxy = await proxyCluster.createSocks5Proxy({ name: 'unbind-exit' });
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
      name: 'UnbindRes',
      protocol: 'socks5',
      host: exitProxy.host,
      port: exitProxy.port,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Unbind-CH',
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
    const beforeResp = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(beforeResp.statusCode).toBe(200);
    expect(exitProxy.getStats().connections).toBeGreaterThanOrEqual(1);

    // 传入空串解除住宅落地代理绑定
    frontProxy.resetStats();
    exitProxy.resetStats();
    fakeMihomo.clearForwards();

    const updatedCh = await driver.invokeOk('vpn:upsertChannel', {
      id: ch1.id,
      name: ch1.name,
      enabled: ch1.enabled,
      listenHost: ch1.listenHost,
      listenPort: ch1.listenPort,
      selectedNodeName: ch1.selectedNodeName,
      chainedResidentialId: '',
      fallbackNodeNames: ch1.fallbackNodeNames,
      autoRegionFallback: ch1.autoRegionFallback,
      autoFailoverEnabled: ch1.autoFailoverEnabled,
      failoverThreshold: ch1.failoverThreshold,
    });
    expect(updatedCh.chainedResidentialId).toBeUndefined();

    await waitForCondition(() => {
      const snap = fakeMihomo.readSnapshot();
      const proxies = (snap?.config.proxies as Array<Record<string, unknown>> | undefined) ?? [];
      return !proxies.some((p) => p.name === `DSH-EXIT-${ch1.id}`);
    });

    const afterResp = await httpRequestViaProxy(`http://127.0.0.2:${port1}`, targetSrv.url);
    expect(afterResp.statusCode).toBe(200);
    expect(frontProxy.getStats().connections).toBeGreaterThanOrEqual(1);
    expect(exitProxy.getStats().connections).toBe(0);
  });

  // ==================== D4：多源出口探测、防撞 IP 护栏与掉线切备 ====================

  it('T1-D4-01：4 源出口 IP 探测聚合与运行态文件持久化', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t1-d4-01');
    const usedPorts = new Set<number>();
    const egress = await createMockEgressServer(sandbox);
    egress.setDefaultIdentity({
      ip: '198.51.100.1',
      country: 'Japan',
      countryCode: 'JP',
      isp: 'DirectISP',
    });

    const proxyCluster = createMockProxyCluster(sandbox);
    const p1 = await proxyCluster.createHttpProxy({
      name: 'd4-p1',
      egressBinding: {
        server: egress,
        identity: {
          ip: '203.0.113.11',
          country: 'Singapore',
          countryCode: 'SG',
          isp: 'AlphaISP',
        },
      },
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
      name: 'D4-CH1',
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

    const probeOne = await driver.invokeOk('vpn:probeChannelEgress', ch1.id);
    expect(egress.getRequests().length).toBeGreaterThan(0);
    expect(probeOne.egress.ok).toBe(true);
    expect(probeOne.egress.ip).toBe('203.0.113.11');
    expect(probeOne.egress.countryCode).toBe('SG');
    expect(probeOne.egress.isp).toBe('AlphaISP');
    expect(probeOne.egress.source).toBe('ip.sb');
    expect(probeOne.egress.via).toBe(`http://127.0.0.2:${port1}`);

    const probeAll = await driver.invokeOk('vpn:probeAllEgress');
    expect(probeAll.channelEgress[ch1.id]?.ip).toBe('203.0.113.11');
    expect(probeAll.directEgress?.ip).toBe('198.51.100.1');
    expect(probeAll.collision.hasConflict).toBe(false);

    const runtimeStatePath = path.join(sandbox.dataDir, 'runtime-state.json');
    const savedRuntime = await waitForCondition(() => {
      if (!fs.existsSync(runtimeStatePath)) return null;
      const parsed = JSON.parse(fs.readFileSync(runtimeStatePath, 'utf8')) as RuntimeState;
      return parsed.channelEgress?.[ch1.id]?.ip === '203.0.113.11' &&
        parsed.directEgress?.ip === '198.51.100.1'
        ? parsed
        : null;
    });
    expect(savedRuntime.channelEgress?.[ch1.id]?.ip).toBe('203.0.113.11');
    expect(savedRuntime.directEgress?.ip).toBe('198.51.100.1');
  });

  it('T1-D4-02：warn 模式防撞 IP 检测不阻断切换启动并记录告警日志', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t1-d4-02');
    const usedPorts = new Set<number>();
    sandbox.seedPrimaryDshHome();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 'warn-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 'warn-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const p3 = await proxyCluster.createHttpProxy({
      name: 'warn-p3',
      egressBinding: { server: egress, identity: { ip: '203.0.113.20', countryCode: 'JP' } },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, {
      usedPorts,
      mihomoExe: fakeMihomo.exePath,
      dshExe: fakeDsh.exePath,
      ipCollisionGuard: 'warn',
      allowSharedDirectIp: false,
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
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'Warn-CH1',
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
      name: 'Warn-CH2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'N3',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    await driver.invokeOk('mihomo:start');
    const baseline = await driver.invokeOk('vpn:probeAllEgress');
    expect(egress.getRequests().length).toBeGreaterThan(0);
    expect(baseline.collision.hasConflict).toBe(false);

    const inst2 = await driver.invokeOk('instance:create', {
      name: 'Warn-Inst',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch2.id,
    });
    const gwPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    await driver.invokeOk('instance:update', { id: inst2.id, patch: { gatewayPort: gwPort } });

    const switchRes = await driver.invokeOk('vpn:selectChannelNode', {
      channelId: ch2.id,
      nodeName: 'N2',
    });
    expect(switchRes.runtime.egress?.ip).toBe('203.0.113.10');
    expect(switchRes.collision.hasConflict).toBe(true);
    const hit = switchRes.collision.collisions.find((c) => c.ip === '203.0.113.10');
    expect(hit?.severity).toBe('conflict');
    expect(hit?.ownerIds).toContain(ch1.id);
    expect(hit?.ownerIds).toContain(ch2.id);

    const instRt = await driver.invokeOk('instance:start', { id: inst2.id });
    expect(instRt.running).toBe(true);
    expect(instRt.ipDuplicate).toBe(true);
    expect(instRt.ipDuplicateWith.length).toBeGreaterThan(0);

    const logs = await driver.invokeOk('diagnostics:queryLogs', { level: 'warn', source: 'probe' });
    expect(logs.items.length).toBeGreaterThan(0);

    await driver.invokeOk('instance:stop', inst2.id);
  });

  it('T1-D4-03：strict 模式阻断撞 IP 切点并自动回滚、拦截启动与单次放行', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t1-d4-03');
    const usedPorts = new Set<number>();
    sandbox.seedPrimaryDshHome();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 'strict-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 'strict-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const p3 = await proxyCluster.createHttpProxy({
      name: 'strict-p3',
      egressBinding: { server: egress, identity: { ip: '203.0.113.20', countryCode: 'JP' } },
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
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    await driver.invokeOk('vpn:upsertChannel', {
      name: 'Strict-CH1',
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
      name: 'Strict-CH2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'N3',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });

    const inst2 = await driver.invokeOk('instance:create', {
      name: 'Strict-Inst',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch2.id,
    });
    const gwPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    await driver.invokeOk('instance:update', { id: inst2.id, patch: { gatewayPort: gwPort } });

    await driver.invokeOk('mihomo:start');
    await driver.invokeOk('vpn:probeAllEgress');
    expect(egress.getRequests().length).toBeGreaterThan(0);

    // 步骤 A：严格模式下切到撞 IP 节点应被拦截并自动回滚到 N3
    const blockedSwitch = await driver.invoke('vpn:selectChannelNode', {
      channelId: ch2.id,
      nodeName: 'N2',
    });
    expect(blockedSwitch.ok).toBe(false);
    if (!blockedSwitch.ok) {
      expect(blockedSwitch.error.code).toBe('IP_COLLISION');
    }

    const afterRollback = await driver.invokeOk('app:getOverview');
    const ch2After = afterRollback.vpnChannels.find((c) => c.id === ch2.id);
    expect(ch2After?.selectedNodeName).toBe('N3');
    expect(afterRollback.channelRuntimes[ch2.id]?.egress?.ip).toBe('203.0.113.20');

    // 步骤 B：单次放行切换到撞 IP 状态后，严格模式应拦截未放行的实例启动
    await driver.invokeOk('vpn:selectChannelNode', {
      channelId: ch2.id,
      nodeName: 'N2',
      ignoreCollisionOnce: true,
    });
    const blockedStart = await driver.invoke('instance:start', { id: inst2.id });
    expect(blockedStart.ok).toBe(false);
    if (!blockedStart.ok) {
      expect(blockedStart.error.code).toBe('IP_COLLISION');
    }
    expect(fakeDsh.getLaunches().length).toBe(0);

    // 步骤 C：携带 ignoreCollisionOnce: true 应允许单次放行启动
    const allowedStart = await driver.invokeOk('instance:start', {
      id: inst2.id,
      ignoreCollisionOnce: true,
    });
    expect(allowedStart.running).toBe(true);
    const launches = await waitForCondition(
      () => {
        const list = fakeDsh.getLaunches();
        return list.length >= 1 ? list : null;
      },
      { message: '等待单次放行启动后 FakeDsh 写盘超时' },
    );
    expect(launches.length).toBe(1);
    await driver.invokeOk('instance:stop', inst2.id);
  });

  it('T1-D4-04：一键选择非碰撞备选节点并实际切换出站代理', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t1-d4-04');
    const usedPorts = new Set<number>();
    const fakeMihomo = createFakeMihomoBinary(sandbox);
    const egress = await createMockEgressServer(sandbox);
    const proxyCluster = createMockProxyCluster(sandbox);

    const p1 = await proxyCluster.createHttpProxy({
      name: 'fb-p1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const p2 = await proxyCluster.createHttpProxy({
      name: 'fb-p2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const pF1 = await proxyCluster.createHttpProxy({
      name: 'fb-f1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.10', countryCode: 'HK' } },
    });
    const pF2 = await proxyCluster.createHttpProxy({
      name: 'fb-f2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.22', countryCode: 'SG' } },
    });

    const driver = await launchTrackedDriver(sandbox, {
      headless: true,
      extraEnv: { DSH_DECK_EGRESS_PROBE_SOURCES: buildEgressSourcesEnv(egress) },
    });
    await initIsolatedSettings(driver, sandbox, { usedPorts, mihomoExe: fakeMihomo.exePath });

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
      name: 'FB-CH1',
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
      name: 'FB-CH2',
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
    const beforeProbe = await driver.invokeOk('vpn:probeAllEgress');
    expect(egress.getRequests().length).toBeGreaterThan(0);
    expect(beforeProbe.collision.hasConflict).toBe(true);

    const fbRes = await driver.invokeOk('vpn:selectNonCollidingFallback', ch2.id);
    expect(fbRes.switched).toBe(true);
    expect(fbRes.nodeName).toBe('F2');
    expect(fbRes.egress?.ip).toBe('203.0.113.22');

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.vpnChannels.find((c) => c.id === ch2.id)?.selectedNodeName).toBe('F2');
    expect(overview.ipCollision.hasConflict).toBe(false);

    const viaRes = await httpRequestViaProxy(`http://127.0.0.3:${port2}`, egress.getUrls()['ip.sb']);
    expect(viaRes.statusCode).toBe(200);
    expect((JSON.parse(viaRes.body) as EgressProbeResult).ip).toBe('203.0.113.22');
  });

  it('T1-D4-05：显式备选队列掉线自动切备与同地区自动备选优先', { timeout: 60000 }, async () => {
    const sandbox = await registerSandbox('t1-d4-05');
    const usedPorts = new Set<number>();
    sandbox.seedPrimaryDshHome();
    const fakeDsh = createTrackedFakeDsh(sandbox);
    const fakeMihomo = createFakeMihomoBinary(sandbox, {
      initialDelays: {
        'HK-Main': null,
        'HK-Backup': 25,
        'JP-Tokyo-01': null,
        'JP-Tokyo-02': 30,
        'US-LA-01': 10,
      },
    });
    const egress = await createMockEgressServer(sandbox);
    const openAi = await createMockOpenAiServer(sandbox);
    openAi.setKeyBehavior('sk-d4-05', { chatContent: 'failover-recovered-ok' });

    const proxyCluster = createMockProxyCluster(sandbox);
    const pMain = await proxyCluster.createHttpProxy({
      name: 'fo-main',
      egressBinding: { server: egress, identity: { ip: '203.0.113.30', countryCode: 'HK' } },
    });
    const pBackup = await proxyCluster.createHttpProxy({
      name: 'fo-backup',
      egressBinding: { server: egress, identity: { ip: '203.0.113.31', countryCode: 'HK' } },
    });
    const pJp1 = await proxyCluster.createHttpProxy({
      name: 'fo-jp1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.32', countryCode: 'JP' } },
    });
    const pJp2 = await proxyCluster.createHttpProxy({
      name: 'fo-jp2',
      egressBinding: { server: egress, identity: { ip: '203.0.113.33', countryCode: 'JP' } },
    });
    const pUs1 = await proxyCluster.createHttpProxy({
      name: 'fo-us1',
      egressBinding: { server: egress, identity: { ip: '203.0.113.34', countryCode: 'US' } },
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
        { name: 'HK-Main', type: 'http', server: pMain.host, port: pMain.port },
        { name: 'HK-Backup', type: 'http', server: pBackup.host, port: pBackup.port },
        { name: 'JP-Tokyo-01', type: 'http', server: pJp1.host, port: pJp1.port },
        { name: 'JP-Tokyo-02', type: 'http', server: pJp2.host, port: pJp2.port },
        { name: 'US-LA-01', type: 'http', server: pUs1.host, port: pUs1.port },
      ]),
      saveToPool: true,
    });

    const port1 = await allocateSafeFreePort('127.0.0.2', usedPorts);
    const port2 = await allocateSafeFreePort('127.0.0.3', usedPorts);
    const ch1 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'FO-CH1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: port1,
      selectedNodeName: 'HK-Main',
      fallbackNodeNames: ['HK-Backup'],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 2,
    });
    const ch2 = await driver.invokeOk('vpn:upsertChannel', {
      name: 'FO-CH2',
      enabled: true,
      listenHost: '127.0.0.3',
      listenPort: port2,
      selectedNodeName: 'JP-Tokyo-01',
      fallbackNodeNames: [],
      autoRegionFallback: true,
      autoFailoverEnabled: true,
      failoverThreshold: 2,
    });

    const provider = await driver.invokeOk('provider:upsert', {
      name: 'FO-Provider',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });
    const keyView = await driver.invokeOk('key:upsert', {
      providerId: provider.id,
      name: 'FO-Key',
      key: 'sk-d4-05',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    const inst1 = await driver.invokeOk('instance:create', {
      name: 'FO-Inst',
      mode: 'clean',
      storageStrategy: 'copy',
      shareRuntimes: false,
      proxyMode: 'vpn_channel',
      vpnChannelId: ch1.id,
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: keyView.id,
      keyPoolIds: [keyView.id],
    });
    const gwPort = await allocateSafeFreePort('127.0.0.1', usedPorts);
    await driver.invokeOk('instance:update', { id: inst1.id, patch: { gatewayPort: gwPort } });

    await driver.invokeOk('mihomo:start');
    const instRt = await driver.invokeOk('instance:start', { id: inst1.id });
    expect(instRt.gatewayListening).toBe(true);

    // 子场景 A：主节点断连，连续 2 次网关请求传输失败后自动切备至 HK-Backup
    pMain.setDropConnections(true);
    for (let i = 0; i < 2; i += 1) {
      const failResp = await fetch(`${instRt.gatewayBaseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
      });
      expect(failResp.status).toBe(502);
    }

    const switchedOverview = await waitForCondition(
      async () => {
        const ov = await driver.invokeOk('app:getOverview');
        const c = ov.vpnChannels.find((item) => item.id === ch1.id);
        return c?.selectedNodeName === 'HK-Backup' ? ov : null;
      },
      { timeoutMs: 15000, message: '等待通道自动切备至 HK-Backup 超时' },
    );

    expect(egress.getRequests().length).toBeGreaterThan(0);
    const ch1Rt = switchedOverview.channelRuntimes[ch1.id];
    expect(ch1Rt?.failoverState).toBe('healthy');
    expect(ch1Rt?.consecutiveFailures).toBe(0);
    expect(ch1Rt?.lastSwitchReason).toContain('HK-Main -> HK-Backup');

    const recoveredResp = await fetch(`${instRt.gatewayBaseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-chat', messages: [] }),
    });
    expect(recoveredResp.status).toBe(200);

    // 子场景 B：同地区自动备选应优先选出 JP-Tokyo-02 而非低延迟异地区的 US-LA-01
    const regionSwitch = await driver.invokeOk('vpn:triggerChannelFailover', ch2.id);
    expect(regionSwitch.switched).toBe(true);
    expect(regionSwitch.newNode).toBe('JP-Tokyo-02');

    await driver.invokeOk('instance:stop', inst1.id);
  });

  // ==================== D5：多上游供应商管理与 Key 池监控及闪电查额度 ====================

  it('T1-D5-01：多上游供应商添加、编辑、删除与自定义请求头及 UA 透传', async () => {
    const sandbox = await registerSandbox('t1-d5-01');
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const p1 = await driver.invokeOk('provider:upsert', {
      name: '供应商Alpha',
      baseUrl: openAi.v1BaseUrl,
      userAgent: 'CustomAgent/1.0',
      models: [{ id: 'm1', name: 'M1' }],
      customHeaders: { 'X-Tenant': 'alpha', 'X-Trace': 't1' },
      enabled: true,
    });
    const p2 = await driver.invokeOk('provider:upsert', {
      name: '供应商Beta',
      baseUrl: `${openAi.baseUrl}/other/v1`,
      models: [{ id: 'm2', name: 'M2' }],
      enabled: true,
    });

    const k1 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K-Alpha',
      key: 'sk-provider-alpha-1',
      rpm: 60,
      concurrency: 2,
      priority: 1,
      disabled: false,
    });

    await driver.invokeOk('key:probeQuota', { providerId: p1.id, keyId: k1.id });
    const req1 = openAi.getRequests()[0];
    expect(req1?.userAgent).toBe('CustomAgent/1.0');
    expect(req1?.headers['x-tenant']).toBe('alpha');
    expect(req1?.headers['x-trace']).toBe('t1');

    // 编辑供应商并删除第二个供应商
    await driver.invokeOk('provider:upsert', {
      id: p1.id,
      name: '供应商Alpha-新版',
      baseUrl: openAi.v1BaseUrl,
      userAgent: 'CustomAgent/2.0',
      models: [{ id: 'm1', name: 'M1' }],
      customHeaders: { 'X-Tenant': 'beta' },
      enabled: true,
    });
    const delP2 = await driver.invokeOk('provider:delete', p2.id);
    expect(delP2.deleted).toBe(true);

    await driver.invokeOk('key:probeQuota', { providerId: p1.id, keyId: k1.id });
    const req2 = openAi.getRequests()[1];
    expect(req2?.userAgent).toBe('CustomAgent/2.0');
    expect(req2?.headers['x-tenant']).toBe('beta');
    expect(req2?.headers['x-trace']).toBeUndefined();

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.providers.length).toBe(1);
    expect(overview.providers[0]?.name).toBe('供应商Alpha-新版');
  });

  it('T1-D5-02：Key 增删改、启停切换、脱敏列表与按需明文读取', async () => {
    const sandbox = await registerSandbox('t1-d5-02');
    const openAi = await createMockOpenAiServer(sandbox);
    const driver = await launchTrackedDriver(sandbox, { headless: true });

    const p1 = await driver.invokeOk('provider:upsert', {
      name: 'KeyTestProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });

    const rawSecret = 'sk-sandbox-secret-1234567890';
    const kView = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: '主Key',
      key: rawSecret,
      rpm: 60,
      concurrency: 3,
      priority: 1,
      disabled: false,
    });

    expect('key' in kView).toBe(false);
    expect(kView.hasKey).toBe(true);
    expect(kView.maskedKey).not.toBe(rawSecret);
    expect(kView.maskedKey).toContain('****');

    const overview = await driver.invokeOk('app:getOverview');
    expect(JSON.stringify(overview)).not.toContain(rawSecret);

    const disabledView = await driver.invokeOk('key:toggleDisabled', {
      id: kView.id,
      disabled: true,
    });
    expect(disabledView.disabled).toBe(true);
    expect(disabledView.runtime.status).toBe('disabled');

    const reEnabledView = await driver.invokeOk('key:toggleDisabled', {
      id: kView.id,
      disabled: false,
    });
    expect(reEnabledView.disabled).toBe(false);
    expect(reEnabledView.runtime.status).toBe('ready');

    const revealed = await driver.invokeOk('key:reveal', kView.id);
    expect(revealed.key).toBe(rawSecret);

    const delRes = await driver.invokeOk('key:delete', kView.id);
    expect(delRes.deleted).toBe(true);
    const afterDel = await driver.invokeOk('app:getOverview');
    expect(afterDel.keys.length).toBe(0);
  });

  it('T1-D5-03：GET /v1/models 闪电查额度并精准解析 x-quota-* 响应头', async () => {
    const sandbox = await registerSandbox('t1-d5-03');
    const openAi = await createMockOpenAiServer(sandbox);
    openAi.setKeyBehavior('sk-quota-ok', {
      quotaHeaders: {
        limit: 100,
        used: 25,
        remaining: 75,
        reset: '2026-12-01T00:00:00Z',
      },
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    const p1 = await driver.invokeOk('provider:upsert', {
      name: 'QuotaProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });
    const k1 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'QuotaKey',
      key: 'sk-quota-ok',
      rpm: 60,
      concurrency: 2,
      priority: 1,
      disabled: false,
    });

    const probe = await driver.invokeOk('key:probeQuota', {
      providerId: p1.id,
      keyId: k1.id,
    });

    expect(probe.ok).toBe(true);
    expect(probe.status).toBe(200);
    expect(probe.probeMethod).toBe('models');
    expect(probe.quotaSupported).toBe(true);
    expect(probe.runtime.limit).toBe(100);
    expect(probe.runtime.used).toBe(25);
    expect(probe.runtime.remaining).toBe(75);
    expect(Date.parse(probe.runtime.resetAt)).toBe(Date.parse('2026-12-01T00:00:00Z'));
    expect(probe.runtime.status).toBe('ready');

    const reqs = openAi.getRequests();
    expect(reqs.length).toBe(1);
    expect(reqs[0]?.method).toBe('GET');
    expect(reqs[0]?.path).toBe('/v1/models');
  });

  it('T1-D5-04：key:probeAll 批量探测、无配额头优雅降级与 401 失效标死', async () => {
    const sandbox = await registerSandbox('t1-d5-04');
    const openAi = await createMockOpenAiServer(sandbox);
    openAi.setKeyBehavior('sk-batch-1', {
      quotaHeaders: { limit: 200, used: 50, remaining: 150, reset: '2026-12-02T00:00:00Z' },
    });
    openAi.setKeyBehavior('sk-batch-2', {
      statusCode: 200,
      quotaHeaders: null,
    });
    openAi.setKeyBehavior('sk-batch-3', {
      statusCode: 401,
    });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    const p1 = await driver.invokeOk('provider:upsert', {
      name: 'BatchProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });

    const k1 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K1',
      key: 'sk-batch-1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K2',
      key: 'sk-batch-2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    const k3 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K3',
      key: 'sk-batch-3',
      rpm: 0,
      concurrency: 0,
      priority: 3,
      disabled: false,
    });

    const results = await driver.invokeOk('key:probeAll', p1.id);
    expect(results.length).toBe(3);

    const r1 = results.find((r) => r.keyId === k1.id)!;
    const r2 = results.find((r) => r.keyId === k2.id)!;
    const r3 = results.find((r) => r.keyId === k3.id)!;

    expect(r1.ok).toBe(true);
    expect(r1.quotaSupported).toBe(true);
    expect(r1.status).toBe(200);

    expect(r2.ok).toBe(true);
    expect(r2.quotaSupported).toBe(false);
    expect(r2.status).toBe(200);
    expect(r2.runtime.status).toBe('ready');

    expect(r3.ok).toBe(false);
    expect(r3.status).toBe(401);
    expect(r3.runtime.dead).toBe(true);
    expect(r3.runtime.status).toBe('dead');

    const overview = await driver.invokeOk('app:getOverview');
    expect(overview.keys.find((k) => k.id === k3.id)?.runtime.status).toBe('dead');
  });

  it('T1-D5-05：key:resetRuntime 恢复失效或冷却 Key 后可重新参与探测', async () => {
    const sandbox = await registerSandbox('t1-d5-05');
    const openAi = await createMockOpenAiServer(sandbox);
    openAi.setKeyBehavior('sk-rst-dead', { statusCode: 401 });
    openAi.setKeyBehavior('sk-rst-429', { statusCode: 429 });

    const driver = await launchTrackedDriver(sandbox, { headless: true });
    const p1 = await driver.invokeOk('provider:upsert', {
      name: 'ResetProvider',
      baseUrl: openAi.v1BaseUrl,
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      enabled: true,
    });

    const kDead = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K-Dead',
      key: 'sk-rst-dead',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k429 = await driver.invokeOk('key:upsert', {
      providerId: p1.id,
      name: 'K-429',
      key: 'sk-rst-429',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });

    const probeBefore = await driver.invokeOk('key:probeAll', p1.id);
    expect(probeBefore.find((r) => r.keyId === kDead.id)?.runtime.status).toBe('dead');
    const k429Status = probeBefore.find((r) => r.keyId === k429.id)?.runtime.status;
    expect(['cooling', 'exhausted']).toContain(k429Status);

    const rtDead = await driver.invokeOk('key:resetRuntime', kDead.id);
    const rt429 = await driver.invokeOk('key:resetRuntime', k429.id);

    for (const rt of [rtDead, rt429]) {
      expect(rt.dead).toBe(false);
      expect(rt.exhaustedUntil).toBe(0);
      expect(rt.status).toBe('ready');
      expect(rt.lastError).toBe('');
      expect(rt.lastStatus).toBe(0);
    }

    openAi.setKeyBehavior('sk-rst-dead', { statusCode: 200 });
    openAi.setKeyBehavior('sk-rst-429', { statusCode: 200 });
    const probeAfter = await driver.invokeOk('key:probeAll', p1.id);
    expect(probeAfter.every((r) => r.ok && r.status === 200)).toBe(true);
  });
});
