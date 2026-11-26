/**
 * Mihomo 副核引擎本地沙箱集成测试
 *
 * 覆盖场景：
 * 1. 本地 Mock GitHub Release 服务器 + 真实 undici 流式下载 + SHA256 校验 + adm-zip 解压
 * 2. 沙箱子进程 Mock Mihomo 副核全生命周期（ensureStarted / 热重载 / 端口变更重启 / selectChannelNode / testNodeDelay / stop 零僵尸进程）
 * 3. 真实本地 HTTP 正向/CONNECT 代理 + RFC 1929 认证 SOCKS5 代理 + Mock GeoIP 端到端链路探测、防撞恢复与 3 次断连自动切备
 */
import AdmZip from 'adm-zip';
import { spawn as cbSpawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import { MihomoManager } from '../../src/main/mihomo-manager';
import { buildClashProxyNodes } from '../../src/main/vpn-parser';
import type { AppConfig } from '../../src/shared/types';

const activeStores: ConfigStore[] = [];
const activeManagers: MihomoManager[] = [];
const createdSandboxes: string[] = [];
const openCloseables: Array<{ close: (cb?: () => void) => void }> = [];

function createSandboxDir(prefix = 'mihomo-int'): string {
  const dir = path.resolve(
    process.cwd(),
    'data',
    `.test-sandbox-${prefix}-${randomBytes(4).toString('hex')}`,
  );
  fs.mkdirSync(dir, { recursive: true });
  createdSandboxes.push(dir);
  return dir;
}

function createSandboxStore(sandboxDir: string): ConfigStore {
  const store = new ConfigStore({
    dataDir: sandboxDir,
    runtimePersistDebounceMs: 10,
    usagePersistDebounceMs: 10,
    logPersistDebounceMs: 10,
  });
  activeStores.push(store);
  return store;
}

/** 分配 OS 空闲动态端口（避开 9799/19097/19098/8791/8792/17892/19100 等保留端口） */
async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

/** 启动本地 HTTP 代理服务器（支持普通 HTTP 转发与 CONNECT 隧道，支持可选 Basic 认证） */
async function startMockHttpProxy(options?: {
  expectedAuth?: { username: string; password: string };
  injectHeaderIp?: string;
}): Promise<{ port: number; server: http.Server }> {
  const expectedBasic = options?.expectedAuth
    ? `Basic ${Buffer.from(`${options.expectedAuth.username}:${options.expectedAuth.password}`).toString('base64')}`
    : null;

  const srv = http.createServer((req, res) => {
    if (expectedBasic && req.headers['proxy-authorization'] !== expectedBasic) {
      res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="MockProxy"' });
      res.end('Proxy Authentication Required');
      return;
    }
    const targetUrl = new URL(req.url!);
    const headers: Record<string, string | string[] | undefined> = { ...req.headers };
    delete headers['proxy-authorization'];
    if (options?.injectHeaderIp) {
      headers['x-mock-egress-ip'] = options.injectHeaderIp;
    }
    const fwd = http.request(
      {
        hostname: targetUrl.hostname,
        port: Number(targetUrl.port) || 80,
        path: targetUrl.pathname + targetUrl.search,
        method: req.method,
        headers,
      },
      (upRes) => {
        res.writeHead(upRes.statusCode || 200, upRes.headers);
        upRes.pipe(res);
      },
    );
    fwd.on('error', (err) => {
      res.writeHead(502);
      res.end(err.message);
    });
    req.pipe(fwd);
  });

  srv.on('connect', (req, clientSocket, head) => {
    if (expectedBasic && req.headers['proxy-authorization'] !== expectedBasic) {
      clientSocket.write('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
      clientSocket.destroy();
      return;
    }
    const [host, portStr] = (req.url || '').split(':');
    const port = Number(portStr) || 80;
    const remote = net.connect(port, host, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) remote.write(head);
      remote.pipe(clientSocket);
      clientSocket.pipe(remote);
    });
    remote.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => remote.destroy());
  });

  openCloseables.push(srv);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  return { port: (srv.address() as net.AddressInfo).port, server: srv };
}

/** 启动本地 RFC 1928 + RFC 1929 认证 SOCKS5 代理服务器 */
async function startMockSocks5Proxy(expectedAuth: {
  username: string;
  password: string;
}): Promise<{ port: number; server: net.Server }> {
  const srv = net.createServer((socket) => {
    let stage: 'greeting' | 'auth' | 'request' | 'pipe' = 'greeting';
    let buffer = Buffer.alloc(0);

    const processBuffer = (): void => {
      if (stage === 'greeting') {
        if (buffer.length < 2) return;
        const nMethods = buffer[1];
        if (buffer.length < 2 + nMethods) return;
        const methods = buffer.subarray(2, 2 + nMethods);
        buffer = buffer.subarray(2 + nMethods);
        if (methods.includes(0x02)) {
          socket.write(Buffer.from([0x05, 0x02]));
          stage = 'auth';
          if (buffer.length > 0) processBuffer();
        } else {
          socket.write(Buffer.from([0x05, 0xff]));
          socket.end();
        }
        return;
      }

      if (stage === 'auth') {
        if (buffer.length < 2) return;
        const uLen = buffer[1];
        if (buffer.length < 2 + uLen + 1) return;
        const pLen = buffer[2 + uLen];
        if (buffer.length < 3 + uLen + pLen) return;
        const user = buffer.subarray(2, 2 + uLen).toString('utf8');
        const pass = buffer.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
        buffer = buffer.subarray(3 + uLen + pLen);

        if (user === expectedAuth.username && pass === expectedAuth.password) {
          socket.write(Buffer.from([0x01, 0x00]));
          stage = 'request';
          if (buffer.length > 0) processBuffer();
        } else {
          socket.write(Buffer.from([0x01, 0x01]));
          socket.end();
        }
        return;
      }

      if (stage === 'request') {
        if (buffer.length < 4) return;
        const cmd = buffer[1];
        const atyp = buffer[3];
        if (cmd !== 0x01) {
          socket.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          socket.end();
          return;
        }
        let targetHost = '';
        let targetPort = 0;
        let reqLen = 0;
        if (atyp === 0x01) {
          if (buffer.length < 10) return;
          targetHost = `${buffer[4]}.${buffer[5]}.${buffer[6]}.${buffer[7]}`;
          targetPort = buffer.readUInt16BE(8);
          reqLen = 10;
        } else if (atyp === 0x03) {
          if (buffer.length < 5) return;
          const dLen = buffer[4];
          if (buffer.length < 5 + dLen + 2) return;
          targetHost = buffer.subarray(5, 5 + dLen).toString('utf8');
          targetPort = buffer.readUInt16BE(5 + dLen);
          reqLen = 5 + dLen + 2;
        } else {
          socket.write(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          socket.end();
          return;
        }

        const leftover = buffer.subarray(reqLen);
        buffer = Buffer.alloc(0);
        stage = 'pipe';

        const remote = net.connect(targetPort, targetHost, () => {
          socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
          if (leftover.length > 0) remote.write(leftover);
          socket.pipe(remote);
          remote.pipe(socket);
        });
        remote.on('error', () => socket.destroy());
        socket.on('error', () => remote.destroy());
      }
    };

    socket.on('data', (chunk) => {
      if (stage === 'pipe') return;
      buffer = Buffer.concat([buffer, chunk]);
      processBuffer();
    });
  });

  openCloseables.push(srv);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  return { port: (srv.address() as net.AddressInfo).port, server: srv };
}

afterEach(async () => {
  while (activeManagers.length > 0) {
    await activeManagers.pop()!.dispose();
  }
  while (activeStores.length > 0) {
    await activeStores.pop()!.dispose();
  }
  while (openCloseables.length > 0) {
    const s = openCloseables.pop()!;
    await new Promise<void>((resolve) => s.close(() => resolve()));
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

describe('Mihomo 副核引擎本地沙箱集成测试', () => {
  it('1. 应通过真实 HTTP Release Mock 服务器完成 403 回退、流式下载、SHA256 校验与解压落盘', async () => {
    const sandboxDir = createSandboxDir('dl');
    const store = createSandboxStore(sandboxDir);

    const zip = new AdmZip();
    zip.addFile('mihomo-windows-amd64-v3.exe', Buffer.from('FAKE-EXE-BINARY-PAYLOAD', 'utf8'));
    const zipBuf = zip.toBuffer();
    const sha256 = createHash('sha256').update(zipBuf).digest('hex');

    let serverPort = 0;
    const srv = http.createServer((req, res) => {
      const u = req.url || '/';
      if (u === '/api/releases/latest') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: 'API rate limit exceeded' }));
        return;
      }
      if (u === '/releases/latest') {
        res.writeHead(302, {
          Location: `http://127.0.0.1:${serverPort}/releases/tag/v1.99.0`,
        });
        res.end();
        return;
      }
      if (u === '/releases/expanded_assets/v1.99.0') {
        const html = `
<ul>
  <li>
    <a href="http://127.0.0.1:${serverPort}/releases/download/v1.99.0/mihomo-windows-amd64-v3-v1.99.0.zip">v3</a>
    <span>sha256:${sha256}</span>
  </li>
</ul>`;
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(html);
        return;
      }
      if (u === '/releases/download/v1.99.0/mihomo-windows-amd64-v3-v1.99.0.zip') {
        res.writeHead(200, {
          'Content-Type': 'application/zip',
          'Content-Length': String(zipBuf.byteLength),
        });
        res.end(zipBuf);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    openCloseables.push(srv);
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    serverPort = (srv.address() as net.AddressInfo).port;

    const mgr = new MihomoManager(store, {
      releaseUrls: {
        apiUrl: `http://127.0.0.1:${serverPort}/api/releases/latest`,
        latestUrl: `http://127.0.0.1:${serverPort}/releases/latest`,
        expandedAssetsBaseUrl: `http://127.0.0.1:${serverPort}/releases/expanded_assets`,
      },
      execFileFn: async (file, args) => {
        if (args[0] === '-v' && fs.existsSync(file)) {
          return { stdout: 'Mihomo Meta v1.99.0 windows amd64', stderr: '' };
        }
        throw new Error('exec failed');
      },
    });
    activeManagers.push(mgr);

    const stages: string[] = [];
    const result = await mgr.downloadOfficialMihomo((p) => stages.push(p.stage));
    expect(result.version).toBe('v1.99.0');
    expect(result.sha256).toBe(sha256);
    expect(fs.existsSync(result.path)).toBe(true);
    expect(stages).toEqual(
      expect.arrayContaining(['resolving', 'downloading', 'verifying', 'extracting', 'done']),
    );
  });

  it('2. 应拉起沙箱 Mock Mihomo 子进程完成热重载、端口变更重启、链式热切换、测速与零僵尸退出', async () => {
    const sandboxDir = createSandboxDir('proc');
    const store = createSandboxStore(sandboxDir);

    const mockScriptPath = path.join(sandboxDir, 'mock-mihomo.mjs');
    const mockExePath = path.join(sandboxDir, 'bin', 'mihomo.exe');
    fs.mkdirSync(path.dirname(mockExePath), { recursive: true });
    fs.writeFileSync(mockExePath, 'mock-exe-marker', 'utf8');

    const mockScript = `
import fs from 'node:fs';
import http from 'node:http';

const args = process.argv.slice(2);
if (args.includes('-v')) {
  console.log('Mihomo Meta v1.19.34 windows amd64');
  process.exit(0);
}

const fIdx = args.indexOf('-f');
const cfgPath = fIdx !== -1 ? args[fIdx + 1] : '';
let yamlText = fs.readFileSync(cfgPath, 'utf8');

function extractController(text) {
  const hostMatch = /external-controller:\\s*['"]?([^:'"\\r\\n]+):(\\d+)['"]?/i.exec(text);
  const secMatch = /secret:\\s*['"]?([^'"\\r\\n]+)['"]?/i.exec(text);
  return {
    host: hostMatch?.[1] || '127.0.0.1',
    port: Number(hostMatch?.[2] || 19098),
    secret: secMatch?.[1] || '',
  };
}

let ctrl = extractController(yamlText);
const selections = {};

const srv = http.createServer((req, res) => {
  const auth = req.headers.authorization || '';
  if (ctrl.secret && auth !== 'Bearer ' + ctrl.secret) {
    res.writeHead(401);
    res.end('unauthorized');
    return;
  }
  const url = new URL(req.url || '/', 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/version') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ version: 'v1.19.34', meta: true }));
    return;
  }
  if (req.method === 'PUT' && url.pathname === '/configs') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const parsed = JSON.parse(body || '{}');
      if (parsed.payload) yamlText = parsed.payload;
      res.writeHead(204);
      res.end();
    });
    return;
  }
  if (req.method === 'PUT' && url.pathname.startsWith('/proxies/')) {
    const group = decodeURIComponent(url.pathname.slice('/proxies/'.length));
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const parsed = JSON.parse(body || '{}');
      selections[group] = parsed.name;
      res.writeHead(204);
      res.end();
    });
    return;
  }
  if (req.method === 'GET' && url.pathname.endsWith('/delay')) {
    const name = decodeURIComponent(url.pathname.slice('/proxies/'.length, -'/delay'.length));
    const delay = name.startsWith('DSH-EXIT-') ? 185 : 42;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ delay }));
    return;
  }
  res.writeHead(404);
  res.end('not found');
});

srv.listen(ctrl.port, ctrl.host, () => {
  process.stdout.write('READY\\n');
});

process.on('SIGTERM', () => {
  srv.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 200);
});
`;
    fs.writeFileSync(mockScriptPath, mockScript, 'utf8');

    const apiPort = await getFreePort();
    const ch1Port = await getFreePort();
    const ch2Port = await getFreePort();

    const nodes = buildClashProxyNodes(
      [
        { name: 'JP-01', type: 'vless', server: 'jp1.example.com', port: 443, uuid: 'u1' },
        { name: 'JP-02', type: 'vless', server: 'jp2.example.com', port: 443, uuid: 'u2' },
      ],
      'link',
    );

    await store.updateConfig((d) => {
      d.paths.mihomoExe = mockExePath;
      d.network.mihomoApiHost = '127.0.0.1';
      d.network.mihomoApiPort = apiPort;
      d.clashProxies = nodes;
      d.residentialProxies = [
        {
          id: 'res-1',
          name: 'Res-S5',
          protocol: 'socks5',
          host: '127.0.0.1',
          port: 10801,
          createdAt: Date.now(),
        },
      ];
      d.vpnChannels = [
        {
          id: 'ch-chain',
          index: 1,
          name: '链式通道',
          enabled: true,
          listenHost: '127.0.0.1',
          listenPort: ch1Port,
          selectedNodeName: 'JP-01',
          chainedResidentialId: 'res-1',
          fallbackNodeNames: ['JP-02'],
          autoRegionFallback: false,
          autoFailoverEnabled: true,
          failoverThreshold: 3,
        },
      ];
    });

    const mgr = new MihomoManager(store, {
      execFileFn: async (file, args) => {
        if (path.resolve(file) === path.resolve(mockExePath) && args[0] === '-v') {
          return { stdout: 'Mihomo Meta v1.19.34 windows amd64', stderr: '' };
        }
        throw new Error('unexpected exec');
      },
      spawnFn: ((_exe: string, args: string[], opts: Record<string, unknown>) =>
        cbSpawn(process.execPath, [mockScriptPath, ...args], opts)) as unknown as typeof cbSpawn,
    });
    activeManagers.push(mgr);

    const status = await mgr.ensureStarted();
    expect(status.running).toBe(true);
    expect(status.pid).toBeTypeOf('number');
    expect(status.version).toBe('v1.19.34');

    const spawnedPid = status.pid!;

    // 测速（前置 + 链式出口）
    const delayRes = await mgr.testNodeDelay('JP-01', 'ch-chain');
    expect(delayRes.delayMs).toBe(42);
    expect(mgr.getChannelRuntimes()['ch-chain'].frontDelayMs).toBe(42);
    expect(mgr.getChannelRuntimes()['ch-chain'].chainDelayMs).toBe(185);

    // 链式通道热切换前置节点
    const selRes = await mgr.selectChannelNode('ch-chain', 'JP-02', { skipProbe: true });
    expect(selRes.runtime.channelId).toBe('ch-chain');
    expect(store.getConfig().vpnChannels[0].selectedNodeName).toBe('JP-02');

    // 监听器未变时执行热重载（PID 不变）
    const reloaded = await mgr.syncConfigAndReload();
    expect(reloaded.pid).toBe(spawnedPid);

    // 新增启用通道后应自动重启副核（新 PID）
    await mgr.upsertChannel({
      name: '通道2',
      enabled: true,
      listenHost: '127.0.0.1',
      listenPort: ch2Port,
      selectedNodeName: 'JP-01',
      fallbackNodeNames: [],
      autoRegionFallback: false,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    const restarted = await mgr.syncConfigAndReload();
    expect(restarted.running).toBe(true);
    expect(restarted.pid).not.toBe(spawnedPid);

    const secondPid = restarted.pid!;
    await mgr.stop();
    expect(mgr.getStatus().running).toBe(false);

    // 纯内核探活确认进程已彻底退出，无僵尸进程
    const isAlive = (pid: number): boolean => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    expect(isAlive(spawnedPid)).toBe(false);
    expect(isAlive(secondPid)).toBe(false);
  });

  it('3. 应通过真实本地 HTTP/SOCKS5 代理完成出口探测、住宅代理认证测速、撞 IP 切备恢复与 3 次断流切备', async () => {
    const sandboxDir = createSandboxDir('proxy-e2e');
    const store = createSandboxStore(sandboxDir);

    // 启动 Mock GeoIP 服务（根据请求头返回对应公网 IP）
    const geoSrv = http.createServer((req, res) => {
      const ip = String(req.headers['x-mock-egress-ip'] || '198.51.100.200');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ip,
          country: 'United States',
          country_code: 'US',
          region: 'California',
          city: 'Los Angeles',
          isp: 'Mock Residential ISP',
        }),
      );
    });
    openCloseables.push(geoSrv);
    await new Promise<void>((resolve) => geoSrv.listen(0, '127.0.0.1', resolve));
    const geoPort = (geoSrv.address() as net.AddressInfo).port;

    let ch1Node = 'US-Collide';
    // 通道 1 代理根据当前选中节点动态映射出口 IP；通道 2 固定返回 198.51.100.11
    const ch1HttpProxy = await startMockHttpProxy();
    // 覆写请求头注入逻辑：通过一个简单前置转发器按 ch1Node 注入 IP
    const ch1DynamicSrv = http.createServer((req, res) => {
      const targetUrl = new URL(req.url!);
      const ip = ch1Node === 'US-Collide' ? '198.51.100.11' : '198.51.100.33';
      const fwd = http.request(
        {
          hostname: targetUrl.hostname,
          port: Number(targetUrl.port) || 80,
          path: targetUrl.pathname + targetUrl.search,
          method: req.method,
          headers: { ...req.headers, 'x-mock-egress-ip': ip },
        },
        (upRes) => {
          res.writeHead(upRes.statusCode || 200, upRes.headers);
          upRes.pipe(res);
        },
      );
      req.pipe(fwd);
    });
    openCloseables.push(ch1DynamicSrv);
    await new Promise<void>((resolve) => ch1DynamicSrv.listen(0, '127.0.0.1', resolve));
    const ch1Port = (ch1DynamicSrv.address() as net.AddressInfo).port;
    void ch1HttpProxy;

    const ch2HttpProxy = await startMockHttpProxy({ injectHeaderIp: '198.51.100.11' });
    const resHttpAuthProxy = await startMockHttpProxy({
      expectedAuth: { username: 'resUser', password: 'resPassword' },
      injectHeaderIp: '203.0.113.77',
    });
    const resSocks5AuthProxy = await startMockSocks5Proxy({
      username: 's5User',
      password: 's5Password',
    });

    const nodes = buildClashProxyNodes(
      [
        { name: 'US-Collide', type: 'ss', server: '1.1.1.1', port: 443, cipher: 'aes-256-gcm', password: 'p' },
        { name: 'US-Unique', type: 'ss', server: '1.1.1.2', port: 443, cipher: 'aes-256-gcm', password: 'p' },
      ],
      'link',
    );

    await store.updateConfig((d) => {
      d.network.ipCollisionGuard = 'strict';
      d.clashProxies = nodes;
      d.residentialProxies = [
        {
          id: 'res-http-ok',
          name: 'HTTP认证落地',
          protocol: 'http',
          host: '127.0.0.1',
          port: resHttpAuthProxy.port,
          username: 'resUser',
          password: 'resPassword',
          createdAt: Date.now(),
        },
        {
          id: 'res-s5-ok',
          name: 'SOCKS5认证落地',
          protocol: 'socks5',
          host: '127.0.0.1',
          port: resSocks5AuthProxy.port,
          username: 's5User',
          password: 's5Password',
          createdAt: Date.now(),
        },
        {
          id: 'res-s5-bad',
          name: 'SOCKS5错误密码',
          protocol: 'socks5',
          host: '127.0.0.1',
          port: resSocks5AuthProxy.port,
          username: 's5User',
          password: 'wrongPassword',
          createdAt: Date.now(),
        },
      ];
      d.vpnChannels = [
        {
          id: 'ch-1',
          index: 1,
          name: '通道一',
          enabled: true,
          listenHost: '127.0.0.1',
          listenPort: ch1Port,
          selectedNodeName: 'US-Collide',
          fallbackNodeNames: ['US-Unique'],
          autoRegionFallback: false,
          autoFailoverEnabled: true,
          failoverThreshold: 3,
        },
        {
          id: 'ch-2',
          index: 2,
          name: '通道二',
          enabled: true,
          listenHost: '127.0.0.1',
          listenPort: ch2HttpProxy.port,
          selectedNodeName: 'US-Collide',
          fallbackNodeNames: [],
          autoRegionFallback: false,
          autoFailoverEnabled: true,
          failoverThreshold: 3,
        },
      ];
    });

    const mgr = new MihomoManager(store, {
      egressSources: [
        { id: 'ip.sb', url: `http://127.0.0.1:${geoPort}/geoip`, timeoutMs: 3000 },
      ],
      failoverTiming: { minSwitchIntervalMs: 0 },
    });
    activeManagers.push(mgr);

    // 先监听 config-changed 或在探测前同步模拟节点变化
    store.on('config-changed', (cfg: AppConfig) => {
      const c1 = cfg.vpnChannels.find((c) => c.id === 'ch-1');
      if (c1) ch1Node = c1.selectedNodeName;
    });

    // A. 验证 ProxyAgent 与 Socks5ProxyAgent 真实走通本地代理与认证
    const httpTest = await mgr.testResidentialProxy('res-http-ok');
    expect(httpTest.ok).toBe(true);
    expect(httpTest.egress?.ip).toBe('203.0.113.77');

    const s5OkTest = await mgr.testResidentialProxy('res-s5-ok');
    expect(s5OkTest.ok).toBe(true);
    expect(s5OkTest.egress?.ip).toBe('198.51.100.200');

    const s5BadTest = await mgr.testResidentialProxy('res-s5-bad');
    expect(s5BadTest.ok).toBe(false);

    // B. 验证两通道撞 IP（198.51.100.11）被严格护栏阻断 -> 一键切换唯一不撞 IP 节点恢复
    await mgr.probeChannelEgress('ch-2');
    const guardBlock = await mgr.guardChannelBeforeStart('ch-1');
    expect(guardBlock.allowed).toBe(false);
    expect(guardBlock.code).toBe('IP_COLLISION');

    const recovered = await mgr.selectNonCollidingFallback('ch-1');
    expect(recovered.switched).toBe(true);
    expect(recovered.nodeName).toBe('US-Unique');
    expect(recovered.egress?.ip).toBe('198.51.100.33');

    const guardPass = await mgr.guardChannelBeforeStart('ch-1');
    expect(guardPass.allowed).toBe(true);

    // C. 验证通道二连续 3 次网络断流自动切备至 US-Unique
    await store.updateConfig((d) => {
      const c2 = d.vpnChannels.find((c) => c.id === 'ch-2')!;
      c2.fallbackNodeNames = ['US-Unique'];
      d.network.ipCollisionGuard = 'warn';
    });
    expect(await mgr.reportChannelNetworkFailure('ch-2', { code: 'ECONNRESET' })).toBe(false);
    expect(await mgr.reportChannelNetworkFailure('ch-2', { code: 'ETIMEDOUT' })).toBe(false);
    expect(await mgr.reportChannelNetworkFailure('ch-2', { code: 'EPIPE' })).toBe(true);
    expect(store.getConfig().vpnChannels.find((c) => c.id === 'ch-2')?.selectedNodeName).toBe(
      'US-Unique',
    );
  });

  it('4. F4/F7/F9: 并发 syncConfigAndReload/restart/stop 原子锁保护、链式空池告警及启动崩溃日志', async () => {
    const sandboxDir = createSandboxDir('lock-e2e');
    const store = createSandboxStore(sandboxDir);

    const mockScriptPath = path.join(sandboxDir, 'mock-mihomo-lock.mjs');
    const crashScriptPath = path.join(sandboxDir, 'mock-mihomo-crash.mjs');
    const mockExePath = path.join(sandboxDir, 'bin', 'mihomo.exe');
    fs.mkdirSync(path.dirname(mockExePath), { recursive: true });
    fs.writeFileSync(mockExePath, 'mock-exe-marker', 'utf8');

    const mockScript = `
import fs from 'node:fs';
import http from 'node:http';

const args = process.argv.slice(2);
const fIdx = args.indexOf('-f');
const cfgPath = fIdx !== -1 ? args[fIdx + 1] : '';
const yamlText = fs.readFileSync(cfgPath, 'utf8');
const hostMatch = /external-controller:\\s*['"]?([^:'"\\r\\n]+):(\\d+)['"]?/i.exec(yamlText);
const secMatch = /secret:\\s*['"]?([^'"\\r\\n]+)['"]?/i.exec(yamlText);
const host = hostMatch?.[1] || '127.0.0.1';
const port = Number(hostMatch?.[2] || 19098);
const secret = secMatch?.[1] || '';

const srv = http.createServer((req, res) => {
  if (secret && req.headers.authorization !== 'Bearer ' + secret) {
    res.writeHead(401);
    res.end('unauthorized');
    return;
  }
  const url = new URL(req.url || '/', 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/version') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ version: 'v1.19.34' }));
    return;
  }
  if (req.method === 'PUT' && url.pathname === '/configs') {
    res.writeHead(204);
    res.end();
    return;
  }
  res.writeHead(404);
  res.end();
});
srv.listen(port, host, () => process.stdout.write('READY\\n'));
process.on('SIGTERM', () => {
  srv.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 200);
});
`;
    fs.writeFileSync(mockScriptPath, mockScript, 'utf8');
    fs.writeFileSync(
      crashScriptPath,
      'process.stderr.write("fatal: config error"); process.exit(2);',
      'utf8',
    );

    const apiPort = await getFreePort();
    const chPort = await getFreePort();
    await store.updateConfig((d) => {
      d.paths.mihomoExe = mockExePath;
      d.network.mihomoApiHost = '127.0.0.1';
      d.network.mihomoApiPort = apiPort;
      d.residentialProxies = [
        {
          id: 'res-1',
          name: 'Res1',
          protocol: 'socks5',
          host: '127.0.0.1',
          port: 10801,
          createdAt: Date.now(),
        },
      ];
      d.vpnChannels = [
        {
          id: 'ch-empty-chain',
          index: 1,
          name: '空池链式通道',
          enabled: true,
          listenHost: '127.0.0.1',
          listenPort: chPort,
          selectedNodeName: '',
          chainedResidentialId: 'res-1',
          fallbackNodeNames: [],
          autoRegionFallback: false,
          autoFailoverEnabled: true,
          failoverThreshold: 3,
        },
      ];
    });

    const spawnedPids: number[] = [];
    const mgr = new MihomoManager(store, {
      execFileFn: async (file, args) => {
        if (path.resolve(file) === path.resolve(mockExePath) && args[0] === '-v') {
          return { stdout: 'Mihomo Meta v1.19.34 windows amd64', stderr: '' };
        }
        throw new Error('unexpected exec');
      },
      spawnFn: ((_exe: string, args: string[], opts: Record<string, unknown>) => {
        const child = cbSpawn(process.execPath, [mockScriptPath, ...args], opts);
        if (child.pid) spawnedPids.push(child.pid);
        return child;
      }) as unknown as typeof cbSpawn,
    });
    activeManagers.push(mgr);

    await mgr.ensureStarted();
    // F9: 链式通道节点池为空时应记录清晰的 warn 诊断日志
    const warnLogs = store.queryDiagnosticLogs({ level: 'warn', channelId: 'ch-empty-chain' });
    expect(warnLogs.some((l) => l.message.includes('退化为 DIRECT 直连'))).toBe(true);

    // F4: 并发调用 syncConfigAndReload、restart 与 stop，绝不出现 new URL('') 异常或僵尸进程
    const results = await Promise.all([
      mgr.syncConfigAndReload(),
      mgr.restart(),
      mgr.syncConfigAndReload(),
      mgr.stop(),
    ]);
    expect(results).toHaveLength(4);
    expect(mgr.getStatus().running).toBe(false);

    for (const pid of spawnedPids) {
      let alive = true;
      try {
        process.kill(pid, 0);
      } catch {
        alive = false;
      }
      expect(alive).toBe(false);
    }

    // F7: 启动阶段非 SIGILL 崩溃也应记录错误日志与 processStatus.error
    const crashMgr = new MihomoManager(store, {
      execFileFn: async (file, args) => {
        if (path.resolve(file) === path.resolve(mockExePath) && args[0] === '-v') {
          return { stdout: 'Mihomo Meta v1.19.34 windows amd64', stderr: '' };
        }
        throw new Error('unexpected exec');
      },
      spawnFn: ((_exe: string, args: string[], opts: Record<string, unknown>) =>
        cbSpawn(process.execPath, [crashScriptPath, ...args], opts)) as unknown as typeof cbSpawn,
    });
    activeManagers.push(crashMgr);

    await expect(crashMgr.ensureStarted()).rejects.toThrow(/意外退出/);
    const errLogs = store.queryDiagnosticLogs({ level: 'error', source: 'mihomo' });
    expect(errLogs.some((l) => l.message.includes('意外退出'))).toBe(true);
  });
});
