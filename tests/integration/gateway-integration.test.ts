import fs from 'node:fs';
import http from 'node:http';
import net, { type AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import { GatewayManager } from '../../src/main/gateway-manager';
import type { DshInstance } from '../../src/shared/types';

interface IntegrationSandbox {
  dir: string;
  store: ConfigStore;
  gateway: GatewayManager;
  servers: http.Server[];
  cleanups: Array<() => Promise<void> | void>;
}

const sandboxes: IntegrationSandbox[] = [];

async function startUpstreamServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse, body: Buffer) => void | Promise<void>,
): Promise<{ server: http.Server; baseUrl: string; port: number }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const buf = Buffer.concat(chunks);
      void Promise.resolve(handler(req, res, buf)).catch((err) => {
        if (!res.headersSent) res.writeHead(500);
        res.end(String(err));
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${addr.port}`, port: addr.port };
}

/** 创建支持 HTTP Forward 与 CONNECT 隧道的本地 Mock 代理服务器 */
async function startMockForwardConnectProxy(options?: {
  failStatus?: number;
}): Promise<{ server: http.Server; proxyUrl: string; port: number; hitCount: () => number }> {
  let hits = 0;
  const server = http.createServer((req, res) => {
    hits += 1;
    if (options?.failStatus) {
      res.writeHead(options.failStatus);
      res.end('proxy failure');
      return;
    }
    const target = new URL(req.url!);
    const fwd = http.request(
      {
        hostname: target.hostname,
        port: Number(target.port),
        path: target.pathname + target.search,
        method: req.method,
        headers: req.headers,
      },
      (uRes) => {
        res.writeHead(uRes.statusCode || 502, uRes.headers);
        uRes.pipe(res);
      },
    );
    fwd.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end('proxy upstream error');
    });
    req.pipe(fwd);
  });

  server.on('connect', (req, clientSocket, head) => {
    hits += 1;
    if (options?.failStatus) {
      clientSocket.write(`HTTP/1.1 ${options.failStatus} Bad Gateway\r\n\r\n`);
      clientSocket.destroy();
      return;
    }
    const [host, portStr] = (req.url || '').split(':');
    const upstreamSocket = net.connect(Number(portStr || 80), host, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) upstreamSocket.write(head);
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });
    upstreamSocket.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => upstreamSocket.destroy());
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;
  return { server, proxyUrl: `http://127.0.0.1:${port}`, port, hitCount: () => hits };
}

function createIntegrationSandbox(
  opts: {
    getChannelProxyUrl?: (channelId: string) => string | null | undefined;
    onChannelNetworkFailure?: (channelId: string, err: unknown) => void;
    onChannelSuccess?: (channelId: string) => void;
    slowThresholdMs?: number;
    defaultCooldownMs?: number;
  } = {},
): IntegrationSandbox {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-deck-gw-int-'));
  const store = new ConfigStore({
    dataDir: dir,
    slowThresholdMs: opts.slowThresholdMs ?? 80,
    runtimePersistDebounceMs: 20,
    usagePersistDebounceMs: 20,
    logPersistDebounceMs: 20,
  });
  const gateway = new GatewayManager({
    configStore: store,
    getChannelProxyUrl: opts.getChannelProxyUrl,
    onChannelNetworkFailure: opts.onChannelNetworkFailure,
    onChannelSuccess: opts.onChannelSuccess,
    slowThresholdMs: opts.slowThresholdMs ?? 80,
    defaultCooldownMs: opts.defaultCooldownMs ?? 500,
    probeTimeoutMs: 500,
  });
  const sb: IntegrationSandbox = { dir, store, gateway, servers: [], cleanups: [] };
  sandboxes.push(sb);
  return sb;
}

async function createTestInstance(
  store: ConfigStore,
  partial: Partial<DshInstance> & Pick<DshInstance, 'id' | 'providerId'>,
): Promise<DshInstance> {
  const inst: DshInstance = {
    index: 1,
    name: `集成实例-${partial.id}`,
    isPrimary: false,
    dshHome: '',
    userDataDir: '',
    createMode: 'clean',
    storageStrategy: 'copy',
    shareRuntimes: false,
    gatewayHost: '127.0.0.1',
    gatewayPort: 0,
    proxyMode: 'direct',
    autoBypassSystemProxy: true,
    keyScheduleMode: 'exclusive',
    keyPoolIds: [],
    syncPrimaryProfile: false,
    colorBadge: '#10b981',
    createdAt: Date.now(),
    ...partial,
  };
  await store.updateConfig((d) => {
    d.instances.push(inst);
  });
  return inst;
}

afterEach(async () => {
  while (sandboxes.length > 0) {
    const sb = sandboxes.pop()!;
    await sb.gateway.dispose();
    await sb.store.dispose();
    for (const cleanupFn of sb.cleanups) {
      await cleanupFn();
    }
    for (const srv of sb.servers) {
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
        srv.closeAllConnections?.();
      });
    }
    fs.rmSync(sb.dir, { recursive: true, force: true });
  }
});

/** 纯 node:net 实现的 Mock SOCKS5 代理（支持 0x00 无认证 / 0x02 RFC1929 账密认证与 ATYP 0x01/0x03） */
async function startMockSocks5Proxy(options?: {
  expectedAuth?: { username: string; password: string };
  rejectConnect?: boolean;
}): Promise<{
  server: net.Server;
  port: number;
  proxyUrl: string;
  socks5hUrl: string;
  hitCount: () => number;
  authSuccessCount: () => number;
  lastAtyp: () => number | null;
  lastTargetHost: () => string | null;
  setRejectConnect: (val: boolean) => void;
  dropActiveSockets: () => void;
  close: () => Promise<void>;
}> {
  let hits = 0;
  let authOkCount = 0;
  let observedAtyp: number | null = null;
  let observedHost: string | null = null;
  let shouldRejectConnect = Boolean(options?.rejectConnect);
  const activeSockets = new Set<net.Socket>();

  const server = net.createServer((clientSock) => {
    activeSockets.add(clientSock);
    clientSock.on('close', () => activeSockets.delete(clientSock));

    let stage: 'greeting' | 'auth' | 'connect' = 'greeting';
    let buf = Buffer.alloc(0);

    const processBuffer = (): void => {
      while (buf.length > 0) {
        if (stage === 'greeting') {
          if (buf.length < 2) return;
          const nmethods = buf[1];
          if (buf.length < 2 + nmethods) return;
          const methods = buf.subarray(2, 2 + nmethods);
          buf = buf.subarray(2 + nmethods);

          if (options?.expectedAuth) {
            if (!methods.includes(0x02)) {
              clientSock.end(Buffer.from([0x05, 0xff]));
              return;
            }
            stage = 'auth';
            clientSock.write(Buffer.from([0x05, 0x02]));
            continue;
          }

          if (!methods.includes(0x00)) {
            clientSock.end(Buffer.from([0x05, 0xff]));
            return;
          }
          stage = 'connect';
          clientSock.write(Buffer.from([0x05, 0x00]));
          continue;
        }

        if (stage === 'auth') {
          if (buf.length < 2) return;
          const uLen = buf[1];
          if (buf.length < 2 + uLen + 1) return;
          const pLen = buf[2 + uLen];
          if (buf.length < 2 + uLen + 1 + pLen) return;

          const username = buf.subarray(2, 2 + uLen).toString('utf8');
          const password = buf.subarray(2 + uLen + 1, 2 + uLen + 1 + pLen).toString('utf8');
          buf = buf.subarray(2 + uLen + 1 + pLen);

          const expected = options?.expectedAuth;
          if (!expected || username !== expected.username || password !== expected.password) {
            clientSock.end(Buffer.from([0x01, 0x01]));
            return;
          }
          authOkCount += 1;
          stage = 'connect';
          clientSock.write(Buffer.from([0x01, 0x00]));
          continue;
        }

        if (stage === 'connect') {
          if (buf.length < 4) return;
          const cmd = buf[1];
          const atyp = buf[3];
          if (cmd !== 0x01) {
            clientSock.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }
          let host = '';
          let off = 4;
          if (atyp === 0x01) {
            if (buf.length < 10) return;
            host = Array.from(buf.subarray(4, 8)).join('.');
            off = 8;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            const len = buf[4];
            if (buf.length < 5 + len + 2) return;
            host = buf.subarray(5, 5 + len).toString('utf8');
            off = 5 + len;
          } else {
            clientSock.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }
          const port = buf.readUInt16BE(off);
          const rest = buf.subarray(off + 2);
          buf = Buffer.alloc(0);

          observedAtyp = atyp;
          observedHost = host;
          hits += 1;
          clientSock.off('data', onData);

          if (shouldRejectConnect) {
            clientSock.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }

          const remoteSock = net.connect(port, host, () => {
            activeSockets.add(remoteSock);
            remoteSock.on('close', () => activeSockets.delete(remoteSock));
            clientSock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            if (rest.length > 0) remoteSock.write(rest);
            clientSock.pipe(remoteSock);
            remoteSock.pipe(clientSock);
          });
          remoteSock.on('error', () => {
            if (!clientSock.destroyed) {
              clientSock.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            }
          });
          clientSock.on('error', () => remoteSock.destroy());
          return;
        }
      }
    };

    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      processBuffer();
    };
    clientSock.on('data', onData);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;

  const authSegment = options?.expectedAuth
    ? `${encodeURIComponent(options.expectedAuth.username)}:${encodeURIComponent(options.expectedAuth.password)}@`
    : '';

  return {
    server,
    port,
    proxyUrl: `socks5://${authSegment}127.0.0.1:${port}`,
    socks5hUrl: `socks5h://${authSegment}127.0.0.1:${port}`,
    hitCount: () => hits,
    authSuccessCount: () => authOkCount,
    lastAtyp: () => observedAtyp,
    lastTargetHost: () => observedHost,
    setRejectConnect: (val: boolean) => {
      shouldRejectConnect = val;
    },
    dropActiveSockets: () => {
      for (const s of activeSockets) s.destroy();
      activeSockets.clear();
    },
    close: async () => {
      for (const s of activeSockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('GatewayManager 端到端集成测试（I1–I12）', () => {
  it('I1: 本地网关动态端口启动、请求头规范化、自定义头注入与 /v1 路径去重兼容', async () => {
    const sb = createIntegrationSandbox();
    const captured: Array<{ url: string; headers: http.IncomingHttpHeaders }> = [];

    const upstream = await startUpstreamServer((req, res) => {
      captured.push({ url: req.url || '', headers: req.headers });
      res.writeHead(200, {
        'content-type': 'application/json',
        'x-quota-limit': '500',
        'x-quota-remaining': '499',
      });
      res.end(JSON.stringify({ ok: true }));
    });
    sb.servers.push(upstream.server);

    const pWithV1 = await sb.gateway.upsertProvider({
      name: '带V1上游',
      baseUrl: `${upstream.baseUrl}/v1/`,
      userAgent: 'DeckCustomUA/2.0',
      customHeaders: { 'x-deck-env': 'integration', host: 'evil.invalid' },
      models: [],
      enabled: true,
    });
    const k1 = await sb.gateway.upsertKey({
      providerId: pWithV1.id,
      name: 'I1 Key',
      key: 'mock-key-i1-real',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i1',
      providerId: pWithV1.id,
      primaryKeyId: k1.id,
      keyScheduleMode: 'exclusive',
    });

    const gw = await sb.gateway.ensureInstanceGateway(inst.id);
    expect(gw.port).toBeGreaterThan(0);
    expect(sb.gateway.getInstanceGatewayStatus(inst.id).gatewayListening).toBe(true);

    const res = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer placeholder-from-client',
        'accept-encoding': 'gzip, br',
        'content-type': 'application/json',
        'openai-beta': 'assistants=v2',
      },
      body: JSON.stringify({ model: 'm1', messages: [] }),
    });

    expect(res.status).toBe(200);
    expect(res.headers.get('access-control-expose-headers')).toContain('x-quota-remaining');
    expect(captured).toHaveLength(1);
    expect(captured[0].url).toBe('/v1/chat/completions');
    expect(captured[0].headers.authorization).toBe('Bearer mock-key-i1-real');
    expect(captured[0].headers['accept-encoding']).toBe('identity');
    expect(captured[0].headers['user-agent']).toBe('DeckCustomUA/2.0');
    expect(captured[0].headers['x-deck-env']).toBe('integration');
    expect(captured[0].headers['openai-beta']).toBe('assistants=v2');
    // 绝不透传来自自定义头覆盖的伪造 host
    expect(captured[0].headers.host).not.toBe('evil.invalid');
  });

  it('I2: SSE 流式实时透传（TTFT 首片到达早于尾片写出）及客户端中途断连释放 inflight', async () => {
    const sb = createIntegrationSandbox();
    let releaseChunk3: (() => void) | null = null;
    let upstreamSawAbort = false;

    const upstream = await startUpstreamServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
      res.write('data: {"chunk":1}\n\n');
      setTimeout(() => {
        if (!res.writableEnded) res.write('data: {"chunk":2}\n\n');
      }, 25);

      req.on('close', () => {
        upstreamSawAbort = true;
      });

      releaseChunk3 = () => {
        if (!res.writableEnded) {
          res.write('data: {"chunk":3}\n\n');
          res.end('data: [DONE]\n\n');
        }
      };
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'SSE 上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'SSE Key',
      key: 'mock-key-i2-sse',
      rpm: 0,
      concurrency: 2,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i2',
      providerId: provider.id,
      primaryKeyId: key.id,
      keyScheduleMode: 'exclusive',
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    // 1. 验证 TTFT：第 3 片尚未写出前，客户端已经读到前两片 SSE
    const resp = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      body: JSON.stringify({ stream: true }),
    });
    expect(resp.status).toBe(200);
    const reader = resp.body!.getReader();
    const decoder = new TextDecoder();
    let receivedBeforeChunk3 = '';

    while (!receivedBeforeChunk3.includes('"chunk":2')) {
      const { value, done } = await reader.read();
      if (done) break;
      receivedBeforeChunk3 += decoder.decode(value, { stream: true });
    }
    expect(receivedBeforeChunk3).toContain('"chunk":1');
    expect(receivedBeforeChunk3).toContain('"chunk":2');
    expect(receivedBeforeChunk3).not.toContain('"chunk":3');

    // 放行第 3 片并读完
    releaseChunk3!();
    let tail = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      tail += decoder.decode(value, { stream: true });
    }
    expect(tail).toContain('[DONE]');
    await new Promise((r) => setTimeout(r, 30));
    expect(sb.gateway.getKeyRuntime(key.id)?.inflight).toBe(0);

    // 2. 验证客户端中途断连时及时中止上游并释放 inflight
    const ac = new AbortController();
    const resp2 = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      body: JSON.stringify({ stream: true }),
      signal: ac.signal,
    });
    const reader2 = resp2.body!.getReader();
    await reader2.read(); // 读到首片后立即断开
    ac.abort();
    await reader2.cancel().catch(() => {});
    await new Promise((r) => setTimeout(r, 80));
    expect(sb.gateway.getKeyRuntime(key.id)?.inflight).toBe(0);
    expect(upstreamSawAbort).toBe(true);
  });

  it('I3: failover 真实 HTTP 429 -> 401 -> 200 主备切换与 POST 请求体无损重放', async () => {
    const sb = createIntegrationSandbox({ defaultCooldownMs: 400 });
    const upstream = await startUpstreamServer((req, res, body) => {
      const auth = String(req.headers.authorization || '');
      if (auth === 'Bearer mock-key-i3-1') {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '10' });
        res.end(JSON.stringify({ error: { code: 'daily_quota_exceeded' } }));
        return;
      }
      if (auth === 'Bearer mock-key-i3-2') {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'invalid token' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          keyUsed: auth,
          echoedPayload: JSON.parse(body.toString('utf8')),
        }),
      );
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I3 上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const k1 = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: '主1',
      key: 'mock-key-i3-1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: '备2',
      key: 'mock-key-i3-2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    const k3 = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: '备3',
      key: 'mock-key-i3-3',
      rpm: 0,
      concurrency: 0,
      priority: 3,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i3',
      providerId: provider.id,
      keyScheduleMode: 'failover',
      primaryKeyId: k1.id,
      keyPoolIds: [k2.id, k3.id],
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    const payload = {
      model: 'deepseek-chat',
      temperature: 0.2,
      messages: [{ role: 'user', content: '确保请求体无损重放到第三把 Key' }],
    };

    const resp = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });

    expect(resp.status).toBe(200);
    const json = (await resp.json()) as { keyUsed: string; echoedPayload: typeof payload };
    expect(json.keyUsed).toBe('Bearer mock-key-i3-3');
    expect(json.echoedPayload).toEqual(payload);

    expect(sb.gateway.getKeyRuntime(k1.id)?.status).toBe('exhausted');
    expect(sb.gateway.getKeyRuntime(k2.id)?.dead).toBe(true);
    expect(sb.gateway.getKeyRuntime(k3.id)?.status).toBe('ready');
    expect(sb.gateway.getInstanceGatewayStatus(inst.id).activeKeyId).toBe(k3.id);
  });

  it('I4: round_robin 真并发负载均衡与单 Key 限流自愈', async () => {
    const sb = createIntegrationSandbox({ defaultCooldownMs: 500 });
    const successCountByKey = new Map<string, number>();

    const upstream = await startUpstreamServer(async (req, res) => {
      const auth = String(req.headers.authorization || '').replace('Bearer ', '');
      if (auth === 'mock-key-i4-1') {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '10' });
        res.end(JSON.stringify({ error: { message: 'rate limited' } }));
        return;
      }
      await new Promise((r) => setTimeout(r, 15));
      successCountByKey.set(auth, (successCountByKey.get(auth) ?? 0) + 1);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I4 轮询上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const k1 = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'RR1',
      key: 'mock-key-i4-1',
      rpm: 0,
      concurrency: 4,
      priority: 1,
      disabled: false,
    });
    const k2 = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'RR2',
      key: 'mock-key-i4-2',
      rpm: 0,
      concurrency: 4,
      priority: 2,
      disabled: false,
    });
    const k3 = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'RR3',
      key: 'mock-key-i4-3',
      rpm: 0,
      concurrency: 4,
      priority: 3,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i4',
      providerId: provider.id,
      keyScheduleMode: 'round_robin',
      keyPoolIds: [k1.id, k2.id, k3.id],
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    const responses = await Promise.all(
      Array.from({ length: 6 }, (_, idx) =>
        fetch(`${gw.baseUrl}/v1/chat/completions`, {
          method: 'POST',
          body: JSON.stringify({ seq: idx }),
        }),
      ),
    );

    expect(responses.every((r) => r.status === 200)).toBe(true);
    expect(sb.gateway.getKeyRuntime(k1.id)?.status).toBe('cooling');
    // k2 与 k3 共同接管了剩余流量并均衡分担
    const c2 = successCountByKey.get('mock-key-i4-2') ?? 0;
    const c3 = successCountByKey.get('mock-key-i4-3') ?? 0;
    expect(c2 + c3).toBe(6);
    expect(c2).toBeGreaterThanOrEqual(2);
    expect(c3).toBeGreaterThanOrEqual(2);
  });

  it('I5: 真实 Mock HTTP 代理转发：401/429 不切 VPN；代理断开/502 精准触发故障回调；通道未就绪拒直连', async () => {
    let upstreamStatus = 200;
    let upstreamHits = 0;
    const upstream = await startUpstreamServer((_req, res) => {
      upstreamHits += 1;
      res.writeHead(upstreamStatus, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: upstreamStatus }));
    });
    const proxy = await startMockForwardConnectProxy();

    let channelUrl: string | null = proxy.proxyUrl;
    const onFail = vi.fn();
    const onSuccess = vi.fn();

    const sb = createIntegrationSandbox({
      getChannelProxyUrl: () => channelUrl,
      onChannelNetworkFailure: onFail,
      onChannelSuccess: onSuccess,
    });
    sb.servers.push(upstream.server, proxy.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I5 上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I5 Key',
      key: 'mock-key-i5',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i5',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: key.id,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-vpn-1',
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    // 1. 正常代理 200 与上游 401/429 -> 不触发网络故障，正常触发成功回调
    const rOk = await fetch(`${gw.baseUrl}/v1/models`);
    expect(rOk.status).toBe(200);
    upstreamStatus = 429;
    const r429 = await fetch(`${gw.baseUrl}/v1/models`);
    expect(r429.status).toBe(429);
    await sb.gateway.resetKeyRuntime(key.id);
    upstreamStatus = 401;
    const r401 = await fetch(`${gw.baseUrl}/v1/models`);
    expect(r401.status).toBe(401);

    expect(onFail).toHaveBeenCalledTimes(0);
    expect(onSuccess).toHaveBeenCalledTimes(3);
    expect(proxy.hitCount()).toBe(3);

    // 2. 通道未就绪 -> 503 且不泄露至上游
    await sb.gateway.resetKeyRuntime(key.id);
    const hitsBefore = upstreamHits;
    channelUrl = null;
    const rNoCh = await fetch(`${gw.baseUrl}/v1/models`);
    expect(rNoCh.status).toBe(503);
    expect(upstreamHits).toBe(hitsBefore);

    // 3. 代理关闭模拟 ECONNREFUSED -> 精准触发 onChannelNetworkFailure('ch-vpn-1', err)
    channelUrl = proxy.proxyUrl;
    await new Promise<void>((resolve) => {
      proxy.server.close(() => resolve());
      proxy.server.closeAllConnections?.();
    });
    const rConnRefused = await fetch(`${gw.baseUrl}/v1/models`);
    expect(rConnRefused.status).toBe(502);
    expect(onFail).toHaveBeenCalledTimes(1);
    expect(onFail.mock.calls[0][0]).toBe('ch-vpn-1');
  });

  it('I6: 端到端查额度、用量趋势与诊断日志多维筛选及 ConfigStore 重启持久化验证', async () => {
    const sb = createIntegrationSandbox({ slowThresholdMs: 100 });
    let reqIdx = 0;

    const upstream = await startUpstreamServer(async (req, res) => {
      if (req.url === '/v1/models') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-quota-limit': '200',
          'x-quota-used': '40',
          'x-quota-remaining': '160',
        });
        res.end(JSON.stringify({ data: [] }));
        return;
      }
      reqIdx += 1;
      if (reqIdx === 1) {
        await new Promise((r) => setTimeout(r, 130)); // 慢请求（ConfigStore 最小阈值为 100ms）
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-quota-used': '50',
          'x-quota-remaining': '150',
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'upstream crash' } }));
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I6 上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I6 Key',
      key: 'mock-key-i6-persist',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i6',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: key.id,
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    const probeRes = await sb.gateway.probeKeyQuota(provider.id, key.id, 'models');
    expect(probeRes.ok).toBe(true);
    expect(probeRes.runtime.used).toBe(40);

    await fetch(`${gw.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    await fetch(`${gw.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });

    // 刷新落盘并用全新 ConfigStore + GatewayManager 实例从同一目录冷启动恢复
    await sb.gateway.dispose();
    await sb.store.dispose();

    const reloadedStore = new ConfigStore({ dataDir: sb.dir, slowThresholdMs: 100 });
    const reloadedGw = new GatewayManager({ configStore: reloadedStore, slowThresholdMs: 100 });
    try {
      const series = reloadedGw.getUsageSeries({ range: '1h', instanceId: inst.id });
      const totalReq = series.reduce((s, b) => s + b.requests, 0);
      const totalQuota = series.reduce((s, b) => s + b.quotaConsumed, 0);
      expect(totalReq).toBe(2);
      expect(totalQuota).toBe(10); // 50 - 40

      const slowLogs = reloadedGw.queryDiagnosticLogsPaged({ slowOnly: true, minLatencyMs: 100 });
      expect(slowLogs.total).toBeGreaterThanOrEqual(1);

      const errLogs = reloadedGw.queryDiagnosticLogsPaged({ onlyErrors: true, search: '500' });
      expect(errLogs.total).toBeGreaterThanOrEqual(1);
    } finally {
      await reloadedGw.dispose();
      await reloadedStore.dispose();
    }
  });

  it('I7: 长流式 SSE 超时分离（总时长超 requestTimeoutMs 不切断；首包超时 504；空闲超时 stream_idle_timeout）', async () => {
    let scenario: 'long_sse' | 'slow_header' | 'idle_stall' = 'long_sse';
    const stallTimers: NodeJS.Timeout[] = [];

    const upstream = await startUpstreamServer((_req, res) => {
      if (scenario === 'long_sse') {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        let count = 0;
        const iv = setInterval(() => {
          if (res.writableEnded || res.destroyed) {
            clearInterval(iv);
            return;
          }
          count += 1;
          res.write(`data: {"chunk":${count}}\n\n`);
          if (count >= 7) {
            clearInterval(iv);
            res.end('data: [DONE]\n\n');
          }
        }, 110);
        stallTimers.push(iv as unknown as NodeJS.Timeout);
        res.on('close', () => clearInterval(iv));
        return;
      }

      if (scenario === 'slow_header') {
        const t = setTimeout(() => {
          if (!res.headersSent) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
          }
        }, 450);
        stallTimers.push(t);
        res.on('close', () => clearTimeout(t));
        return;
      }

      // idle_stall: 立即发首片，随后卡顿 1500ms 跨越 undici FastTimer 两拍窗口
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: {"chunk":1}\n\n');
      const t = setTimeout(() => {
        if (!res.writableEnded && !res.destroyed) {
          res.end('data: [DONE]\n\n');
        }
      }, 1500);
      stallTimers.push(t);
      res.on('close', () => clearTimeout(t));
    });

    const proxy = await startMockForwardConnectProxy();
    const onFail = vi.fn();
    const onSuccess = vi.fn();

    const sb = createIntegrationSandbox({
      getChannelProxyUrl: () => proxy.proxyUrl,
      onChannelNetworkFailure: onFail,
      onChannelSuccess: onSuccess,
    });
    sb.servers.push(upstream.server, proxy.server);
    sb.cleanups.push(() => {
      for (const t of stallTimers) clearTimeout(t);
    });

    const provider = await sb.gateway.upsertProvider({
      name: 'I7 长流上游',
      baseUrl: upstream.baseUrl,
      timeoutMs: 300,
      streamIdleTimeoutMs: 1200,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I7 Key',
      key: 'mock-key-i7-stream',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i7',
      providerId: provider.id,
      primaryKeyId: key.id,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-i7',
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    // 1. 总流时长 (~770ms) 远超 requestTimeoutMs (300ms) -> 完整收完且 0 次故障回调
    scenario = 'long_sse';
    const rLong = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      body: JSON.stringify({ stream: true }),
    });
    expect(rLong.status).toBe(200);
    const fullText = await rLong.text();
    expect(fullText).toContain('"chunk":7');
    expect(fullText).toContain('[DONE]');
    expect(onFail).toHaveBeenCalledTimes(0);
    expect(onSuccess).toHaveBeenCalledTimes(1);
    expect(sb.gateway.getKeyRuntime(key.id)?.inflight).toBe(0);

    // 2. 首包等待超 timeoutMs (250ms vs 450ms) -> 返回 504 upstream_timeout 且触发 1 次通道故障
    await sb.gateway.upsertProvider({
      id: provider.id,
      name: provider.name,
      baseUrl: provider.baseUrl,
      timeoutMs: 250,
      streamIdleTimeoutMs: 1200,
      models: [],
      enabled: true,
    });
    scenario = 'slow_header';
    const rTimeout = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      body: JSON.stringify({ stream: true }),
    });
    expect(rTimeout.status).toBe(504);
    const errJson = (await rTimeout.json()) as { error: { code: string } };
    expect(errJson.error.code).toBe('upstream_timeout');
    expect(onFail).toHaveBeenCalledTimes(1);
    expect(onFail.mock.calls[0][0]).toBe('ch-i7');

    // 3. 流式空闲超时 UND_ERR_BODY_TIMEOUT (streamIdleTimeoutMs=500, 停滞 1500ms)
    await sb.gateway.upsertProvider({
      id: provider.id,
      name: provider.name,
      baseUrl: provider.baseUrl,
      timeoutMs: 1000,
      streamIdleTimeoutMs: 500,
      models: [],
      enabled: true,
    });
    scenario = 'idle_stall';
    const rIdle = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      body: JSON.stringify({ stream: true }),
    });
    let idleBody = '';
    let idleErrored = false;
    try {
      idleBody = await rIdle.text();
    } catch {
      idleErrored = true;
    }
    expect(idleErrored || !idleBody.includes('[DONE]')).toBe(true);
    await new Promise((r) => setTimeout(r, 40));
    expect(onFail).toHaveBeenCalledTimes(2);
    const logs = sb.gateway.queryDiagnosticLogs({ instanceId: inst.id });
    expect(logs.some((l) => l.message.includes('空闲超时'))).toBe(true);
    expect(sb.gateway.getKeyRuntime(key.id)?.inflight).toBe(0);
  });

  it('I8: 保留 content-encoding: gzip 透传、动态逐跳头/伪头清洗与慢消费背压验证', async () => {
    const sb = createIntegrationSandbox();
    let mode: 'gzip_200' | 'gzip_400' | 'large_stream' = 'gzip_200';

    const upstream = await startUpstreamServer((_req, res) => {
      if (mode === 'gzip_200') {
        const compressed = zlib.gzipSync(Buffer.from(JSON.stringify({ ok: true, msg: 'gzip_ok' }), 'utf8'));
        res.writeHead(200, {
          'content-type': 'application/json',
          'content-encoding': 'gzip',
          connection: 'x-hop-secret',
          'x-hop-secret': 'should-be-stripped',
          'x-custom-keep': 'kept',
        });
        res.end(compressed);
        return;
      }
      if (mode === 'gzip_400') {
        const compressed = zlib.gzipSync(
          Buffer.from(JSON.stringify({ error: { message: 'bad_gzip_req' } }), 'utf8'),
        );
        res.writeHead(400, {
          'content-type': 'application/json',
          'content-encoding': 'gzip',
        });
        res.end(compressed);
        return;
      }

      // large_stream: 写入 512 KiB 数据验证背压下完整无损接收
      res.writeHead(200, { 'content-type': 'text/plain' });
      const block = Buffer.alloc(32 * 1024, 0x41);
      for (let i = 0; i < 16; i += 1) {
        res.write(block);
      }
      res.end();
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I8 Gzip 上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I8 Key',
      key: 'mock-key-i8-gzip',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i8',
      providerId: provider.id,
      primaryKeyId: key.id,
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    // 1. 原生 http.request 校验 200 gzip 原始响应头与压缩字节保留
    const rawResp = await new Promise<{
      status: number;
      headers: http.IncomingHttpHeaders;
      body: Buffer;
    }>((resolve, reject) => {
      const req = http.request(`${gw.baseUrl}/v1/models`, { method: 'GET' }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          }),
        );
      });
      req.on('error', reject);
      req.end();
    });
    expect(rawResp.status).toBe(200);
    expect(rawResp.headers['content-encoding']).toBe('gzip');
    expect(rawResp.headers['x-hop-secret']).toBeUndefined();
    expect(rawResp.headers['x-custom-keep']).toBe('kept');
    expect(JSON.parse(zlib.gunzipSync(rawResp.body).toString('utf8'))).toEqual({
      ok: true,
      msg: 'gzip_ok',
    });

    // 2. fetch 请求 200 与 400 gzip 均能正常解码 JSON
    const f200 = await fetch(`${gw.baseUrl}/v1/models`);
    expect(f200.status).toBe(200);
    expect(await f200.json()).toEqual({ ok: true, msg: 'gzip_ok' });

    mode = 'gzip_400';
    const f400 = await fetch(`${gw.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(f400.status).toBe(400);
    expect(await f400.json()).toEqual({ error: { message: 'bad_gzip_req' } });

    // 3. 慢消费背压测试：手动 pause/resume 消费 512 KiB 响应流无丢包
    mode = 'large_stream';
    const receivedTotal = await new Promise<number>((resolve, reject) => {
      const req = http.request(`${gw.baseUrl}/v1/chat/completions`, { method: 'POST' }, (res) => {
        let len = 0;
        res.on('data', (chunk: Buffer) => {
          len += chunk.length;
          res.pause();
          setTimeout(() => res.resume(), 5);
        });
        res.on('end', () => resolve(len));
        res.on('error', reject);
      });
      req.on('error', reject);
      req.end('{}');
    });
    expect(receivedTotal).toBe(512 * 1024);
  });

  it('I9: 端到端全池 Key（含短 Key 与元字符 Key）+ URL 查询参数 + 代理密码全脱敏（含落盘验证）', async () => {
    const sb = createIntegrationSandbox();
    const seenUrls: string[] = [];

    const k1Val = 'mock-key-i9-primary-secret';
    const k2Val = 'sk-$i9+b*[0].?(x|y)\\z';
    const k3Val = 'k#9';

    const upstream = await startUpstreamServer((req, res) => {
      seenUrls.push(req.url || '');
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      // 403 回显所有全池密钥与带密码代理 URL，测试网关日志与磁盘文件零明文泄露
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(
        `denied k1=${k1Val} k2=${k2Val} k3=${k3Val} bearer=Bearer tokI9Secret proxy=http://admin:proxyPass99@127.0.0.1:8888`,
      );
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I9 脱敏上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const k1 = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I9-K1',
      key: k1Val,
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I9-K2',
      key: k2Val,
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I9-K3',
      key: k3Val,
      rpm: 0,
      concurrency: 0,
      priority: 3,
      disabled: false,
    });

    const inst = await createTestInstance(sb.store, {
      id: 'inst-i9',
      providerId: provider.id,
      primaryKeyId: k1.id,
      keyScheduleMode: 'exclusive',
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    const rGet = await fetch(`${gw.baseUrl}/v1/models?api_key=url-sec-1&token=url-tok-2&api-version=2024-06-01`);
    expect(rGet.status).toBe(200);
    // 验证发往上游时完整保留了原查询参数
    expect(seenUrls[0]).toContain('api_key=url-sec-1');
    expect(seenUrls[0]).toContain('api-version=2024-06-01');

    const rPost = await fetch(`${gw.baseUrl}/v1/chat/completions?Authorization=url-auth-3`, {
      method: 'POST',
      body: '{}',
    });
    expect(rPost.status).toBe(403);

    const memLogs = JSON.stringify(sb.gateway.queryDiagnosticLogs());
    const rtLastError = sb.gateway.getKeyRuntime(k1.id)?.lastError ?? '';

    await sb.gateway.dispose();
    await sb.store.dispose();

    const logsFileRaw = fs.readFileSync(path.join(sb.dir, 'diagnostic-logs.json'), 'utf8');
    const usageFileRaw = fs.readFileSync(path.join(sb.dir, 'usage-stats.json'), 'utf8');
    const combinedStored = `${memLogs}\n${rtLastError}\n${logsFileRaw}\n${usageFileRaw}`;

    for (const secretStr of [
      k1Val,
      k2Val,
      k3Val,
      'tokI9Secret',
      'proxyPass99',
      'url-sec-1',
      'url-tok-2',
      'url-auth-3',
    ]) {
      expect(combinedStored).not.toContain(secretStr);
    }
    expect(logsFileRaw).toContain('api-version=2024-06-01');
  });

  it('I10: 原生 http.request 55MiB 连续及并发稳定收到完整 413 JSON（0 次 ECONNRESET）与半关闭防护', async () => {
    const sb = createIntegrationSandbox();
    const upstream = await startUpstreamServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I10 413上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I10 Key',
      key: 'mock-key-i10-413',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i10',
      providerId: provider.id,
      primaryKeyId: key.id,
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    const send55MiB = (): Promise<{ status: number; code: string }> =>
      new Promise((resolve, reject) => {
        const target = new URL(`${gw.baseUrl}/v1/chat/completions`);
        const reqErrors: Error[] = [];
        const totalChunks = 55;
        const oneMiB = Buffer.alloc(1024 * 1024, 0x61);
        let settled = false;

        const req = http.request(
          {
            hostname: target.hostname,
            port: Number(target.port),
            path: target.pathname,
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'transfer-encoding': 'chunked',
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => {
              if (settled) return;
              settled = true;
              if (reqErrors.length > 0) {
                reject(reqErrors[0]);
                return;
              }
              const bodyJson = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
                error?: { code?: string };
              };
              resolve({
                status: res.statusCode || 0,
                code: bodyJson.error?.code || '',
              });
            });
          },
        );

        req.on('error', (err) => {
          reqErrors.push(err);
          if (!settled) {
            settled = true;
            reject(err);
          }
        });

        let sent = 0;
        const pump = (): void => {
          while (sent < totalChunks) {
            sent += 1;
            const ok = req.write(oneMiB);
            if (!ok) {
              req.once('drain', pump);
              return;
            }
          }
          req.end();
        };
        pump();
      });

    // 连续 + 并发共 3 次 55 MiB 流式上传
    const seq1 = await send55MiB();
    expect(seq1).toEqual({ status: 413, code: 'payload_too_large' });

    const [conc1, conc2] = await Promise.all([send55MiB(), send55MiB()]);
    expect(conc1).toEqual({ status: 413, code: 'payload_too_large' });
    expect(conc2).toEqual({ status: 413, code: 'payload_too_large' });

    // 半关闭防护：客户端写入一半后销毁 socket，网关不挂起且后续请求仍正常
    await new Promise<void>((resolve) => {
      const target = new URL(`${gw.baseUrl}/v1/chat/completions`);
      const req = http.request({
        hostname: target.hostname,
        port: Number(target.port),
        path: target.pathname,
        method: 'POST',
        headers: { 'content-length': '1024' },
      });
      req.on('error', () => resolve());
      req.write('partial');
      setTimeout(() => {
        req.destroy();
        resolve();
      }, 30);
    });

    const healthCheck = await fetch(`${gw.baseUrl}/v1/models`);
    expect(healthCheck.status).toBe(200);
  });

  it('I11: 纯 net Mock SOCKS5（含密码认证与 socks5h 域名透传）及通道故障精准触发', async () => {
    const upstream = await startUpstreamServer((req, res) => {
      res.writeHead(200, {
        'content-type': 'application/json',
        'x-quota-limit': '100',
        'x-quota-remaining': '88',
      });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
    const socksProxy = await startMockSocks5Proxy({
      expectedAuth: { username: 'alice@1', password: 's:ecret' },
    });

    const onFail = vi.fn();
    const onSuccess = vi.fn();
    let channelUrl: string | null = socksProxy.socks5hUrl;

    const sb = createIntegrationSandbox({
      getChannelProxyUrl: () => channelUrl,
      onChannelNetworkFailure: onFail,
      onChannelSuccess: onSuccess,
    });
    sb.servers.push(upstream.server);
    sb.cleanups.push(() => socksProxy.close());

    // 使用 localhost 以验证 socks5h:// 下 ATYP=0x03 远端域名透传
    const localhostBaseUrl = `http://localhost:${upstream.port}`;
    const provider = await sb.gateway.upsertProvider({
      name: 'I11 SOCKS5 上游',
      baseUrl: localhostBaseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I11 Key',
      key: 'mock-key-i11-socks5',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    // 1. custom socks5:// 与 socks5h://（带 RFC1929 账密）
    const customInst = await createTestInstance(sb.store, {
      id: 'inst-i11-custom',
      providerId: provider.id,
      primaryKeyId: key.id,
      proxyMode: 'custom',
      customProxyUrl: socksProxy.socks5hUrl,
    });
    const gwCustom = await sb.gateway.ensureInstanceGateway(customInst.id);

    const r1 = await fetch(`${gwCustom.baseUrl}/v1/models`);
    expect(r1.status).toBe(200);
    expect(socksProxy.authSuccessCount()).toBeGreaterThanOrEqual(1);
    expect(socksProxy.lastAtyp()).toBe(3);
    expect(socksProxy.lastTargetHost()).toBe('localhost');

    // 验证 probeKeyQuota 通过 SOCKS5 代理探测
    const probeRes = await sb.gateway.probeKeyQuota(provider.id, key.id, 'models');
    expect(probeRes.ok).toBe(true);
    expect(probeRes.via).toBe('custom_proxy');
    expect(probeRes.runtime.remaining).toBe(88);

    // 2. vpn_channel 指向 SOCKS5 代理，在代理拒绝 CONNECT (0x05) 与关闭后精准触发 onChannelNetworkFailure
    const vpnInst = await createTestInstance(sb.store, {
      id: 'inst-i11-vpn',
      providerId: provider.id,
      primaryKeyId: key.id,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-socks5',
    });
    const gwVpn = await sb.gateway.ensureInstanceGateway(vpnInst.id);

    // 先验证正常通畅
    const rVpnOk = await fetch(`${gwVpn.baseUrl}/v1/models`);
    expect(rVpnOk.status).toBe(200);
    expect(onFail).toHaveBeenCalledTimes(0);

    // 代理返回 SOCKS5 REP=0x05 拒绝连接 -> 断开现有空闲隧道强制重连并验证 502 + onFail
    socksProxy.setRejectConnect(true);
    socksProxy.dropActiveSockets();
    const rReject = await fetch(`${gwVpn.baseUrl}/v1/models`);
    expect(rReject.status).toBe(502);
    expect(onFail).toHaveBeenCalledTimes(1);
    expect(onFail.mock.calls[0][0]).toBe('ch-socks5');

    // 关闭代理端口 -> 502 + onFail 第 2 次
    await socksProxy.close();
    const rClosed = await fetch(`${gwVpn.baseUrl}/v1/models`);
    expect(rClosed.status).toBe(502);
    expect(onFail).toHaveBeenCalledTimes(2);

    // 诊断日志绝不泄露代理密码
    const allLogs = JSON.stringify(sb.gateway.queryDiagnosticLogs());
    expect(allLogs).not.toContain('s:ecret');
    expect(allLogs).not.toContain('s%3Aecret');
  });

  it('I12: 首包前/后中止 KeyRuntimeState 统计口径统一与非 2xx 配额增量精度', async () => {
    const sb = createIntegrationSandbox();
    let reqMode: 'slow_header' | 'sse_stall' | 'ok_quota' | '429_quota' = 'slow_header';
    const timers: NodeJS.Timeout[] = [];

    const upstream = await startUpstreamServer((_req, res) => {
      if (reqMode === 'slow_header') {
        const t = setTimeout(() => {
          if (!res.headersSent) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end('{}');
          }
        }, 300);
        timers.push(t);
        res.on('close', () => clearTimeout(t));
        return;
      }

      if (reqMode === 'sse_stall') {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write('data: {"chunk":1}\n\n');
        const t = setTimeout(() => {
          if (!res.writableEnded && !res.destroyed) res.end('data: [DONE]\n\n');
        }, 500);
        timers.push(t);
        res.on('close', () => clearTimeout(t));
        return;
      }

      if (reqMode === 'ok_quota') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-quota-limit': '100',
          'x-quota-used': '10',
          'x-quota-remaining': '90',
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      res.writeHead(429, {
        'content-type': 'application/json',
        'retry-after': '1',
        'x-quota-limit': '100',
        'x-quota-used': '15',
        'x-quota-remaining': '85',
      });
      res.end(JSON.stringify({ error: { message: 'rate limited' } }));
    });
    sb.servers.push(upstream.server);
    sb.cleanups.push(() => {
      for (const t of timers) clearTimeout(t);
    });

    const provider = await sb.gateway.upsertProvider({
      name: 'I12 口径上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I12 Key',
      key: 'mock-key-i12-metrics',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i12',
      providerId: provider.id,
      primaryKeyId: key.id,
      keyScheduleMode: 'exclusive',
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    // 1. 首包前客户端中止
    reqMode = 'slow_header';
    const ac1 = new AbortController();
    setTimeout(() => ac1.abort(), 40);
    await expect(
      fetch(`${gw.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}', signal: ac1.signal }),
    ).rejects.toThrow();
    await new Promise((r) => setTimeout(r, 40));

    const rt1 = sb.gateway.getKeyRuntime(key.id)!;
    expect(rt1.totalRequests).toBe(1);
    expect(rt1.errorRequests).toBe(1);
    expect(rt1.avgLatencyMs).toBeGreaterThan(0);
    expect(rt1.inflight).toBe(0);
    expect(rt1.status).toBe('ready');

    // 2. 首包后 SSE 中途中止
    reqMode = 'sse_stall';
    const ac2 = new AbortController();
    const resp2 = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      body: '{}',
      signal: ac2.signal,
    });
    const reader = resp2.body!.getReader();
    await reader.read();
    ac2.abort();
    await reader.cancel().catch(() => {});
    await new Promise((r) => setTimeout(r, 60));

    const rt2 = sb.gateway.getKeyRuntime(key.id)!;
    expect(rt2.totalRequests).toBe(2);
    expect(rt2.errorRequests).toBe(2);
    expect(rt2.avgLatencyMs).toBeGreaterThan(0);
    expect(rt2.inflight).toBe(0);
    expect(rt2.status).toBe('ready');

    // 3. 验证与 UsageSeries 口径 1:1 一致
    const seriesBeforeQuota = sb.gateway.getUsageSeries({ range: '1h', instanceId: inst.id, keyId: key.id });
    const totalsBefore = seriesBeforeQuota.reduce(
      (acc, b) => {
        acc.requests += b.requests;
        acc.failures += b.failures;
        return acc;
      },
      { requests: 0, failures: 0 },
    );
    expect(totalsBefore.requests).toBe(rt2.totalRequests);
    expect(totalsBefore.failures).toBe(rt2.errorRequests);

    // 4. 非 2xx (429) 递增 x-quota-used (10 -> 15) 精确记录 quotaConsumed 增量 5
    reqMode = 'ok_quota';
    const rOk = await fetch(`${gw.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(rOk.status).toBe(200);

    reqMode = '429_quota';
    const r429 = await fetch(`${gw.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(r429.status).toBe(429);

    const seriesAfterQuota = sb.gateway.getUsageSeries({ range: '1h', instanceId: inst.id, keyId: key.id });
    const quotaSum = seriesAfterQuota.reduce((s, b) => s + b.quotaConsumed, 0);
    expect(quotaSum).toBe(15); // 10 + (15 - 10)
  });

  it('I13: HTTP 200 SSE 首包繁忙高频重连自愈、正常文本零误杀、致命错误不重试与瞬时 503 重连', async () => {
    const sb = createIntegrationSandbox();
    await sb.store.updateConfig((d) => {
      d.network.gatewayRetryOnBusySse = true;
      d.network.gatewayRetryMaxAttempts = 5;
      d.network.gatewayRetryInitialDelayMs = 50;
      d.network.gatewayRetryMaxDelayMs = 120;
    });

    let mode: 'busy_then_ok' | 'normal_busy_text' | 'fatal_200' | 'transient_503_then_ok' = 'busy_then_ok';
    let hits = 0;

    const upstream = await startUpstreamServer((_req, res) => {
      hits += 1;
      if (mode === 'busy_then_ok') {
        res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
        if (hits <= 2) {
          res.end(
            'data: {"error":{"message":"The service is busy right now. Please try again in a moment."}}\n\n',
          );
          return;
        }
        res.write('data: {"choices":[{"delta":{"role":"assistant","content":"重连成功"}}]}\n\n');
        res.end('data: [DONE]\n\n');
        return;
      }

      if (mode === 'normal_busy_text') {
        res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
        res.write(
          'data: {"choices":[{"delta":{"role":"assistant","content":"The service is busy right now"}}]}\n\n',
        );
        res.end('data: [DONE]\n\n');
        return;
      }

      if (mode === 'fatal_200') {
        res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
        res.end('data: {"error":{"code":"daily_quota_exceeded","message":"daily_quota_exceeded"}}\n\n');
        return;
      }

      if (hits <= 2) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'service temporarily overloaded' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, recoveredAtHit: hits }));
    });
    sb.servers.push(upstream.server);

    const provider = await sb.gateway.upsertProvider({
      name: 'I13 抗繁忙上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await sb.gateway.upsertKey({
      providerId: provider.id,
      name: 'I13 Key',
      key: 'mock-key-i13-retry',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await createTestInstance(sb.store, {
      id: 'inst-i13',
      providerId: provider.id,
      primaryKeyId: key.id,
      keyScheduleMode: 'exclusive',
    });
    const gw = await sb.gateway.ensureInstanceGateway(inst.id);

    // 1. 前 2 次伪 200 SSE 繁忙事件被网关静默拦截重连，第 3 次成功透传真实内容
    mode = 'busy_then_ok';
    hits = 0;
    const r1 = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ stream: true }),
    });
    expect(r1.status).toBe(200);
    const t1 = await r1.text();
    expect(t1).toContain('重连成功');
    expect(t1).not.toContain('service is busy');
    expect(hits).toBe(3);
    expect(sb.gateway.getKeyRuntime(key.id)?.inflight).toBe(0);
    const logs1 = sb.gateway.queryDiagnosticLogs({ instanceId: inst.id });
    expect(logs1.some((l) => l.message.includes('高频重连 2 次后恢复'))).toBe(true);

    // 2. 模型正文恰好输出 "The service is busy right now" -> 绝不误判重连（仅命中 1 次）
    mode = 'normal_busy_text';
    hits = 0;
    const r2 = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ stream: true }),
    });
    expect(r2.status).toBe(200);
    expect(await r2.text()).toContain('The service is busy right now');
    expect(hits).toBe(1);

    // 3. 伪 200 中携带致命错误 daily_quota_exceeded -> 绝不重试（仅命中 1 次）
    mode = 'fatal_200';
    hits = 0;
    const r3 = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ stream: true }),
    });
    expect(r3.status).toBe(200);
    expect(await r3.text()).toContain('daily_quota_exceeded');
    expect(hits).toBe(1);

    // 4. 开启 gatewayRetryOnHttpTransient 后，单 Key 瞬时 503 自动高频原地重连并成功恢复
    await sb.store.updateConfig((d) => {
      d.network.gatewayRetryOnHttpTransient = true;
    });
    mode = 'transient_503_then_ok';
    hits = 0;
    const r4 = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ stream: false }),
    });
    expect(r4.status).toBe(200);
    const j4 = (await r4.json()) as { ok: boolean; recoveredAtHit: number };
    expect(j4.ok).toBe(true);
    expect(j4.recoveredAtHit).toBe(3);
    expect(hits).toBe(3);
    expect(sb.gateway.getKeyRuntime(key.id)?.inflight).toBe(0);
  });
});
