import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import {
  GatewayManager,
  isTransportOrProxyFailure,
  joinUpstreamUrl,
  maskApiKey,
  sanitizeSecretText,
  sanitizeUrlForLog,
} from '../../src/main/gateway-manager';
import type { DshInstance } from '../../src/shared/types';

interface SandboxContext {
  dir: string;
  store: ConfigStore;
  gateway: GatewayManager;
  servers: http.Server[];
}

const activeSandboxes: SandboxContext[] = [];

async function startMockServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse, bodyText: string) => void | Promise<void>,
): Promise<{ server: http.Server; baseUrl: string; port: number }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      void Promise.resolve(handler(req, res, text)).catch((err) => {
        if (!res.headersSent) {
          res.writeHead(500);
        }
        res.end(String(err));
      });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${addr.port}`, port: addr.port };
}

function createSandbox(
  opts: {
    getChannelProxyUrl?: (channelId: string) => string | null | undefined;
    onChannelNetworkFailure?: (channelId: string, err: unknown) => void;
    onChannelSuccess?: (channelId: string) => void;
    probeTimeoutMs?: number;
    defaultCooldownMs?: number;
    slowThresholdMs?: number;
  } = {},
): SandboxContext {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-deck-gw-unit-'));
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
    probeTimeoutMs: opts.probeTimeoutMs ?? 500,
    defaultCooldownMs: opts.defaultCooldownMs ?? 500,
    slowThresholdMs: opts.slowThresholdMs ?? 80,
  });
  const ctx: SandboxContext = { dir, store, gateway, servers: [] };
  activeSandboxes.push(ctx);
  return ctx;
}

async function seedInstance(
  store: ConfigStore,
  partial: Partial<DshInstance> & Pick<DshInstance, 'id' | 'providerId'>,
): Promise<DshInstance> {
  const inst: DshInstance = {
    index: 1,
    name: `测试实例-${partial.id}`,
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
    colorBadge: '#3b82f6',
    createdAt: Date.now(),
    ...partial,
  };
  await store.updateConfig((draft) => {
    draft.instances.push(inst);
  });
  return inst;
}

afterEach(async () => {
  while (activeSandboxes.length > 0) {
    const ctx = activeSandboxes.pop()!;
    await ctx.gateway.dispose();
    await ctx.store.dispose();
    for (const s of ctx.servers) {
      await new Promise<void>((resolve) => {
        s.close(() => resolve());
        s.closeAllConnections?.();
      });
    }
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

describe('GatewayManager 单元测试（U1–U14）', () => {
  it('U1: 供应商与 Key 池 CRUD、脱敏视图、级联删除与启动残留校准', async () => {
    const ctx = createSandbox();
    const { store, gateway } = ctx;

    // 校验非法供应商参数
    await expect(
      gateway.upsertProvider({
        name: '   ',
        baseUrl: 'https://example.invalid',
        models: [],
        enabled: true,
      }),
    ).rejects.toThrow(/名称/);

    await expect(
      gateway.upsertProvider({
        name: '非法协议站点',
        baseUrl: 'ftp://example.invalid',
        models: [],
        enabled: true,
      }),
    ).rejects.toThrow(/http/);

    expect(gateway.getDefaultProvider()).toBeUndefined();

    const pDisabled = await gateway.upsertProvider({
      name: '备用站点',
      baseUrl: 'https://disabled.example.invalid/v1/',
      models: [{ id: 'm1', name: 'M1' }],
      enabled: false,
    });
    const pEnabled = await gateway.upsertProvider({
      name: '默认测试上游',
      baseUrl: 'http://127.0.0.1:49999/v1/',
      userAgent: 'TestAgent/1.0',
      models: [{ id: 'deepseek-chat', name: 'DeepSeek Chat' }],
      defaultModel: 'deepseek-chat',
      customHeaders: { 'x-custom-tag': 'deck' },
      enabled: true,
    });

    expect(pEnabled.baseUrl).toBe('http://127.0.0.1:49999/v1');
    expect(gateway.listProviders()).toHaveLength(2);
    expect(gateway.getDefaultProvider()?.id).toBe(pEnabled.id);
    expect(pDisabled.id).not.toBe(pEnabled.id);

    // Key CRUD 与脱敏
    const secretVal = 'mock-key-unit-secret-123456';
    const keyView = await gateway.upsertKey({
      providerId: pEnabled.id,
      name: '主测试 Key',
      key: secretVal,
      rpm: 60,
      concurrency: 3,
      priority: 1,
      disabled: false,
    });
    expect(keyView.hasKey).toBe(true);
    expect(keyView.maskedKey).not.toBe(secretVal);
    expect(keyView.maskedKey).toContain('****');
    expect(JSON.stringify(gateway.listKeyViews())).not.toContain(secretVal);
    expect(gateway.revealKey(keyView.id)).toEqual({ key: secretVal });

    // 停用与启用
    const disabledView = await gateway.toggleKeyDisabled({ id: keyView.id, disabled: true });
    expect(disabledView.disabled).toBe(true);
    expect(disabledView.runtime.status).toBe('disabled');
    const reEnabledView = await gateway.toggleKeyDisabled({ id: keyView.id, disabled: false });
    expect(reEnabledView.runtime.status).toBe('ready');

    // 模拟崩溃重启残留运行态：写入非零 inflight/rpmUsed 及已过期冷却，重新实例化 GatewayManager 校准
    store.updateKeyRuntime(keyView.id, (rt) => {
      rt.inflight = 5;
      rt.rpmUsed = 22;
      rt.exhaustedUntil = Date.now() - 5000;
      rt.remaining = 0;
      rt.status = 'exhausted';
    });
    const gatewayRebooted = new GatewayManager({ configStore: store });
    const calibrated = gatewayRebooted.getKeyRuntime(keyView.id)!;
    expect(calibrated.inflight).toBe(0);
    expect(calibrated.rpmUsed).toBe(0);
    expect(calibrated.status).toBe('ready');
    expect(calibrated.remaining).toBeNull();
    await gatewayRebooted.dispose();

    // resetKeyRuntime 复位 dead 与错误状态
    store.updateKeyRuntime(keyView.id, (rt) => {
      rt.dead = true;
      rt.status = 'dead';
      rt.lastError = 'invalid_api_key (401)';
    });
    const resetRt = await gateway.resetKeyRuntime(keyView.id);
    expect(resetRt.dead).toBe(false);
    expect(resetRt.status).toBe('ready');
    expect(resetRt.lastError).toBe('');

    // 删除供应商级联清理关联 Key 与实例引用
    await seedInstance(store, {
      id: 'inst-cascade',
      providerId: pEnabled.id,
      primaryKeyId: keyView.id,
      keyPoolIds: [keyView.id],
    });
    const delRes = await gateway.deleteProvider(pEnabled.id);
    expect(delRes.deleted).toBe(true);
    expect(gateway.listKeyViews(pEnabled.id)).toHaveLength(0);
    const updatedInst = store.getConfig().instances.find((i) => i.id === 'inst-cascade')!;
    expect(updatedInst.providerId).toBe('');
    expect(updatedInst.primaryKeyId).toBeUndefined();
    expect(updatedInst.keyPoolIds).toEqual([]);
  });

  it('U2: exclusive 模式仅使用 primaryKeyId，拦截停用/失效/冷却/并发/RPM 且绝不借用备用 Key', async () => {
    const ctx = createSandbox({ defaultCooldownMs: 200 });
    let upstreamHits = 0;
    const mock = await startMockServer((_req, res) => {
      upstreamHits += 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    ctx.servers.push(mock.server);

    const provider = await ctx.gateway.upsertProvider({
      name: '独占测试上游',
      baseUrl: mock.baseUrl,
      models: [],
      enabled: true,
    });
    const primary = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '主 Key',
      key: 'mock-key-excl-primary',
      rpm: 2,
      concurrency: 1,
      priority: 1,
      disabled: false,
    });
    const backup = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '备用 Key',
      key: 'mock-key-excl-backup',
      rpm: 100,
      concurrency: 10,
      priority: 2,
      disabled: false,
    });
    const inst = await seedInstance(ctx.store, {
      id: 'inst-u2',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: undefined,
      keyPoolIds: [backup.id],
    });
    const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);

    // 1. 未配主 Key 返回 503
    const rNoKey = await fetch(`${gwInfo.baseUrl}/v1/models`);
    expect(rNoKey.status).toBe(503);
    expect(upstreamHits).toBe(0);

    // 绑定主 Key 但设为停用 -> 503
    await ctx.store.updateConfig((d) => {
      d.instances[0].primaryKeyId = primary.id;
    });
    await ctx.gateway.toggleKeyDisabled({ id: primary.id, disabled: true });
    const rDisabled = await fetch(`${gwInfo.baseUrl}/v1/models`);
    expect(rDisabled.status).toBe(503);
    expect(upstreamHits).toBe(0);

    // 启用但处于冷却 -> 429 + Retry-After，且不借用 backup
    await ctx.gateway.toggleKeyDisabled({ id: primary.id, disabled: false });
    ctx.store.updateKeyRuntime(primary.id, (rt) => {
      rt.status = 'cooling';
      rt.exhaustedUntil = Date.now() + 250;
    });
    const rCooling = await fetch(`${gwInfo.baseUrl}/v1/models`);
    expect(rCooling.status).toBe(429);
    expect(Number(rCooling.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    expect(upstreamHits).toBe(0);

    // 等待冷却过期后自动恢复 ready 并放行（前 2 次满足 rpm: 2，第 3 次本地 RPM 拦截 429）
    await new Promise((r) => setTimeout(r, 280));
    const rOk1 = await fetch(`${gwInfo.baseUrl}/v1/models`);
    const rOk2 = await fetch(`${gwInfo.baseUrl}/v1/models`);
    const rRpmBlocked = await fetch(`${gwInfo.baseUrl}/v1/models`);
    expect(rOk1.status).toBe(200);
    expect(rOk2.status).toBe(200);
    expect(rRpmBlocked.status).toBe(429);
    expect(upstreamHits).toBe(2);
  });

  it('U3: exclusive 模式遇上游 401 标 dead、429 标冷却原样透传、403 不标 dead', async () => {
    const ctx = createSandbox({ defaultCooldownMs: 300 });
    let nextStatus = 403;
    let nextBody = JSON.stringify({ error: { message: 'region blocked' } });
    let nextHeaders: Record<string, string> = {};

    const mock = await startMockServer((_req, res) => {
      res.writeHead(nextStatus, { 'content-type': 'application/json', ...nextHeaders });
      res.end(nextBody);
    });
    ctx.servers.push(mock.server);

    const provider = await ctx.gateway.upsertProvider({
      name: '错误分类上游',
      baseUrl: mock.baseUrl,
      models: [],
      enabled: true,
    });
    const primary = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '独占 Key',
      key: 'mock-key-u3-primary',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const backup = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '备用 Key',
      key: 'mock-key-u3-backup',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    const inst = await seedInstance(ctx.store, {
      id: 'inst-u3',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: primary.id,
      keyPoolIds: [backup.id],
    });
    const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);

    // 403 不标 dead
    const r403 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(r403.status).toBe(403);
    expect(ctx.gateway.getKeyRuntime(primary.id)?.dead).toBe(false);
    expect(ctx.gateway.getKeyRuntime(primary.id)?.status).toBe('ready');

    // 429 daily_quota_exceeded + reset_at 原样返回并标 exhausted
    nextStatus = 429;
    nextHeaders = { 'retry-after': '2' };
    nextBody = JSON.stringify({ error: { code: 'daily_quota_exceeded', message: 'quota used up' } });
    const r429 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(r429.status).toBe(429);
    const rt429 = ctx.gateway.getKeyRuntime(primary.id)!;
    expect(rt429.status).toBe('exhausted');
    expect(rt429.remaining).toBe(0);
    expect(rt429.exhaustedUntil).toBeGreaterThan(Date.now());

    // 重置后测 401 -> 标 dead 且原样返回
    await ctx.gateway.resetKeyRuntime(primary.id);
    nextStatus = 401;
    nextHeaders = {};
    nextBody = JSON.stringify({ error: { message: 'invalid key' } });
    const r401 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(r401.status).toBe(401);
    const rt401 = ctx.gateway.getKeyRuntime(primary.id)!;
    expect(rt401.dead).toBe(true);
    expect(rt401.status).toBe('dead');
  });

  it('U4: failover 主备自动接管（429 -> 401 -> 200）且主 Key 冷却恢复后自动回切主 Key 优先', async () => {
    const ctx = createSandbox({ defaultCooldownMs: 180 });
    const receivedAuths: string[] = [];
    let primaryShould429 = true;

    const mock = await startMockServer((req, res, body) => {
      const auth = String(req.headers.authorization || '');
      receivedAuths.push(auth);
      if (auth.includes('mock-key-u4-primary')) {
        if (primaryShould429) {
          res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0' });
          res.end(JSON.stringify({ error: { message: 'rate limit' } }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ servedBy: 'primary', body }));
        return;
      }
      if (auth.includes('mock-key-u4-b1')) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'bad backup 1' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ servedBy: 'backup2', body }));
    });
    ctx.servers.push(mock.server);

    const provider = await ctx.gateway.upsertProvider({
      name: '主备测试上游',
      baseUrl: mock.baseUrl,
      models: [],
      enabled: true,
    });
    const kPrimary = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '主 Key',
      key: 'mock-key-u4-primary',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const kBackup2 = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '备用 Key 2',
      key: 'mock-key-u4-b2',
      rpm: 0,
      concurrency: 0,
      priority: 20,
      disabled: false,
    });
    const kBackup1 = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '备用 Key 1',
      key: 'mock-key-u4-b1',
      rpm: 0,
      concurrency: 0,
      priority: 10,
      disabled: false,
    });

    const inst = await seedInstance(ctx.store, {
      id: 'inst-u4',
      providerId: provider.id,
      keyScheduleMode: 'failover',
      primaryKeyId: kPrimary.id,
      // 故意乱序放入，验证按 priority 升序
      keyPoolIds: [kBackup2.id, kBackup1.id],
    });
    const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);

    const r1 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'hello' }),
    });
    expect(r1.status).toBe(200);
    const json1 = (await r1.json()) as { servedBy: string };
    expect(json1.servedBy).toBe('backup2');
    expect(receivedAuths).toEqual([
      'Bearer mock-key-u4-primary',
      'Bearer mock-key-u4-b1',
      'Bearer mock-key-u4-b2',
    ]);
    expect(ctx.gateway.getInstanceGatewayStatus(inst.id).activeKeyId).toBe(kBackup2.id);

    // 验证生成了 warn 切换告警日志且绝不泄露明文 Key
    const warnLogs = ctx.gateway.queryDiagnosticLogs({ level: 'warn', instanceId: inst.id });
    expect(warnLogs.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(warnLogs)).not.toContain('mock-key-u4-primary');

    // 等待主 Key 冷却到期，再次请求自动回切主 Key 优先
    primaryShould429 = false;
    await new Promise((r) => setTimeout(r, 230));
    const r2 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      body: JSON.stringify({ prompt: 'back to primary' }),
    });
    expect(r2.status).toBe(200);
    const json2 = (await r2.json()) as { servedBy: string };
    expect(json2.servedBy).toBe('primary');
    expect(ctx.gateway.getInstanceGatewayStatus(inst.id).activeKeyId).toBe(kPrimary.id);
  });

  it('U5: failover 防无限循环（每把 Key 最多尝试 1 次）及全队列耗尽兜底且 inflight 归零', async () => {
    const ctx = createSandbox({ defaultCooldownMs: 300 });
    const triedKeys: string[] = [];
    const mock = await startMockServer((req, res) => {
      triedKeys.push(String(req.headers.authorization || ''));
      res.writeHead(429, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'all limited' } }));
    });
    ctx.servers.push(mock.server);

    const provider = await ctx.gateway.upsertProvider({
      name: '全限流上游',
      baseUrl: mock.baseUrl,
      models: [],
      enabled: true,
    });
    const k1 = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'K1',
      key: 'mock-key-u5-1',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const k2 = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'K2',
      key: 'mock-key-u5-2',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: false,
    });
    const inst = await seedInstance(ctx.store, {
      id: 'inst-u5',
      providerId: provider.id,
      keyScheduleMode: 'failover',
      primaryKeyId: k1.id,
      keyPoolIds: [k2.id],
    });
    const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);

    const r1 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(r1.status).toBe(429);
    expect(triedKeys).toEqual(['Bearer mock-key-u5-1', 'Bearer mock-key-u5-2']);

    // 紧接着所有 Key 处于冷却态 -> 不发上游直接本地 429
    const r2 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(r2.status).toBe(429);
    expect(triedKeys).toHaveLength(2);

    // 若全部标 dead -> 返回本地 503
    ctx.store.updateKeyRuntime(k1.id, (rt) => {
      rt.dead = true;
      rt.status = 'dead';
    });
    ctx.store.updateKeyRuntime(k2.id, (rt) => {
      rt.dead = true;
      rt.status = 'dead';
    });
    const r3 = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(r3.status).toBe(503);

    expect(ctx.gateway.getKeyRuntime(k1.id)?.inflight).toBe(0);
    expect(ctx.gateway.getKeyRuntime(k2.id)?.inflight).toBe(0);
  });

  it('U6: round_robin 均匀轮询 [2,2,2]、高并发避让、配额惩罚倾斜与池内切换重试', async () => {
    const ctx = createSandbox({ defaultCooldownMs: 300 });
    const counts = new Map<string, number>();
    let releaseSlowRequest: (() => void) | undefined;
    let slowRequestBlocked = false;
    let slowKeyAuth = '';

    const mock = await startMockServer(async (req, res) => {
      const auth = String(req.headers.authorization || '');
      const tag = auth.replace('Bearer ', '');
      counts.set(tag, (counts.get(tag) ?? 0) + 1);

      if (slowKeyAuth && tag === slowKeyAuth && !slowRequestBlocked) {
        slowRequestBlocked = true;
        await new Promise<void>((resolve) => {
          releaseSlowRequest = resolve;
        });
      }
      if (tag === 'mock-key-u6-bad') {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'dead key' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ key: tag }));
    });
    ctx.servers.push(mock.server);

    const provider = await ctx.gateway.upsertProvider({
      name: '轮询上游',
      baseUrl: mock.baseUrl,
      models: [],
      enabled: true,
    });
    const ka = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'KA',
      key: 'mock-key-u6-a',
      rpm: 0,
      concurrency: 2,
      priority: 1,
      disabled: false,
    });
    const kb = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'KB',
      key: 'mock-key-u6-b',
      rpm: 0,
      concurrency: 2,
      priority: 2,
      disabled: false,
    });
    const kc = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'KC',
      key: 'mock-key-u6-c',
      rpm: 0,
      concurrency: 2,
      priority: 3,
      disabled: false,
    });

    const inst = await seedInstance(ctx.store, {
      id: 'inst-u6',
      providerId: provider.id,
      keyScheduleMode: 'round_robin',
      keyPoolIds: [ka.id, kb.id, kc.id],
    });
    const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);

    // 1. 6 次请求均匀命中 [2, 2, 2]
    for (let i = 0; i < 6; i += 1) {
      const r = await fetch(`${gwInfo.baseUrl}/v1/models`);
      expect(r.status).toBe(200);
    }
    expect(counts.get('mock-key-u6-a')).toBe(2);
    expect(counts.get('mock-key-u6-b')).toBe(2);
    expect(counts.get('mock-key-u6-c')).toBe(2);

    // 2. 并发避让：让 KA 持有一个在途慢请求，新请求应避开 KA 选 KB/KC
    counts.clear();
    slowKeyAuth = 'mock-key-u6-a';
    const slowPromise = fetch(`${gwInfo.baseUrl}/v1/models`);
    // 等慢请求进入服务端
    await new Promise((r) => setTimeout(r, 40));
    const fast1 = await fetch(`${gwInfo.baseUrl}/v1/models`);
    const fast2 = await fetch(`${gwInfo.baseUrl}/v1/models`);
    expect(fast1.status).toBe(200);
    expect(fast2.status).toBe(200);
    expect(counts.get('mock-key-u6-a')).toBe(1);
    expect((counts.get('mock-key-u6-b') ?? 0) + (counts.get('mock-key-u6-c') ?? 0)).toBe(2);
    releaseSlowRequest?.();
    await slowPromise;
    slowKeyAuth = '';

    // 3. 配额惩罚与池内 401 自动切换
    const kBad = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'KBad',
      key: 'mock-key-u6-bad',
      rpm: 0,
      concurrency: 2,
      priority: 0,
      disabled: false,
    });
    // 给 KA 设置极低剩余配额，KB/KC 充足，且放入 KBad 测 401 切换
    ctx.store.updateKeyRuntime(ka.id, (rt) => {
      rt.limit = 100;
      rt.remaining = 5;
    });
    ctx.store.updateKeyRuntime(kb.id, (rt) => {
      rt.limit = 100;
      rt.remaining = 95;
    });
    ctx.store.updateKeyRuntime(kc.id, (rt) => {
      rt.limit = 100;
      rt.remaining = 95;
    });
    await ctx.store.updateConfig((d) => {
      d.instances[0].keyPoolIds = [kBad.id, ka.id, kb.id, kc.id];
    });
    const rRecover = await fetch(`${gwInfo.baseUrl}/v1/models`);
    expect(rRecover.status).toBe(200);
  });

  it('U7: probeKeyQuota 闪电查额度、路径去重、absorbQuota 空串边界与 auto 回退安全销毁流', async () => {
    const ctx = createSandbox({ probeTimeoutMs: 500, defaultCooldownMs: 300 });
    let modelsMode: 'quota' | 'no_quota' | '404' | '401' | '429' = 'quota';
    const hitPaths: string[] = [];

    const mock = await startMockServer((req, res) => {
      hitPaths.push(req.url || '');
      if (req.url === '/v1/models') {
        if (modelsMode === 'quota') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'x-quota-limit': '1000',
            'x-quota-used': '250',
            'x-quota-remaining': '750',
            'x-quota-reset': String(Math.floor(Date.now() / 1000) + 3600),
          });
          res.end(JSON.stringify({ data: [] }));
          return;
        }
        if (modelsMode === 'no_quota') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'x-quota-used': '', // 故意传空串测试不被污染成 0
            'x-quota-remaining': '   ',
          });
          res.end(JSON.stringify({ data: [] }));
          return;
        }
        if (modelsMode === '404') {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end('not found');
          return;
        }
        if (modelsMode === '401') {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end('unauthorized');
          return;
        }
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '3' });
        res.end('too many');
        return;
      }

      if (req.url === '/v1/chat/completions') {
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'x-quota-limit': '1000',
          'x-quota-used': '300',
          'x-quota-remaining': '700',
        });
        res.write('data: {"choices":[{"delta":{"content":"hi"}}]}\n\n');
        // 保持流短暂开启，验证探测收到响应头后主动 destroy 不引发未捕获崩溃
        setTimeout(() => {
          if (!res.writableEnded) {
            res.end('data: [DONE]\n\n');
          }
        }, 120);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    ctx.servers.push(mock.server);

    // 验证 URL 去重拼接
    expect(joinUpstreamUrl(`${mock.baseUrl}/v1/`, '/v1/models')).toBe(`${mock.baseUrl}/v1/models`);
    expect(joinUpstreamUrl(mock.baseUrl, '/v1/models')).toBe(`${mock.baseUrl}/v1/models`);
    expect(maskApiKey('mock-key-12345678')).toContain('****');

    const provider = await ctx.gateway.upsertProvider({
      name: '查额度上游',
      baseUrl: `${mock.baseUrl}/v1/`,
      models: [{ id: 'm1', name: 'M1' }],
      enabled: true,
    });
    const k1 = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '探测 Key',
      key: 'mock-key-u7-probe',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    // 1. 有配额头
    const res1 = await ctx.gateway.probeKeyQuota(provider.id, k1.id, 'models');
    expect(res1.ok).toBe(true);
    expect(res1.quotaSupported).toBe(true);
    expect(res1.probeMethod).toBe('models');
    expect(res1.runtime.limit).toBe(1000);
    expect(res1.runtime.used).toBe(250);
    expect(res1.runtime.remaining).toBe(750);
    expect(hitPaths[0]).toBe('/v1/models');

    // 2. 无配额头且含空字符串，不得覆盖之前的 250 / 750，且优雅降级 ok: true, quotaSupported: false
    modelsMode = 'no_quota';
    const res2 = await ctx.gateway.probeKeyQuota(provider.id, k1.id, 'models');
    expect(res2.ok).toBe(true);
    expect(res2.quotaSupported).toBe(false);
    expect(res2.runtime.used).toBe(250);
    expect(res2.runtime.remaining).toBe(750);

    // 3. mode: 'auto' 且 /models 返回 404 -> 回退 chat_stream 并安全销毁流
    modelsMode = '404';
    const res3 = await ctx.gateway.probeKeyQuota(provider.id, k1.id, 'auto');
    expect(res3.ok).toBe(true);
    expect(res3.probeMethod).toBe('chat_stream');
    expect(res3.quotaSupported).toBe(true);
    expect(res3.runtime.used).toBe(300);

    // 4. 429 冷却与 401 失效
    modelsMode = '429';
    const res4 = await ctx.gateway.probeKeyQuota(provider.id, k1.id, 'models');
    expect(res4.ok).toBe(false);
    expect(res4.status).toBe(429);
    expect(res4.runtime.status).toBe('cooling');

    modelsMode = '401';
    const res5 = await ctx.gateway.probeKeyQuota(provider.id, k1.id, 'models');
    expect(res5.ok).toBe(false);
    expect(res5.status).toBe(401);
    expect(res5.runtime.dead).toBe(true);

    // 5. probeAllKeys 自动跳过 disabled Key 并批量返回探测结果
    modelsMode = 'quota';
    const kDisabled = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '停用探测 Key',
      key: 'mock-key-u7-disabled',
      rpm: 0,
      concurrency: 0,
      priority: 2,
      disabled: true,
    });
    await ctx.gateway.resetKeyRuntime(k1.id);
    const allProbeRes = await ctx.gateway.probeAllKeys(provider.id);
    expect(allProbeRes).toHaveLength(1);
    expect(allProbeRes[0].keyId).toBe(k1.id);
    expect(allProbeRes[0].keyId).not.toBe(kDisabled.id);
  });

  it('U8: 代理故障解耦核心红线（上游 400/401/403/404/429/500/502/503 不误报 VPN 故障；仅传输/隧道故障上报）', async () => {
    // 1. 纯分类函数边界验证
    expect(isTransportOrProxyFailure(Object.assign(new Error('conn refused'), { code: 'ECONNREFUSED' }), false)).toBe(true);
    expect(
      isTransportOrProxyFailure(
        new Error('wrapper', { cause: Object.assign(new Error('timeout'), { code: 'UND_ERR_CONNECT_TIMEOUT' }) }),
        false,
      ),
    ).toBe(true);
    expect(
      isTransportOrProxyFailure(
        Object.assign(new Error('Proxy response (502) !== 200 when HTTP Tunneling'), { code: 'UND_ERR_ABORTED' }),
        false,
      ),
    ).toBe(true);
    expect(
      isTransportOrProxyFailure(
        Object.assign(new Error('Proxy Authentication Required (407)'), { code: 'UND_ERR_INVALID_ARG' }),
        false,
      ),
    ).toBe(true);
    // 客户端主动断开绝不判定为通道故障
    expect(isTransportOrProxyFailure(Object.assign(new Error('aborted'), { code: 'UND_ERR_SOCKET' }), true)).toBe(false);

    // 2. 真实代理链路上游 HTTP 状态码不触发失败回调，通道未就绪不静默直连
    const proxyHits: string[] = [];
    let upstreamStatus = 401;
    const upstream = await startMockServer((_req, res) => {
      res.writeHead(upstreamStatus, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: upstreamStatus }));
    });
    const proxyServer = http.createServer((req, res) => {
      proxyHits.push(req.url || '');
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
        res.writeHead(502);
        res.end('proxy forward error');
      });
      req.pipe(fwd);
    });
    await new Promise<void>((resolve) => proxyServer.listen(0, '127.0.0.1', () => resolve()));
    const proxyPort = (proxyServer.address() as AddressInfo).port;
    let channelUrl: string | null = `http://127.0.0.1:${proxyPort}`;

    const onFail = vi.fn();
    const onSuccess = vi.fn();
    const ctx = createSandbox({
      getChannelProxyUrl: () => channelUrl,
      onChannelNetworkFailure: onFail,
      onChannelSuccess: onSuccess,
    });
    ctx.servers.push(upstream.server, proxyServer);

    const provider = await ctx.gateway.upsertProvider({
      name: '解耦测试上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '解耦 Key',
      key: 'mock-key-u8',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await seedInstance(ctx.store, {
      id: 'inst-u8',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: key.id,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-1',
    });
    const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);

    for (const code of [400, 401, 403, 404, 429, 500, 502, 503]) {
      await ctx.gateway.resetKeyRuntime(key.id);
      upstreamStatus = code;
      const resp = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
      expect(resp.status).toBe(code);
    }
    expect(onFail).toHaveBeenCalledTimes(0);
    expect(onSuccess).toHaveBeenCalledTimes(8);
    expect(proxyHits.length).toBe(8);

    // 通道未就绪 -> 503 且绝不直连泄漏
    channelUrl = null;
    await ctx.gateway.resetKeyRuntime(key.id);
    const rUnavailable = await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    expect(rUnavailable.status).toBe(503);
    expect(onFail).toHaveBeenCalledTimes(0);
  });

  it('U9: 用量统计配额增量计算、时间桶查询与诊断日志脱敏多维筛选', async () => {
    const ctx = createSandbox({ slowThresholdMs: 100 });
    let step = 0;
    const mock = await startMockServer(async (_req, res) => {
      step += 1;
      if (step === 1) {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-quota-limit': '100',
          'x-quota-used': '10',
          'x-quota-remaining': '90',
        });
        res.end(JSON.stringify({ step: 1 }));
        return;
      }
      if (step === 2) {
        await new Promise((r) => setTimeout(r, 130)); // 触发慢请求（ConfigStore 最小阈值为 100ms）
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-quota-limit': '100',
          'x-quota-used': '25',
          'x-quota-remaining': '75',
        });
        res.end(JSON.stringify({ step: 2 }));
        return;
      }
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end('server boom mock-key-u9-secret');
    });
    ctx.servers.push(mock.server);

    const provider = await ctx.gateway.upsertProvider({
      name: '统计上游',
      baseUrl: mock.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: '统计 Key',
      key: 'mock-key-u9-secret',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });
    const inst = await seedInstance(ctx.store, {
      id: 'inst-u9',
      providerId: provider.id,
      keyScheduleMode: 'exclusive',
      primaryKeyId: key.id,
    });
    const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);

    await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });
    await fetch(`${gwInfo.baseUrl}/v1/chat/completions`, { method: 'POST', body: '{}' });

    const series = ctx.gateway.getUsageSeries({ range: '1h', instanceId: inst.id, keyId: key.id });
    const totals = series.reduce(
      (acc, b) => {
        acc.requests += b.requests;
        acc.successes += b.successes;
        acc.failures += b.failures;
        acc.quotaConsumed += b.quotaConsumed;
        return acc;
      },
      { requests: 0, successes: 0, failures: 0, quotaConsumed: 0 },
    );
    expect(totals.requests).toBe(3);
    expect(totals.successes).toBe(2);
    expect(totals.failures).toBe(1);
    expect(totals.quotaConsumed).toBe(25); // 10 + (25 - 10)

    const slowPaged = ctx.gateway.queryDiagnosticLogsPaged({ slowOnly: true, minLatencyMs: 100 });
    expect(slowPaged.total).toBeGreaterThanOrEqual(1);
    const errorPaged = ctx.gateway.queryDiagnosticLogsPaged({ onlyErrors: true });
    expect(errorPaged.total).toBeGreaterThanOrEqual(1);
    // 日志中绝不泄露完整明文 Key
    expect(JSON.stringify(ctx.gateway.queryDiagnosticLogs())).not.toContain('mock-key-u9-secret');

    ctx.gateway.clearDiagnosticLogs();
    expect(ctx.gateway.queryDiagnosticLogs()).toHaveLength(0);

    // 验证 startAllGateways / stopInstanceGateway / 请求体超限 413 保护
    const smallLimitDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-deck-gw-413-'));
    const smallStore = new ConfigStore({ dataDir: smallLimitDir });
    const smallGw = new GatewayManager({ configStore: smallStore, maxRequestBodyBytes: 1024 });
    try {
      const sp = await smallGw.upsertProvider({
        name: '413上游',
        baseUrl: mock.baseUrl,
        models: [],
        enabled: true,
      });
      const sk = await smallGw.upsertKey({
        providerId: sp.id,
        name: '413 Key',
        key: 'mock-key-413',
        rpm: 0,
        concurrency: 0,
        priority: 1,
        disabled: false,
      });
      const sInst = await seedInstance(smallStore, {
        id: 'inst-413',
        providerId: sp.id,
        primaryKeyId: sk.id,
      });
      const startedAll = await smallGw.startAllGateways();
      expect(startedAll).toHaveLength(1);
      expect(startedAll[0].ok).toBe(true);
      const r413 = await fetch(`${startedAll[0].baseUrl}/v1/chat/completions`, {
        method: 'POST',
        body: 'x'.repeat(2048),
      });
      expect(r413.status).toBe(413);
      await smallGw.stopInstanceGateway(sInst.id);
      expect(smallGw.getInstanceGatewayStatus(sInst.id).gatewayListening).toBe(false);
    } finally {
      await smallGw.dispose();
      await smallStore.dispose();
      fs.rmSync(smallLimitDir, { recursive: true, force: true });
    }
  });

  it('U10: resolveProbeDispatcher 严格禁止未就绪非直连通道回落直连（含混合绑定）', async () => {
    let upstreamHits = 0;
    const upstream = await startMockServer((_req, res) => {
      upstreamHits += 1;
      res.writeHead(200, {
        'content-type': 'application/json',
        'x-quota-limit': '100',
        'x-quota-remaining': '90',
      });
      res.end(JSON.stringify({ data: [] }));
    });

    const forwardProxy = http.createServer((req, res) => {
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
        res.end();
      });
      req.pipe(fwd);
    });
    await new Promise<void>((resolve) => forwardProxy.listen(0, '127.0.0.1', () => resolve()));
    const forwardPort = (forwardProxy.address() as AddressInfo).port;

    const channelMap: Record<string, string | null> = {
      'ch-down': null,
      'ch-ok': `http://127.0.0.1:${forwardPort}`,
    };

    const ctx = createSandbox({
      getChannelProxyUrl: (channelId) => channelMap[channelId] ?? null,
    });
    ctx.servers.push(upstream.server, forwardProxy);

    const provider = await ctx.gateway.upsertProvider({
      name: 'U10 上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'U10 Key',
      key: 'mock-key-u10-probe',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    // 1. 仅绑定未就绪 vpn_channel -> models 与 auto 均返回 ok: false 且上游命中为 0
    await seedInstance(ctx.store, {
      id: 'inst-u10-vpn-down',
      providerId: provider.id,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-down',
      primaryKeyId: key.id,
    });
    const rModelsDown = await ctx.gateway.probeKeyQuota(provider.id, key.id, 'models');
    const rAutoDown = await ctx.gateway.probeKeyQuota(provider.id, key.id, 'auto');
    expect(rModelsDown.ok).toBe(false);
    expect(rModelsDown.status).toBe(0);
    expect(rModelsDown.via).toBe('vpn_channel:ch-down');
    expect(rAutoDown.ok).toBe(false);
    expect(upstreamHits).toBe(0);

    // 2. 改绑非法 customProxyUrl -> 绝不回落直连
    await ctx.store.updateConfig((d) => {
      d.instances[0].proxyMode = 'custom';
      d.instances[0].customProxyUrl = 'not-a-valid-proxy-url';
    });
    const rCustomBad = await ctx.gateway.probeKeyQuota(provider.id, key.id, 'models');
    expect(rCustomBad.ok).toBe(false);
    expect(rCustomBad.via).toBe('custom_proxy');
    expect(upstreamHits).toBe(0);

    // 3. 混合绑定：存在第二个可用 vpn_channel 实例 -> 命中就绪代理完成探测
    await seedInstance(ctx.store, {
      id: 'inst-u10-vpn-ok',
      providerId: provider.id,
      proxyMode: 'vpn_channel',
      vpnChannelId: 'ch-ok',
      keyPoolIds: [key.id],
    });
    const rMixedVpn = await ctx.gateway.probeKeyQuota(provider.id, key.id, 'models');
    expect(rMixedVpn.ok).toBe(true);
    expect(rMixedVpn.via).toBe('vpn_channel:ch-ok');
    expect(upstreamHits).toBe(1);

    // 4. 去掉可用代理但保留显式 direct 实例 -> 允许直连探测
    await ctx.store.updateConfig((d) => {
      d.instances[1].proxyMode = 'direct';
      d.instances[1].vpnChannelId = undefined;
    });
    const rDirectFallback = await ctx.gateway.probeKeyQuota(provider.id, key.id, 'models');
    expect(rDirectFallback.ok).toBe(true);
    expect(rDirectFallback.via).toBe('direct');
    expect(upstreamHits).toBe(2);
  });

  it('U11: drainAndReadBuffer 慢响应体超时正确传播失败（probeKeyQuota 返回 ok: false）', async () => {
    const ctx = createSandbox({ probeTimeoutMs: 200 });
    const timers: NodeJS.Timeout[] = [];
    const upstream = await startMockServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write('{"data":[');
      const t = setTimeout(() => {
        if (!res.writableEnded) res.end(']}');
      }, 1500);
      timers.push(t);
      req.on('close', () => clearTimeout(t));
    });
    ctx.servers.push(upstream.server);

    const provider = await ctx.gateway.upsertProvider({
      name: 'U11 慢体上游',
      baseUrl: upstream.baseUrl,
      models: [],
      enabled: true,
    });
    const key = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'U11 Key',
      key: 'mock-key-u11-slow',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    const probeRes = await ctx.gateway.probeKeyQuota(provider.id, key.id, 'models');
    for (const t of timers) clearTimeout(t);

    expect(probeRes.ok).toBe(false);
    expect(probeRes.status).toBe(0);
    expect(probeRes.error).toBeTruthy();
  });

  it('U12: absorbQuota 超大 x-quota-reset 不抛 RangeError，合法边界正常转为 ISO 字符串', async () => {
    const ctx = createSandbox();
    const provider = await ctx.gateway.upsertProvider({
      name: 'U12 上游',
      baseUrl: 'https://example.invalid/v1',
      models: [],
      enabled: true,
    });
    const key = await ctx.gateway.upsertKey({
      providerId: provider.id,
      name: 'U12 Key',
      key: 'mock-key-u12-reset',
      rpm: 0,
      concurrency: 0,
      priority: 1,
      disabled: false,
    });

    for (const badReset of ['99999999999999999', '1e30', '8640000000000001']) {
      const res = ctx.gateway.absorbQuota(key.id, {
        'x-quota-limit': '100',
        'x-quota-remaining': '50',
        'x-quota-reset': badReset,
      });
      expect(res.runtime.remaining).toBe(50);
      expect(res.runtime.resetAt).toBe(badReset);
    }

    const boundaryRes = ctx.gateway.absorbQuota(key.id, {
      'x-quota-limit': '100',
      'x-quota-remaining': '40',
      'x-quota-reset': '8640000000000000',
    });
    expect(boundaryRes.runtime.remaining).toBe(40);
    expect(boundaryRes.runtime.resetAt).toBe(new Date(8640000000000000).toISOString());
  });

  it('U13: joinUpstreamUrl 保留合并 baseUrl 查询参数 & IPv6 gatewayHost 方括号格式化', async () => {
    expect(
      joinUpstreamUrl(
        'https://res.example.invalid/openai/deployments/d1?api-version=2024-06-01',
        '/v1/chat/completions',
      ),
    ).toBe('https://res.example.invalid/openai/deployments/d1/v1/chat/completions?api-version=2024-06-01');

    expect(
      joinUpstreamUrl('https://res.example.invalid/v1?api-version=2024-06-01', '/v1/models?limit=5'),
    ).toBe('https://res.example.invalid/v1/models?api-version=2024-06-01&limit=5');

    expect(
      joinUpstreamUrl(
        'https://res.example.invalid/v1?api-version=2024-06-01&region=east',
        '/v1/chat/completions?api-version=2025-01-01',
      ),
    ).toBe('https://res.example.invalid/v1/chat/completions?region=east&api-version=2025-01-01');

    // 验证 IPv6 网关监听与 baseUrl 方括号格式化
    const ctx = createSandbox();
    const provider = await ctx.gateway.upsertProvider({
      name: 'U13 IPv6 上游',
      baseUrl: 'http://127.0.0.1:49999/v1',
      models: [],
      enabled: true,
    });
    const inst = await seedInstance(ctx.store, {
      id: 'inst-u13-v6',
      providerId: provider.id,
      gatewayHost: '::1',
      gatewayPort: 0,
    });
    try {
      const gwInfo = await ctx.gateway.ensureInstanceGateway(inst.id);
      expect(gwInfo.baseUrl).toMatch(/^http:\/\/\[::1\]:\d+$/);
      expect(() => new URL(gwInfo.baseUrl)).not.toThrow();
    } catch (err) {
      // 若运行环境未启用 IPv6 环回则仅验证绑定错误非 URL 格式错误
      const code = (err as { code?: string })?.code;
      expect(['EADDRNOTAVAIL', 'EAFNOSUPPORT']).toContain(code);
    }
  });

  it('U14: sanitizeUrlForLog、sanitizeSecretText 全池/短Key/元字符/代理密码脱敏与 Socks5ProxyError 识别', () => {
    const cleanedRel = sanitizeUrlForLog(
      '/v1/chat/completions?api_key=sec-1&Token=sec-2&access_token=sec-3&Authorization=Bearer+xyz&api-version=2024-06-01&model=gpt-4&max_tokens=128',
    );
    expect(cleanedRel).not.toContain('sec-1');
    expect(cleanedRel).not.toContain('sec-2');
    expect(cleanedRel).not.toContain('sec-3');
    expect(cleanedRel).not.toContain('Bearer+xyz');
    expect(cleanedRel).toContain('api-version=2024-06-01');
    expect(cleanedRel).toContain('model=gpt-4');
    expect(cleanedRel).toContain('max_tokens=128');

    expect(sanitizeUrlForLog('http://alice:p@ss#1@127.0.0.1:7890')).toContain('alice:***@127.0.0.1:7890');
    expect(sanitizeUrlForLog('http://alice:p@ss#1@127.0.0.1:7890')).not.toContain('p@ss#1');
    expect(sanitizeUrlForLog('socks5://u:secretPass@10.0.0.1:1080/path?token=abc')).toBe(
      'socks5://u:***@10.0.0.1:1080/path?token=***',
    );

    const longKey = 'mock-key-long-pool-9999';
    const shortKey = 'k#3';
    const metaKey = 'sk-$a+b*[0].?(x|y)\\z';
    const encodedMeta = encodeURIComponent(metaKey);
    const rawText = `err key1=${longKey} short=${shortKey} meta=${metaKey} enc=${encodedMeta} auth=Bearer tok12345 proxy=http://adm:s3cr3t@127.0.0.1:8888`;
    const sanitized = sanitizeSecretText(rawText, [longKey, shortKey, metaKey]);
    expect(sanitized).not.toContain(longKey);
    expect(sanitized).not.toContain(shortKey);
    expect(sanitized).not.toContain(metaKey);
    expect(sanitized).not.toContain(encodedMeta);
    expect(sanitized).not.toContain('tok12345');
    expect(sanitized).not.toContain('s3cr3t');
    expect(sanitized).toContain('Bearer [REDACTED]');

    // Socks5ProxyError 与 UND_ERR_SOCKS5_* 识别
    const socksErr1 = Object.assign(new Error('No acceptable authentication method'), {
      name: 'Socks5ProxyError',
      code: 'UND_ERR_SOCKS5_AUTH_REJECTED',
    });
    const socksErr2 = Object.assign(new Error('Connection refused by destination'), {
      name: 'Error',
      code: 'UND_ERR_SOCKS5_REPLY_5',
    });
    expect(isTransportOrProxyFailure(socksErr1, false)).toBe(true);
    expect(isTransportOrProxyFailure(socksErr2, false)).toBe(true);
    expect(isTransportOrProxyFailure(socksErr1, true)).toBe(false);
  });
});
