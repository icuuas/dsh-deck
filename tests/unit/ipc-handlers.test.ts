import fs from 'node:fs';
import path from 'node:path';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import { DshManager } from '../../src/main/dsh-manager';
import { GatewayManager } from '../../src/main/gateway-manager';
import {
  assertValidProxyHost,
  registerIpcHandlers,
  sanitizeSecretText,
} from '../../src/main/ipc-handlers';
import { MihomoManager } from '../../src/main/mihomo-manager';
import { IPC_INVOKE_CHANNELS, type IpcResult } from '../../src/shared/ipc';

const PROJECT_ROOT = path.resolve(__dirname, '../..');
const createdDirs: string[] = [];

function createSandboxDir(prefix: string): string {
  const base = path.join(PROJECT_ROOT, '.tmp-unit-tests');
  fs.mkdirSync(base, { recursive: true });
  const dir = fs.mkdtempSync(path.join(base, prefix));
  createdDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of createdDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const base = path.join(PROJECT_ROOT, '.tmp-unit-tests');
  if (fs.existsSync(base) && fs.readdirSync(base).length === 0) {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

describe('IPC 白名单处理器完备性与严格输入校验', () => {
  it('注册全部 56 个白名单通道并支持 dispose 注销，且拦截未授权 sender', async () => {
    const dataDir = createSandboxDir('ipc-all-');
    const store = new ConfigStore(dataDir);
    const mihomo = new MihomoManager(store);
    const gateway = new GatewayManager({ configStore: store });
    const dsh = new DshManager({ store });

    const handlers = new Map<string, (event: IpcMainInvokeEvent, ...args: unknown[]) => Promise<unknown>>();
    let allowSender = true;

    const fakeIpcMain = {
      handle: (channel: string, listener: (event: IpcMainInvokeEvent, ...args: unknown[]) => Promise<unknown>) => {
        handlers.set(channel, listener);
      },
      removeHandler: (channel: string) => {
        handlers.delete(channel);
      },
    };

    const reg = registerIpcHandlers({
      ipcMain: fakeIpcMain,
      configStore: store,
      mihomoManager: mihomo,
      gatewayManager: gateway,
      dshManager: dsh,
      verifySender: () => allowSender,
      selectFileOrDirectory: async () => ({ canceled: true, paths: [] }),
      copyText: () => ({ copied: true }),
      getAppInfo: () => ({ version: '0.1.0', electron: '45.5.0', node: '24.0.0', dataDir }),
    });

    expect(Array.from(handlers.keys()).sort()).toEqual([...IPC_INVOKE_CHANNELS].sort());
    expect(handlers.size).toBe(56);

    const fakeEvent = {} as IpcMainInvokeEvent;
    allowSender = false;
    const denied = (await handlers.get('app:getAppInfo')!(fakeEvent)) as IpcResult<unknown>;
    expect(denied.ok).toBe(false);
    if (!denied.ok) {
      expect(denied.error.code).toBe('FORBIDDEN_CHANNEL');
    }

    allowSender = true;
    const allowed = (await handlers.get('app:getAppInfo')!(fakeEvent)) as IpcResult<{ dataDir: string }>;
    expect(allowed.ok).toBe(true);
    if (allowed.ok) {
      expect(allowed.data.dataDir).toBe(dataDir);
    }

    reg.dispose();
    expect(handlers.size).toBe(0);

    await dsh.dispose();
    await gateway.dispose();
    await mihomo.dispose();
    await store.dispose();
  });

  it('校验代理主机、端口、控制字符、原型污染、扩展名过滤器与视图凭证脱敏', async () => {
    const dataDir = createSandboxDir('ipc-val-');
    const store = new ConfigStore(dataDir);
    const mihomo = new MihomoManager(store);
    const gateway = new GatewayManager({ configStore: store });
    const dsh = new DshManager({ store });

    const handlers = new Map<string, (event: IpcMainInvokeEvent, ...args: unknown[]) => Promise<unknown>>();
    const reg = registerIpcHandlers({
      ipcMain: {
        handle: (c, fn) => handlers.set(c, fn),
        removeHandler: (c) => handlers.delete(c),
      },
      configStore: store,
      mihomoManager: mihomo,
      gatewayManager: gateway,
      dshManager: dsh,
      selectFileOrDirectory: async () => ({ canceled: false, paths: ['C:\\mock\\file.exe'] }),
      copyText: () => ({ copied: true }),
      getAppInfo: () => ({ version: '0.1.0', electron: '45.5.0', node: '24.0.0', dataDir }),
    });

    const ev = {} as IpcMainInvokeEvent;
    const call = async (ch: string, ...args: unknown[]) =>
      (await handlers.get(ch)!(ev, ...args)) as {
        ok: boolean;
        data?: any;
        error?: { code: string; message: string; details?: unknown };
      };

    // 1. 主机名校验
    expect(assertValidProxyHost('192.0.2.10')).toBe('192.0.2.10');
    expect(assertValidProxyHost('[2001:db8::1]')).toBe('2001:db8::1');
    expect(assertValidProxyHost('proxy.example.com')).toBe('proxy.example.com');
    expect(() => assertValidProxyHost('999.1.2.3')).toThrow();
    expect(() => assertValidProxyHost('http://127.0.0.1')).toThrow();
    expect(() => assertValidProxyHost('user@127.0.0.1')).toThrow();
    expect(() => assertValidProxyHost('127.0.0.1%0d')).toThrow();

    // 2. 住宅代理新增 -> 视图脱敏 -> 编辑留空保留原密码 -> revealPassword
    const resUpsert = await call('residential:upsert', {
      name: '住宅1',
      protocol: 'socks5',
      host: '198.51.100.2',
      port: 1080,
      username: 'u1',
      password: 'super-secret-password',
    });
    expect(resUpsert.ok).toBe(true);
    expect(resUpsert.data.hasPassword).toBe(true);
    expect(resUpsert.data.password).toBeUndefined();

    const resEdit = await call('residential:upsert', {
      id: resUpsert.data.id,
      name: '住宅1-改',
      protocol: 'socks5',
      host: '198.51.100.2',
      port: 1081,
      username: 'u1',
    });
    expect(resEdit.ok).toBe(true);
    expect(resEdit.data.hasPassword).toBe(true);

    const revealedRes = await call('residential:revealPassword', resUpsert.data.id);
    expect(revealedRes.ok).toBe(true);
    expect(revealedRes.data.password).toBe('super-secret-password');

    // 3. 拦截非法端口与控制字符、原型污染键
    const badPort = await call('residential:upsert', {
      name: '坏端口',
      protocol: 'http',
      host: '198.51.100.2',
      port: 70000,
    });
    expect(badPort.ok).toBe(false);
    expect(badPort.error?.code).toBe('VALIDATION_ERROR');

    const badCtrl = await call('app:copyText', 'abc\x00def');
    expect(badCtrl.ok).toBe(false);
    expect(badCtrl.error?.code).toBe('VALIDATION_ERROR');

    const protoPayload = JSON.parse('{"__proto__":{"polluted":true},"general":{"theme":"light"}}');
    const badProto = await call('app:updateSettings', protoPayload);
    expect(badProto.ok).toBe(false);
    expect(badProto.error?.code).toBe('VALIDATION_ERROR');

    // 4. 文件对话框过滤器校验
    const badFilter = await call('app:selectFileOrDirectory', {
      mode: 'openFile',
      filters: [{ name: 'Bad', extensions: ['exe;calc'] }],
    });
    expect(badFilter.ok).toBe(false);
    expect(badFilter.error?.code).toBe('VALIDATION_ERROR');

    // 5. 供应商 & Key 脱敏 + 错误消息密钥清洗
    const prov = await call('provider:upsert', {
      name: '通用上游',
      baseUrl: 'https://api.example.com/v1',
      models: [{ id: 'm1', name: 'm1' }],
      enabled: true,
    });
    expect(prov.ok).toBe(true);

    const keyCreated = await call('key:upsert', {
      providerId: prov.data.id,
      name: 'K1',
      key: 'sk-very-secret-token-123456',
      rpm: 60,
      concurrency: 2,
      priority: 1,
      disabled: false,
    });
    expect(keyCreated.ok).toBe(true);
    expect(keyCreated.data.hasKey).toBe(true);
    expect(keyCreated.data.key).toBeUndefined();

    const overview = await call('app:getOverview');
    expect(overview.ok).toBe(true);
    expect(JSON.stringify(overview.data)).not.toContain('sk-very-secret-token-123456');
    expect(JSON.stringify(overview.data)).not.toContain('super-secret-password');

    const sanitized = sanitizeSecretText(
      '请求失败 Bearer sk-very-secret-token-123456 与 super-secret-password',
      ['sk-very-secret-token-123456', 'super-secret-password'],
    );
    expect(sanitized).not.toContain('sk-very-secret-token-123456');
    expect(sanitized).not.toContain('super-secret-password');

    // 6. 删除节点同时清理通道孤立引用
    const parsed = await call('vpn:parseShareLinks', {
      input: 'socks5://user:pass@198.51.100.3:1080#NodeA',
      saveToPool: true,
    });
    expect(parsed.ok).toBe(true);
    expect(parsed.data.added).toHaveLength(1);
    const ch = await call('vpn:upsertChannel', {
      name: 'CH1',
      enabled: true,
      listenHost: '127.0.0.2',
      listenPort: 27892,
      selectedNodeName: parsed.data.added[0].name,
      fallbackNodeNames: [parsed.data.added[0].name],
      autoRegionFallback: true,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    expect(ch.ok).toBe(true);

    const removed = await call('vpn:removeNodes', [parsed.data.added[0].id]);
    expect(removed.ok).toBe(true);
    expect(removed.data.removed).toBe(1);
    const afterCh = store.getConfig().vpnChannels.find((c) => c.id === ch.data.id);
    expect(afterCh?.selectedNodeName).toBe('');
    expect(afterCh?.fallbackNodeNames).toEqual([]);

    reg.dispose();
    await dsh.dispose();
    await gateway.dispose();
    await mihomo.dispose();
    await store.dispose();
  });

  it('第2轮加固：严格布尔校验、清空可选字段、VPN编辑保留端口、短密钥脱敏、重名去重与下载ZIP异常码映射', async () => {
    const dataDir = createSandboxDir('ipc-r2-');
    const store = new ConfigStore(dataDir);
    const mihomo = new MihomoManager(store);
    const gateway = new GatewayManager({ configStore: store });
    const dsh = new DshManager({ store });

    let stateTickCount = 0;
    let fullStateCount = 0;

    const handlers = new Map<string, (event: IpcMainInvokeEvent, ...args: unknown[]) => Promise<unknown>>();
    const reg = registerIpcHandlers({
      ipcMain: {
        handle: (c, fn) => handlers.set(c, fn),
        removeHandler: (c) => handlers.delete(c),
      },
      configStore: store,
      mihomoManager: mihomo,
      gatewayManager: gateway,
      dshManager: dsh,
      selectFileOrDirectory: async () => ({ canceled: true, paths: [] }),
      copyText: () => ({ copied: true }),
      getAppInfo: () => ({ version: '0.1.0', electron: '45.5.0', node: '24.0.0', dataDir }),
      onStateTickNeeded: () => {
        stateTickCount += 1;
      },
      onFullStateNeeded: () => {
        fullStateCount += 1;
      },
    });

    const ev = {} as IpcMainInvokeEvent;
    const call = async (ch: string, ...args: unknown[]) =>
      (await handlers.get(ch)!(ev, ...args)) as {
        ok: boolean;
        data?: any;
        error?: { code: string; message: string; details?: unknown };
      };

    // 1. 严格布尔校验拒绝 "false" 字符串
    const badBool = await call('residential:upsert', {
      name: 'R1',
      protocol: 'socks5',
      host: '198.51.100.9',
      port: 1080,
      tls: 'false',
    });
    expect(badBool.ok).toBe(false);
    expect(badBool.error?.code).toBe('VALIDATION_ERROR');

    // 2. 短密码 (>=3) 与 URL 凭证脱敏 + 未入库错误消息不回显明文密码/Key
    expect(sanitizeSecretText('代理认证失败 user:p123@198.51.100.11', ['p123'])).not.toContain('p123');
    expect(sanitizeSecretText('连接 http://alice:s3cr@198.51.100.11:8080 失败', [])).not.toContain('s3cr');
    vi.spyOn(gateway, 'upsertKey').mockRejectedValueOnce(new Error('校验失败: sk-unsaved-abc-999'));
    const failKeyRes = await call('key:upsert', {
      providerId: 'p1',
      name: 'K-fail',
      key: 'sk-unsaved-abc-999',
    });
    expect(failKeyRes.ok).toBe(false);
    expect(failKeyRes.error?.message).not.toContain('sk-unsaved-abc-999');
    expect(failKeyRes.error?.message).toContain('[已脱敏]');

    // 3. 实例编辑空串清除可选字段 (note / defaultWorkDir / primaryKeyId / vpnChannelId) & 订阅空串清除
    await store.updateConfig((draft) => {
      draft.instances.push({
        id: 'inst-clear',
        index: 1,
        name: '可清除测试分身',
        isPrimary: false,
        dshHome: path.join(dataDir, 'dsh-c'),
        userDataDir: path.join(dataDir, 'ud-c'),
        createMode: 'clean',
        storageStrategy: 'copy',
        shareRuntimes: false,
        gatewayHost: '127.0.0.1',
        gatewayPort: 29101,
        proxyMode: 'vpn_channel',
        vpnChannelId: 'ch-old',
        autoBypassSystemProxy: true,
        providerId: 'prov-1',
        keyScheduleMode: 'failover',
        primaryKeyId: 'key-old',
        keyPoolIds: ['key-old'],
        syncPrimaryProfile: false,
        colorBadge: '#2EA8E6',
        note: '旧备注',
        defaultWorkDir: 'C:\\old-work',
        createdAt: Date.now(),
      });
      draft.subscriptions.push({
        id: 'sub-1',
        name: 'Sub1',
        url: 'https://example.com/sub',
        enabled: true,
        userAgent: 'custom-ua',
        useProxyChannelId: 'ch-old',
        nodeCount: 0,
      });
    });

    const clearedInst = await call('instance:update', {
      id: 'inst-clear',
      patch: {
        proxyMode: 'direct',
        vpnChannelId: '',
        customProxyUrl: '',
        primaryKeyId: '',
        note: '',
        defaultWorkDir: '',
      },
    });
    expect(clearedInst.ok).toBe(true);
    expect(clearedInst.data.vpnChannelId).toBeUndefined();
    expect(clearedInst.data.primaryKeyId).toBeUndefined();
    expect(clearedInst.data.note).toBeUndefined();
    expect(clearedInst.data.defaultWorkDir).toBeUndefined();

    const clearedSub = await call('vpn:updateSubscription', {
      id: 'sub-1',
      patch: { userAgent: '', useProxyChannelId: '' },
    });
    expect(clearedSub.ok).toBe(true);
    expect(clearedSub.data.userAgent).toBeUndefined();
    expect(clearedSub.data.useProxyChannelId).toBeUndefined();

    // 4. 编辑已有 VPN 通道留空 listenHost / 0 listenPort 保留原值
    const createdCh = await call('vpn:upsertChannel', {
      name: 'CH-Keep',
      enabled: true,
      listenHost: '127.0.0.5',
      listenPort: 27895,
      selectedNodeName: '',
      fallbackNodeNames: [],
      autoRegionFallback: true,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    expect(createdCh.ok).toBe(true);

    const editedCh = await call('vpn:upsertChannel', {
      id: createdCh.data.id,
      name: 'CH-Keep-Renamed',
      enabled: true,
      listenHost: '',
      listenPort: 0,
      selectedNodeName: '',
      fallbackNodeNames: [],
      autoRegionFallback: true,
      autoFailoverEnabled: true,
      failoverThreshold: 3,
    });
    expect(editedCh.ok).toBe(true);
    expect(editedCh.data.listenHost).toBe('127.0.0.5');
    expect(editedCh.data.listenPort).toBe(27895);

    // 5. 节点重名二次去重修复（不产生 #2 #2）
    const firstImport = await call('vpn:parseShareLinks', {
      input: 'socks5://198.51.100.10:1080#DupNode',
      saveToPool: true,
    });
    expect(firstImport.ok).toBe(true);
    expect(firstImport.data.added.map((n: any) => n.name)).toEqual(['DupNode']);

    const secondImport = await call('vpn:parseShareLinks', {
      input: [
        'socks5://198.51.100.11:1080#DupNode',
        'socks5://198.51.100.12:1080#DupNode',
      ].join('\n'),
      saveToPool: true,
    });
    expect(secondImport.ok).toBe(true);
    expect(secondImport.data.added.map((n: any) => n.name)).toEqual(['DupNode #2', 'DupNode #3']);

    // 6. mihomo:downloadOfficial 解压损坏 ZIP 抛出普通 Error 时映射为 MIHOMO_ERROR
    vi.spyOn(mihomo, 'downloadOfficialMihomo').mockRejectedValueOnce(
      new Error('Invalid or unsupported zip format. No END header found'),
    );
    const badZipRes = await call('mihomo:downloadOfficial', { variant: 'auto' });
    expect(badZipRes.ok).toBe(false);
    expect(badZipRes.error?.code).toBe('MIHOMO_ERROR');

    // 7. 推流联动回调验证（key:resetRuntime / key:probeQuota / key:probeAll / dsh:takeoverPrimary）
    const provOk = await call('provider:upsert', {
      name: 'P1',
      baseUrl: 'https://api.example.com/v1',
      models: [{ id: 'm1', name: 'm1' }],
      enabled: true,
    });
    const keyOk = await call('key:upsert', {
      providerId: provOk.data.id,
      name: 'K-real',
      key: 'sk-real-secret-123456',
    });
    await call('key:resetRuntime', keyOk.data.id);
    expect(stateTickCount).toBe(1);

    vi.spyOn(gateway, 'probeKeyQuota').mockResolvedValueOnce({
      keyId: keyOk.data.id,
      providerId: provOk.data.id,
      ok: true,
      status: 200,
      latencyMs: 5,
      probeMethod: 'models',
      quotaSupported: false,
      via: 'direct',
      runtime: keyOk.data.runtime,
    });
    await call('key:probeQuota', { providerId: provOk.data.id, keyId: keyOk.data.id, mode: 'models' });
    expect(stateTickCount).toBe(2);

    vi.spyOn(gateway, 'probeAllKeys').mockResolvedValueOnce([]);
    await call('key:probeAll');
    expect(stateTickCount).toBe(3);

    vi.spyOn(dsh, 'takeoverPrimaryGateway').mockResolvedValueOnce({
      backedUp: true,
      takenOver: true,
    });
    await call('dsh:takeoverPrimary', true);
    expect(fullStateCount).toBe(1);

    // 8. app:updateSettings 更新 general.maxLogEntries 应即时裁剪并淘汰最旧诊断日志
    const logBaseTs = 1_700_200_000_000;
    store.appendDiagnosticLog({
      timestamp: logBaseTs,
      level: 'info',
      source: 'system',
      message: 'unique-oldest-ipc-marker',
    });
    for (let i = 1; i < 35; i += 1) {
      store.appendDiagnosticLog({
        timestamp: logBaseTs + i * 10,
        level: 'info',
        source: 'system',
        message: `IPC 历史日志 #${i}`,
      });
    }
    const updateRes = await call('app:updateSettings', {
      general: { maxLogEntries: 20 },
    });
    expect(updateRes.ok).toBe(true);

    for (let i = 0; i < 25; i += 1) {
      store.appendDiagnosticLog({
        timestamp: logBaseTs + 1000 + i * 10,
        level: 'info',
        source: 'gateway',
        message: `IPC 新增日志 #${i}`,
      });
    }
    const queryRes = await call('diagnostics:queryLogs', { limit: 500 });
    expect(queryRes.ok).toBe(true);
    expect(queryRes.data.total).toBe(20);
    const oldestMarkerRes = await call('diagnostics:queryLogs', {
      search: 'unique-oldest-ipc-marker',
      limit: 50,
    });
    expect(oldestMarkerRes.ok).toBe(true);
    expect(oldestMarkerRes.data.total).toBe(0);

    reg.dispose();
    await dsh.dispose();
    await gateway.dispose();
    await mihomo.dispose();
    await store.dispose();
  });
});
