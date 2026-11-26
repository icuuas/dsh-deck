import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigStore } from '../../src/main/config-store';
import {
  CONFIG_SCHEMA_VERSION,
  DSH_BASE_BUNDLES,
  DSH_DIRECT_NO_PROXY_ARG,
  DSH_ISOLATED_ENTRIES,
  DSH_PROXY_ENV_VARS_TO_CLEAR,
  DSH_SAFE_PROXY_BYPASS_LIST,
} from '../../src/shared/constants';
import { IPC_EVENT_CHANNELS, IPC_INVOKE_CHANNELS } from '../../src/shared/ipc';

const PROJECT_ROOT = path.resolve(process.cwd());

describe('ConfigStore 与 M1 基础设施核心测试', () => {
  const tempDirs: string[] = [];
  const activeStores: ConfigStore[] = [];

  function createSandboxDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-deck-cs-'));
    tempDirs.push(dir);
    return dir;
  }

  function trackStore(store: ConfigStore): ConfigStore {
    activeStores.push(store);
    return store;
  }

  beforeEach(() => {
    delete process.env.DSH_DECK_DATA_DIR;
  });

  afterEach(async () => {
    delete process.env.DSH_DECK_DATA_DIR;
    while (activeStores.length > 0) {
      const store = activeStores.pop();
      if (store) {
        await store.dispose();
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('T1: 支持显式沙箱目录与环境变量注入，且可在非 Electron 下独立初始化', () => {
    const sandboxA = createSandboxDir();
    const storeA = trackStore(new ConfigStore(sandboxA));
    expect(storeA.dataDir).toBe(path.resolve(sandboxA));
    expect(fs.existsSync(path.join(sandboxA, 'config.json'))).toBe(true);

    const sandboxB = createSandboxDir();
    process.env.DSH_DECK_DATA_DIR = sandboxB;
    const storeB = trackStore(new ConfigStore());
    expect(storeB.dataDir).toBe(path.resolve(sandboxB));
    expect(fs.existsSync(path.join(sandboxB, 'config.json'))).toBe(true);
  });

  it('T2: 默认配置严格遵循零隐私与零硬编码路径规范', () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore(sandbox));
    const cfg = store.getConfig();

    expect(cfg.version).toBe(CONFIG_SCHEMA_VERSION);
    expect(cfg.general.language).toBe('zh-CN');
    expect(cfg.general.closeToTray).toBe(true);
    expect(cfg.paths.dshExe).toBe('');
    expect(cfg.paths.primaryDshHome).toBe('');
    expect(cfg.paths.primaryUserDataDir).toBe('');
    expect(cfg.paths.mihomoExe).toBe('');
    expect(cfg.paths.autoDetectDsh).toBe(true);
    expect(cfg.paths.autoDetectMihomo).toBe(true);
    expect(cfg.network.ipCollisionGuard).toBe('warn');
    expect(cfg.network.githubMirrorPrefix).toBe('');
    expect(cfg.network.subscriptionProxyChannelId).toBe('');

    expect(cfg.vpnChannels).toEqual([]);
    expect(cfg.subscriptions).toEqual([]);
    expect(cfg.clashProxies).toEqual([]);
    expect(cfg.residentialProxies).toEqual([]);
    expect(cfg.providers).toEqual([]);
    expect(cfg.keys).toEqual([]);
    expect(cfg.instances).toEqual([]);

    const rawText = fs.readFileSync(path.join(sandbox, 'config.json'), 'utf8');
    const currentHome = os.homedir();
    const currentUser = os.userInfo().username;
    expect(rawText).not.toContain(currentHome);
    if (currentUser.length >= 3) {
      expect(rawText).not.toContain(currentUser);
    }
    const keyPrefixPattern = new RegExp(['sk', '[A-Za-z0-9]{12,}'].join('-'));
    expect(rawText).not.toMatch(keyPrefixPattern);
    const forbiddenLoopback = '<' + '-loopback>';
    expect(rawText).not.toContain(forbiddenLoopback);
  });

  it('T3: 原子写入支持跨实例重启恢复、getConfig 防篡改且无 .tmp 残留', async () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore(sandbox));

    await store.updateConfig((draft) => {
      draft.providers.push({
        id: 'prov-1',
        name: '通用测试供应商',
        baseUrl: 'https://api.example.invalid/v1',
        models: [{ id: 'model-a', name: '模型 A' }],
        enabled: true,
        createdAt: 1000,
        updatedAt: 1000,
      });
      draft.keys.push({
        id: 'key-1',
        providerId: 'prov-1',
        name: '主用令牌',
        key: 'token-demo-value',
        rpm: 60,
        concurrency: 4,
        priority: 1,
        disabled: false,
        createdAt: 1000,
      });
    });

    // 验证 getConfig 返回深拷贝，外部修改不会污染内存状态
    const externalView = store.getConfig();
    externalView.providers[0].name = '外部恶意篡改';
    expect(store.getConfig().providers[0].name).toBe('通用测试供应商');

    // 验证磁盘无临时文件残留且重建实例后完整恢复
    const files = fs.readdirSync(sandbox);
    expect(files.some((f) => f.includes('.tmp.'))).toBe(false);

    await store.dispose();

    const reopened = trackStore(new ConfigStore(sandbox));
    const reloadedCfg = reopened.getConfig();
    expect(reloadedCfg.providers).toHaveLength(1);
    expect(reloadedCfg.providers[0].name).toBe('通用测试供应商');
    expect(reloadedCfg.keys).toHaveLength(1);
    expect(reopened.getRuntimeState().keys['key-1']?.status).toBe('ready');
  });

  it('T4: 并发 updateConfig 经由互斥队列串行执行不丢更新', async () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore(sandbox));

    const tasks = Array.from({ length: 10 }, (_, idx) =>
      store.updateConfig(async (draft) => {
        await new Promise((resolve) => setTimeout(resolve, (10 - idx) * 3));
        draft.keys.push({
          id: `key-${idx}`,
          providerId: 'prov-shared',
          name: `令牌-${idx}`,
          key: `value-${idx}`,
          rpm: 30,
          concurrency: 2,
          priority: idx,
          disabled: false,
          createdAt: 1000 + idx,
        });
      }),
    );

    await Promise.all(tasks);
    const cfg = store.getConfig();
    expect(cfg.keys).toHaveLength(10);
    const ids = new Set(cfg.keys.map((k) => k.id));
    expect(ids.size).toBe(10);
    expect(fs.readdirSync(sandbox).some((f) => f.includes('.tmp.'))).toBe(false);
  });

  it('T5: mutator 抛错回滚且不阻塞后续写入，损坏 JSON 自动备份并恢复默认', async () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore(sandbox));

    await expect(
      store.updateConfig((draft) => {
        draft.network.mihomoApiPort = 29999;
        throw new Error('模拟业务逻辑校验失败');
      }),
    ).rejects.toThrow('模拟业务逻辑校验失败');

    // 内存与磁盘均保持原状，且队列可继续正常写入
    expect(store.getConfig().network.mihomoApiPort).not.toBe(29999);
    await store.updateConfig((draft) => {
      draft.general.theme = 'light';
    });
    expect(store.getConfig().general.theme).toBe('light');
    await store.dispose();

    // 写入损坏 JSON 模拟断电损坏场景
    const configFile = path.join(sandbox, 'config.json');
    fs.writeFileSync(configFile, '{ broken-json: [1, 2', 'utf8');

    const recovered = trackStore(new ConfigStore(sandbox));
    expect(recovered.getConfig().general.theme).toBe('dark');
    expect(fs.readdirSync(sandbox).some((f) => f.startsWith('config.json.corrupt.'))).toBe(true);

    const logs = recovered.queryDiagnosticLogs({ level: 'warn', source: 'system' });
    expect(logs.length).toBeGreaterThanOrEqual(1);
    expect(logs[0].message).toContain('配置文件损坏');
  });

  it('T6: 双层时间桶用量聚合支持 1h/24h/7d 查询、多维过滤、14 天裁剪与持久化', async () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore(sandbox));

    // 基于当前真实时间整分钟对齐，确保各时间窗相对关系完全确定
    const now = Math.floor(Date.now() / 60_000) * 60_000;
    // 10 分钟前（inst-1 + key-a）
    store.recordUsageEvent({
      timestamp: now - 10 * 60_000,
      instanceId: 'inst-1',
      providerId: 'prov-1',
      keyId: 'key-a',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 400,
      quotaDelta: 12,
    });
    store.recordUsageEvent({
      timestamp: now - 10 * 60_000 + 5_000,
      instanceId: 'inst-1',
      providerId: 'prov-1',
      keyId: 'key-a',
      path: '/v1/chat/completions',
      statusCode: 429,
      ok: false,
      latencyMs: 200,
      quotaDelta: 0,
    });
    // 5 小时前（inst-2 + key-b）
    store.recordUsageEvent({
      timestamp: now - 5 * 3_600_000,
      instanceId: 'inst-2',
      providerId: 'prov-2',
      keyId: 'key-b',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 600,
      quotaDelta: 30,
    });
    // 3 天前（inst-1 + key-b）
    store.recordUsageEvent({
      timestamp: now - 3 * 86_400_000,
      instanceId: 'inst-1',
      providerId: 'prov-2',
      keyId: 'key-b',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 500,
      quotaDelta: 50,
    });
    // 16 天前（超出 14 天保留窗口，应被裁剪忽略）
    store.recordUsageEvent({
      timestamp: now - 16 * 86_400_000,
      instanceId: 'inst-1',
      providerId: 'prov-1',
      keyId: 'key-a',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 999,
      quotaDelta: 999,
    });

    await store.flush();
    await store.dispose();

    const reopened = trackStore(new ConfigStore(sandbox));

    const series1h = reopened.getUsageSeries({ range: '1h', now });
    expect(series1h).toHaveLength(60);
    const sum1h = series1h.reduce((acc, b) => acc + b.requests, 0);
    expect(sum1h).toBe(2);
    const activeMinBucket = series1h.find((b) => b.requests === 2);
    expect(activeMinBucket).toBeDefined();
    expect(activeMinBucket?.successes).toBe(1);
    expect(activeMinBucket?.failures).toBe(1);
    expect(activeMinBucket?.successRate).toBe(50);
    expect(activeMinBucket?.avgLatencyMs).toBe(300);
    expect(activeMinBucket?.quotaConsumed).toBe(12);

    const series24hInst2 = reopened.getUsageSeries({
      range: '24h',
      instanceId: 'inst-2',
      now,
    });
    expect(series24hInst2).toHaveLength(24);
    expect(series24hInst2.reduce((acc, b) => acc + b.requests, 0)).toBe(1);
    expect(series24hInst2.reduce((acc, b) => acc + b.quotaConsumed, 0)).toBe(30);

    const series7dKeyB = reopened.getUsageSeries({
      range: '7d',
      keyId: 'key-b',
      now,
    });
    expect(series7dKeyB).toHaveLength(7);
    expect(series7dKeyB.reduce((acc, b) => acc + b.requests, 0)).toBe(2);
    expect(series7dKeyB.reduce((acc, b) => acc + b.quotaConsumed, 0)).toBe(80);

    // 验证 16 天前事件未残留在 runtimeState 中
    const runtimeUsage = reopened.getRuntimeState().usageBuckets;
    const totalQuotaAll = runtimeUsage
      .filter((b) => b.granularity === '1h')
      .reduce((acc, b) => acc + b.quotaConsumed, 0);
    expect(totalQuotaAll).toBe(92);
  });

  it('T7: 滚动诊断日志支持上限截断、多维组合筛选与清空', async () => {
    const sandbox = createSandboxDir();
    const store = trackStore(
      new ConfigStore({
        dataDir: sandbox,
        maxDiagnosticLogs: 50,
        slowThresholdMs: 2500,
      }),
    );

    const baseTs = 1_700_000_000_000;
    for (let i = 0; i < 80; i += 1) {
      store.appendDiagnosticLog({
        timestamp: baseTs + i * 1000,
        level: i % 10 === 0 ? 'error' : i % 3 === 0 ? 'warn' : 'info',
        source: i % 2 === 0 ? 'gateway' : 'mihomo',
        instanceId: i >= 60 ? 'inst-focus' : 'inst-other',
        keyId: i === 75 ? 'key-special' : 'key-normal',
        statusCode: i % 10 === 0 ? 502 : 200,
        latencyMs: i >= 70 ? 3200 : 120,
        message: i === 75 ? '上游网关超时告警排查' : `常规运行日志 #${i}`,
      });
    }

    await store.flush();
    await store.dispose();

    const reopened = trackStore(
      new ConfigStore({
        dataDir: sandbox,
        maxDiagnosticLogs: 50,
        slowThresholdMs: 2500,
      }),
    );

    const allPaged = reopened.queryDiagnosticLogsPaged({ limit: 100 });
    expect(allPaged.total).toBe(50);
    expect(allPaged.items).toHaveLength(50);
    // 验证保留的是最新 50 条（timestamp >= baseTs + 30*1000）
    expect(allPaged.items[allPaged.items.length - 1].timestamp).toBe(baseTs + 30_000);

    const slowMatches = reopened.queryDiagnosticLogs({
      instanceId: 'inst-focus',
      slowOnly: true,
    });
    expect(slowMatches).toHaveLength(10);

    const searchMatches = reopened.queryDiagnosticLogsPaged({
      keyId: 'key-special',
      search: '超时告警',
    });
    expect(searchMatches.total).toBe(1);
    expect(searchMatches.items[0].keyId).toBe('key-special');

    const errorMatches = reopened.queryDiagnosticLogs({ onlyErrors: true });
    expect(errorMatches.every((e) => e.level === 'error' || (e.statusCode ?? 0) >= 400)).toBe(true);

    reopened.clearDiagnosticLogs();
    expect(reopened.queryDiagnosticLogsPaged({}).total).toBe(0);
  });

  it('T8: 共享常量红线与 IPC 白名单一致性校验', () => {
    expect(DSH_SAFE_PROXY_BYPASS_LIST).toBe('127.0.0.0/8;localhost;::1');
    const forbiddenLoopback = '<' + '-loopback>';
    expect(DSH_SAFE_PROXY_BYPASS_LIST).not.toContain(forbiddenLoopback);
    expect(DSH_DIRECT_NO_PROXY_ARG).toBe('--no-proxy-server');
    expect(DSH_PROXY_ENV_VARS_TO_CLEAR).toContain('HTTP_PROXY');
    expect(DSH_PROXY_ENV_VARS_TO_CLEAR).toContain('https_proxy');

    expect(DSH_BASE_BUNDLES).toEqual(['@deepseek-ai/dsh-base', '@deepseek-ai/dsh-web-app']);
    expect(DSH_ISOLATED_ENTRIES).toContain('.credentials.yaml');
    expect(DSH_ISOLATED_ENTRIES).toContain('sessions');
    expect(DSH_ISOLATED_ENTRIES).toContain('storages');
    expect(DSH_ISOLATED_ENTRIES).toContain('our-free-model');
    expect(DSH_ISOLATED_ENTRIES).toHaveLength(8);

    expect(new Set(IPC_INVOKE_CHANNELS).size).toBe(IPC_INVOKE_CHANNELS.length);
    expect(new Set(IPC_EVENT_CHANNELS).size).toBe(IPC_EVENT_CHANNELS.length);
    expect(IPC_INVOKE_CHANNELS).toContain('app:getAppInfo');
    expect(IPC_EVENT_CHANNELS).toContain('event:stateTick');
  });

  it('T9: build/icon.ico 与 build/tray.ico 符合多尺寸真二进制 ICO 规范', () => {
    const iconFiles = ['icon.ico', 'tray.ico'];

    for (const fileName of iconFiles) {
      const filePath = path.join(PROJECT_ROOT, 'build', fileName);
      expect(fs.existsSync(filePath)).toBe(true);

      const buf = fs.readFileSync(filePath);
      expect(buf.length).toBeGreaterThan(2048);

      // 校验 ICONDIR 头部
      expect(buf.readUInt16LE(0)).toBe(0); // idReserved
      expect(buf.readUInt16LE(2)).toBe(1); // idType = ICO
      const count = buf.readUInt16LE(4);
      expect(count).toBe(4);

      const expectedSizes = [16, 32, 48, 256];
      let prevEnd = 6 + count * 16;

      for (let i = 0; i < count; i += 1) {
        const entryOffset = 6 + i * 16;
        const expectedSize = expectedSizes[i];
        const rawW = buf[entryOffset];
        const rawH = buf[entryOffset + 1];
        const width = rawW === 0 ? 256 : rawW;
        const height = rawH === 0 ? 256 : rawH;
        const bitCount = buf.readUInt16LE(entryOffset + 6);
        const bytesInRes = buf.readUInt32LE(entryOffset + 8);
        const imageOffset = buf.readUInt32LE(entryOffset + 12);

        expect(width).toBe(expectedSize);
        expect(height).toBe(expectedSize);
        expect(bitCount).toBe(32);
        expect(imageOffset).toBeGreaterThanOrEqual(prevEnd);
        expect(imageOffset + bytesInRes).toBeLessThanOrEqual(buf.length);
        prevEnd = imageOffset + bytesInRes;

        const frame = buf.subarray(imageOffset, imageOffset + bytesInRes);

        if (expectedSize === 256) {
          // 校验标准 PNG 魔数 + IHDR 尺寸 + IEND
          expect(frame.subarray(0, 8)).toEqual(
            Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
          );
          expect(frame.subarray(12, 16).toString('ascii')).toBe('IHDR');
          expect(frame.readUInt32BE(16)).toBe(256);
          expect(frame.readUInt32BE(20)).toBe(256);
          expect(frame.subarray(frame.length - 8, frame.length - 4).toString('ascii')).toBe('IEND');
        } else {
          // 校验标准 32-bit DIB 头部与 XOR+AND 尺寸
          const biSize = frame.readUInt32LE(0);
          const biWidth = frame.readInt32LE(4);
          const biHeight = frame.readInt32LE(8);
          const biBitCount = frame.readUInt16LE(14);
          const xorBytes = expectedSize * expectedSize * 4;
          const andBytes = Math.ceil(expectedSize / 32) * 4 * expectedSize;

          expect(biSize).toBe(40);
          expect(biWidth).toBe(expectedSize);
          expect(biHeight).toBe(expectedSize * 2);
          expect(biBitCount).toBe(32);
          expect(bytesInRes).toBe(40 + xorBytes + andBytes);

          // 验证 XOR 区域包含非零图形像素（非空白帧）
          const xorRegion = frame.subarray(40, 40 + xorBytes);
          const hasNonZeroPixel = xorRegion.some((b) => b !== 0);
          expect(hasNonZeroPixel).toBe(true);
        }
      }
    }
  });

  it('T10: 嵌套配置、运行态字典及用量桶结构损坏时安全清洗恢复且不丢数', async () => {
    const sandbox = createSandboxDir();

    // 1. config.json 嵌套段为字符串/数字/数组时回退默认值，不产生下标键污染
    fs.writeFileSync(
      path.join(sandbox, 'config.json'),
      JSON.stringify({
        version: 'bad',
        general: 'corrupt-string',
        paths: 123,
        network: ['bad-array'],
        keys: 'not-an-array',
      }),
      'utf8',
    );
    const store1 = trackStore(new ConfigStore(sandbox));
    const cfg1 = store1.getConfig();
    expect(cfg1.general.theme).toBe('dark');
    expect(Object.keys(cfg1.general)).not.toContain('0');
    expect(Object.keys(cfg1.network)).not.toContain('0');
    expect(cfg1.keys).toEqual([]);
    await store1.dispose();

    // 2. runtime-state.json 中 keys/channelEgress 为数组时拒绝数组留存，后续持久化不丢数
    const sandboxArrRt = createSandboxDir();
    fs.writeFileSync(
      path.join(sandboxArrRt, 'runtime-state.json'),
      JSON.stringify({ keys: [], channelEgress: [], updatedAt: 1000 }),
      'utf8',
    );
    const store2 = trackStore(new ConfigStore(sandboxArrRt));
    await store2.updateConfig((draft) => {
      draft.keys.push({
        id: 'key-persist-test',
        providerId: 'prov-1',
        name: '恢复令牌',
        key: 'demo-val',
        rpm: 60,
        concurrency: 2,
        priority: 1,
        disabled: false,
        createdAt: 1000,
      });
    });
    await store2.flush();
    await store2.dispose();

    const reopened2 = trackStore(new ConfigStore(sandboxArrRt));
    expect(reopened2.getRuntimeState().keys['key-persist-test']?.status).toBe('ready');
    await reopened2.dispose();

    // 3. runtime-state.json 条目为基本类型时构造期不抛 TypeError，由 reconcileKeyRuntime 重建
    const sandboxEntryRt = createSandboxDir();
    const cfgWithKey = new ConfigStore(sandboxEntryRt);
    await cfgWithKey.updateConfig((draft) => {
      draft.keys.push({
        id: 'k1',
        providerId: 'prov-1',
        name: 'K1',
        key: 'val',
        rpm: 10,
        concurrency: 1,
        priority: 1,
        disabled: true,
        createdAt: 1000,
      });
    });
    await cfgWithKey.dispose();

    fs.writeFileSync(
      path.join(sandboxEntryRt, 'runtime-state.json'),
      JSON.stringify({
        keys: { k1: 'corrupt', k2: 123 },
        channelEgress: { ch1: 'bad-egress' },
        updatedAt: 1000,
      }),
      'utf8',
    );
    const store3 = trackStore(new ConfigStore(sandboxEntryRt));
    expect(store3.getRuntimeState().keys['k1']?.status).toBe('disabled');
    expect(store3.getRuntimeState().keys['k2']).toBeUndefined();
    expect(store3.getRuntimeState().channelEgress).toEqual({});
    await store3.dispose();

    // 4. usage-stats.json 桶字典为数组时重置为纯对象，后续记录不静默丢数
    const sandboxArrUsage = createSandboxDir();
    fs.writeFileSync(
      path.join(sandboxArrUsage, 'usage-stats.json'),
      JSON.stringify({ schemaVersion: 1, minuteBuckets: [], hourBuckets: [] }),
      'utf8',
    );
    const store4 = trackStore(new ConfigStore(sandboxArrUsage));
    const now = Math.floor(Date.now() / 60_000) * 60_000;
    store4.recordUsageEvent({
      timestamp: now,
      instanceId: 'inst-u',
      providerId: 'prov-u',
      keyId: 'key-u',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 120,
      quotaDelta: 3,
    });
    await store4.flush();
    await store4.dispose();

    const reopened4 = trackStore(new ConfigStore(sandboxArrUsage));
    const s1h = reopened4.getUsageSeries({ range: '1h', now });
    expect(s1h.reduce((acc, b) => acc + b.requests, 0)).toBe(1);
    await reopened4.dispose();

    // 5. usage-stats.json 桶内 dimensions: null 或条目为字符串时不崩溃
    const sandboxCorruptBucket = createSandboxDir();
    const curMin = Math.floor(Date.now() / 60_000) * 60_000;
    const curHour = Math.floor(Date.now() / 3_600_000) * 3_600_000;
    fs.writeFileSync(
      path.join(sandboxCorruptBucket, 'usage-stats.json'),
      JSON.stringify({
        schemaVersion: 1,
        minuteBuckets: {
          [String(curMin)]: { bucketStart: curMin, dimensions: null },
        },
        hourBuckets: {
          [String(curHour)]: 'corrupt-string',
        },
      }),
      'utf8',
    );
    const store5 = trackStore(new ConfigStore(sandboxCorruptBucket));
    expect(() => store5.getUsageSeries({ range: '1h' })).not.toThrow();
    expect(() => store5.getUsageSeries({ range: '24h' })).not.toThrow();
    expect(() => store5.getRuntimeState()).not.toThrow();
  });

  it('T11: 诊断日志 slowOnly 与 minLatencyMs 独立交集筛选、支持 LogFilter 全字段及分页边界', () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore({ dataDir: sandbox, slowThresholdMs: 5000 }));

    const baseTs = 1_700_000_000_000;
    store.appendDiagnosticLog({
      id: 'log-fast',
      timestamp: baseTs + 1000,
      level: 'info',
      source: 'gateway',
      providerId: 'prov-a',
      channelId: 'ch-1',
      latencyMs: 200,
      slow: false,
      message: '正常快请求',
    });
    store.appendDiagnosticLog({
      id: 'log-slow-auto',
      timestamp: baseTs + 2000,
      level: 'info',
      source: 'gateway',
      providerId: 'prov-a',
      channelId: 'ch-1',
      latencyMs: 5200,
      message: '阈值自动判定慢请求',
    });
    store.appendDiagnosticLog({
      id: 'log-slow-explicit',
      timestamp: baseTs + 3000,
      level: 'warn',
      source: 'gateway',
      providerId: 'prov-b',
      channelId: 'ch-2',
      latencyMs: 300,
      slow: true,
      message: '显式标记慢请求',
    });
    store.appendDiagnosticLog({
      id: 'log-super-slow',
      timestamp: baseTs + 4000,
      level: 'error',
      source: 'gateway',
      providerId: 'prov-a',
      channelId: 'ch-2',
      latencyMs: 7000,
      message: '超慢错误请求',
    });

    // slowOnly + minLatencyMs=150 必须排除 latencyMs=200 且非慢请求的 log-fast
    const combinedLow = store.queryDiagnosticLogsPaged({ slowOnly: true, minLatencyMs: 150 });
    expect(combinedLow.items.map((x) => x.id)).toEqual([
      'log-super-slow',
      'log-slow-explicit',
      'log-slow-auto',
    ]);

    // slowOnly + minLatencyMs=6000 取严格交集，仅保留 latencyMs >= 6000 的慢请求
    const combinedHigh = store.queryDiagnosticLogsPaged({ slowOnly: true, minLatencyMs: 6000 });
    expect(combinedHigh.items.map((x) => x.id)).toEqual(['log-super-slow']);

    // 验证 LogFilter 共享字段 providerId / channelId / since / until
    const filteredMeta = store.queryDiagnosticLogsPaged({
      providerId: 'prov-a',
      channelId: 'ch-1',
      since: baseTs + 1500,
      until: baseTs + 2500,
    });
    expect(filteredMeta.total).toBe(1);
    expect(filteredMeta.items[0].id).toBe('log-slow-auto');

    // 验证分页边界：limit <= 0 返回空切片且保留 total；NaN / 负数回落默认语义
    const zeroLimit = store.queryDiagnosticLogsPaged({ limit: 0 });
    expect(zeroLimit.total).toBe(4);
    expect(zeroLimit.items).toEqual([]);

    const negLimit = store.queryDiagnosticLogsPaged({ limit: -10 });
    expect(negLimit.total).toBe(4);
    expect(negLimit.items).toEqual([]);

    const nanPaged = store.queryDiagnosticLogsPaged({ limit: Number.NaN, offset: Number.NaN });
    expect(nanPaged.total).toBe(4);
    expect(nanPaged.items).toHaveLength(4);

    const negOffset = store.queryDiagnosticLogsPaged({ offset: -5, limit: 2.9 });
    expect(negOffset.total).toBe(4);
    expect(negOffset.items).toHaveLength(2);
  });

  it('T12: 用量维度键防碰撞、时间戳合法性守卫与 7d 本地自然日对齐', () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore(sandbox));

    const now = Math.floor(Date.now() / 60_000) * 60_000;
    // 1. "" 与 "_" 维度键严格隔离
    store.recordUsageEvent({
      timestamp: now,
      instanceId: '',
      providerId: 'p1',
      keyId: 'k1',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 100,
      quotaDelta: 1,
    });
    store.recordUsageEvent({
      timestamp: now,
      instanceId: '_',
      providerId: 'p1',
      keyId: 'k1',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 200,
      quotaDelta: 2,
    });
    const underscoreSeries = store.getUsageSeries({ range: '1h', instanceId: '_', now });
    expect(underscoreSeries.reduce((acc, b) => acc + b.requests, 0)).toBe(1);
    expect(underscoreSeries.reduce((acc, b) => acc + b.quotaConsumed, 0)).toBe(2);

    // 2. 忽略非法时间与远未来时间戳；getUsageSeries 对极端 now 降级不产出 NaN 标签
    store.recordUsageEvent({
      timestamp: Number.NaN,
      instanceId: 'bad-ts',
      providerId: 'p1',
      keyId: 'k1',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 100,
    });
    store.recordUsageEvent({
      timestamp: -1000,
      instanceId: 'bad-ts',
      providerId: 'p1',
      keyId: 'k1',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 100,
    });
    store.recordUsageEvent({
      timestamp: Date.now() + 30 * 86_400_000,
      instanceId: 'bad-ts',
      providerId: 'p1',
      keyId: 'k1',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 100,
    });
    store.recordUsageEvent({
      timestamp: 1e16,
      instanceId: 'bad-ts',
      providerId: 'p1',
      keyId: 'k1',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 100,
    });
    const badTsBuckets = store
      .getRuntimeState()
      .usageBuckets.filter((b) => b.instanceId === 'bad-ts');
    expect(badTsBuckets).toHaveLength(0);

    const extremeSeries = store.getUsageSeries({ range: '7d', now: 1e16 });
    expect(extremeSeries).toHaveLength(7);
    expect(extremeSeries.every((b) => !b.label.includes('NaN'))).toBe(true);

    // 3. 7d 按本地自然日零点对齐，与 24h 保持同一本地日历日语义
    const curDate = new Date();
    const yesterdayEarlyTs = new Date(
      curDate.getFullYear(),
      curDate.getMonth(),
      curDate.getDate() - 1,
      1,
      30,
      0,
      0,
    ).getTime();
    const yesterdayQueryNow = new Date(
      curDate.getFullYear(),
      curDate.getMonth(),
      curDate.getDate() - 1,
      2,
      0,
      0,
      0,
    ).getTime();
    store.recordUsageEvent({
      timestamp: yesterdayEarlyTs,
      instanceId: 'inst-local-tz',
      providerId: 'p1',
      keyId: 'k1',
      path: '/v1/chat/completions',
      statusCode: 200,
      ok: true,
      latencyMs: 150,
      quotaDelta: 7,
    });

    const yDate = new Date(yesterdayQueryNow);
    const expectedLabel = `${String(yDate.getMonth() + 1).padStart(2, '0')}-${String(yDate.getDate()).padStart(2, '0')}`;
    const series24hLocal = store.getUsageSeries({
      range: '24h',
      instanceId: 'inst-local-tz',
      now: yesterdayQueryNow,
    });
    const series7dLocal = store.getUsageSeries({
      range: '7d',
      instanceId: 'inst-local-tz',
      now: yesterdayQueryNow,
    });
    expect(series24hLocal[series24hLocal.length - 1].label).toBe('02:00');
    expect(series7dLocal[series7dLocal.length - 1].label).toBe(expectedLabel);
    expect(series7dLocal[series7dLocal.length - 1].requests).toBe(1);
    expect(series7dLocal[series7dLocal.length - 1].quotaConsumed).toBe(7);
  });

  it('T13: flush 清理在途 updateConfig 重建的定时器，且后台写盘异常时恢复脏标记', async () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore({ dataDir: sandbox, runtimePersistDebounceMs: 5000 }));

    // 发起带延迟的 updateConfig（内部触发 reconcileKeyRuntime 重建 runtimeTimer）并立即调用 flush
    const pendingUpdate = store.updateConfig(async (draft) => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      draft.keys.push({
        id: 'key-race',
        providerId: 'prov-1',
        name: '竞态令牌',
        key: 'race-val',
        rpm: 10,
        concurrency: 1,
        priority: 1,
        disabled: false,
        createdAt: 1000,
      });
    });

    await store.flush();
    await pendingUpdate;

    const internal = store as unknown as {
      runtimeTimer: ReturnType<typeof setTimeout> | null;
      runtimeDirty: boolean;
      runtimePath: string;
      persistRuntimeNow: () => void;
    };
    expect(internal.runtimeTimer).toBeNull();
    expect(internal.runtimeDirty).toBe(false);
    expect(fs.existsSync(path.join(sandbox, 'runtime-state.json'))).toBe(true);

    // 模拟 runtimePath 被同名目录占用导致写盘失败，验证不抛未捕获异常且恢复 runtimeDirty=true
    fs.rmSync(internal.runtimePath, { force: true });
    fs.mkdirSync(internal.runtimePath);
    store.updateKeyRuntime('key-race', (state) => {
      state.totalRequests += 1;
    });
    expect(() => internal.persistRuntimeNow()).not.toThrow();
    expect(internal.runtimeDirty).toBe(true);

    // 恢复文件环境以便 afterEach 清理
    fs.rmSync(internal.runtimePath, { recursive: true, force: true });
  });

  it('T14: general.maxLogEntries 启动加载生效、运行期调小即时裁剪与溢出淘汰最旧日志', async () => {
    const sandbox = createSandboxDir();
    const store = trackStore(new ConfigStore(sandbox));

    const baseTs = 1_700_100_000_000;
    store.appendDiagnosticLog({
      timestamp: baseTs,
      level: 'info',
      source: 'system',
      message: 'unique-oldest-marker',
    });
    for (let i = 1; i < 30; i += 1) {
      store.appendDiagnosticLog({
        timestamp: baseTs + i * 10,
        level: 'info',
        source: 'system',
        message: `初始日志 #${i}`,
      });
    }

    // 运行期将上限调小为 15，不等待新日志即刻裁剪并淘汰最旧条目
    await store.updateConfig((draft) => {
      draft.general.maxLogEntries = 15;
    });
    const immediatePaged = store.queryDiagnosticLogsPaged({ limit: 100 });
    expect(immediatePaged.total).toBe(15);
    expect(immediatePaged.items.some((e) => e.message === 'unique-oldest-marker')).toBe(false);

    // 继续写入 20 条新日志，总数始终不超过 15
    for (let i = 0; i < 20; i += 1) {
      store.appendDiagnosticLog({
        timestamp: baseTs + 1000 + i * 10,
        level: 'info',
        source: 'gateway',
        message: `后续日志 #${i}`,
      });
    }
    const afterAppendPaged = store.queryDiagnosticLogsPaged({ limit: 100 });
    expect(afterAppendPaged.total).toBe(15);
    expect(afterAppendPaged.items[afterAppendPaged.items.length - 1].message).toBe('后续日志 #5');

    await store.flush();
    await store.dispose();

    // 模拟磁盘日志文件中塞入 30 条旧日志，重启构造应自动依据配置 general.maxLogEntries=15 截断
    const logsFile = path.join(sandbox, 'diagnostic-logs.json');
    const oversizedLogs = Array.from({ length: 30 }, (_, idx) => ({
      id: `disk-${idx}`,
      timestamp: baseTs + idx * 100,
      level: 'info',
      source: 'system',
      message: `磁盘日志 #${idx}`,
    }));
    fs.writeFileSync(logsFile, JSON.stringify(oversizedLogs), 'utf8');

    const reopened = trackStore(new ConfigStore(sandbox));
    const reopenedPaged = reopened.queryDiagnosticLogsPaged({ limit: 100 });
    expect(reopenedPaged.total).toBe(15);
    expect(reopenedPaged.items[0].message).toBe('磁盘日志 #29');
    expect(reopenedPaged.items[14].message).toBe('磁盘日志 #15');
  });
});
