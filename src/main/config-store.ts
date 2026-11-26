/**
 * DSH Deck 配置、运行态、用量聚合统计与诊断日志持久化存储引擎
 *
 * 特性：
 * - 支持构造函数注入沙箱目录（单测/CLI 零侵入运行），绝不顶层静态导入 Electron
 * - 零隐私默认值，绝不在冷启动时自动扫描用户真实目录
 * - 同目录随机临时文件 + 原子重命名（含 Windows 瞬时锁短退避重试与异常清理）
 * - Promise 互斥串行写队列，防止并发 updateConfig 竞态覆盖
 * - 双层时间桶（1 分钟 / 1 小时）聚合统计与滚动诊断日志持久化
 */
import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  CONFIG_SCHEMA_VERSION,
  DEFAULT_DELAY_TEST_URL,
  DEFAULT_MAX_LOG_ENTRIES,
  DEFAULT_MIHOMO_API_HOST,
  DEFAULT_MIHOMO_API_PORT,
  DEFAULT_SLOW_REQUEST_THRESHOLD_MS,
} from '../shared/constants';
import type {
  AppConfig,
  DiagnosticLogEntry,
  EgressProbeResult,
  GeneralSettings,
  KeyRuntimeState,
  LogFilter,
  LogLevel,
  LogSource,
  NetworkSettings,
  PathSettings,
  RuntimeState,
  UsageBucket,
  UsageRecordInput,
  UsageSeriesBucket,
  UsageTimeRange,
} from '../shared/types';

export interface ConfigStoreOptions {
  dataDir?: string;
  maxDiagnosticLogs?: number;
  slowThresholdMs?: number;
  runtimePersistDebounceMs?: number;
  usagePersistDebounceMs?: number;
  logPersistDebounceMs?: number;
}

export interface UsageSeriesFilter {
  range: UsageTimeRange;
  instanceId?: string;
  keyId?: string;
  providerId?: string;
  now?: number;
}

interface UsageDimensionCounters {
  instanceId: string;
  keyId: string;
  providerId: string;
  requests: number;
  successes: number;
  failures: number;
  totalLatencyMs: number;
  maxLatencyMs: number;
  quotaConsumed: number;
}

interface UsageBucketRecord {
  bucketStart: number;
  dimensions: Record<string, UsageDimensionCounters>;
}

interface UsageStatsDocument {
  schemaVersion: number;
  minuteBuckets: Record<string, UsageBucketRecord>;
  hourBuckets: Record<string, UsageBucketRecord>;
}

interface PersistedRuntimeState {
  keys: Record<string, KeyRuntimeState>;
  channelEgress: Record<string, EgressProbeResult>;
  directEgress?: EgressProbeResult;
  updatedAt: number;
}

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const MINUTE_RETENTION_COUNT = 120; // 保留最近 120 分钟
const HOUR_RETENTION_COUNT = 336; // 保留最近 14 天（336 小时）
const MAX_FUTURE_DRIFT_MS = 5 * 60_000; // 允许的最大未来时钟漂移（5 分钟）
const MAX_SAFE_DATE_MS = 8_640_000_000_000_000; // ECMAScript Date 安全时间戳上限
const TRANSIENT_FS_ERRORS = new Set(['EPERM', 'EBUSY', 'EACCES']);

/** 严格判断是否为非 null、非数组的普通对象 */
function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function toNonNegFinite(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0;
}

function normalizeMaxLogEntries(v: unknown): number {
  if (typeof v !== 'number' || !Number.isFinite(v)) {
    return DEFAULT_MAX_LOG_ENTRIES;
  }
  return Math.min(10_000, Math.max(10, Math.floor(v)));
}

/** 构造零隐私初始默认配置 */
export function buildDefaultConfig(): AppConfig {
  const general: GeneralSettings = {
    theme: 'dark',
    closeToTray: true,
    launchAtStartup: false,
    language: 'zh-CN',
    autoStartInstancesOnLaunch: false,
    maxLogEntries: DEFAULT_MAX_LOG_ENTRIES,
  };

  const paths: PathSettings = {
    dshExe: '',
    primaryDshHome: '',
    primaryUserDataDir: '',
    mihomoExe: '',
    autoDetectDsh: true,
    autoDetectMihomo: true,
  };

  const network: NetworkSettings = {
    mihomoApiHost: DEFAULT_MIHOMO_API_HOST,
    mihomoApiPort: DEFAULT_MIHOMO_API_PORT,
    mihomoIsolationMode: 'single_core',
    githubMirrorPrefix: '',
    subscriptionProxyChannelId: '',
    ipCollisionGuard: 'warn',
    allowSharedDirectIp: false,
    autoProbeEgressOnStart: true,
    periodicEgressProbeSec: 0,
    delayTestUrl: DEFAULT_DELAY_TEST_URL,
    delayTestTimeoutMs: 5000,
    gatewayRetryOnBusySse: true,
    gatewayRetryOnHttpTransient: false,
    gatewayRetryMaxAttempts: 15,
    gatewayRetryInitialDelayMs: 300,
    gatewayRetryMaxDelayMs: 2000,
    dshRetryMaxRetries: 30,
    dshRetryInitialDelayMs: 300,
    dshRetryMaxDelayMs: 2500,
    dshRetryIncludePiAiError: true,
  };

  return {
    version: CONFIG_SCHEMA_VERSION,
    general,
    paths,
    network,
    vpnChannels: [],
    subscriptions: [],
    clashProxies: [],
    residentialProxies: [],
    providers: [],
    keys: [],
    instances: [],
  };
}

/** 构造单把 Key 的初始运行态快照 */
export function createInitialKeyRuntime(keyId: string, disabled = false): KeyRuntimeState {
  return {
    keyId,
    status: disabled ? 'disabled' : 'ready',
    inflight: 0,
    rpmUsed: 0,
    limit: 0,
    used: 0,
    remaining: null,
    resetAt: '',
    exhaustedUntil: 0,
    dead: false,
    lastStatus: 0,
    lastError: '',
    totalRequests: 0,
    successRequests: 0,
    errorRequests: 0,
    avgLatencyMs: 0,
    lastUsedAt: 0,
  };
}

/** 在纯 Node/CJS/ESM 环境中安全解析数据目录（绝不硬编码个人路径） */
function resolveDataDirectory(explicitDir?: string): string {
  if (explicitDir && explicitDir.trim().length > 0) {
    return path.resolve(explicitDir.trim());
  }

  const envDir = process.env.DSH_DECK_DATA_DIR?.trim();
  if (envDir && envDir.length > 0) {
    return path.resolve(envDir);
  }

  // 仅当真正运行于 Electron 进程时才尝试动态加载 electron.app
  if (process.versions && typeof process.versions.electron === 'string') {
    try {
      const electronMod = loadElectronModuleSafe();
      if (electronMod?.app && typeof electronMod.app.getPath === 'function') {
        return path.join(electronMod.app.getPath('userData'), 'data');
      }
    } catch {
      // 忽略异常并降级至标准配置目录
    }
  }

  const baseAppData =
    process.env.APPDATA ||
    (process.platform === 'win32'
      ? path.join(os.homedir(), 'AppData', 'Roaming')
      : path.join(os.homedir(), '.config'));
  return path.join(baseAppData, 'dsh-deck', 'data');
}

function loadElectronModuleSafe(): { app?: { getPath(name: string): string } } | null {
  if (typeof require === 'function') {
    return require('electron') as { app?: { getPath(name: string): string } };
  }
  const proc = process as NodeJS.Process & {
    getBuiltinModule?: (id: string) => { createRequire?: (filename: string) => NodeRequire } | undefined;
  };
  const modBuiltin = proc.getBuiltinModule?.('module');
  if (modBuiltin && typeof modBuiltin.createRequire === 'function') {
    const req = modBuiltin.createRequire(path.join(process.cwd(), 'package.json'));
    return req('electron') as { app?: { getPath(name: string): string } };
  }
  return null;
}

/** 非忙等短暂退避休眠（仅用于 Windows 瞬时文件锁重试） */
function sleepSyncMs(ms: number): void {
  try {
    const sab = new SharedArrayBuffer(4);
    const view = new Int32Array(sab);
    Atomics.wait(view, 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // 极短退避兜底
    }
  }
}

/**
 * 同目录随机临时文件原子写入
 * 1. 先写入同目录 `.tmp.<pid>.<hex>`（mode 0o600）
 * 2. 通过 renameSync 原子替换目标文件，对 Windows 瞬时 EPERM/EBUSY/EACCES 最多重试 3 次
 * 3. finally 确保异常退出时彻底清理临时文件，绝无残留
 */
export function atomicWriteTextSync(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;

  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });

    const backoffs = [15, 35, 70];
    let attempt = 0;
    while (true) {
      try {
        fs.renameSync(tmpPath, filePath);
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code && TRANSIENT_FS_ERRORS.has(code) && attempt < backoffs.length) {
          sleepSyncMs(backoffs[attempt]);
          attempt += 1;
          continue;
        }
        throw err;
      }
    }
  } finally {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // 忽略清理失败
    }
  }
}

function makeDimensionKey(instanceId: string, keyId: string, providerId: string): string {
  // 使用 JSON 元组编码，彻底区分空串 "" 与字面量 "_"，消除维度键碰撞
  return JSON.stringify([instanceId ?? '', keyId ?? '', providerId ?? '']);
}

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

export class ConfigStore extends EventEmitter {
  public readonly dataDir: string;
  private readonly configPath: string;
  private readonly runtimePath: string;
  private readonly usagePath: string;
  private readonly logsPath: string;

  private maxDiagnosticLogs: number;
  private readonly explicitMaxDiagnosticLogs?: number;
  private readonly slowThresholdMs: number;
  private readonly runtimePersistDebounceMs: number;
  private readonly usagePersistDebounceMs: number;
  private readonly logPersistDebounceMs: number;

  private config: AppConfig;
  private runtime: PersistedRuntimeState;
  private usage: UsageStatsDocument;
  private logs: DiagnosticLogEntry[] = [];

  private writeMutex: Promise<void> = Promise.resolve();
  private runtimeDirty = false;
  private usageDirty = false;
  private logsDirty = false;

  private runtimeTimer: ReturnType<typeof setTimeout> | null = null;
  private usageTimer: ReturnType<typeof setTimeout> | null = null;
  private logsTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(dataDirOrOptions?: string | ConfigStoreOptions) {
    super();

    const opts: ConfigStoreOptions =
      typeof dataDirOrOptions === 'string' ? { dataDir: dataDirOrOptions } : (dataDirOrOptions ?? {});

    this.dataDir = resolveDataDirectory(opts.dataDir);
    this.configPath = path.join(this.dataDir, 'config.json');
    this.runtimePath = path.join(this.dataDir, 'runtime-state.json');
    this.usagePath = path.join(this.dataDir, 'usage-stats.json');
    this.logsPath = path.join(this.dataDir, 'diagnostic-logs.json');

    this.explicitMaxDiagnosticLogs =
      typeof opts.maxDiagnosticLogs === 'number' && Number.isFinite(opts.maxDiagnosticLogs)
        ? normalizeMaxLogEntries(opts.maxDiagnosticLogs)
        : undefined;
    this.maxDiagnosticLogs = this.explicitMaxDiagnosticLogs ?? DEFAULT_MAX_LOG_ENTRIES;
    this.slowThresholdMs = Math.max(100, opts.slowThresholdMs ?? DEFAULT_SLOW_REQUEST_THRESHOLD_MS);
    this.runtimePersistDebounceMs = opts.runtimePersistDebounceMs ?? 500;
    this.usagePersistDebounceMs = opts.usagePersistDebounceMs ?? 800;
    this.logPersistDebounceMs = opts.logPersistDebounceMs ?? 600;

    fs.mkdirSync(this.dataDir, { recursive: true });
    this.cleanupStaleTempFiles();

    const pendingStartupWarnings: Array<{ message: string; detail?: string }> = [];

    this.config = this.loadConfigFile(pendingStartupWarnings);
    if (this.explicitMaxDiagnosticLogs === undefined) {
      this.maxDiagnosticLogs = normalizeMaxLogEntries(this.config.general.maxLogEntries);
    }
    this.runtime = this.loadRuntimeFile(pendingStartupWarnings);
    this.usage = this.loadUsageFile(pendingStartupWarnings);
    this.logs = this.loadLogsFile(pendingStartupWarnings);

    this.reconcileKeyRuntime();
    this.pruneUsageBuckets(Date.now());

    for (const warn of pendingStartupWarnings) {
      this.appendDiagnosticLog({
        level: 'warn',
        source: 'system',
        message: warn.message,
        detail: warn.detail,
      });
    }
  }

  /** 获取当前配置的深拷贝 */
  public getConfig(): AppConfig {
    return structuredClone(this.config);
  }

  /** 通过异步串行互斥队列原子更新配置 */
  public updateConfig(mutator: (draft: AppConfig) => void | Promise<void>): Promise<AppConfig> {
    const task = this.writeMutex.then(async () => {
      const prevMaxLogEntries = this.config.general.maxLogEntries;
      const draft = structuredClone(this.config);
      await mutator(draft);
      this.normalizeConfig(draft);
      atomicWriteTextSync(this.configPath, JSON.stringify(draft, null, 2));
      this.config = draft;
      if (
        this.explicitMaxDiagnosticLogs === undefined ||
        draft.general.maxLogEntries !== prevMaxLogEntries
      ) {
        this.setMaxDiagnosticLogs(draft.general.maxLogEntries);
      }
      this.reconcileKeyRuntime();
      this.emit('config-changed', this.getConfig());
      this.emit('state-changed');
      return this.getConfig();
    });

    // 确保单次异常不会阻塞后续排队写请求
    this.writeMutex = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  /** 动态更新诊断日志保留上限并即时裁剪已有日志 */
  public setMaxDiagnosticLogs(maxEntries: number): void {
    const nextLimit = normalizeMaxLogEntries(maxEntries);
    this.maxDiagnosticLogs = nextLimit;
    if (this.logs.length > nextLimit) {
      this.logs.length = nextLimit;
      this.schedulePersistLogs();
    }
  }

  /** 获取运行态快照深拷贝（对齐 shared RuntimeState 契约） */
  public getRuntimeState(): RuntimeState {
    const usageBuckets = this.exportUsageBuckets();
    return structuredClone({
      keys: this.runtime.keys,
      usageBuckets,
      channelEgress: this.runtime.channelEgress,
      directEgress: this.runtime.directEgress,
      updatedAt: this.runtime.updatedAt,
    });
  }

  /** 更新单把 Key 的运行态（供网关调度模块使用） */
  public updateKeyRuntime(keyId: string, updater: (state: KeyRuntimeState) => void): KeyRuntimeState {
    const current = this.runtime.keys[keyId] ?? createInitialKeyRuntime(keyId);
    updater(current);
    this.runtime.keys[keyId] = current;
    this.runtime.updatedAt = Date.now();
    this.schedulePersistRuntime();
    return structuredClone(current);
  }

  /** 更新通道或直连出口 IP 探测缓存（供 Mihomo 模块使用） */
  public setChannelEgress(channelId: string, egress: EgressProbeResult): void {
    this.runtime.channelEgress[channelId] = structuredClone(egress);
    this.runtime.updatedAt = Date.now();
    this.schedulePersistRuntime();
  }

  public setDirectEgress(egress: EgressProbeResult): void {
    this.runtime.directEgress = structuredClone(egress);
    this.runtime.updatedAt = Date.now();
    this.schedulePersistRuntime();
  }

  /** 记录单次 API 请求用量并按分钟/小时双层聚合 */
  public recordUsageEvent(evt: UsageRecordInput): void {
    const now = Date.now();
    if (evt.timestamp !== undefined) {
      if (
        typeof evt.timestamp !== 'number' ||
        !Number.isFinite(evt.timestamp) ||
        evt.timestamp < 0 ||
        evt.timestamp > now + MAX_FUTURE_DRIFT_MS ||
        evt.timestamp > MAX_SAFE_DATE_MS
      ) {
        // 忽略非法、负数或超出合理未来时钟漂移的异常时间戳事件
        return;
      }
    }
    const ts = evt.timestamp ?? now;

    const minStart = Math.floor(ts / MINUTE_MS) * MINUTE_MS;
    const hourStart = Math.floor(ts / HOUR_MS) * HOUR_MS;

    const currentMinStart = Math.floor(now / MINUTE_MS) * MINUTE_MS;
    const currentHourStart = Math.floor(now / HOUR_MS) * HOUR_MS;

    const minCutoff = currentMinStart - MINUTE_RETENTION_COUNT * MINUTE_MS;
    const hourCutoff = currentHourStart - HOUR_RETENTION_COUNT * HOUR_MS;

    const instanceId = typeof evt.instanceId === 'string' ? evt.instanceId : '';
    const keyId = typeof evt.keyId === 'string' ? evt.keyId : '';
    const providerId = typeof evt.providerId === 'string' ? evt.providerId : '';

    const latencyMs = Number.isFinite(evt.latencyMs) && evt.latencyMs >= 0 ? evt.latencyMs : 0;
    const quotaDelta =
      typeof evt.quotaDelta === 'number' && Number.isFinite(evt.quotaDelta) && evt.quotaDelta > 0
        ? evt.quotaDelta
        : 0;
    const dimKey = makeDimensionKey(instanceId, keyId, providerId);

    const accumulate = (bucketMap: Record<string, UsageBucketRecord>, bucketStart: number): void => {
      const mapKey = String(bucketStart);
      let bucket = bucketMap[mapKey];
      if (!bucket) {
        bucket = { bucketStart, dimensions: {} };
        bucketMap[mapKey] = bucket;
      }
      let counter = bucket.dimensions[dimKey];
      if (!counter) {
        counter = {
          instanceId,
          keyId,
          providerId,
          requests: 0,
          successes: 0,
          failures: 0,
          totalLatencyMs: 0,
          maxLatencyMs: 0,
          quotaConsumed: 0,
        };
        bucket.dimensions[dimKey] = counter;
      }
      counter.requests += 1;
      if (evt.ok) {
        counter.successes += 1;
      } else {
        counter.failures += 1;
      }
      counter.totalLatencyMs += latencyMs;
      if (latencyMs > counter.maxLatencyMs) {
        counter.maxLatencyMs = latencyMs;
      }
      counter.quotaConsumed += quotaDelta;
    };

    if (minStart >= minCutoff) {
      accumulate(this.usage.minuteBuckets, minStart);
    }
    if (hourStart >= hourCutoff) {
      accumulate(this.usage.hourBuckets, hourStart);
    }

    this.pruneUsageBuckets(now);
    this.schedulePersistUsage();
  }

  /**
   * 查询指定时间窗与多维筛选条件下的连续用量时间序列
   * successRate 为 0 ~ 100 的百分比数值（无请求时为 0）
   * 注：1h 基于分钟桶查询，仅保留最近 120 分钟内的明细
   */
  public getUsageSeries(filter: UsageSeriesFilter): UsageSeriesBucket[] {
    const fallbackNow = Date.now();
    const isValidNow =
      typeof filter.now === 'number' &&
      Number.isFinite(filter.now) &&
      filter.now >= 0 &&
      filter.now <= MAX_SAFE_DATE_MS &&
      !Number.isNaN(new Date(filter.now).getTime());
    const now = isValidNow ? (filter.now as number) : fallbackNow;
    const result: UsageSeriesBucket[] = [];

    const matchCounter = (c: UsageDimensionCounters): boolean => {
      if (filter.instanceId && c.instanceId !== filter.instanceId) return false;
      if (filter.keyId && c.keyId !== filter.keyId) return false;
      if (filter.providerId && c.providerId !== filter.providerId) return false;
      return true;
    };

    const summarizeCounters = (
      counters: UsageDimensionCounters[],
    ): Omit<UsageSeriesBucket, 'bucketStart' | 'label'> => {
      let requests = 0;
      let successes = 0;
      let failures = 0;
      let totalLatencyMs = 0;
      let quotaConsumed = 0;

      for (const c of counters) {
        if (!matchCounter(c)) continue;
        requests += c.requests;
        successes += c.successes;
        failures += c.failures;
        totalLatencyMs += c.totalLatencyMs;
        quotaConsumed += c.quotaConsumed;
      }

      return {
        requests,
        successes,
        failures,
        successRate: requests > 0 ? Number(((successes / requests) * 100).toFixed(2)) : 0,
        avgLatencyMs: requests > 0 ? Math.round(totalLatencyMs / requests) : 0,
        quotaConsumed,
      };
    };

    if (filter.range === '1h') {
      const curMin = Math.floor(now / MINUTE_MS) * MINUTE_MS;
      for (let i = 59; i >= 0; i -= 1) {
        const bucketStart = curMin - i * MINUTE_MS;
        const bucket = this.usage.minuteBuckets[String(bucketStart)];
        const d = new Date(bucketStart);
        const label = `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
        const stats = summarizeCounters(bucket ? Object.values(bucket.dimensions) : []);
        result.push({ bucketStart, label, ...stats });
      }
      return result;
    }

    if (filter.range === '24h') {
      const curHour = Math.floor(now / HOUR_MS) * HOUR_MS;
      for (let i = 23; i >= 0; i -= 1) {
        const bucketStart = curHour - i * HOUR_MS;
        const bucket = this.usage.hourBuckets[String(bucketStart)];
        const d = new Date(bucketStart);
        const label = `${pad2(d.getHours())}:00`;
        const stats = summarizeCounters(bucket ? Object.values(bucket.dimensions) : []);
        result.push({ bucketStart, label, ...stats });
      }
      return result;
    }

    // '7d'：统一按本地自然日零点对齐，往前推 6 天共 7 个本地自然日
    const nowDate = new Date(now);
    const todayStart = new Date(nowDate.getFullYear(), nowDate.getMonth(), nowDate.getDate());
    const allHourBuckets = Object.values(this.usage.hourBuckets);
    for (let i = 6; i >= 0; i -= 1) {
      const dayStartDate = new Date(
        todayStart.getFullYear(),
        todayStart.getMonth(),
        todayStart.getDate() - i,
      );
      const nextDayStartDate = new Date(
        todayStart.getFullYear(),
        todayStart.getMonth(),
        todayStart.getDate() - i + 1,
      );
      const dayStart = dayStartDate.getTime();
      const dayEnd = nextDayStartDate.getTime();
      const label = `${pad2(dayStartDate.getMonth() + 1)}-${pad2(dayStartDate.getDate())}`;

      const countersInDay: UsageDimensionCounters[] = [];
      for (const hb of allHourBuckets) {
        if (hb.bucketStart >= dayStart && hb.bucketStart < dayEnd) {
          countersInDay.push(...Object.values(hb.dimensions));
        }
      }
      const stats = summarizeCounters(countersInDay);
      result.push({ bucketStart: dayStart, label, ...stats });
    }
    return result;
  }

  /** 追加一条系统或请求诊断日志（滚动截断并防抖落盘） */
  public appendDiagnosticLog(
    entry: Omit<DiagnosticLogEntry, 'id' | 'timestamp'> & { id?: string; timestamp?: number },
  ): DiagnosticLogEntry {
    const timestamp =
      typeof entry.timestamp === 'number' && Number.isFinite(entry.timestamp)
        ? entry.timestamp
        : Date.now();
    const id = entry.id || `${timestamp}-${randomBytes(3).toString('hex')}`;
    const isSlow =
      typeof entry.slow === 'boolean'
        ? entry.slow
        : typeof entry.latencyMs === 'number' && entry.latencyMs >= this.slowThresholdMs;

    const record: DiagnosticLogEntry = {
      id,
      timestamp,
      level: entry.level,
      source: entry.source,
      instanceId: entry.instanceId,
      instanceName: entry.instanceName,
      channelId: entry.channelId,
      providerId: entry.providerId,
      keyId: entry.keyId,
      statusCode: entry.statusCode,
      latencyMs: entry.latencyMs,
      slow: isSlow || undefined,
      message: entry.message,
      detail: entry.detail,
    };

    this.logs.unshift(record);
    this.logs.sort((a, b) => b.timestamp - a.timestamp);
    if (this.logs.length > this.maxDiagnosticLogs) {
      this.logs.length = this.maxDiagnosticLogs;
    }

    this.emit('log', structuredClone(record));
    this.schedulePersistLogs();
    return structuredClone(record);
  }

  /** 多维筛选诊断日志（返回分页切片与总命中数） */
  public queryDiagnosticLogsPaged(filter: LogFilter = {}): {
    items: DiagnosticLogEntry[];
    total: number;
  } {
    const keyword = filter.search?.trim().toLowerCase() || '';
    const hasMinLatency =
      typeof filter.minLatencyMs === 'number' && Number.isFinite(filter.minLatencyMs);

    const filtered = this.logs.filter((item) => {
      if (filter.level && filter.level !== 'all' && item.level !== filter.level) return false;
      if (filter.source && filter.source !== 'all' && item.source !== filter.source) return false;
      if (filter.instanceId && item.instanceId !== filter.instanceId) return false;
      if (filter.keyId && item.keyId !== filter.keyId) return false;
      if (filter.providerId && item.providerId !== filter.providerId) return false;
      if (filter.channelId && item.channelId !== filter.channelId) return false;
      if (
        filter.onlyErrors &&
        item.level !== 'error' &&
        !(typeof item.statusCode === 'number' && item.statusCode >= 400)
      ) {
        return false;
      }
      // 独立校验 minLatencyMs 与 slowOnly，两者同时传入时取严格交集，互不覆盖
      if (hasMinLatency) {
        if (typeof item.latencyMs !== 'number' || item.latencyMs < (filter.minLatencyMs as number)) {
          return false;
        }
      }
      if (filter.slowOnly) {
        const hitSlow =
          item.slow === true ||
          (typeof item.latencyMs === 'number' && item.latencyMs >= this.slowThresholdMs);
        if (!hitSlow) return false;
      }
      if (
        typeof filter.since === 'number' &&
        Number.isFinite(filter.since) &&
        item.timestamp < filter.since
      ) {
        return false;
      }
      if (
        typeof filter.until === 'number' &&
        Number.isFinite(filter.until) &&
        item.timestamp > filter.until
      ) {
        return false;
      }

      if (keyword.length > 0) {
        const haystack = [
          item.message,
          item.detail,
          item.instanceName,
          item.instanceId,
          item.keyId,
          item.providerId,
          item.channelId,
          item.source,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(keyword)) return false;
      }
      return true;
    });

    const offset =
      typeof filter.offset === 'number' && Number.isFinite(filter.offset) && filter.offset > 0
        ? Math.floor(filter.offset)
        : 0;
    let limit = 200;
    if (typeof filter.limit === 'number' && Number.isFinite(filter.limit)) {
      limit = filter.limit <= 0 ? 0 : Math.floor(filter.limit);
    }
    const sliced = limit === 0 ? [] : filtered.slice(offset, offset + limit);

    return {
      items: structuredClone(sliced),
      total: filtered.length,
    };
  }

  /** 多维筛选诊断日志（返回命中条目数组，兼容 ConfigStore 契约） */
  public queryDiagnosticLogs(filter: LogFilter = {}): DiagnosticLogEntry[] {
    return this.queryDiagnosticLogsPaged(filter).items;
  }

  /** 清空全部诊断日志并立即落盘 */
  public clearDiagnosticLogs(): void {
    if (this.logsTimer) {
      clearTimeout(this.logsTimer);
      this.logsTimer = null;
    }
    this.logs = [];
    this.logsDirty = false;
    atomicWriteTextSync(this.logsPath, JSON.stringify([], null, 2));
    this.emit('logs-cleared');
  }

  private clearPersistTimers(): void {
    if (this.runtimeTimer) {
      clearTimeout(this.runtimeTimer);
      this.runtimeTimer = null;
    }
    if (this.usageTimer) {
      clearTimeout(this.usageTimer);
      this.usageTimer = null;
    }
    if (this.logsTimer) {
      clearTimeout(this.logsTimer);
      this.logsTimer = null;
    }
  }

  /** 立即将全部挂起写入刷新至磁盘，并等待在途配置更新完成 */
  public async flush(): Promise<void> {
    this.clearPersistTimers();

    await this.writeMutex;

    // 清理等待 writeMutex 期间由 reconcileKeyRuntime() 等操作重建的防抖定时器
    this.clearPersistTimers();

    if (this.runtimeDirty) {
      this.persistRuntimeNow();
    }
    if (this.usageDirty) {
      this.persistUsageNow();
    }
    if (this.logsDirty) {
      this.persistLogsNow();
    }
  }

  /** 释放定时器和事件监听，供退出前与测试清理使用 */
  public async dispose(): Promise<void> {
    await this.flush();
    this.removeAllListeners();
  }

  // ==================== 内部加载、校验与持久化辅助 ====================

  private cleanupStaleTempFiles(): void {
    try {
      const entries = fs.readdirSync(this.dataDir);
      for (const name of entries) {
        if (name.includes('.tmp.')) {
          fs.rmSync(path.join(this.dataDir, name), { force: true });
        }
      }
    } catch {
      // 目录清理失败不阻断初始化
    }
  }

  private backupCorruptedFile(filePath: string): string | null {
    try {
      if (!fs.existsSync(filePath)) return null;
      const backupPath = `${filePath}.corrupt.${Date.now()}`;
      fs.renameSync(filePath, backupPath);
      return backupPath;
    } catch {
      return null;
    }
  }

  private loadConfigFile(warnings: Array<{ message: string; detail?: string }>): AppConfig {
    const fallback = buildDefaultConfig();
    if (!fs.existsSync(this.configPath)) {
      atomicWriteTextSync(this.configPath, JSON.stringify(fallback, null, 2));
      return fallback;
    }

    try {
      const raw = fs.readFileSync(this.configPath, 'utf8');
      const parsed = JSON.parse(raw) as unknown;
      if (!isPlainObject(parsed)) {
        throw new Error('配置文件根节点不是有效 JSON 对象');
      }
      const merged: AppConfig = {
        ...fallback,
        general: isPlainObject(parsed.general)
          ? ({ ...fallback.general, ...parsed.general } as GeneralSettings)
          : fallback.general,
        paths: isPlainObject(parsed.paths)
          ? ({ ...fallback.paths, ...parsed.paths } as PathSettings)
          : fallback.paths,
        network: isPlainObject(parsed.network)
          ? ({ ...fallback.network, ...parsed.network } as NetworkSettings)
          : fallback.network,
        vpnChannels: Array.isArray(parsed.vpnChannels) ? (parsed.vpnChannels as AppConfig['vpnChannels']) : [],
        subscriptions: Array.isArray(parsed.subscriptions)
          ? (parsed.subscriptions as AppConfig['subscriptions'])
          : [],
        clashProxies: Array.isArray(parsed.clashProxies)
          ? (parsed.clashProxies as AppConfig['clashProxies'])
          : [],
        residentialProxies: Array.isArray(parsed.residentialProxies)
          ? (parsed.residentialProxies as AppConfig['residentialProxies'])
          : [],
        providers: Array.isArray(parsed.providers) ? (parsed.providers as AppConfig['providers']) : [],
        keys: Array.isArray(parsed.keys) ? (parsed.keys as AppConfig['keys']) : [],
        instances: Array.isArray(parsed.instances) ? (parsed.instances as AppConfig['instances']) : [],
      };
      this.normalizeConfig(merged);
      return merged;
    } catch (err) {
      const backup = this.backupCorruptedFile(this.configPath);
      atomicWriteTextSync(this.configPath, JSON.stringify(fallback, null, 2));
      warnings.push({
        message: '检测到配置文件损坏，已备份并回退为默认配置',
        detail: `${String(err)}${backup ? ` (备份文件: ${path.basename(backup)})` : ''}`,
      });
      return fallback;
    }
  }

  private loadRuntimeFile(
    warnings: Array<{ message: string; detail?: string }>,
  ): PersistedRuntimeState {
    const empty: PersistedRuntimeState = {
      keys: {},
      channelEgress: {},
      updatedAt: Date.now(),
    };
    if (!fs.existsSync(this.runtimePath)) {
      return empty;
    }
    try {
      const raw = fs.readFileSync(this.runtimePath, 'utf8');
      const parsed = JSON.parse(raw) as unknown;
      if (!isPlainObject(parsed)) {
        throw new Error('运行态文件格式无效');
      }
      if (parsed.keys !== undefined && !isPlainObject(parsed.keys)) {
        throw new Error('运行态 keys 字段不是有效对象字典');
      }
      if (parsed.channelEgress !== undefined && !isPlainObject(parsed.channelEgress)) {
        throw new Error('运行态 channelEgress 字段不是有效对象字典');
      }

      const validStatuses = new Set(['ready', 'cooling', 'exhausted', 'dead', 'disabled']);
      const cleanKeys: Record<string, KeyRuntimeState> = {};
      if (isPlainObject(parsed.keys)) {
        for (const [k, v] of Object.entries(parsed.keys)) {
          if (!isPlainObject(v)) continue;
          const base = createInitialKeyRuntime(k);
          cleanKeys[k] = {
            ...base,
            ...(typeof v.status === 'string' && validStatuses.has(v.status)
              ? { status: v.status as KeyRuntimeState['status'] }
              : {}),
            ...(typeof v.inflight === 'number' && Number.isFinite(v.inflight)
              ? { inflight: v.inflight }
              : {}),
            ...(typeof v.rpmUsed === 'number' && Number.isFinite(v.rpmUsed)
              ? { rpmUsed: v.rpmUsed }
              : {}),
            ...(typeof v.limit === 'number' && Number.isFinite(v.limit) ? { limit: v.limit } : {}),
            ...(typeof v.used === 'number' && Number.isFinite(v.used) ? { used: v.used } : {}),
            ...(v.remaining === null ||
            (typeof v.remaining === 'number' && Number.isFinite(v.remaining))
              ? { remaining: v.remaining }
              : {}),
            ...(typeof v.resetAt === 'string' ? { resetAt: v.resetAt } : {}),
            ...(typeof v.exhaustedUntil === 'number' && Number.isFinite(v.exhaustedUntil)
              ? { exhaustedUntil: v.exhaustedUntil }
              : {}),
            ...(typeof v.dead === 'boolean' ? { dead: v.dead } : {}),
            ...(typeof v.lastStatus === 'number' && Number.isFinite(v.lastStatus)
              ? { lastStatus: v.lastStatus }
              : {}),
            ...(typeof v.lastError === 'string' ? { lastError: v.lastError } : {}),
            ...(typeof v.totalRequests === 'number' && Number.isFinite(v.totalRequests)
              ? { totalRequests: v.totalRequests }
              : {}),
            ...(typeof v.successRequests === 'number' && Number.isFinite(v.successRequests)
              ? { successRequests: v.successRequests }
              : {}),
            ...(typeof v.errorRequests === 'number' && Number.isFinite(v.errorRequests)
              ? { errorRequests: v.errorRequests }
              : {}),
            ...(typeof v.avgLatencyMs === 'number' && Number.isFinite(v.avgLatencyMs)
              ? { avgLatencyMs: v.avgLatencyMs }
              : {}),
            ...(typeof v.lastUsedAt === 'number' && Number.isFinite(v.lastUsedAt)
              ? { lastUsedAt: v.lastUsedAt }
              : {}),
          };
        }
      }

      const cleanChannelEgress: Record<string, EgressProbeResult> = {};
      if (isPlainObject(parsed.channelEgress)) {
        for (const [chId, egress] of Object.entries(parsed.channelEgress)) {
          if (isPlainObject(egress) && typeof egress.ip === 'string') {
            cleanChannelEgress[chId] = egress as unknown as EgressProbeResult;
          }
        }
      }

      const directEgress =
        isPlainObject(parsed.directEgress) && typeof parsed.directEgress.ip === 'string'
          ? (parsed.directEgress as unknown as EgressProbeResult)
          : undefined;

      return {
        keys: cleanKeys,
        channelEgress: cleanChannelEgress,
        directEgress,
        updatedAt:
          typeof parsed.updatedAt === 'number' && Number.isFinite(parsed.updatedAt)
            ? parsed.updatedAt
            : Date.now(),
      };
    } catch (err) {
      this.backupCorruptedFile(this.runtimePath);
      warnings.push({
        message: '检测到运行态缓存损坏，已备份并重建',
        detail: String(err),
      });
      return empty;
    }
  }

  private sanitizeUsageBucketMap(rawBuckets: unknown): Record<string, UsageBucketRecord> {
    if (!isPlainObject(rawBuckets)) {
      return {};
    }
    const clean: Record<string, UsageBucketRecord> = {};
    for (const [mapKey, rawBucket] of Object.entries(rawBuckets)) {
      if (!isPlainObject(rawBucket)) continue;
      if (
        typeof rawBucket.bucketStart !== 'number' ||
        !Number.isFinite(rawBucket.bucketStart) ||
        rawBucket.bucketStart < 0 ||
        rawBucket.bucketStart > MAX_SAFE_DATE_MS
      ) {
        continue;
      }
      const cleanDims: Record<string, UsageDimensionCounters> = {};
      if (isPlainObject(rawBucket.dimensions)) {
        for (const [dimKey, rawCounter] of Object.entries(rawBucket.dimensions)) {
          if (!isPlainObject(rawCounter)) continue;
          cleanDims[dimKey] = {
            instanceId: typeof rawCounter.instanceId === 'string' ? rawCounter.instanceId : '',
            keyId: typeof rawCounter.keyId === 'string' ? rawCounter.keyId : '',
            providerId: typeof rawCounter.providerId === 'string' ? rawCounter.providerId : '',
            requests: toNonNegFinite(rawCounter.requests),
            successes: toNonNegFinite(rawCounter.successes),
            failures: toNonNegFinite(rawCounter.failures),
            totalLatencyMs: toNonNegFinite(rawCounter.totalLatencyMs),
            maxLatencyMs: toNonNegFinite(rawCounter.maxLatencyMs),
            quotaConsumed: toNonNegFinite(rawCounter.quotaConsumed),
          };
        }
      }
      clean[mapKey] = {
        bucketStart: rawBucket.bucketStart,
        dimensions: cleanDims,
      };
    }
    return clean;
  }

  private loadUsageFile(warnings: Array<{ message: string; detail?: string }>): UsageStatsDocument {
    const empty: UsageStatsDocument = {
      schemaVersion: CONFIG_SCHEMA_VERSION,
      minuteBuckets: {},
      hourBuckets: {},
    };
    if (!fs.existsSync(this.usagePath)) {
      return empty;
    }
    try {
      const raw = fs.readFileSync(this.usagePath, 'utf8');
      const parsed = JSON.parse(raw) as unknown;
      if (!isPlainObject(parsed)) {
        throw new Error('用量统计文件格式无效');
      }
      if (parsed.minuteBuckets !== undefined && !isPlainObject(parsed.minuteBuckets)) {
        throw new Error('用量统计 minuteBuckets 字段不是有效对象字典');
      }
      if (parsed.hourBuckets !== undefined && !isPlainObject(parsed.hourBuckets)) {
        throw new Error('用量统计 hourBuckets 字段不是有效对象字典');
      }
      return {
        schemaVersion: CONFIG_SCHEMA_VERSION,
        minuteBuckets: this.sanitizeUsageBucketMap(parsed.minuteBuckets),
        hourBuckets: this.sanitizeUsageBucketMap(parsed.hourBuckets),
      };
    } catch (err) {
      this.backupCorruptedFile(this.usagePath);
      warnings.push({
        message: '检测到用量统计文件损坏，已备份并重置',
        detail: String(err),
      });
      return empty;
    }
  }

  private loadLogsFile(warnings: Array<{ message: string; detail?: string }>): DiagnosticLogEntry[] {
    if (!fs.existsSync(this.logsPath)) {
      return [];
    }
    try {
      const raw = fs.readFileSync(this.logsPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) {
        throw new Error('诊断日志文件不是数组');
      }
      const valid = (parsed as DiagnosticLogEntry[])
        .filter(
          (item) =>
            isPlainObject(item) &&
            typeof item.id === 'string' &&
            typeof item.timestamp === 'number' &&
            Number.isFinite(item.timestamp),
        )
        .sort((a, b) => b.timestamp - a.timestamp);
      return valid.slice(0, this.maxDiagnosticLogs);
    } catch (err) {
      this.backupCorruptedFile(this.logsPath);
      warnings.push({
        message: '检测到诊断日志文件损坏，已备份并清空',
        detail: String(err),
      });
      return [];
    }
  }

  private normalizeConfig(cfg: AppConfig): void {
    const defaults = buildDefaultConfig();
    cfg.version = CONFIG_SCHEMA_VERSION;
    const mergedGeneral = isPlainObject(cfg.general)
      ? ({ ...defaults.general, ...cfg.general } as GeneralSettings)
      : defaults.general;
    mergedGeneral.maxLogEntries = normalizeMaxLogEntries(mergedGeneral.maxLogEntries);
    cfg.general = mergedGeneral;
    cfg.paths = isPlainObject(cfg.paths)
      ? ({ ...defaults.paths, ...cfg.paths } as PathSettings)
      : defaults.paths;
    const mergedNetwork = isPlainObject(cfg.network)
      ? ({ ...defaults.network, ...cfg.network } as NetworkSettings)
      : defaults.network;
    // 规范化高频重连参数范围，保证初始退避不大于最大退避
    mergedNetwork.gatewayRetryOnBusySse = Boolean(mergedNetwork.gatewayRetryOnBusySse);
    mergedNetwork.gatewayRetryOnHttpTransient = Boolean(mergedNetwork.gatewayRetryOnHttpTransient);
    mergedNetwork.gatewayRetryMaxAttempts = Math.min(
      100,
      Math.max(0, Math.floor(Number.isFinite(mergedNetwork.gatewayRetryMaxAttempts) ? mergedNetwork.gatewayRetryMaxAttempts : defaults.network.gatewayRetryMaxAttempts)),
    );
    mergedNetwork.gatewayRetryInitialDelayMs = Math.min(
      10_000,
      Math.max(50, Math.floor(Number.isFinite(mergedNetwork.gatewayRetryInitialDelayMs) ? mergedNetwork.gatewayRetryInitialDelayMs : defaults.network.gatewayRetryInitialDelayMs)),
    );
    mergedNetwork.gatewayRetryMaxDelayMs = Math.min(
      30_000,
      Math.max(
        mergedNetwork.gatewayRetryInitialDelayMs,
        Math.floor(Number.isFinite(mergedNetwork.gatewayRetryMaxDelayMs) ? mergedNetwork.gatewayRetryMaxDelayMs : defaults.network.gatewayRetryMaxDelayMs),
      ),
    );
    mergedNetwork.dshRetryMaxRetries = Math.min(
      100,
      Math.max(0, Math.floor(Number.isFinite(mergedNetwork.dshRetryMaxRetries) ? mergedNetwork.dshRetryMaxRetries : defaults.network.dshRetryMaxRetries)),
    );
    mergedNetwork.dshRetryInitialDelayMs = Math.min(
      10_000,
      Math.max(50, Math.floor(Number.isFinite(mergedNetwork.dshRetryInitialDelayMs) ? mergedNetwork.dshRetryInitialDelayMs : defaults.network.dshRetryInitialDelayMs)),
    );
    mergedNetwork.dshRetryMaxDelayMs = Math.min(
      60_000,
      Math.max(
        mergedNetwork.dshRetryInitialDelayMs,
        Math.floor(Number.isFinite(mergedNetwork.dshRetryMaxDelayMs) ? mergedNetwork.dshRetryMaxDelayMs : defaults.network.dshRetryMaxDelayMs),
      ),
    );
    mergedNetwork.dshRetryIncludePiAiError = Boolean(mergedNetwork.dshRetryIncludePiAiError);
    cfg.network = mergedNetwork;
    cfg.vpnChannels = Array.isArray(cfg.vpnChannels) ? cfg.vpnChannels.filter(isPlainObject) : [];
    cfg.subscriptions = Array.isArray(cfg.subscriptions) ? cfg.subscriptions.filter(isPlainObject) : [];
    cfg.clashProxies = Array.isArray(cfg.clashProxies) ? cfg.clashProxies.filter(isPlainObject) : [];
    cfg.residentialProxies = Array.isArray(cfg.residentialProxies)
      ? cfg.residentialProxies.filter(isPlainObject)
      : [];
    cfg.providers = Array.isArray(cfg.providers) ? cfg.providers.filter(isPlainObject) : [];
    cfg.keys = Array.isArray(cfg.keys) ? cfg.keys.filter(isPlainObject) : [];
    cfg.instances = Array.isArray(cfg.instances) ? cfg.instances.filter(isPlainObject) : [];
  }

  private reconcileKeyRuntime(): void {
    const validEntries = this.config.keys.filter(
      (k) => isPlainObject(k) && typeof k.id === 'string' && k.id.length > 0,
    );
    const validIds = new Set(validEntries.map((k) => k.id));
    let changed = false;

    for (const existingId of Object.keys(this.runtime.keys)) {
      if (!validIds.has(existingId)) {
        delete this.runtime.keys[existingId];
        changed = true;
      }
    }

    for (const entry of validEntries) {
      const existing = this.runtime.keys[entry.id];
      if (!isPlainObject(existing)) {
        this.runtime.keys[entry.id] = createInitialKeyRuntime(entry.id, Boolean(entry.disabled));
        changed = true;
      } else if (entry.disabled && existing.status !== 'disabled') {
        existing.status = 'disabled';
        changed = true;
      } else if (!entry.disabled && existing.status === 'disabled') {
        existing.status = existing.dead ? 'dead' : 'ready';
        changed = true;
      }
    }

    if (changed) {
      this.runtime.updatedAt = Date.now();
      this.schedulePersistRuntime();
    }
  }

  private pruneUsageBuckets(now: number): void {
    const currentMinStart = Math.floor(now / MINUTE_MS) * MINUTE_MS;
    const currentHourStart = Math.floor(now / HOUR_MS) * HOUR_MS;
    const minCutoff = currentMinStart - MINUTE_RETENTION_COUNT * MINUTE_MS;
    const hourCutoff = currentHourStart - HOUR_RETENTION_COUNT * HOUR_MS;
    const minFutureLimit = currentMinStart + 10 * MINUTE_MS;
    const hourFutureLimit = currentHourStart + 2 * HOUR_MS;

    for (const key of Object.keys(this.usage.minuteBuckets)) {
      const entry = this.usage.minuteBuckets[key];
      if (
        !entry ||
        !Number.isFinite(entry.bucketStart) ||
        entry.bucketStart < minCutoff ||
        entry.bucketStart > minFutureLimit
      ) {
        delete this.usage.minuteBuckets[key];
      }
    }
    for (const key of Object.keys(this.usage.hourBuckets)) {
      const entry = this.usage.hourBuckets[key];
      if (
        !entry ||
        !Number.isFinite(entry.bucketStart) ||
        entry.bucketStart < hourCutoff ||
        entry.bucketStart > hourFutureLimit
      ) {
        delete this.usage.hourBuckets[key];
      }
    }
  }

  private exportUsageBuckets(): UsageBucket[] {
    const out: UsageBucket[] = [];
    for (const entry of Object.values(this.usage.minuteBuckets)) {
      for (const c of Object.values(entry.dimensions)) {
        out.push({
          bucketStart: entry.bucketStart,
          granularity: '1m',
          instanceId: c.instanceId,
          keyId: c.keyId,
          providerId: c.providerId,
          requests: c.requests,
          successes: c.successes,
          failures: c.failures,
          totalLatencyMs: c.totalLatencyMs,
          maxLatencyMs: c.maxLatencyMs,
          quotaConsumed: c.quotaConsumed,
        });
      }
    }
    for (const entry of Object.values(this.usage.hourBuckets)) {
      for (const c of Object.values(entry.dimensions)) {
        out.push({
          bucketStart: entry.bucketStart,
          granularity: '1h',
          instanceId: c.instanceId,
          keyId: c.keyId,
          providerId: c.providerId,
          requests: c.requests,
          successes: c.successes,
          failures: c.failures,
          totalLatencyMs: c.totalLatencyMs,
          maxLatencyMs: c.maxLatencyMs,
          quotaConsumed: c.quotaConsumed,
        });
      }
    }
    return out;
  }

  private schedulePersistRuntime(): void {
    this.runtimeDirty = true;
    if (this.runtimeTimer) return;
    this.runtimeTimer = setTimeout(() => {
      this.runtimeTimer = null;
      if (this.runtimeDirty) {
        this.persistRuntimeNow();
      }
    }, this.runtimePersistDebounceMs);
    this.runtimeTimer.unref?.();
  }

  private persistRuntimeNow(): void {
    this.runtimeDirty = false;
    try {
      atomicWriteTextSync(this.runtimePath, JSON.stringify(this.runtime, null, 2));
    } catch {
      this.runtimeDirty = true;
    }
  }

  private schedulePersistUsage(): void {
    this.usageDirty = true;
    if (this.usageTimer) return;
    this.usageTimer = setTimeout(() => {
      this.usageTimer = null;
      if (this.usageDirty) {
        this.persistUsageNow();
      }
    }, this.usagePersistDebounceMs);
    this.usageTimer.unref?.();
  }

  private persistUsageNow(): void {
    this.usageDirty = false;
    try {
      atomicWriteTextSync(this.usagePath, JSON.stringify(this.usage, null, 2));
    } catch {
      this.usageDirty = true;
    }
  }

  private schedulePersistLogs(): void {
    this.logsDirty = true;
    if (this.logsTimer) return;
    this.logsTimer = setTimeout(() => {
      this.logsTimer = null;
      if (this.logsDirty) {
        this.persistLogsNow();
      }
    }, this.logPersistDebounceMs);
    this.logsTimer.unref?.();
  }

  private persistLogsNow(): void {
    this.logsDirty = false;
    try {
      atomicWriteTextSync(this.logsPath, JSON.stringify(this.logs, null, 2));
    } catch {
      this.logsDirty = true;
    }
  }
}

export type { LogLevel, LogSource };
