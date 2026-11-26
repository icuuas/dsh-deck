/**
 * DSH Deck Mihomo 副核引擎管理器
 *
 * 核心职责：
 * - 5 级零硬编码 Mihomo 内核自动探测（按需单次 reg.exe，严禁轮询 powershell.exe）
 * - GitHub Release 三级回退下载器（API -> 302 Location + expanded_assets -> 镜像前缀）+ SHA256 校验 + adm-zip 解压原子替换
 * - 单副核多 listeners（127.0.0.2:17892 起）+ dialer-proxy 三段式无冲突 YAML 生成 + 热重载与纯内核 process.kill(pid, 0) 探活
 * - 4 源公网出口 IP 探测（飞行中去重锁，支持直连与 HTTP/SOCKS5 住宅落地代理）
 * - 防撞 IP 护栏（strict 阻断/回滚 vs warn 告警 + allowSharedDirectIp 降级）
 * - 连续代理网络故障自动切备状态机（严格隔离 401/429/400/500 业务响应）
 */
import AdmZip from 'adm-zip';
import { execFile as cbExecFile, spawn as cbSpawn, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import yaml from 'js-yaml';
import {
  Agent,
  ProxyAgent,
  Socks5ProxyAgent,
  fetch as undiciFetch,
  type Dispatcher,
} from 'undici';
import {
  DANGEROUS_CLASH_PROXY_FIELDS,
  DEFAULT_DEGRADED_BACKOFF_MS,
  DEFAULT_DELAY_TEST_URL,
  DEFAULT_FAILOVER_THRESHOLD,
  DEFAULT_MIHOMO_API_HOST,
  DEFAULT_MIHOMO_API_PORT,
  DEFAULT_MIN_SWITCH_INTERVAL_MS,
  DEFAULT_NODE_COOLDOWN_MS,
  DEFAULT_PROXY_LISTEN_HOST_PREFIX,
  DEFAULT_PROXY_LISTEN_PORT_START,
  EGRESS_PROBE_SOURCES,
  MIHOMO_EXPANDED_ASSETS_BASE_URL,
  MIHOMO_RELEASE_API_URL,
  MIHOMO_RELEASE_LATEST_URL,
} from '../shared/constants';
import type {
  AppConfig,
  ClashProxy,
  DownloadProgress,
  EgressProbeResult,
  IpCollisionGuardMode,
  IpCollisionItem,
  IpCollisionState,
  MihomoDetectResult,
  MihomoProcessStatus,
  ResidentialProxy,
  VpnChannel,
  VpnChannelRuntime,
} from '../shared/types';
import { atomicWriteTextSync, type ConfigStore } from './config-store';
import { inferProxyRegion } from './vpn-parser';

const execFileAsync = promisify(cbExecFile);

export type MihomoVariant = 'auto' | 'v3' | 'v2' | 'v1' | 'compatible';

export interface ReleaseAssetMeta {
  name: string;
  url: string;
  sha256: string;
}

export interface EgressSourceDef {
  id: string;
  url: string;
  timeoutMs: number;
}

export interface MihomoManagerDeps {
  fetchFn?: typeof undiciFetch;
  execFileFn?: (
    file: string,
    args: string[],
    opts: { timeout?: number; maxBuffer?: number },
  ) => Promise<{ stdout: string; stderr: string }>;
  spawnFn?: typeof cbSpawn;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  isPortAvailableFn?: (host: string, port: number) => Promise<boolean>;
  isPidAliveFn?: (pid: number) => boolean;
  nowFn?: () => number;
  sleepFn?: (ms: number) => Promise<void>;
  releaseUrls?: {
    apiUrl?: string;
    latestUrl?: string;
    expandedAssetsBaseUrl?: string;
  };
  egressSources?: ReadonlyArray<EgressSourceDef>;
  failoverTiming?: {
    nodeCooldownMs?: number;
    minSwitchIntervalMs?: number;
    degradedBackoffMs?: number;
    delayThresholdMs?: number;
  };
}

export class MihomoError extends Error {
  public readonly code: string;
  public readonly details?: unknown;

  constructor(code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'MihomoError';
    this.code = code;
    this.details = details;
  }
}

export interface DownloadOfficialOptions {
  variant?: MihomoVariant;
  mirrorPrefix?: string;
  onProgress?: (progress: DownloadProgress) => void;
}

export interface IpOwnerDescriptor {
  id: string;
  name: string;
  ip: string;
  kind: 'vpn' | 'direct';
}

const TRANSIENT_FS_ERRORS = new Set(['EPERM', 'EBUSY', 'EACCES']);
const TRANSPORT_ERROR_CODES = new Set([
  'ECONNRESET',
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EPIPE',
  'ECONNABORTED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
]);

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

function renameWithRetrySync(src: string, dest: string): void {
  const backoffs = [25, 60, 120, 250];
  let attempt = 0;
  while (true) {
    try {
      fs.renameSync(src, dest);
      return;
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
}

function defaultIsPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function defaultIsPortAvailable(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.once('error', () => {
      resolve(false);
    });
    server.listen({ host, port, exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

function defaultExecFile(
  file: string,
  args: string[],
  opts: { timeout?: number; maxBuffer?: number },
): Promise<{ stdout: string; stderr: string }> {
  return execFileAsync(file, args, {
    timeout: opts.timeout ?? 3000,
    maxBuffer: opts.maxBuffer ?? 16 * 1024 * 1024,
    windowsHide: true,
    encoding: 'utf8',
  });
}

function extractVersionFromOutput(text: string): string | undefined {
  const cleaned = text.trim();
  if (!cleaned) return undefined;
  const metaMatch = /(?:Mihomo|Clash\.Meta)\s+(?:Meta\s+)?(v?[\d.]+(?:-[\w.]+)?)/i.exec(cleaned);
  if (metaMatch?.[1]) {
    return metaMatch[1].startsWith('v') ? metaMatch[1] : `v${metaMatch[1]}`;
  }
  const firstLine = cleaned.split(/\r?\n/)[0]?.trim();
  return firstLine ? firstLine.slice(0, 80) : undefined;
}

// ==================== 导出纯函数核心（可独立单元测试） ====================

/**
 * 解析 `reg.exe query ... /s` 输出，提取已安装的代理客户端目录
 */
export function parseUninstallRegistryLocations(stdout: string): string[] {
  const locations: string[] = [];
  const seen = new Set<string>();
  const lines = stdout.split(/\r?\n/);

  let blockLines: string[] = [];
  const flushBlock = (): void => {
    if (blockLines.length === 0) return;
    let displayName = '';
    let installLocation = '';
    let displayIcon = '';

    for (const rawLine of blockLines) {
      const line = rawLine.trim();
      const match = /^([A-Za-z0-9_]+)\s+REG_[A-Z_]+\s+(.+)$/i.exec(line);
      if (!match) continue;
      const key = match[1].toLowerCase();
      const value = match[2].trim();
      if (key === 'displayname') displayName = value;
      else if (key === 'installlocation') installLocation = value;
      else if (key === 'displayicon') displayIcon = value;
    }

    if (/Clash\s*Verge|Nyanpasu|FlClash|Mihomo/i.test(displayName)) {
      let dir = installLocation.replace(/^"|"$/g, '').trim();
      if (!dir && displayIcon) {
        const iconPath = (displayIcon.split(',')[0]?.trim() || '').replace(/^"|"$/g, '').trim();
        if (iconPath.toLowerCase().endsWith('.exe')) {
          dir = path.win32.dirname(iconPath);
        }
      }
      if (dir) {
        const norm = dir.toLowerCase();
        if (!seen.has(norm)) {
          seen.add(norm);
          locations.push(dir);
        }
      }
    }
    blockLines = [];
  };

  for (const line of lines) {
    if (!line.trim() || /^HKEY_/i.test(line.trim())) {
      flushBlock();
      continue;
    }
    blockLines.push(line);
  }
  flushBlock();

  return locations;
}

/** 规范化拼接 GitHub 镜像加速前缀（避免双斜杠） */
export function applyMirrorPrefix(rawUrl: string, mirrorPrefix?: string): string {
  const prefix = mirrorPrefix?.trim() || '';
  if (!prefix) return rawUrl;
  return `${prefix.replace(/\/+$/, '')}/${rawUrl.replace(/^\/+/, '')}`;
}

/**
 * 解析 GitHub `expanded_assets/<tag>` HTML，配对提取文件名、下载链接与 SHA256
 */
export function parseExpandedAssetsHtml(html: string): ReleaseAssetMeta[] {
  const results: ReleaseAssetMeta[] = [];
  const seenNames = new Set<string>();

  const extractFromBlock = (blockHtml: string, fallbackHref?: string): void => {
    const hrefMatch =
      fallbackHref !== undefined
        ? [fallbackHref, fallbackHref]
        : /<a\b[^>]*href="([^"]*\/releases\/download\/[^"]+)"/i.exec(blockHtml);
    const href = hrefMatch?.[1];
    if (!href) return;

    const cleanHref = href.split('?')[0];
    const name = path.posix.basename(cleanHref);
    if (!name || seenNames.has(name)) return;

    const shaMatch = /sha256:([0-9a-fA-F]{64})/i.exec(blockHtml);
    const sha256 = shaMatch?.[1]?.toLowerCase() ?? '';
    const fullUrl = cleanHref.startsWith('http') ? cleanHref : `https://github.com${cleanHref}`;
    seenNames.add(name);
    results.push({ name, url: fullUrl, sha256 });
  };

  // 优先按 <li>...</li> 分块提取
  const liRegex = /<li\b[^>]*>[\s\S]*?<\/li>/gi;
  let liMatch: RegExpExecArray | null;
  while ((liMatch = liRegex.exec(html)) !== null) {
    extractFromBlock(liMatch[0]);
  }

  // 兜底：若页面未使用 <li> 包裹或部分资产未匹配，按 <a href> 邻近窗口提取，遇到下一个下载链接立即截断防跨界串号
  const anchorRegex = /<a\b[^>]*href="([^"]*\/releases\/download\/[^"]+)"/gi;
  const anchorMatches: Array<{ index: number; href: string }> = [];
  let anchorMatch: RegExpExecArray | null;
  while ((anchorMatch = anchorRegex.exec(html)) !== null) {
    anchorMatches.push({ index: anchorMatch.index, href: anchorMatch[1] });
  }
  for (let i = 0; i < anchorMatches.length; i += 1) {
    const start = anchorMatches[i].index;
    const nextStart = i + 1 < anchorMatches.length ? anchorMatches[i + 1].index : html.length;
    const windowSlice = html.slice(start, Math.min(start + 1500, nextStart));
    extractFromBlock(windowSlice, anchorMatches[i].href);
  }

  return results;
}

/**
 * 精确筛选 Windows AMD64 Mihomo ZIP 资产（排除 go1xx 与预发布包，优先级 v3 > v2 > v1/通用 > compatible）
 */
export function selectMihomoAsset(
  assets: ReleaseAssetMeta[],
  variant: MihomoVariant = 'auto',
): ReleaseAssetMeta {
  const candidates = assets.filter((a) => {
    const n = a.name;
    if (!n.toLowerCase().endsWith('.zip')) return false;
    if (/-go1\d\d-/i.test(n)) return false;
    if (/(alpha|beta|rc)/i.test(n)) return false;
    return /^mihomo-windows-amd64-/i.test(n);
  });

  const patternsByVariant: Record<Exclude<MihomoVariant, 'auto'>, RegExp> = {
    v3: /^mihomo-windows-amd64-v3-v[\d.]+\.zip$/i,
    v2: /^mihomo-windows-amd64-v2-v[\d.]+\.zip$/i,
    v1: /^mihomo-windows-amd64-(?:v1-)?v[\d.]+\.zip$/i,
    compatible: /^mihomo-windows-amd64-compatible-v[\d.]+\.zip$/i,
  };

  const order: Array<Exclude<MihomoVariant, 'auto'>> =
    variant === 'auto' ? ['v3', 'v2', 'v1', 'compatible'] : [variant];

  for (const key of order) {
    const regex = patternsByVariant[key];
    const hit = candidates.find((c) => regex.test(c.name));
    if (hit) return hit;
  }

  throw new MihomoError(
    'MIHOMO_ERROR',
    `未在 Release 资产列表找到匹配的 Windows AMD64 (${variant}) 内核压缩包`,
    { available: candidates.map((c) => c.name) },
  );
}

function sanitizeProxyForMihomo(raw: ClashProxy, resolvedName: string): Record<string, unknown> {
  const clone = structuredClone(raw) as Record<string, unknown>;
  for (const field of DANGEROUS_CLASH_PROXY_FIELDS) {
    delete clone[field];
  }
  clone.name = resolvedName;
  return clone;
}

/**
 * 构造单 Mihomo 副核配置对象（多 listeners + dialer-proxy 三段式无冲突结构）
 */
export function buildMihomoConfigObject(
  config: AppConfig,
  options: { apiHost: string; apiPort: number; secret: string },
): Record<string, unknown> {
  const proxies: Array<Record<string, unknown>> = [];
  const usedProxyNames = new Set<string>();
  const sanitizedFrontNames: string[] = [];

  const reservedInternalNames = new Set<string>();
  for (const ch of config.vpnChannels) {
    reservedInternalNames.add(`DSH-${ch.id}`);
    reservedInternalNames.add(`DSH-PRE-${ch.id}`);
    reservedInternalNames.add(`DSH-EXIT-${ch.id}`);
  }

  for (const node of config.clashProxies) {
    const baseName = node.name.trim() || `${node.type}-${node.server}:${node.port}`;
    let finalName = baseName;
    if (
      usedProxyNames.has(finalName) ||
      reservedInternalNames.has(finalName) ||
      finalName.startsWith('DSH-EXIT-') ||
      finalName.startsWith('DSH-PRE-')
    ) {
      let counter = 2;
      while (
        usedProxyNames.has(`${baseName} #${counter}`) ||
        reservedInternalNames.has(`${baseName} #${counter}`)
      ) {
        counter += 1;
      }
      finalName = `${baseName} #${counter}`;
    }
    usedProxyNames.add(finalName);
    sanitizedFrontNames.push(finalName);
    proxies.push(sanitizeProxyForMihomo(node.raw, finalName));
  }

  const residentialMap = new Map<string, ResidentialProxy>();
  for (const r of config.residentialProxies) {
    residentialMap.set(r.id, r);
  }

  const proxyGroups: Array<Record<string, unknown>> = [];
  const listeners: Array<Record<string, unknown>> = [];

  for (const channel of config.vpnChannels) {
    if (!channel.enabled) continue;

    // 构造前置候选列表（选中节点置首位；节点池为空则回退 ['DIRECT']）
    let frontList: string[];
    if (sanitizedFrontNames.length === 0) {
      frontList = ['DIRECT'];
    } else {
      const selected = channel.selectedNodeName?.trim();
      if (selected && usedProxyNames.has(selected)) {
        frontList = [selected, ...sanitizedFrontNames.filter((n) => n !== selected)];
      } else {
        frontList = [...sanitizedFrontNames];
      }
    }

    const residential = channel.chainedResidentialId
      ? residentialMap.get(channel.chainedResidentialId)
      : undefined;

    if (residential && frontList[0] !== 'DIRECT') {
      const preGroupName = `DSH-PRE-${channel.id}`;
      const exitProxyName = `DSH-EXIT-${channel.id}`;
      const mainGroupName = `DSH-${channel.id}`;

      proxyGroups.push({
        name: preGroupName,
        type: 'select',
        proxies: frontList,
      });

      const exitProxy: Record<string, unknown> = {
        name: exitProxyName,
        type: residential.protocol,
        server: residential.host,
        port: residential.port,
        ...(residential.protocol === 'socks5' ? { udp: residential.udp ?? true } : {}),
        ...(residential.tls ? { tls: true } : {}),
        ...(residential.skipCertVerify ? { 'skip-cert-verify': true } : {}),
        ...(residential.username ? { username: residential.username } : {}),
        ...(residential.password ? { password: residential.password } : {}),
        'dialer-proxy': preGroupName,
      };
      proxies.push(exitProxy);

      proxyGroups.push({
        name: mainGroupName,
        type: 'select',
        proxies: [exitProxyName],
      });
    } else {
      proxyGroups.push({
        name: `DSH-${channel.id}`,
        type: 'select',
        proxies: frontList,
      });
    }

    listeners.push({
      name: `in-${channel.id}`,
      type: 'mixed',
      port: channel.listenPort,
      listen: channel.listenHost,
      udp: true,
      proxy: `DSH-${channel.id}`,
    });
  }

  return {
    mode: 'rule',
    'log-level': 'warning',
    'allow-lan': false,
    ipv6: false,
    'unified-delay': true,
    'tcp-concurrent': true,
    'external-controller': `${options.apiHost}:${options.apiPort}`,
    secret: options.secret,
    profile: {
      'store-selected': false,
    },
    proxies,
    'proxy-groups': proxyGroups,
    listeners,
    rules: ['MATCH,DIRECT'],
  };
}

/** 序列化 Mihomo 配置为 YAML 字符串 */
export function buildMihomoConfigYaml(
  config: AppConfig,
  options: { apiHost: string; apiPort: number; secret: string },
): string {
  const doc = buildMihomoConfigObject(config, options);
  return yaml.dump(doc, { noRefs: true, lineWidth: -1 });
}

function inspectTransportFailureRecursive(
  err: unknown,
  depth: number,
  visited: Set<unknown>,
): boolean {
  if (depth > 5 || !err || typeof err !== 'object' || visited.has(err)) {
    return false;
  }
  visited.add(err);

  const obj = err as Record<string, unknown>;
  if (obj.isProxyFailure === false) return false;

  // 若携带上游 HTTP 状态码且非代理层标记，绝不误判为代理节点掉线
  const statusCandidates = [
    obj.status,
    obj.statusCode,
    (obj.response as Record<string, unknown> | undefined)?.status,
  ];
  for (const s of statusCandidates) {
    if (typeof s === 'number' && Number.isFinite(s)) {
      if ((s >= 400 && s < 500) || s === 500) {
        return false;
      }
      if (s === 502 || s === 503 || s === 504) {
        if (obj.isProxyFailure === true) return true;
        const msg = typeof obj.message === 'string' ? obj.message.toLowerCase() : '';
        if (/proxy|socks|tunnel|connect|upstream connect|bad gateway/i.test(msg)) {
          return true;
        }
        return false;
      }
    }
  }

  if (obj.isProxyFailure === true) return true;

  const code = typeof obj.code === 'string' ? obj.code : '';
  if (code && TRANSPORT_ERROR_CODES.has(code)) {
    return true;
  }

  const name = typeof obj.name === 'string' ? obj.name : '';
  if (name === 'TimeoutError' || name === 'AbortError') {
    return true;
  }

  const msg = typeof obj.message === 'string' ? obj.message : '';
  if (
    /ECONNRESET|ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|EPIPE|UND_ERR_CONNECT_TIMEOUT|UND_ERR_SOCKET|Proxy connection|SOCKS|tunneling socket/i.test(
      msg,
    )
  ) {
    return true;
  }

  // 递归扫描多层 cause 与 AggregateError.errors（如 Node 20+ 双栈并发连接失败）
  if (obj.cause && inspectTransportFailureRecursive(obj.cause, depth + 1, visited)) {
    return true;
  }

  if (Array.isArray(obj.errors)) {
    for (const inner of obj.errors) {
      if (inspectTransportFailureRecursive(inner, depth + 1, visited)) {
        return true;
      }
    }
  }

  return false;
}

/**
 * 严格区分「代理传输/握手故障」与「上游 API 业务状态码（401/429/400/500）」
 */
export function isProxyTransportFailure(err: unknown): boolean {
  return inspectTransportFailureRecursive(err, 0, new Set<unknown>());
}

/**
 * 计算防撞 IP 状态（区分跨通道/直连混用冲突 conflict 与 allowSharedDirectIp 降级提示）
 */
export function computeIpCollisionState(params: {
  guardMode: IpCollisionGuardMode;
  allowSharedDirectIp: boolean;
  owners: IpOwnerDescriptor[];
  checkedAt?: number;
}): IpCollisionState {
  const byIp = new Map<string, IpOwnerDescriptor[]>();
  for (const owner of params.owners) {
    const ip = owner.ip?.trim();
    if (!ip) continue;
    const list = byIp.get(ip) ?? [];
    list.push(owner);
    byIp.set(ip, list);
  }

  const collisions: IpCollisionItem[] = [];
  const ipOwnersMap: Record<string, string[]> = {};
  let hasConflict = false;

  for (const [ip, list] of byIp.entries()) {
    ipOwnersMap[ip] = list.map((o) => o.id);
    if (list.length < 2) continue;

    const allDirect = list.every((o) => o.kind === 'direct');
    const severity: IpCollisionItem['severity'] =
      allDirect && params.allowSharedDirectIp ? 'shared_direct_notice' : 'conflict';

    if (severity === 'conflict') {
      hasConflict = true;
    }

    collisions.push({
      ip,
      ownerIds: list.map((o) => o.id),
      ownerNames: list.map((o) => o.name),
      severity,
    });
  }

  return {
    checkedAt: params.checkedAt ?? Date.now(),
    guardMode: params.guardMode,
    hasConflict,
    collisions,
    ipOwnersMap,
  };
}

// ==================== MihomoManager 主类实现 ====================

interface ChannelInternalState {
  failoverState: VpnChannelRuntime['failoverState'];
  consecutiveFailures: number;
  lastSwitchedAt?: number;
  lastSwitchReason?: string;
  blacklistedNodes: Record<string, number>;
  frontDelayMs?: number | null;
  chainDelayMs?: number | null;
  degradedUntil: number;
  switchingPromise: Promise<{ switched: boolean; newNode?: string; reason?: string }> | null;
}

export class MihomoManager extends EventEmitter {
  private readonly configStore: ConfigStore;
  private readonly deps: Required<
    Pick<
      MihomoManagerDeps,
      'fetchFn' | 'execFileFn' | 'spawnFn' | 'env' | 'platform' | 'isPortAvailableFn' | 'isPidAliveFn' | 'nowFn' | 'sleepFn'
    >
  > & {
    releaseUrls: {
      apiUrl: string;
      latestUrl: string;
      expandedAssetsBaseUrl: string;
    };
    egressSources: ReadonlyArray<EgressSourceDef>;
    failoverTiming: {
      nodeCooldownMs: number;
      minSwitchIntervalMs: number;
      degradedBackoffMs: number;
      delayThresholdMs: number;
    };
  };

  private readonly binDir: string;
  private readonly workDir: string;
  private readonly configYamlPath: string;

  private childProcess: ChildProcess | null = null;
  private isStopping = false;
  private processStatus: MihomoProcessStatus = { running: false };
  private currentSecret = '';
  private currentApiBase = '';
  private activeListenerKeys: string[] = [];
  private lifecycleMutex: Promise<void> = Promise.resolve();

  private readonly channelStates = new Map<string, ChannelInternalState>();
  private readonly probeInFlight = new Map<string, Promise<EgressProbeResult>>();
  private readonly probeEpochs = new Map<string, number>();
  private periodicProbeTimer: ReturnType<typeof setInterval> | null = null;

  constructor(configStore: ConfigStore, deps: MihomoManagerDeps = {}) {
    super();
    this.configStore = configStore;
    this.deps = {
      fetchFn: deps.fetchFn ?? undiciFetch,
      execFileFn: deps.execFileFn ?? defaultExecFile,
      spawnFn: deps.spawnFn ?? cbSpawn,
      env: deps.env ?? process.env,
      platform: deps.platform ?? process.platform,
      isPortAvailableFn: deps.isPortAvailableFn ?? defaultIsPortAvailable,
      isPidAliveFn: deps.isPidAliveFn ?? defaultIsPidAlive,
      nowFn: deps.nowFn ?? (() => Date.now()),
      sleepFn: deps.sleepFn ?? ((ms: number) => new Promise((r) => setTimeout(r, ms))),
      releaseUrls: {
        apiUrl: deps.releaseUrls?.apiUrl ?? MIHOMO_RELEASE_API_URL,
        latestUrl: deps.releaseUrls?.latestUrl ?? MIHOMO_RELEASE_LATEST_URL,
        expandedAssetsBaseUrl:
          deps.releaseUrls?.expandedAssetsBaseUrl ?? MIHOMO_EXPANDED_ASSETS_BASE_URL,
      },
      egressSources: deps.egressSources ?? EGRESS_PROBE_SOURCES,
      failoverTiming: {
        nodeCooldownMs: deps.failoverTiming?.nodeCooldownMs ?? DEFAULT_NODE_COOLDOWN_MS,
        minSwitchIntervalMs:
          deps.failoverTiming?.minSwitchIntervalMs ?? DEFAULT_MIN_SWITCH_INTERVAL_MS,
        degradedBackoffMs: deps.failoverTiming?.degradedBackoffMs ?? DEFAULT_DEGRADED_BACKOFF_MS,
        delayThresholdMs: deps.failoverTiming?.delayThresholdMs ?? 3000,
      },
    };

    this.binDir = path.join(this.configStore.dataDir, 'bin');
    this.workDir = path.join(this.configStore.dataDir, 'mihomo');
    this.configYamlPath = path.join(this.workDir, 'config.yaml');
  }

  public getStatus(): MihomoProcessStatus {
    if (this.processStatus.running && this.processStatus.pid) {
      const alive =
        this.childProcess !== null &&
        this.childProcess.exitCode === null &&
        !this.childProcess.killed &&
        this.deps.isPidAliveFn(this.processStatus.pid);
      if (!alive) {
        this.processStatus = { running: false };
        this.childProcess = null;
      }
    }
    return structuredClone(this.processStatus);
  }

  public getChannelProxyUrl(channelId: string): string | null {
    const channel = this.configStore.getConfig().vpnChannels.find((c) => c.id === channelId);
    if (!channel || !channel.enabled) return null;
    return `http://${channel.listenHost}:${channel.listenPort}`;
  }

  public getChannelSocksUrl(channelId: string): string | null {
    const channel = this.configStore.getConfig().vpnChannels.find((c) => c.id === channelId);
    if (!channel || !channel.enabled) return null;
    return `socks5://${channel.listenHost}:${channel.listenPort}`;
  }

  private getOrCreateChannelInternal(channelId: string): ChannelInternalState {
    let state = this.channelStates.get(channelId);
    if (!state) {
      state = {
        failoverState: 'healthy',
        consecutiveFailures: 0,
        blacklistedNodes: {},
        degradedUntil: 0,
        switchingPromise: null,
      };
      this.channelStates.set(channelId, state);
    }
    return state;
  }

  public getChannelRuntimes(): Record<string, VpnChannelRuntime> {
    const config = this.configStore.getConfig();
    const runtimeState = this.configStore.getRuntimeState();
    const result: Record<string, VpnChannelRuntime> = {};
    const now = this.deps.nowFn();

    for (const ch of config.vpnChannels) {
      const internal = this.getOrCreateChannelInternal(ch.id);
      // 清理已过期节点黑名单
      for (const [nodeName, exp] of Object.entries(internal.blacklistedNodes)) {
        if (exp <= now) delete internal.blacklistedNodes[nodeName];
      }
      result[ch.id] = {
        channelId: ch.id,
        proxyUrl: `http://${ch.listenHost}:${ch.listenPort}`,
        socksUrl: `socks5://${ch.listenHost}:${ch.listenPort}`,
        failoverState: internal.failoverState,
        consecutiveFailures: internal.consecutiveFailures,
        ...(internal.lastSwitchedAt !== undefined ? { lastSwitchedAt: internal.lastSwitchedAt } : {}),
        ...(internal.lastSwitchReason ? { lastSwitchReason: internal.lastSwitchReason } : {}),
        blacklistedNodes: { ...internal.blacklistedNodes },
        ...(runtimeState.channelEgress[ch.id]
          ? { egress: structuredClone(runtimeState.channelEgress[ch.id]) }
          : {}),
        ...(internal.frontDelayMs !== undefined ? { frontDelayMs: internal.frontDelayMs } : {}),
        ...(internal.chainDelayMs !== undefined ? { chainDelayMs: internal.chainDelayMs } : {}),
      };
    }
    return result;
  }

  private emitRuntimeChanged(): void {
    this.emit('runtime-changed', this.getChannelRuntimes());
  }

  // ==================== 1. 5 级零硬编码 Mihomo 内核探测 ====================

  private async verifyExecutableCandidate(candidatePath: string): Promise<string | null> {
    try {
      const st = fs.statSync(candidatePath);
      if (!st.isFile()) return null;
      const { stdout, stderr } = await this.deps.execFileFn(candidatePath, ['-v'], {
        timeout: 3000,
      });
      return extractVersionFromOutput(`${stdout}\n${stderr}`) ?? 'unknown';
    } catch {
      return null;
    }
  }

  public async detectMihomoBinary(customPath?: string): Promise<MihomoDetectResult> {
    const config = this.configStore.getConfig();
    const env = this.deps.env;
    const isWin = this.deps.platform === 'win32';
    const seen = new Set<string>();
    const candidates: MihomoDetectResult['candidates'] = [];
    let primary: { path: string; source: MihomoDetectResult['source']; version?: string } | null =
      null;

    const tryCandidate = async (
      rawPath: string | undefined,
      source: Exclude<MihomoDetectResult['source'], 'none'>,
    ): Promise<void> => {
      const trimmed = rawPath?.trim();
      if (!trimmed) return;
      const resolved = path.resolve(trimmed);
      const dedupKey = isWin ? resolved.toLowerCase() : resolved;
      if (seen.has(dedupKey)) return;
      seen.add(dedupKey);

      const version = await this.verifyExecutableCandidate(resolved);
      if (version !== null) {
        const entry = { path: resolved, source, version };
        candidates.push(entry);
        if (!primary) primary = entry;
      }
    };

    // 第 1 级：用户显式配置路径（若传入无效 customPath，继续回退检查 config.paths.mihomoExe）
    if (customPath?.trim()) {
      await tryCandidate(customPath, 'config');
    }
    await tryCandidate(config.paths.mihomoExe, 'config');

    // 第 2 级：软件自身数据目录 / 应用资源目录
    const exeName = isWin ? 'mihomo.exe' : 'mihomo';
    await tryCandidate(path.join(this.binDir, exeName), 'bundled');
    const procWithRes = process as NodeJS.Process & { resourcesPath?: string };
    if (procWithRes.resourcesPath) {
      await tryCandidate(path.join(procWithRes.resourcesPath, 'bin', exeName), 'bundled');
    }

    // 第 3 级：系统 PATH
    const pathEnv = env.PATH || env.Path || '';
    const pathNames = isWin ? ['mihomo.exe', 'verge-mihomo.exe'] : ['mihomo'];
    for (const dir of pathEnv.split(path.delimiter)) {
      const d = dir.trim();
      if (!d) continue;
      for (const name of pathNames) {
        await tryCandidate(path.join(d, name), 'path');
      }
    }

    // 第 4 级：Windows 常见安装目录（全部由环境变量动态拼接）
    if (isWin) {
      const localAppData = env.LOCALAPPDATA?.trim();
      const programFiles = env.ProgramFiles?.trim();
      const programFilesX86 = env['ProgramFiles(x86)']?.trim();
      const commonCandidates: string[] = [];

      if (localAppData) {
        commonCandidates.push(
          path.join(localAppData, 'Programs', 'Clash Verge', 'verge-mihomo.exe'),
          path.join(localAppData, 'Programs', 'clash-nyanpasu', 'mihomo.exe'),
          path.join(localAppData, 'Programs', 'FlClash', 'FlClashCore.exe'),
          path.join(localAppData, 'Programs', 'FlClash', 'mihomo.exe'),
        );
      }
      if (programFiles) {
        commonCandidates.push(
          path.join(programFiles, 'Clash Verge', 'verge-mihomo.exe'),
        );
      }
      if (programFilesX86) {
        commonCandidates.push(
          path.join(programFilesX86, 'Clash Verge', 'verge-mihomo.exe'),
        );
      }
      for (const p of commonCandidates) {
        await tryCandidate(p, 'common_dir');
      }
    }

    // 第 5 级：前 4 级均未命中时，Windows 按需执行单次 reg.exe 只读卸载注册表查询（严禁 powershell.exe）
    if (!primary && isWin) {
      const roots = [
        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
        'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
        'HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
      ];
      const regCoreNames = ['verge-mihomo.exe', 'mihomo.exe', 'FlClashCore.exe'];
      for (const root of roots) {
        try {
          const { stdout } = await this.deps.execFileFn('reg.exe', ['query', root, '/s'], {
            timeout: 6000,
            maxBuffer: 16 * 1024 * 1024,
          });
          const dirs = parseUninstallRegistryLocations(stdout);
          for (const dir of dirs) {
            for (const binName of regCoreNames) {
              await tryCandidate(path.join(dir, binName), 'registry');
            }
          }
        } catch {
          // 注册表某根键不存在或无权限时静默跳过
        }
      }
    }

    if (primary) {
      const hit = primary as {
        path: string;
        source: Exclude<MihomoDetectResult['source'], 'none'>;
        version?: string;
      };
      return {
        found: true,
        exePath: hit.path,
        version: hit.version,
        source: hit.source,
        candidates,
      };
    }

    return {
      found: false,
      exePath: '',
      source: 'none',
      candidates: [],
    };
  }

  // ==================== 2. 官方 GitHub Release 三级下载校验器 ====================

  private async buildSubscriptionProxyDispatcher(): Promise<ProxyAgent | undefined> {
    const config = this.configStore.getConfig();
    const chId = config.network.subscriptionProxyChannelId?.trim();
    if (!chId) return undefined;
    const proxyUrl = this.getChannelProxyUrl(chId);
    if (!proxyUrl) return undefined;
    return new ProxyAgent(proxyUrl);
  }

  private async fetchWithMirrorFallback(
    rawUrl: string,
    mirrorPrefix: string,
    init: {
      method: string;
      headers: Record<string, string>;
      redirect?: 'manual' | 'follow' | 'error';
      dispatcher?: Dispatcher;
      timeoutMs: number;
    },
    validateRes?: (res: Awaited<ReturnType<typeof undiciFetch>>) => boolean,
  ): Promise<Awaited<ReturnType<typeof undiciFetch>>> {
    const primaryUrl = mirrorPrefix ? applyMirrorPrefix(rawUrl, mirrorPrefix) : rawUrl;
    const isMirrored = Boolean(mirrorPrefix && primaryUrl !== rawUrl);
    const checkOk = validateRes ?? ((res) => res.ok);

    let primaryErr: unknown;
    let primaryRes: Awaited<ReturnType<typeof undiciFetch>> | null = null;
    try {
      primaryRes = await this.deps.fetchFn(primaryUrl, {
        method: init.method,
        headers: init.headers,
        ...(init.redirect ? { redirect: init.redirect } : {}),
        ...(init.dispatcher ? { dispatcher: init.dispatcher } : {}),
        signal: AbortSignal.timeout(init.timeoutMs),
      });
      if (checkOk(primaryRes) || !isMirrored) {
        return primaryRes;
      }
    } catch (err) {
      primaryErr = err;
      if (!isMirrored) {
        throw err;
      }
    }

    // 镜像请求抛网络异常或响应非预期时，回退直连原始 URL
    try {
      return await this.deps.fetchFn(rawUrl, {
        method: init.method,
        headers: init.headers,
        ...(init.redirect ? { redirect: init.redirect } : {}),
        ...(init.dispatcher ? { dispatcher: init.dispatcher } : {}),
        signal: AbortSignal.timeout(init.timeoutMs),
      });
    } catch (fallbackErr) {
      throw primaryErr ?? fallbackErr;
    }
  }

  private async resolveMihomoReleaseAsset(
    variant: MihomoVariant,
    mirrorPrefix: string,
    dispatcher?: Dispatcher,
  ): Promise<{ tag: string; asset: ReleaseAssetMeta }> {
    const headers = {
      'User-Agent': 'dsh-deck',
      Accept: 'application/vnd.github+json',
    };

    let tag = '';
    let apiAssetMissingSha: ReleaseAssetMeta | null = null;

    // 一级：GitHub Releases API（支持镜像失败回退直连）
    try {
      const res = await this.fetchWithMirrorFallback(
        this.deps.releaseUrls.apiUrl,
        mirrorPrefix,
        { method: 'GET', headers, dispatcher, timeoutMs: 12_000 },
      );
      if (res.ok) {
        const json = (await res.json()) as {
          tag_name?: string;
          assets?: Array<{ name?: string; browser_download_url?: string; digest?: string }>;
        };
        if (typeof json.tag_name === 'string' && Array.isArray(json.assets)) {
          tag = json.tag_name.trim();
          const parsedAssets: ReleaseAssetMeta[] = json.assets
            .filter((a) => typeof a.name === 'string' && typeof a.browser_download_url === 'string')
            .map((a) => {
              const digestMatch =
                typeof a.digest === 'string'
                  ? /^sha256:([0-9a-fA-F]{64})$/i.exec(a.digest.trim())
                  : null;
              return {
                name: a.name!,
                url: a.browser_download_url!,
                sha256: digestMatch?.[1]?.toLowerCase() ?? '',
              };
            });
          const picked = selectMihomoAsset(parsedAssets, variant);
          if (picked.sha256) {
            return { tag, asset: picked };
          }
          apiAssetMissingSha = picked;
        }
      }
    } catch {
      // API 超时或网络异常自动降级到二级
    }

    // 二级：302 Location + expanded_assets HTML 正则提取（均支持镜像失败回退直连）
    if (!tag) {
      const latestRes = await this.fetchWithMirrorFallback(
        this.deps.releaseUrls.latestUrl,
        mirrorPrefix,
        {
          method: 'GET',
          redirect: 'manual',
          headers: { 'User-Agent': 'dsh-deck' },
          dispatcher,
          timeoutMs: 12_000,
        },
        (res) => {
          const loc = res.headers.get('location') || res.url || '';
          return /\/tag\/(v[^\s/?#]+)/i.test(loc);
        },
      );

      const loc = latestRes.headers.get('location') || latestRes.url || '';
      const tagMatch = /\/tag\/(v[^\s/?#]+)/i.exec(loc);
      if (!tagMatch?.[1]) {
        throw new MihomoError(
          'NETWORK_ERROR',
          `无法从 GitHub Releases 解析最新版本标签 (HTTP ${latestRes.status})`,
        );
      }
      tag = tagMatch[1];
    }

    const rawExpandedUrl = `${this.deps.releaseUrls.expandedAssetsBaseUrl.replace(/\/+$/, '')}/${encodeURIComponent(tag)}`;
    const expandedRes = await this.fetchWithMirrorFallback(
      rawExpandedUrl,
      mirrorPrefix,
      {
        method: 'GET',
        headers: { 'User-Agent': 'dsh-deck', Accept: 'text/html' },
        dispatcher,
        timeoutMs: 15_000,
      },
    );

    if (!expandedRes.ok) {
      throw new MihomoError(
        'NETWORK_ERROR',
        `拉取 Release 资产列表失败 (HTTP ${expandedRes.status})`,
      );
    }

    const html = await expandedRes.text();
    const assets = parseExpandedAssetsHtml(html);
    const picked = selectMihomoAsset(assets, variant);
    if (!picked.sha256 && apiAssetMissingSha) {
      picked.sha256 = apiAssetMissingSha.sha256;
    }
    return { tag, asset: picked };
  }

  public async downloadOfficialMihomo(
    optsOrCb?: DownloadOfficialOptions | ((progress: DownloadProgress) => void),
  ): Promise<{ path: string; version: string; sha256: string }> {
    const opts: DownloadOfficialOptions =
      typeof optsOrCb === 'function' ? { onProgress: optsOrCb } : (optsOrCb ?? {});
    const config = this.configStore.getConfig();
    const variant: MihomoVariant = opts.variant ?? 'auto';
    const mirrorPrefix = (opts.mirrorPrefix ?? config.network.githubMirrorPrefix ?? '').trim();
    const taskId = `dl-${randomBytes(4).toString('hex')}`;

    const emitProgress = (p: Omit<DownloadProgress, 'taskId'>): void => {
      const payload: DownloadProgress = { taskId, ...p };
      opts.onProgress?.(payload);
      this.emit('download-progress', payload);
    };

    fs.mkdirSync(this.binDir, { recursive: true });
    const tmpZipPath = path.join(
      this.binDir,
      `.download-mihomo.${process.pid}.${randomBytes(4).toString('hex')}.zip.tmp`,
    );
    const tmpExePath = path.join(
      this.binDir,
      `mihomo.new.${process.pid}.${randomBytes(3).toString('hex')}.exe`,
    );
    const targetExePath = path.join(this.binDir, 'mihomo.exe');

    const proxyAgent = await this.buildSubscriptionProxyDispatcher();

    try {
      emitProgress({
        stage: 'resolving',
        percent: 0,
        receivedBytes: 0,
        totalBytes: 0,
        message: '正在解析 Mihomo 最新官方版本...',
      });

      const { tag, asset } = await this.resolveMihomoReleaseAsset(
        variant,
        mirrorPrefix,
        proxyAgent,
      );

      if (!/^[0-9a-f]{64}$/i.test(asset.sha256)) {
        throw new MihomoError(
          'MIHOMO_ERROR',
          `Release 资产 ${asset.name} 缺少有效的 SHA256 校验值，出于安全策略拒绝安装`,
        );
      }

      // 下载阶段（若配置了镜像则优先走镜像，镜像抛网络异常或返回非 2xx 时回退直连原始 URL）
      const downloadRes = await this.fetchWithMirrorFallback(
        asset.url,
        mirrorPrefix,
        {
          method: 'GET',
          headers: { 'User-Agent': 'dsh-deck' },
          dispatcher: proxyAgent,
          timeoutMs: 120_000,
        },
      );

      if (!downloadRes.ok) {
        throw new MihomoError(
          'NETWORK_ERROR',
          `下载 Mihomo 安装包失败 (HTTP ${downloadRes.status})`,
        );
      }

      const totalBytes = Number(downloadRes.headers.get('content-length') || '0') || 0;
      const hash = createHash('sha256');
      let receivedBytes = 0;

      const writeStream = fs.createWriteStream(tmpZipPath);
      let streamErr: Error | null = null;
      const onStreamError = (err: Error): void => {
        if (!streamErr) streamErr = err;
      };
      // 创建写入流后立即挂载持久 error 监听器，防止磁盘/权限故障引发未捕获事件
      writeStream.on('error', onStreamError);
      try {
        if (downloadRes.body) {
          const reader = downloadRes.body.getReader();
          let lastEmitAt = 0;
          while (true) {
            if (streamErr) throw streamErr;
            const { done, value } = await reader.read();
            if (done) break;
            if (value && value.byteLength > 0) {
              const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
              hash.update(chunk);
              receivedBytes += chunk.byteLength;
              if (!writeStream.write(chunk)) {
                await new Promise<void>((resolve, reject) => {
                  if (streamErr) {
                    reject(streamErr);
                    return;
                  }
                  const onDrain = (): void => {
                    writeStream.off('error', onDrainErr);
                    resolve();
                  };
                  const onDrainErr = (err: Error): void => {
                    writeStream.off('drain', onDrain);
                    reject(err);
                  };
                  writeStream.once('drain', onDrain);
                  writeStream.once('error', onDrainErr);
                });
              }
              const now = this.deps.nowFn();
              if (now - lastEmitAt >= 120 || (totalBytes > 0 && receivedBytes >= totalBytes)) {
                lastEmitAt = now;
                const percent =
                  totalBytes > 0 ? Math.min(99, Math.round((receivedBytes / totalBytes) * 100)) : 50;
                emitProgress({
                  stage: 'downloading',
                  percent,
                  receivedBytes,
                  totalBytes,
                  version: tag,
                  message: `正在下载 ${asset.name}`,
                });
              }
            }
          }
        } else {
          const ab = await downloadRes.arrayBuffer();
          const buf = Buffer.from(ab);
          hash.update(buf);
          receivedBytes = buf.byteLength;
          if (streamErr) throw streamErr;
          writeStream.write(buf);
        }
      } finally {
        await new Promise<void>((resolve, reject) => {
          if (streamErr) {
            writeStream.destroy();
            reject(streamErr);
            return;
          }
          const onFinish = (): void => {
            writeStream.off('error', onFinishErr);
            resolve();
          };
          const onFinishErr = (err: Error): void => {
            writeStream.off('finish', onFinish);
            reject(err);
          };
          writeStream.once('finish', onFinish);
          writeStream.once('error', onFinishErr);
          writeStream.end();
        }).finally(() => {
          writeStream.off('error', onStreamError);
        });
      }

      emitProgress({
        stage: 'verifying',
        percent: 100,
        receivedBytes,
        totalBytes: totalBytes || receivedBytes,
        version: tag,
        message: '正在校验 SHA256 完整性...',
      });

      const actualSha256 = hash.digest('hex').toLowerCase();
      if (actualSha256 !== asset.sha256.toLowerCase()) {
        throw new MihomoError(
          'MIHOMO_ERROR',
          `SHA256 校验失败：期望 ${asset.sha256}，实际 ${actualSha256}`,
        );
      }

      emitProgress({
        stage: 'extracting',
        percent: 100,
        receivedBytes,
        totalBytes: totalBytes || receivedBytes,
        version: tag,
        message: '正在解压并原子替换内核...',
      });

      let exeBuffer: Buffer;
      try {
        const zip = new AdmZip(tmpZipPath);
        const exeEntries = zip.getEntries().filter((e) => {
          if (e.isDirectory) return false;
          const rawName = e.entryName.trim();
          if (/^[A-Za-z]:[\\/]/.test(rawName)) return false;
          const norm = rawName.replace(/\\/g, '/');
          if (norm.includes('..') || path.posix.isAbsolute(norm)) return false;
          return path.posix.basename(norm).toLowerCase().endsWith('.exe');
        });

        if (exeEntries.length === 0) {
          throw new MihomoError('MIHOMO_ERROR', `压缩包 ${asset.name} 中未找到 .exe 可执行文件`);
        }

        const preferredEntry =
          exeEntries.find((e) =>
            /^mihomo.*\.exe$/i.test(path.posix.basename(e.entryName.replace(/\\/g, '/'))),
          ) ?? exeEntries[0];
        exeBuffer = preferredEntry.getData();
      } catch (zipErr) {
        if (zipErr instanceof MihomoError) {
          throw zipErr;
        }
        throw new MihomoError(
          'MIHOMO_ERROR',
          `解压 Mihomo 压缩包失败（ZIP 归档无效或已损坏）：${zipErr instanceof Error ? zipErr.message : String(zipErr)}`,
        );
      }
      fs.writeFileSync(tmpExePath, exeBuffer, { mode: 0o755 });

      // 原子覆盖旧内核前先校验临时可执行文件可正常响应 -v，防止坏文件破坏已有可用内核
      const verifiedVersion = await this.verifyExecutableCandidate(tmpExePath);
      if (!verifiedVersion) {
        throw new MihomoError('MIHOMO_ERROR', '解压后的 mihomo.exe 无法正常响应 -v 参数');
      }

      // 若旧副核正在占用目标二进制文件，先停止再原子替换
      const status = this.getStatus();
      if (status.running && status.exePath && path.resolve(status.exePath) === path.resolve(targetExePath)) {
        await this.stop();
      }

      renameWithRetrySync(tmpExePath, targetExePath);

      await this.configStore.updateConfig((draft) => {
        draft.paths.mihomoExe = targetExePath;
      });

      emitProgress({
        stage: 'done',
        percent: 100,
        receivedBytes,
        totalBytes: totalBytes || receivedBytes,
        version: verifiedVersion,
        message: `Mihomo ${verifiedVersion} 安装完成`,
      });

      this.configStore.appendDiagnosticLog({
        level: 'info',
        source: 'mihomo',
        message: `已成功下载并安装官方 Mihomo 内核 ${verifiedVersion}`,
        detail: `asset=${asset.name}, sha256=${actualSha256}`,
      });

      return {
        path: targetExePath,
        version: verifiedVersion,
        sha256: actualSha256,
      };
    } catch (err) {
      emitProgress({
        stage: 'error',
        percent: 0,
        receivedBytes: 0,
        totalBytes: 0,
        message: err instanceof Error ? err.message : String(err),
      });
      throw err;
    } finally {
      if (proxyAgent) {
        await proxyAgent.close().catch(() => undefined);
      }
      for (const tmp of [tmpZipPath, tmpExePath]) {
        try {
          if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
        } catch {
          // 忽略临时文件清理失败
        }
      }
    }
  }

  // ==================== 3. 通道端点分配与副核生命周期控制 ====================

  private async allocateChannelListenEndpoint(
    existingChannels: VpnChannel[],
    excludeChannelId?: string,
  ): Promise<{ listenHost: string; listenPort: number }> {
    const occupied = new Set<string>();
    for (const ch of existingChannels) {
      if (excludeChannelId && ch.id === excludeChannelId) continue;
      occupied.add(`${ch.listenHost}:${ch.listenPort}`);
    }

    for (let slot = 0; slot <= 250; slot += 1) {
      const host = `${DEFAULT_PROXY_LISTEN_HOST_PREFIX}${2 + slot}`;
      const port = DEFAULT_PROXY_LISTEN_PORT_START + slot;
      if (occupied.has(`${host}:${port}`)) continue;
      if (await this.deps.isPortAvailableFn(host, port)) {
        return { listenHost: host, listenPort: port };
      }
    }

    // 回落到 127.0.0.1 递增端口
    for (let offset = 0; offset < 200; offset += 1) {
      const port = DEFAULT_PROXY_LISTEN_PORT_START + offset;
      if (occupied.has(`127.0.0.1:${port}`)) continue;
      if (await this.deps.isPortAvailableFn('127.0.0.1', port)) {
        return { listenHost: '127.0.0.1', listenPort: port };
      }
    }

    throw new MihomoError('MIHOMO_ERROR', '无法分配可用的本地回环代理端口');
  }

  public async upsertChannel(
    input: Omit<VpnChannel, 'id' | 'index'> & { id?: string },
  ): Promise<VpnChannel> {
    let savedChannel!: VpnChannel;
    await this.configStore.updateConfig(async (draft) => {
      const idx = input.id ? draft.vpnChannels.findIndex((c) => c.id === input.id) : -1;
      if (idx !== -1) {
        const prev = draft.vpnChannels[idx];
        savedChannel = {
          ...prev,
          ...input,
          id: prev.id,
          index: prev.index,
        };
        draft.vpnChannels[idx] = savedChannel;
      } else {
        const nextIndex =
          draft.vpnChannels.reduce((max, c) => Math.max(max, c.index), 0) + 1;
        const id = input.id?.trim() || `ch-${randomBytes(4).toString('hex')}`;
        let listenHost = input.listenHost?.trim();
        let listenPort = input.listenPort;
        if (!listenHost || !listenPort || listenPort <= 0) {
          const ep = await this.allocateChannelListenEndpoint(draft.vpnChannels);
          listenHost = ep.listenHost;
          listenPort = ep.listenPort;
        }
        savedChannel = {
          ...input,
          id,
          index: nextIndex,
          listenHost,
          listenPort,
          fallbackNodeNames: [...(input.fallbackNodeNames ?? [])],
        };
        draft.vpnChannels.push(savedChannel);
      }
    });

    this.getOrCreateChannelInternal(savedChannel.id);
    this.emitRuntimeChanged();
    return structuredClone(savedChannel);
  }

  public async deleteChannel(id: string): Promise<{ deleted: boolean }> {
    let deleted = false;
    await this.configStore.updateConfig((draft) => {
      const before = draft.vpnChannels.length;
      draft.vpnChannels = draft.vpnChannels.filter((c) => c.id !== id);
      deleted = draft.vpnChannels.length < before;
    });
    if (deleted) {
      this.channelStates.delete(id);
      this.emitRuntimeChanged();
    }
    return { deleted };
  }

  private async resolveAvailableApiPort(host: string, preferredPort: number): Promise<number> {
    for (let offset = 0; offset < 50; offset += 1) {
      const candidate = preferredPort + offset;
      if (await this.deps.isPortAvailableFn(host, candidate)) {
        return candidate;
      }
    }
    throw new MihomoError('MIHOMO_ERROR', `Mihomo 控制端口 ${host}:${preferredPort} 及其顺延端口均被占用`);
  }

  private async waitForControllerReady(apiBase: string, secret: string): Promise<string | undefined> {
    const deadline = this.deps.nowFn() + 8000;
    while (this.deps.nowFn() < deadline) {
      if (!this.childProcess || this.childProcess.exitCode !== null) {
        return undefined;
      }
      try {
        const res = await this.deps.fetchFn(`${apiBase}/version`, {
          method: 'GET',
          headers: { Authorization: `Bearer ${secret}` },
          signal: AbortSignal.timeout(1000),
        });
        if (res.ok) {
          const json = (await res.json().catch(() => ({}))) as { version?: string };
          return json.version;
        }
      } catch {
        // 尚在启动中
      }
      await this.deps.sleepFn(100);
    }
    throw new MihomoError('MIHOMO_ERROR', '等待 Mihomo 控制接口就绪超时');
  }

  private runWithLifecycleLock<T>(fn: () => Promise<T>): Promise<T> {
    const task = this.lifecycleMutex.then(fn, fn);
    this.lifecycleMutex = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  private warnDegradedChainedChannels(config: AppConfig): void {
    if (config.clashProxies.length > 0) return;
    for (const ch of config.vpnChannels) {
      if (!ch.enabled || !ch.chainedResidentialId) continue;
      this.configStore.appendDiagnosticLog({
        level: 'warn',
        source: 'mihomo',
        channelId: ch.id,
        message: `链式通道 ${ch.name} 节点池为空，已退化为 DIRECT 直连（未经过住宅落地代理）`,
      });
    }
  }

  private async ensureStartedLocked(): Promise<MihomoProcessStatus> {
    const current = this.getStatus();
    if (current.running) {
      return current;
    }

    const config = this.configStore.getConfig();
    const detected = await this.detectMihomoBinary();
    if (!detected.found || !detected.exePath) {
      const errStatus: MihomoProcessStatus = {
        running: false,
        error: '未找到可用的 Mihomo 内核，请先在设置中指定路径或一键下载官方内核',
      };
      this.processStatus = errStatus;
      this.emit('status-changed', structuredClone(errStatus));
      throw new MihomoError('MIHOMO_ERROR', errStatus.error!);
    }

    const apiHost = config.network.mihomoApiHost || DEFAULT_MIHOMO_API_HOST;
    const preferredPort = config.network.mihomoApiPort || DEFAULT_MIHOMO_API_PORT;
    const apiPort = await this.resolveAvailableApiPort(apiHost, preferredPort);
    const secret = randomBytes(12).toString('hex');
    const apiBase = `http://${apiHost}:${apiPort}`;

    this.warnDegradedChainedChannels(config);
    const yamlText = buildMihomoConfigYaml(config, { apiHost, apiPort, secret });
    fs.mkdirSync(this.workDir, { recursive: true });
    atomicWriteTextSync(this.configYamlPath, yamlText);

    const enabledChannels = config.vpnChannels.filter((c) => c.enabled);
    this.activeListenerKeys = enabledChannels
      .map((c) => `${c.id}:${c.listenHost}:${c.listenPort}`)
      .sort();

    this.isStopping = false;
    const child = this.deps.spawnFn(
      detected.exePath,
      ['-d', this.workDir, '-f', this.configYamlPath],
      {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );

    let stderrTail = '';
    child.stderr?.on('data', (chunk: Buffer | string) => {
      stderrTail = (stderrTail + chunk.toString()).slice(-1000);
    });

    this.childProcess = child;
    this.currentSecret = secret;
    this.currentApiBase = apiBase;

    child.once('exit', (code, signal) => {
      const wasExpected = this.isStopping || this.childProcess !== child;
      if (this.childProcess === child) {
        this.childProcess = null;
        const isIllegalInstruction =
          signal === 'SIGILL' || code === -1073741795 || code === 3221225501;
        const exitMsg = isIllegalInstruction
          ? 'Mihomo 内核因非法指令退出（老旧 CPU 不支持 AVX2），请切换下载 compatible 兼容版内核'
          : !wasExpected
            ? `Mihomo 副核意外退出 (code=${code}, signal=${signal})`
            : undefined;

        this.processStatus = {
          running: false,
          ...(exitMsg ? { error: exitMsg } : {}),
        };
        if (exitMsg) {
          this.configStore.appendDiagnosticLog({
            level: 'error',
            source: 'mihomo',
            message: exitMsg,
            detail: stderrTail || undefined,
          });
        }
        this.emit('status-changed', structuredClone(this.processStatus));
      }
    });

    const apiVersion = await this.waitForControllerReady(apiBase, secret);
    if (!this.childProcess || this.childProcess.exitCode !== null) {
      throw new MihomoError(
        'MIHOMO_ERROR',
        this.processStatus.error || `Mihomo 副核启动失败: ${stderrTail || '进程提前退出'}`,
      );
    }

    this.processStatus = {
      running: true,
      pid: child.pid,
      version: apiVersion || detected.version,
      exePath: detected.exePath,
      apiBase,
      startedAt: this.deps.nowFn(),
    };
    this.emit('status-changed', structuredClone(this.processStatus));
    this.startPeriodicEgressProbe();
    return structuredClone(this.processStatus);
  }

  private async stopLocked(): Promise<MihomoProcessStatus> {
    const child = this.childProcess;
    if (!child) {
      this.isStopping = false;
      this.processStatus = { running: false };
      this.emit('status-changed', structuredClone(this.processStatus));
      return structuredClone(this.processStatus);
    }

    this.isStopping = true;
    this.processStatus = { running: false };
    const pid = child.pid;

    const waitExit = new Promise<void>((resolve) => {
      if (child.exitCode !== null || typeof child.once !== 'function') {
        resolve();
        return;
      }
      child.once('exit', () => resolve());
    });

    try {
      child.kill('SIGTERM');
    } catch {
      // 忽略已退出进程的 kill 异常
    }

    await Promise.race([waitExit, this.deps.sleepFn(2000)]);

    if (child.exitCode === null && pid && this.deps.isPidAliveFn(pid)) {
      try {
        child.kill('SIGKILL');
      } catch {
        // 忽略强杀异常
      }
      await Promise.race([waitExit, this.deps.sleepFn(500)]);
    }

    this.childProcess = null;
    this.isStopping = false;
    this.currentSecret = '';
    this.currentApiBase = '';
    this.activeListenerKeys = [];
    this.emit('status-changed', structuredClone(this.processStatus));
    return structuredClone(this.processStatus);
  }

  public async ensureStarted(): Promise<MihomoProcessStatus> {
    return this.runWithLifecycleLock(() => this.ensureStartedLocked());
  }

  public async stop(): Promise<MihomoProcessStatus> {
    this.stopPeriodicEgressProbe();
    return this.runWithLifecycleLock(() => this.stopLocked());
  }

  public async restart(): Promise<MihomoProcessStatus> {
    this.stopPeriodicEgressProbe();
    return this.runWithLifecycleLock(async () => {
      await this.stopLocked();
      return this.ensureStartedLocked();
    });
  }

  public async syncConfigAndReload(): Promise<MihomoProcessStatus> {
    return this.runWithLifecycleLock(async () => {
      const config = this.configStore.getConfig();
      const enabledChannels = config.vpnChannels.filter((c) => c.enabled);
      if (enabledChannels.length === 0) {
        this.stopPeriodicEgressProbe();
        return this.stopLocked();
      }

      const status = this.getStatus();
      if (!status.running || !this.currentApiBase) {
        return this.ensureStartedLocked();
      }

      const url = new URL(this.currentApiBase);
      const apiHost = url.hostname;
      const apiPort = Number(url.port);
      this.warnDegradedChainedChannels(config);
      const yamlText = buildMihomoConfigYaml(config, {
        apiHost,
        apiPort,
        secret: this.currentSecret,
      });
      fs.mkdirSync(this.workDir, { recursive: true });
      atomicWriteTextSync(this.configYamlPath, yamlText);

      const nextKeys = enabledChannels.map((c) => `${c.id}:${c.listenHost}:${c.listenPort}`).sort();
      const listenersUnchanged =
        nextKeys.length === this.activeListenerKeys.length &&
        nextKeys.every((val, i) => val === this.activeListenerKeys[i]);

      if (listenersUnchanged) {
        try {
          const res = await this.deps.fetchFn(`${this.currentApiBase}/configs?force=true`, {
            method: 'PUT',
            headers: {
              Authorization: `Bearer ${this.currentSecret}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ payload: yamlText }),
            signal: AbortSignal.timeout(5000),
          });
          if (res.ok) {
            this.emit('status-changed', this.getStatus());
            return this.getStatus();
          }
        } catch {
          // 热重载失败时回落完整重启
        }
      }

      this.stopPeriodicEgressProbe();
      await this.stopLocked();
      return this.ensureStartedLocked();
    });
  }

  // ==================== 4. 控制器 REST API 热切换与测速 ====================

  private async putControllerProxySelection(groupName: string, nodeName: string): Promise<void> {
    const status = this.getStatus();
    if (!status.running || !this.currentApiBase) {
      throw new MihomoError('MIHOMO_ERROR', 'Mihomo 副核未运行，无法执行节点热切换');
    }

    const res = await this.deps.fetchFn(
      `${this.currentApiBase}/proxies/${encodeURIComponent(groupName)}`,
      {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${this.currentSecret}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: nodeName }),
        signal: AbortSignal.timeout(4000),
      },
    );
    if (!res.ok) {
      const msg = await res.text().catch(() => '');
      throw new MihomoError(
        'MIHOMO_ERROR',
        `Mihomo 热切换策略组 ${groupName} -> ${nodeName} 失败 (HTTP ${res.status}): ${msg}`,
      );
    }
  }

  private getChannelControlGroupName(config: AppConfig, channel: VpnChannel): string {
    const hasValidResidential =
      Boolean(channel.chainedResidentialId) &&
      config.residentialProxies.some((r) => r.id === channel.chainedResidentialId) &&
      config.clashProxies.length > 0;
    return hasValidResidential ? `DSH-PRE-${channel.id}` : `DSH-${channel.id}`;
  }

  private restoreChannelEgressSnapshot(
    channel: VpnChannel,
    prevEgress?: EgressProbeResult,
  ): void {
    if (prevEgress) {
      this.configStore.setChannelEgress(channel.id, prevEgress);
    } else {
      this.configStore.setChannelEgress(channel.id, {
        ok: false,
        ip: '',
        source: 'none',
        latencyMs: 0,
        via: `http://${channel.listenHost}:${channel.listenPort}`,
        probedAt: this.deps.nowFn(),
        error: '节点回滚，已清除无效试切出口缓存',
      });
    }
  }

  public async selectChannelNode(
    channelId: string,
    nodeName: string,
    opts?: { ignoreCollisionOnce?: boolean; skipProbe?: boolean },
  ): Promise<{ runtime: VpnChannelRuntime; collision: IpCollisionState }> {
    const config = this.configStore.getConfig();
    const channel = config.vpnChannels.find((c) => c.id === channelId);
    if (!channel) {
      throw new MihomoError('NOT_FOUND', `未找到通道: ${channelId}`);
    }

    const prevNodeName = channel.selectedNodeName;
    const prevEgressRaw = this.configStore.getRuntimeState().channelEgress[channelId];
    const prevEgress = prevEgressRaw ? structuredClone(prevEgressRaw) : undefined;
    const groupName = this.getChannelControlGroupName(config, channel);
    const status = this.getStatus();

    if (status.running && channel.enabled) {
      await this.putControllerProxySelection(groupName, nodeName);
    }

    await this.configStore.updateConfig((draft) => {
      const target = draft.vpnChannels.find((c) => c.id === channelId);
      if (target) target.selectedNodeName = nodeName;
    });

    if (status.running && channel.enabled && !opts?.skipProbe) {
      await this.probeChannelEgress(channelId, { fresh: true });
    }

    const collision = this.checkIpCollision(channelId);
    const selfConflicts = collision.collisions.filter(
      (c) => c.severity === 'conflict' && c.ownerIds.includes(channelId),
    );
    const hasSelfConflict = selfConflicts.length > 0;

    if (
      hasSelfConflict &&
      config.network.ipCollisionGuard === 'strict' &&
      !opts?.ignoreCollisionOnce
    ) {
      // 严格防撞护栏触发自动回滚
      if (prevNodeName && prevNodeName !== nodeName) {
        if (this.getStatus().running && channel.enabled) {
          await this.putControllerProxySelection(groupName, prevNodeName).catch(() => undefined);
        }
        await this.configStore.updateConfig((draft) => {
          const target = draft.vpnChannels.find((c) => c.id === channelId);
          if (target) target.selectedNodeName = prevNodeName;
        });
        let reprobedOk = false;
        if (this.getStatus().running && channel.enabled && !opts?.skipProbe) {
          const reprobed = await this.probeChannelEgress(channelId, { fresh: true }).catch(
            () => undefined,
          );
          reprobedOk = Boolean(reprobed?.ok);
        }
        if (!reprobedOk) {
          this.restoreChannelEgressSnapshot(channel, prevEgress);
        }
      }

      const conflictItem = selfConflicts[0];
      this.configStore.appendDiagnosticLog({
        level: 'error',
        source: 'probe',
        channelId,
        message: `严格防撞 IP 护栏拦截了节点切换 (${nodeName}) 并已自动回滚`,
        detail: conflictItem
          ? `冲突 IP: ${conflictItem.ip}, 占用方: ${conflictItem.ownerNames.join(', ')}`
          : undefined,
      });

      throw new MihomoError(
        'IP_COLLISION',
        `节点 ${nodeName} 的出口 IP 与其他通道冲突，已按严格模式回滚`,
        collision,
      );
    }

    if (hasSelfConflict && config.network.ipCollisionGuard === 'warn') {
      const conflictItem = selfConflicts[0];
      this.configStore.appendDiagnosticLog({
        level: 'warn',
        source: 'probe',
        channelId,
        message: `检测到出口 IP 撞车警告 (${nodeName})`,
        detail: conflictItem
          ? `冲突 IP: ${conflictItem.ip}, 占用方: ${conflictItem.ownerNames.join(', ')}`
          : undefined,
      });
    }

    this.emit('collision-changed', collision);
    this.emitRuntimeChanged();
    const runtimes = this.getChannelRuntimes();
    return { runtime: runtimes[channelId], collision };
  }

  private async fetchDelayFromController(proxyName: string): Promise<{
    delayMs: number | null;
    error?: string;
  }> {
    const status = this.getStatus();
    if (!status.running || !this.currentApiBase) {
      return { delayMs: null, error: 'Mihomo 副核未运行' };
    }

    const config = this.configStore.getConfig();
    const testUrl = config.network.delayTestUrl || DEFAULT_DELAY_TEST_URL;
    const timeoutMs = config.network.delayTestTimeoutMs || 5000;

    try {
      const res = await this.deps.fetchFn(
        `${this.currentApiBase}/proxies/${encodeURIComponent(proxyName)}/delay?timeout=${timeoutMs}&url=${encodeURIComponent(testUrl)}`,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${this.currentSecret}` },
          signal: AbortSignal.timeout(timeoutMs + 1500),
        },
      );
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        return { delayMs: null, error: `HTTP ${res.status}${body ? `: ${body}` : ''}` };
      }
      const json = (await res.json()) as { delay?: number; message?: string };
      if (typeof json.delay === 'number' && Number.isFinite(json.delay) && json.delay > 0) {
        return { delayMs: json.delay };
      }
      return { delayMs: null, error: json.message || '节点测速无有效延迟' };
    } catch (err) {
      return { delayMs: null, error: err instanceof Error ? err.message : String(err) };
    }
  }

  public async testNodeDelay(
    nodeName: string,
    channelId?: string,
  ): Promise<{ nodeName: string; delayMs: number | null; error?: string }> {
    const res = await this.fetchDelayFromController(nodeName);
    const now = this.deps.nowFn();

    await this.configStore.updateConfig((draft) => {
      const target = draft.clashProxies.find((n) => n.name === nodeName);
      if (target) {
        target.lastDelayMs = res.delayMs;
        target.lastTestedAt = now;
        target.delayError = res.error;
      }
    });

    if (channelId) {
      const internal = this.getOrCreateChannelInternal(channelId);
      internal.frontDelayMs = res.delayMs;
      const ch = this.configStore.getConfig().vpnChannels.find((c) => c.id === channelId);
      if (ch?.chainedResidentialId) {
        const chainRes = await this.fetchDelayFromController(`DSH-EXIT-${channelId}`);
        internal.chainDelayMs = chainRes.delayMs;
      }
      this.emitRuntimeChanged();
    }

    return {
      nodeName,
      delayMs: res.delayMs,
      ...(res.error ? { error: res.error } : {}),
    };
  }

  public async testAllNodesDelay(opts?: {
    subscriptionId?: string;
    limit?: number;
  }): Promise<Array<{ nodeName: string; delayMs: number | null; error?: string }>> {
    const config = this.configStore.getConfig();
    let nodes = config.clashProxies;
    if (opts?.subscriptionId) {
      nodes = nodes.filter((n) => n.subscriptionId === opts.subscriptionId);
    }
    if (opts?.limit && opts.limit > 0) {
      nodes = nodes.slice(0, opts.limit);
    }

    const results: Array<{ nodeName: string; delayMs: number | null; error?: string }> = [];
    const batchSize = 5;
    for (let i = 0; i < nodes.length; i += batchSize) {
      const slice = nodes.slice(i, i + batchSize);
      const batchRes = await Promise.all(
        slice.map(async (node) => {
          const r = await this.fetchDelayFromController(node.name);
          return { nodeName: node.name, delayMs: r.delayMs, ...(r.error ? { error: r.error } : {}) };
        }),
      );
      results.push(...batchRes);
    }

    const now = this.deps.nowFn();
    const resMap = new Map(results.map((r) => [r.nodeName, r]));
    await this.configStore.updateConfig((draft) => {
      for (const n of draft.clashProxies) {
        const hit = resMap.get(n.name);
        if (hit) {
          n.lastDelayMs = hit.delayMs;
          n.lastTestedAt = now;
          n.delayError = hit.error;
        }
      }
    });

    return results;
  }

  // ==================== 5. 4 源公网出口探测与飞行中去重 ====================

  private async runMultiSourceEgressProbe(
    dispatcher: Dispatcher,
    via: string,
  ): Promise<EgressProbeResult> {
    const errors: string[] = [];

    for (const src of this.deps.egressSources) {
      const startAt = this.deps.nowFn();
      try {
        const res = await this.deps.fetchFn(src.url, {
          method: 'GET',
          headers: { 'User-Agent': 'dsh-deck/1.0', Accept: 'application/json' },
          dispatcher,
          signal: AbortSignal.timeout(src.timeoutMs),
        });
        if (!res.ok) {
          errors.push(`${src.id}: HTTP ${res.status}`);
          continue;
        }

        const data = (await res.json()) as Record<string, unknown>;
        if (src.id === 'ipwho.is' && data.success === false) {
          errors.push(`${src.id}: ${String(data.message || 'success=false')}`);
          continue;
        }

        const ip = typeof data.ip === 'string' ? data.ip.trim() : '';
        if (!ip) {
          errors.push(`${src.id}: 响应缺少 ip 字段`);
          continue;
        }

        const connObj =
          typeof data.connection === 'object' && data.connection !== null
            ? (data.connection as Record<string, unknown>)
            : undefined;
        const country =
          typeof data.country === 'string'
            ? data.country
            : typeof data.country_name === 'string'
              ? data.country_name
              : undefined;
        const countryCode =
          typeof data.country_code === 'string' ? data.country_code : undefined;
        const region = typeof data.region === 'string' ? data.region : undefined;
        const city = typeof data.city === 'string' ? data.city : undefined;
        const isp =
          typeof data.isp === 'string'
            ? data.isp
            : typeof connObj?.isp === 'string'
              ? connObj.isp
              : typeof connObj?.org === 'string'
                ? connObj.org
                : typeof data.organization === 'string'
                  ? data.organization
                  : typeof data.org === 'string'
                    ? data.org
                    : undefined;

        const probedAt = this.deps.nowFn();
        return {
          ok: true,
          ip,
          ...(country ? { country } : {}),
          ...(countryCode ? { countryCode } : {}),
          ...(region ? { region } : {}),
          ...(city ? { city } : {}),
          ...(isp ? { isp } : {}),
          source: src.id,
          latencyMs: Math.max(1, probedAt - startAt),
          via,
          probedAt,
        };
      } catch (err) {
        errors.push(`${src.id}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    const probedAt = this.deps.nowFn();
    return {
      ok: false,
      ip: '',
      source: 'none',
      latencyMs: 0,
      via,
      probedAt,
      error: errors.join('; ') || '所有公网出口探测源均失败',
    };
  }

  public async probeChannelEgress(
    channelId: string,
    opts?: { fresh?: boolean },
  ): Promise<EgressProbeResult> {
    const key = `channel:${channelId}`;
    if (!opts?.fresh) {
      const existing = this.probeInFlight.get(key);
      if (existing) return existing;
    }

    const epoch = (this.probeEpochs.get(key) ?? 0) + 1;
    this.probeEpochs.set(key, epoch);

    const promise = (async (): Promise<EgressProbeResult> => {
      const channel = this.configStore.getConfig().vpnChannels.find((c) => c.id === channelId);
      if (!channel) {
        throw new MihomoError('NOT_FOUND', `未找到通道: ${channelId}`);
      }
      const proxyUrl = `http://${channel.listenHost}:${channel.listenPort}`;
      const agent = new ProxyAgent(proxyUrl);
      try {
        const result = await this.runMultiSourceEgressProbe(agent, proxyUrl);
        // 仅当未发生更新世代的新鲜探测覆盖时才更新缓存，避免切点前在途探测倒灌
        if (this.probeEpochs.get(key) === epoch) {
          this.configStore.setChannelEgress(channelId, result);
          this.emitRuntimeChanged();
        }
        return result;
      } finally {
        await agent.close().catch(() => undefined);
      }
    })();

    this.probeInFlight.set(key, promise);
    try {
      return await promise;
    } finally {
      if (this.probeInFlight.get(key) === promise) {
        this.probeInFlight.delete(key);
      }
    }
  }

  public async probeDirectEgress(): Promise<EgressProbeResult> {
    const key = 'direct';
    const existing = this.probeInFlight.get(key);
    if (existing) return existing;

    const promise = (async (): Promise<EgressProbeResult> => {
      const agent = new Agent();
      try {
        const result = await this.runMultiSourceEgressProbe(agent, 'direct');
        this.configStore.setDirectEgress(result);
        return result;
      } finally {
        await agent.close().catch(() => undefined);
      }
    })();

    this.probeInFlight.set(key, promise);
    try {
      return await promise;
    } finally {
      this.probeInFlight.delete(key);
    }
  }

  public async testResidentialProxy(id: string): Promise<{
    ok: boolean;
    latencyMs: number;
    egress?: EgressProbeResult;
    error?: string;
  }> {
    const resProxy = this.configStore.getConfig().residentialProxies.find((r) => r.id === id);
    if (!resProxy) {
      throw new MihomoError('NOT_FOUND', `未找到住宅落地代理: ${id}`);
    }

    let dispatcher: Dispatcher;
    if (resProxy.protocol === 'socks5') {
      const socksUrl = `socks5://${resProxy.host}:${resProxy.port}`;
      dispatcher = new Socks5ProxyAgent(socksUrl, {
        ...(resProxy.username ? { username: resProxy.username } : {}),
        ...(resProxy.password ? { password: resProxy.password } : {}),
        ...(resProxy.skipCertVerify ? { requestTls: { rejectUnauthorized: false } } : {}),
      });
    } else {
      const scheme = resProxy.tls ? 'https' : 'http';
      const uri = `${scheme}://${resProxy.host}:${resProxy.port}`;
      const token =
        resProxy.username || resProxy.password
          ? `Basic ${Buffer.from(`${resProxy.username ?? ''}:${resProxy.password ?? ''}`).toString('base64')}`
          : undefined;
      dispatcher = new ProxyAgent({
        uri,
        ...(token ? { token } : {}),
        ...(resProxy.skipCertVerify
          ? { proxyTls: { rejectUnauthorized: false }, requestTls: { rejectUnauthorized: false } }
          : {}),
      });
    }

    try {
      const egress = await this.runMultiSourceEgressProbe(
        dispatcher,
        `${resProxy.protocol}://${resProxy.host}:${resProxy.port}`,
      );

      await this.configStore.updateConfig((draft) => {
        const target = draft.residentialProxies.find((r) => r.id === id);
        if (target) {
          target.lastEgress = egress;
          target.lastDelayMs = egress.ok ? egress.latencyMs : null;
        }
      });

      return {
        ok: egress.ok,
        latencyMs: egress.latencyMs,
        egress,
        ...(egress.error ? { error: egress.error } : {}),
      };
    } finally {
      await dispatcher.close().catch(() => undefined);
    }
  }

  public async probeAllEgress(): Promise<{
    channelEgress: Record<string, EgressProbeResult>;
    directEgress?: EgressProbeResult;
    collision: IpCollisionState;
  }> {
    const config = this.configStore.getConfig();
    const enabledChannels = config.vpnChannels.filter((c) => c.enabled);
    const channelEgress: Record<string, EgressProbeResult> = {};

    const [directEgress] = await Promise.all([
      this.probeDirectEgress(),
      ...enabledChannels.map(async (ch) => {
        channelEgress[ch.id] = await this.probeChannelEgress(ch.id);
      }),
    ]);

    const collision = this.checkIpCollision();
    this.emit('collision-changed', collision);
    return { channelEgress, directEgress, collision };
  }

  // ==================== 6. 防撞 IP 护栏 ====================

  public checkIpCollision(
    focusChannelId?: string,
    overrideIp?: string,
    extraDirectOwners?: Array<{ id: string; name: string; ip?: string }>,
  ): IpCollisionState {
    const config = this.configStore.getConfig();
    const runtimeState = this.configStore.getRuntimeState();
    const owners: IpOwnerDescriptor[] = [];

    for (const ch of config.vpnChannels) {
      if (!ch.enabled) continue;
      const ip =
        focusChannelId && ch.id === focusChannelId && overrideIp
          ? overrideIp
          : runtimeState.channelEgress[ch.id]?.ok
            ? runtimeState.channelEgress[ch.id].ip
            : '';
      if (ip) {
        owners.push({ id: ch.id, name: ch.name, ip, kind: 'vpn' });
      }
    }

    const directIp = runtimeState.directEgress?.ok ? runtimeState.directEgress.ip : '';
    if (extraDirectOwners && extraDirectOwners.length > 0) {
      for (const d of extraDirectOwners) {
        const ip = d.ip?.trim() || directIp;
        if (ip) owners.push({ id: d.id, name: d.name, ip, kind: 'direct' });
      }
    } else if (directIp) {
      const directInstances = config.instances.filter((i) => i.proxyMode === 'direct');
      if (directInstances.length > 0) {
        for (const inst of directInstances) {
          owners.push({ id: inst.id, name: inst.name, ip: directIp, kind: 'direct' });
        }
      } else {
        owners.push({ id: 'direct', name: '本地直连', ip: directIp, kind: 'direct' });
      }
    }

    return computeIpCollisionState({
      guardMode: config.network.ipCollisionGuard,
      allowSharedDirectIp: config.network.allowSharedDirectIp,
      owners,
      checkedAt: this.deps.nowFn(),
    });
  }

  public async guardChannelBeforeStart(
    channelId: string,
    ignoreCollisionOnce = false,
  ): Promise<{
    allowed: boolean;
    code?: 'IP_COLLISION';
    reason?: string;
    egress?: EgressProbeResult;
    collision: IpCollisionState;
  }> {
    const config = this.configStore.getConfig();
    const channel = config.vpnChannels.find((c) => c.id === channelId);
    if (!channel) {
      throw new MihomoError('NOT_FOUND', `未找到通道: ${channelId}`);
    }

    let egress = this.configStore.getRuntimeState().channelEgress[channelId];
    if (config.network.autoProbeEgressOnStart || !egress?.ok) {
      egress = await this.probeChannelEgress(channelId);
    }

    const collision = this.checkIpCollision(channelId);
    const conflictWithSelf = collision.collisions.find(
      (c) => c.severity === 'conflict' && c.ownerIds.includes(channelId),
    );

    if (conflictWithSelf && config.network.ipCollisionGuard === 'strict' && !ignoreCollisionOnce) {
      const reason = `防撞 IP 严格护栏拦截启动：通道 ${channel.name} 出口 IP (${conflictWithSelf.ip}) 与 [${conflictWithSelf.ownerNames.filter((n) => n !== channel.name).join(', ')}] 冲突`;
      this.configStore.appendDiagnosticLog({
        level: 'error',
        source: 'probe',
        channelId,
        message: reason,
      });
      return {
        allowed: false,
        code: 'IP_COLLISION',
        reason,
        egress,
        collision,
      };
    }

    if (conflictWithSelf && config.network.ipCollisionGuard === 'warn') {
      this.configStore.appendDiagnosticLog({
        level: 'warn',
        source: 'probe',
        channelId,
        message: `启动通道 ${channel.name} 时检测到出口 IP 撞车警告 (${conflictWithSelf.ip})`,
      });
    }

    return { allowed: true, egress, collision };
  }

  // ==================== 7. 备用节点队列与连续故障切备状态机 ====================

  private buildCandidatePool(
    config: AppConfig,
    channel: VpnChannel,
    blacklisted: Record<string, number>,
  ): string[] {
    const now = this.deps.nowFn();
    const nodeMap = new Map(config.clashProxies.map((n) => [n.name, n]));
    const candidates: string[] = [];
    const seen = new Set<string>([channel.selectedNodeName]);

    // 层级 1：显式配置备用队列
    for (const name of channel.fallbackNodeNames) {
      if (!name || seen.has(name) || !nodeMap.has(name)) continue;
      if ((blacklisted[name] ?? 0) > now) continue;
      seen.add(name);
      candidates.push(name);
    }

    // 层级 2：同地区自动备选（按延迟升序排列）
    if (channel.autoRegionFallback) {
      const currentNode = nodeMap.get(channel.selectedNodeName);
      const targetRegion =
        currentNode?.region || inferProxyRegion(channel.selectedNodeName);
      if (targetRegion) {
        const sameRegion = config.clashProxies
          .filter((n) => {
            if (seen.has(n.name)) return false;
            if ((blacklisted[n.name] ?? 0) > now) return false;
            const reg = n.region || inferProxyRegion(n.name);
            if (reg !== targetRegion) return false;
            if (
              typeof n.lastDelayMs === 'number' &&
              n.lastDelayMs > this.deps.failoverTiming.delayThresholdMs
            ) {
              return false;
            }
            return true;
          })
          .sort((a, b) => {
            const da = typeof a.lastDelayMs === 'number' ? a.lastDelayMs : Number.MAX_SAFE_INTEGER;
            const db = typeof b.lastDelayMs === 'number' ? b.lastDelayMs : Number.MAX_SAFE_INTEGER;
            return da - db;
          });
        for (const n of sameRegion) {
          seen.add(n.name);
          candidates.push(n.name);
        }
      }
    }

    return candidates;
  }

  public async selectNonCollidingFallback(channelId: string): Promise<{
    switched: boolean;
    nodeName?: string;
    egress?: EgressProbeResult;
    reason?: string;
  }> {
    const config = this.configStore.getConfig();
    const channel = config.vpnChannels.find((c) => c.id === channelId);
    if (!channel) {
      throw new MihomoError('NOT_FOUND', `未找到通道: ${channelId}`);
    }

    const internal = this.getOrCreateChannelInternal(channelId);
    const candidates = this.buildCandidatePool(config, channel, internal.blacklistedNodes);
    if (candidates.length === 0) {
      return { switched: false, reason: '没有可用的备用节点' };
    }

    const prevNodeName = channel.selectedNodeName;
    const prevEgressRaw = this.configStore.getRuntimeState().channelEgress[channelId];
    const prevEgress = prevEgressRaw ? structuredClone(prevEgressRaw) : undefined;
    const groupName = this.getChannelControlGroupName(config, channel);
    const otherOwnersIpSet = new Set<string>();
    const collisionBefore = this.checkIpCollision();
    for (const [ip, ownerIds] of Object.entries(collisionBefore.ipOwnersMap)) {
      if (ownerIds.some((id) => id !== channelId)) {
        otherOwnersIpSet.add(ip);
      }
    }

    for (const candidate of candidates) {
      try {
        if (this.getStatus().running && channel.enabled) {
          await this.putControllerProxySelection(groupName, candidate);
        }
        await this.configStore.updateConfig((draft) => {
          const t = draft.vpnChannels.find((c) => c.id === channelId);
          if (t) t.selectedNodeName = candidate;
        });

        const egress = await this.probeChannelEgress(channelId, { fresh: true });
        if (!egress.ok || !egress.ip) {
          continue;
        }
        if (otherOwnersIpSet.has(egress.ip)) {
          continue;
        }

        internal.lastSwitchedAt = this.deps.nowFn();
        internal.lastSwitchReason = 'non_colliding_fallback';
        internal.consecutiveFailures = 0;
        internal.failoverState = 'healthy';
        this.emitRuntimeChanged();
        return { switched: true, nodeName: candidate, egress };
      } catch {
        // 尝试下一个候选
      }
    }

    // 全部撞 IP 或不可用 -> 回滚并恢复原出口快照
    if (prevNodeName) {
      if (this.getStatus().running && channel.enabled) {
        await this.putControllerProxySelection(groupName, prevNodeName).catch(() => undefined);
      }
      await this.configStore.updateConfig((draft) => {
        const t = draft.vpnChannels.find((c) => c.id === channelId);
        if (t) t.selectedNodeName = prevNodeName;
      });
    }
    this.restoreChannelEgressSnapshot(channel, prevEgress);
    this.emitRuntimeChanged();

    return { switched: false, reason: '所有备用节点均不可用或存在出口 IP 冲突' };
  }

  public reportChannelSuccess(channelId: string): void {
    const internal = this.getOrCreateChannelInternal(channelId);
    const changed =
      internal.consecutiveFailures !== 0 ||
      internal.failoverState !== 'healthy' ||
      internal.degradedUntil !== 0;
    internal.consecutiveFailures = 0;
    internal.failoverState = 'healthy';
    internal.degradedUntil = 0;
    if (changed) {
      this.emitRuntimeChanged();
    }
  }

  public async reportChannelNetworkFailure(channelId: string, err: unknown): Promise<boolean> {
    if (!isProxyTransportFailure(err)) {
      return false;
    }

    const config = this.configStore.getConfig();
    const channel = config.vpnChannels.find((c) => c.id === channelId);
    if (!channel) return false;

    const internal = this.getOrCreateChannelInternal(channelId);
    const now = this.deps.nowFn();
    if (internal.failoverState === 'switching') {
      return false;
    }
    if (internal.failoverState === 'degraded' && now < internal.degradedUntil) {
      return false;
    }

    internal.consecutiveFailures += 1;
    const threshold = Math.max(1, channel.failoverThreshold || DEFAULT_FAILOVER_THRESHOLD);

    this.configStore.appendDiagnosticLog({
      level: 'warn',
      source: 'vpn',
      channelId,
      message: `通道 ${channel.name} 代理传输失败 (${internal.consecutiveFailures}/${threshold})`,
      detail: err instanceof Error ? err.message : String(err),
    });
    this.emitRuntimeChanged();

    if (channel.autoFailoverEnabled && internal.consecutiveFailures >= threshold) {
      const res = await this.triggerChannelFailover(channelId, 'network_failure');
      return res.switched;
    }
    return false;
  }

  public async triggerChannelFailover(
    channelId: string,
    reason = 'manual',
  ): Promise<{ switched: boolean; newNode?: string; reason?: string }> {
    const internal = this.getOrCreateChannelInternal(channelId);
    if (internal.switchingPromise) {
      return internal.switchingPromise;
    }

    const now = this.deps.nowFn();
    if (
      reason !== 'manual' &&
      internal.failoverState === 'degraded' &&
      now < internal.degradedUntil
    ) {
      return { switched: false, reason: '通道处于降级退避冷却期内' };
    }
    if (
      reason !== 'manual' &&
      internal.lastSwitchedAt !== undefined &&
      now - internal.lastSwitchedAt < this.deps.failoverTiming.minSwitchIntervalMs
    ) {
      return { switched: false, reason: '处于最小切备冷却间隔内' };
    }

    const runFailover = async (): Promise<{
      switched: boolean;
      newNode?: string;
      reason?: string;
    }> => {
      const config = this.configStore.getConfig();
      const channel = config.vpnChannels.find((c) => c.id === channelId);
      if (!channel) {
        return { switched: false, reason: `未找到通道: ${channelId}` };
      }

      const prevNode = channel.selectedNodeName;
      const prevEgressRaw = this.configStore.getRuntimeState().channelEgress[channelId];
      const prevEgress = prevEgressRaw ? structuredClone(prevEgressRaw) : undefined;
      internal.failoverState = 'switching';
      if (prevNode) {
        internal.blacklistedNodes[prevNode] =
          this.deps.nowFn() + this.deps.failoverTiming.nodeCooldownMs;
      }
      this.emitRuntimeChanged();

      const candidates = this.buildCandidatePool(config, channel, internal.blacklistedNodes);
      const groupName = this.getChannelControlGroupName(config, channel);
      const isStrict = config.network.ipCollisionGuard === 'strict';

      for (const candidate of candidates) {
        try {
          if (this.getStatus().running && channel.enabled) {
            const delayRes = await this.fetchDelayFromController(candidate);
            if (delayRes.delayMs === null) {
              continue;
            }
            await this.putControllerProxySelection(groupName, candidate);
          }

          await this.configStore.updateConfig((draft) => {
            const t = draft.vpnChannels.find((c) => c.id === channelId);
            if (t) t.selectedNodeName = candidate;
          });

          const egress = await this.probeChannelEgress(channelId, { fresh: true });
          if (!egress.ok) {
            continue;
          }

          if (isStrict) {
            const collision = this.checkIpCollision(channelId);
            const hasConflict = collision.collisions.some(
              (c) => c.severity === 'conflict' && c.ownerIds.includes(channelId),
            );
            if (hasConflict) {
              continue;
            }
          }

          internal.failoverState = 'healthy';
          internal.consecutiveFailures = 0;
          internal.degradedUntil = 0;
          internal.lastSwitchedAt = this.deps.nowFn();
          internal.lastSwitchReason = `${reason}: ${prevNode} -> ${candidate}`;

          this.configStore.appendDiagnosticLog({
            level: 'info',
            source: 'vpn',
            channelId,
            message: `通道 ${channel.name} 已自动切换至健康备用节点 ${candidate}`,
            detail: `原节点: ${prevNode}, 出口 IP: ${egress.ip}`,
          });
          this.emitRuntimeChanged();
          return { switched: true, newNode: candidate };
        } catch {
          // 当前候选验证失败，尝试下一个
        }
      }

      // 全部候选失败：回滚至原节点与原出口缓存快照并进入 degraded 退避状态
      if (prevNode) {
        if (this.getStatus().running && channel.enabled) {
          await this.putControllerProxySelection(groupName, prevNode).catch(() => undefined);
        }
        await this.configStore.updateConfig((draft) => {
          const t = draft.vpnChannels.find((c) => c.id === channelId);
          if (t) t.selectedNodeName = prevNode;
        });
      }
      this.restoreChannelEgressSnapshot(channel, prevEgress);

      internal.failoverState = 'degraded';
      internal.degradedUntil =
        this.deps.nowFn() + this.deps.failoverTiming.degradedBackoffMs;
      this.configStore.appendDiagnosticLog({
        level: 'error',
        source: 'vpn',
        channelId,
        message: `通道 ${channel.name} 无可用健康备用节点，已进入退避降级状态`,
      });
      this.emitRuntimeChanged();
      return { switched: false, reason: '无可用健康备用节点' };
    };

    const p = runFailover();
    internal.switchingPromise = p;
    try {
      return await p;
    } finally {
      internal.switchingPromise = null;
    }
  }

  public startPeriodicEgressProbe(): void {
    this.stopPeriodicEgressProbe();
    const sec = this.configStore.getConfig().network.periodicEgressProbeSec;
    if (!sec || sec <= 0) return;

    const intervalMs = Math.max(10_000, sec * 1000);
    this.periodicProbeTimer = setInterval(() => {
      if (!this.getStatus().running) return;
      const cfg = this.configStore.getConfig();
      for (const ch of cfg.vpnChannels) {
        if (!ch.enabled || !ch.autoFailoverEnabled) continue;
        void this.probeChannelEgress(ch.id)
          .then((res) => {
            if (res.ok) {
              this.reportChannelSuccess(ch.id);
            } else {
              return this.reportChannelNetworkFailure(ch.id, {
                code: 'ETIMEDOUT',
                isProxyFailure: true,
                message: res.error || '周期出口探活失败',
              });
            }
            return undefined;
          })
          .catch(() => undefined);
      }
    }, intervalMs);
    this.periodicProbeTimer.unref?.();
  }

  public stopPeriodicEgressProbe(): void {
    if (this.periodicProbeTimer) {
      clearInterval(this.periodicProbeTimer);
      this.periodicProbeTimer = null;
    }
  }

  public async dispose(): Promise<void> {
    this.stopPeriodicEgressProbe();
    await this.stop();
    this.removeAllListeners();
  }
}
