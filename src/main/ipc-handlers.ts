/**
 * DSH Deck 主进程 IPC 白名单处理器与严格输入校验（M5）
 *
 * - 编译期强制穷举 src/shared/ipc.ts 全部 56 个 invoke 通道
 * - 校验发送者来源窗口/帧 URL，阻止未授权来源或非白名单通道调用
 * - 全面拦截控制字符、原型污染键、非法代理主机名、越界端口与非法枚举
 * - 视图层对 API Key 与住宅落地代理密码严格脱敏；错误响应统一归一化与密钥清洗
 */
import { randomUUID } from 'node:crypto';
import net from 'node:net';
import type { IpcMain, IpcMainInvokeEvent } from 'electron';
import {
  IPC_INVOKE_CHANNELS,
  type IpcErrorCode,
  type IpcInvokeArgs,
  type IpcInvokeChannel,
  type IpcInvokeReturn,
  type IpcResult,
} from '../shared/ipc';
import type {
  AppConfig,
  ClashProxy,
  ClashProxyNode,
  CreateInstanceInput,
  DshDetectResult,
  DshInstanceRuntime,
  FileDialogOptions,
  FullOverviewPayload,
  GeneralSettings,
  KeyRuntimeState,
  KeyScheduleMode,
  LogFilter,
  NetworkSettings,
  PathSettings,
  ResidentialProxy,
  ResidentialProxyView,
  StateTickPayload,
  SubscriptionSource,
  SyncSelectionRequest,
  UpdateInstanceInput,
  UsageSeriesBucket,
  UsageTimeRange,
  VpnChannel,
} from '../shared/types';
import type { ConfigStore } from './config-store';
import { DshManagerError, type DshManager } from './dsh-manager';
import type { GatewayManager } from './gateway-manager';
import { MihomoError, type MihomoManager, type MihomoVariant } from './mihomo-manager';
import {
  buildClashProxyNodes,
  fetchAndDecodeSubscription,
  importLocalProxyClientNodes,
  parseShareLinks,
  parseYamlNodes,
  VpnParseError,
} from './vpn-parser';

const SINGLE_LINE_CTRL_RE = /[\x00-\x1f\x7f]/;
const MULTI_LINE_CTRL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
const PCT_CTRL_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i;
const NUMERIC_DOTTED_HOST_RE = /^\d+(?:\.\d+)+$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const VALID_EXT_RE = /^(?:\*|[a-zA-Z0-9]{1,16})$/;
const VALID_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const DANGEROUS_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const VALID_IPC_ERROR_CODES = new Set<IpcErrorCode>([
  'VALIDATION_ERROR',
  'NOT_FOUND',
  'CONFLICT',
  'IP_COLLISION',
  'MIHOMO_ERROR',
  'DSH_ERROR',
  'GATEWAY_ERROR',
  'NETWORK_ERROR',
  'FORBIDDEN_CHANNEL',
  'INTERNAL_ERROR',
]);

export class IpcValidationError extends Error {
  public readonly code: IpcErrorCode = 'VALIDATION_ERROR';
  public readonly details?: unknown;

  constructor(message: string, details?: unknown) {
    super(message);
    this.name = 'IpcValidationError';
    this.details = details;
  }
}

export interface IpcHandlerDeps {
  ipcMain: Pick<IpcMain, 'handle' | 'removeHandler'>;
  configStore: ConfigStore;
  mihomoManager: MihomoManager;
  gatewayManager: GatewayManager;
  dshManager: DshManager;
  verifySender?: (event: IpcMainInvokeEvent) => boolean;
  selectFileOrDirectory: (opts: FileDialogOptions) => Promise<{ canceled: boolean; paths: string[] }>;
  copyText: (text: string) => { copied: boolean };
  getAppInfo: () => { version: string; electron: string; node: string; dataDir: string };
  onSettingsApplied?: (prev: AppConfig, next: AppConfig) => void | Promise<void>;
  onInstanceStartedByDeck?: (instanceId: string) => void;
  onInstanceStoppedByDeck?: (instanceId: string) => void;
  onSyncCompleted?: () => void;
  onStateTickNeeded?: () => void;
  onFullStateNeeded?: () => void;
}

type IpcHandlerTable = {
  [K in IpcInvokeChannel]: (
    event: IpcMainInvokeEvent,
    ...args: IpcInvokeArgs<K>
  ) => Promise<IpcInvokeReturn<K>>;
};

// ==================== 输入清洗与严格校验 ====================

export function stripDangerousKeys<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => stripDangerousKeys(item)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (DANGEROUS_PROTO_KEYS.has(k)) continue;
      out[k] = stripDangerousKeys(v);
    }
    return out as T;
  }
  return value;
}

function assertPlainObject(val: unknown, label: string): Record<string, unknown> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw new IpcValidationError(`${label} 必须是有效的对象`);
  }
  const proto = Object.getPrototypeOf(val);
  if (proto !== Object.prototype && proto !== null) {
    throw new IpcValidationError(`${label} 包含不受支持的对象原型`);
  }
  for (const key of Object.keys(val)) {
    if (DANGEROUS_PROTO_KEYS.has(key)) {
      throw new IpcValidationError(`${label} 包含非法键名: ${key}`);
    }
  }
  return stripDangerousKeys(val as Record<string, unknown>);
}

function assertSingleLineString(
  val: unknown,
  label: string,
  opts?: { required?: boolean; maxLen?: number },
): string {
  if (typeof val !== 'string') {
    if (!opts?.required && val === undefined) return '';
    throw new IpcValidationError(`${label} 必须是字符串`);
  }
  if (SINGLE_LINE_CTRL_RE.test(val)) {
    throw new IpcValidationError(`${label} 包含非法控制字符或换行符`);
  }
  const trimmed = val.trim();
  if (opts?.required && !trimmed) {
    throw new IpcValidationError(`${label} 不能为空`);
  }
  const maxLen = opts?.maxLen ?? 4096;
  if (trimmed.length > maxLen) {
    throw new IpcValidationError(`${label} 长度超出限制（最大 ${maxLen} 字符）`);
  }
  return trimmed;
}

function assertMultiLineString(
  val: unknown,
  label: string,
  opts?: { required?: boolean; maxLen?: number },
): string {
  if (typeof val !== 'string') {
    if (!opts?.required && val === undefined) return '';
    throw new IpcValidationError(`${label} 必须是字符串`);
  }
  if (MULTI_LINE_CTRL_RE.test(val)) {
    throw new IpcValidationError(`${label} 包含非法控制字符`);
  }
  const maxLen = opts?.maxLen ?? 2 * 1024 * 1024;
  if (val.length > maxLen) {
    throw new IpcValidationError(`${label} 内容超出最大长度限制`);
  }
  if (opts?.required && !val.trim()) {
    throw new IpcValidationError(`${label} 不能为空`);
  }
  return val;
}

function assertIntInRange(val: unknown, label: string, min: number, max: number): number {
  if (typeof val !== 'number' || !Number.isInteger(val) || val < min || val > max) {
    throw new IpcValidationError(`${label} 必须是 ${min}-${max} 范围内的整数`);
  }
  return val;
}

function assertEnum<T extends string>(val: unknown, label: string, allowed: readonly T[]): T {
  if (typeof val !== 'string' || !allowed.includes(val as T)) {
    throw new IpcValidationError(`${label} 值无效，允许范围：${allowed.join(', ')}`);
  }
  return val as T;
}

function assertBoolean(val: unknown, label: string): boolean {
  if (typeof val !== 'boolean') {
    throw new IpcValidationError(`${label} 必须是布尔值`);
  }
  return val;
}

function assertOptionalBoolean(val: unknown, label: string, defaultValue: boolean): boolean {
  if (val === undefined) {
    return defaultValue;
  }
  return assertBoolean(val, label);
}

function assertHttpOrHttpsUrl(val: unknown, label: string, allowEmpty = false): string {
  const s = assertSingleLineString(val, label, { required: !allowEmpty, maxLen: 8192 });
  if (!s && allowEmpty) return '';
  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    throw new IpcValidationError(`${label} 不是合法的 URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new IpcValidationError(`${label} 仅支持 http 或 https 协议`);
  }
  return s;
}

function assertProxyUrlString(val: unknown, label: string, allowEmpty = false): string {
  const s = assertSingleLineString(val, label, { required: !allowEmpty, maxLen: 2048 });
  if (!s && allowEmpty) return '';
  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    throw new IpcValidationError(`${label} 不是合法的代理地址 URL`);
  }
  if (!['http:', 'https:', 'socks5:', 'socks:'].includes(parsed.protocol)) {
    throw new IpcValidationError(`${label} 仅支持 http/https/socks5 协议`);
  }
  return s;
}

/**
 * 与 vpn-parser.ts:194-219 等价的住宅/通道主机校验（防止控制字符、非法 IP 与 URL 注入）
 */
export function assertValidProxyHost(rawHost: unknown, label = '代理主机地址'): string {
  const raw = assertSingleLineString(rawHost, label, { required: true, maxLen: 255 });
  if (/\s/.test(raw) || PCT_CTRL_RE.test(raw)) {
    throw new IpcValidationError(`${label} 包含空白或非法控制编码`);
  }
  if (raw.includes('://') || raw.includes('/') || raw.includes('\\') || raw.includes('@')) {
    throw new IpcValidationError(`${label} 只能填写主机名或 IP，不能包含协议、路径或用户信息`);
  }
  if (raw.startsWith('[')) {
    if (!raw.endsWith(']')) {
      throw new IpcValidationError(`${label} 的 IPv6 格式缺少右括号 "]"`);
    }
    const inner = raw.slice(1, -1).trim();
    if (!net.isIPv6(inner)) {
      throw new IpcValidationError(`${label} 不是合法的 IPv6 地址`);
    }
    return inner;
  }
  if (raw.includes(':')) {
    if (!net.isIPv6(raw)) {
      throw new IpcValidationError(`${label} 不是合法的 IPv6 地址`);
    }
    return raw;
  }
  if (NUMERIC_DOTTED_HOST_RE.test(raw)) {
    if (!net.isIPv4(raw)) {
      throw new IpcValidationError(`${label} 不是合法的 IPv4 地址`);
    }
    return raw;
  }
  if (raw.length > 253) {
    throw new IpcValidationError(`${label} 域名长度超出 253 字符`);
  }
  const labels = raw.split('.');
  for (const part of labels) {
    if (!part || !DOMAIN_LABEL_RE.test(part)) {
      throw new IpcValidationError(`${label} 包含非法主机名字符`);
    }
  }
  return raw;
}

export function sanitizeSecretText(text: string, secrets: string[]): string {
  let out = text;
  // 按长度降序替换，防止短密钥先命中导致长密钥残留局部前缀/后缀
  const uniqueSorted = Array.from(
    new Set(secrets.map((s) => s.trim()).filter((s) => s.length >= 3)),
  ).sort((a, b) => b.length - a.length);
  for (const trimmed of uniqueSorted) {
    out = out.split(trimmed).join('[已脱敏]');
  }
  out = out.replace(/([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)@/gi, '$1[已脱敏]@');
  return out.replace(/Bearer\s+[A-Za-z0-9._\-+/=]{3,}/gi, 'Bearer [已脱敏]');
}

function collectSecrets(configStore: ConfigStore): string[] {
  try {
    const cfg = configStore.getConfig();
    const secrets: string[] = [];
    for (const k of cfg.keys) {
      if (k.key) secrets.push(k.key);
    }
    for (const r of cfg.residentialProxies) {
      if (r.password) secrets.push(r.password);
    }
    return secrets;
  } catch {
    return [];
  }
}

function collectTransientSecrets(channel: IpcInvokeChannel, args: unknown[]): string[] {
  const out: string[] = [];
  const first = args[0];
  if (!first || typeof first !== 'object' || Array.isArray(first)) {
    return out;
  }
  const obj = first as Record<string, unknown>;
  if (channel === 'residential:upsert' && typeof obj.password === 'string' && obj.password.trim()) {
    out.push(obj.password.trim());
  }
  if (channel === 'key:upsert' && typeof obj.key === 'string' && obj.key.trim()) {
    out.push(obj.key.trim());
  }
  return out;
}

export function mapErrorToIpc(err: unknown, secrets: string[]): { code: IpcErrorCode; message: string; details?: unknown } {
  let code: IpcErrorCode = 'INTERNAL_ERROR';
  let message = err instanceof Error ? err.message : String(err);
  let details: unknown;

  if (err instanceof IpcValidationError || err instanceof VpnParseError) {
    code = 'VALIDATION_ERROR';
    details = err instanceof IpcValidationError ? err.details : { scheme: err.scheme };
  } else if (err instanceof DshManagerError) {
    code = VALID_IPC_ERROR_CODES.has(err.code) ? err.code : 'DSH_ERROR';
    details = err.details;
  } else if (err instanceof MihomoError) {
    code = VALID_IPC_ERROR_CODES.has(err.code as IpcErrorCode)
      ? (err.code as IpcErrorCode)
      : 'MIHOMO_ERROR';
    details = err.details;
  } else if (err instanceof Error) {
    if (message.includes('不存在') || message.includes('未找到')) {
      code = 'NOT_FOUND';
    } else if (
      message.includes('不能为空') ||
      message.includes('格式无效') ||
      message.includes('必须使用') ||
      message.includes('超出') ||
      message.includes('无效')
    ) {
      code = 'VALIDATION_ERROR';
    }
  }

  return {
    code,
    message: sanitizeSecretText(message || '未知内部错误', secrets),
    ...(details !== undefined ? { details } : {}),
  };
}

// ==================== 视图脱敏与状态聚合 ====================

export function toResidentialProxyView(proxy: ResidentialProxy): ResidentialProxyView {
  const { password, ...rest } = proxy;
  return {
    ...structuredClone(rest),
    hasPassword: Boolean(password && password.length > 0),
  };
}

export function mergeInstanceGatewayRuntimes(
  dshManager: DshManager,
  gatewayManager: GatewayManager,
): Record<string, DshInstanceRuntime> {
  const runtimes = dshManager.getInstanceRuntimes();
  for (const [instanceId, rt] of Object.entries(runtimes)) {
    const gw = gatewayManager.getInstanceGatewayStatus(instanceId);
    rt.gatewayListening = gw.gatewayListening;
    if (gw.gatewayBaseUrl) {
      rt.gatewayBaseUrl = gw.gatewayBaseUrl;
    }
    rt.gatewayError = gw.gatewayError;
    rt.activeKeyId = gw.activeKeyId;
  }
  return runtimes;
}

export function buildStateTickPayload(deps: {
  configStore: ConfigStore;
  mihomoManager: MihomoManager;
  gatewayManager: GatewayManager;
  dshManager: DshManager;
}): StateTickPayload {
  const cfg = deps.configStore.getConfig();
  const keyRuntimes: Record<string, KeyRuntimeState> = {};
  for (const keyView of deps.gatewayManager.listKeyViews()) {
    keyRuntimes[keyView.id] = keyView.runtime;
  }
  // 补齐配置中可能尚未同步到视图的 Key
  const rawRt = deps.configStore.getRuntimeState().keys;
  for (const k of cfg.keys) {
    if (!keyRuntimes[k.id] && rawRt[k.id]) {
      keyRuntimes[k.id] = structuredClone(rawRt[k.id]);
    }
  }

  return {
    instanceRuntimes: mergeInstanceGatewayRuntimes(deps.dshManager, deps.gatewayManager),
    channelRuntimes: deps.mihomoManager.getChannelRuntimes(),
    keyRuntimes,
    mihomo: deps.mihomoManager.getStatus(),
    ipCollision: deps.mihomoManager.checkIpCollision(),
    timestamp: Date.now(),
  };
}

export async function buildFullOverviewPayload(deps: {
  configStore: ConfigStore;
  mihomoManager: MihomoManager;
  gatewayManager: GatewayManager;
  dshManager: DshManager;
  cachedDshDetect?: DshDetectResult | null;
  refreshDshDetect?: boolean;
}): Promise<FullOverviewPayload> {
  const cfg = deps.configStore.getConfig();
  const dshDetect =
    deps.refreshDshDetect || !deps.cachedDshDetect
      ? await deps.dshManager.detectDshInstallation()
      : deps.cachedDshDetect;

  return {
    general: structuredClone(cfg.general),
    paths: structuredClone(cfg.paths),
    network: structuredClone(cfg.network),
    instances: structuredClone(cfg.instances),
    vpnChannels: structuredClone(cfg.vpnChannels),
    subscriptions: structuredClone(cfg.subscriptions),
    clashProxies: structuredClone(cfg.clashProxies),
    residentialProxies: cfg.residentialProxies.map(toResidentialProxyView),
    providers: structuredClone(cfg.providers),
    keys: deps.gatewayManager.listKeyViews(),
    instanceRuntimes: mergeInstanceGatewayRuntimes(deps.dshManager, deps.gatewayManager),
    channelRuntimes: deps.mihomoManager.getChannelRuntimes(),
    mihomo: deps.mihomoManager.getStatus(),
    dshDetect,
    ipCollision: deps.mihomoManager.checkIpCollision(),
    recentLogs: deps.gatewayManager.queryDiagnosticLogs({ limit: 200 }),
    timestamp: Date.now(),
  };
}

// ==================== 节点池持久化辅助 ====================

export function resolveUniquePoolProxies(
  proxies: ClashProxy[],
  existingNames: Iterable<string>,
): ClashProxy[] {
  const usedNames = new Set(existingNames);
  return proxies.map((proxy) => {
    const rawName = (proxy.name || 'Proxy').trim() || 'Proxy';
    let finalName = rawName;
    if (usedNames.has(finalName)) {
      const baseName = rawName.replace(/ #\d+$/, '').trim() || rawName;
      let n = 2;
      while (usedNames.has(`${baseName} #${n}`)) {
        n += 1;
      }
      finalName = `${baseName} #${n}`;
    }
    usedNames.add(finalName);
    return finalName === proxy.name ? proxy : { ...proxy, name: finalName };
  });
}

async function saveParsedNodesToPool(
  configStore: ConfigStore,
  proxies: Parameters<typeof buildClashProxyNodes>[0],
  source: ClashProxyNode['source'],
  subscriptionId?: string,
): Promise<ClashProxyNode[]> {
  if (proxies.length === 0) {
    return [];
  }
  let added: ClashProxyNode[] = [];
  await configStore.updateConfig((draft) => {
    const existingNames = draft.clashProxies.map((n) => n.name);
    const resolved = resolveUniquePoolProxies(proxies, existingNames);
    added = buildClashProxyNodes(resolved, source, {
      subscriptionId,
    });
    draft.clashProxies.push(...added);
  });
  return added;
}

function cleanupOrphanChannelReferences(draft: AppConfig): void {
  const validNodeNames = new Set(draft.clashProxies.map((n) => n.name));
  const validResidentialIds = new Set(draft.residentialProxies.map((r) => r.id));

  for (const ch of draft.vpnChannels) {
    if (ch.selectedNodeName && !validNodeNames.has(ch.selectedNodeName)) {
      ch.selectedNodeName = '';
    }
    ch.fallbackNodeNames = ch.fallbackNodeNames.filter((name) => validNodeNames.has(name));
    if (ch.chainedResidentialId && !validResidentialIds.has(ch.chainedResidentialId)) {
      ch.chainedResidentialId = undefined;
    }
  }
}

// ==================== 主注册函数 ====================

export function registerIpcHandlers(deps: IpcHandlerDeps): {
  dispose(): void;
  getCachedDshDetect(): DshDetectResult | null;
  refreshDshDetectCache(): Promise<DshDetectResult>;
} {
  let cachedDshDetect: DshDetectResult | null = null;

  const refreshDshDetectCache = async (): Promise<DshDetectResult> => {
    cachedDshDetect = await deps.dshManager.detectDshInstallation();
    return cachedDshDetect;
  };

  const syncMihomoIfActive = async (): Promise<void> => {
    if (deps.mihomoManager.getStatus().running) {
      try {
        await deps.mihomoManager.syncConfigAndReload();
      } catch {
        // 通道/节点配置已安全落盘，重载异常记录到日志但不覆盖配置保存成功
      }
    }
  };

  const handlers: IpcHandlerTable = {
    // ---- 总览与通用设置（5 个） ----
    'app:getOverview': async () => {
      const overview = await buildFullOverviewPayload({
        configStore: deps.configStore,
        mihomoManager: deps.mihomoManager,
        gatewayManager: deps.gatewayManager,
        dshManager: deps.dshManager,
        cachedDshDetect,
        refreshDshDetect: !cachedDshDetect,
      });
      cachedDshDetect = overview.dshDetect;
      return overview;
    },

    'app:updateSettings': async (_event, rawPatch) => {
      const patch = assertPlainObject(rawPatch, '设置更新载荷');
      const prevConfig = deps.configStore.getConfig();

      const nextConfig = await deps.configStore.updateConfig((draft) => {
        if (patch.general !== undefined) {
          const g = assertPlainObject(patch.general, '常规设置');
          if (g.theme !== undefined) {
            draft.general.theme = assertEnum(g.theme, '主题模式', ['system', 'dark', 'light']);
          }
          if (g.closeToTray !== undefined) {
            if (typeof g.closeToTray !== 'boolean') {
              throw new IpcValidationError('closeToTray 必须是布尔值');
            }
            draft.general.closeToTray = g.closeToTray;
          }
          if (g.launchAtStartup !== undefined) {
            if (typeof g.launchAtStartup !== 'boolean') {
              throw new IpcValidationError('launchAtStartup 必须是布尔值');
            }
            draft.general.launchAtStartup = g.launchAtStartup;
          }
          if (g.language !== undefined) {
            draft.general.language = assertEnum(g.language, '界面语言', ['zh-CN']);
          }
          if (g.autoStartInstancesOnLaunch !== undefined) {
            if (typeof g.autoStartInstancesOnLaunch !== 'boolean') {
              throw new IpcValidationError('autoStartInstancesOnLaunch 必须是布尔值');
            }
            draft.general.autoStartInstancesOnLaunch = g.autoStartInstancesOnLaunch;
          }
          if (g.maxLogEntries !== undefined) {
            draft.general.maxLogEntries = assertIntInRange(g.maxLogEntries, '日志上限', 10, 10000);
          }
        }

        if (patch.paths !== undefined) {
          const p = assertPlainObject(patch.paths, '路径设置');
          if (p.dshExe !== undefined) {
            draft.paths.dshExe = assertSingleLineString(p.dshExe, 'DSH 可执行文件路径');
          }
          if (p.primaryDshHome !== undefined) {
            draft.paths.primaryDshHome = assertSingleLineString(p.primaryDshHome, '主端配置目录');
          }
          if (p.primaryUserDataDir !== undefined) {
            draft.paths.primaryUserDataDir = assertSingleLineString(
              p.primaryUserDataDir,
              '主端用户数据目录',
            );
          }
          if (p.mihomoExe !== undefined) {
            draft.paths.mihomoExe = assertSingleLineString(p.mihomoExe, 'Mihomo 内核路径');
          }
          if (p.autoDetectDsh !== undefined) {
            if (typeof p.autoDetectDsh !== 'boolean') {
              throw new IpcValidationError('autoDetectDsh 必须是布尔值');
            }
            draft.paths.autoDetectDsh = p.autoDetectDsh;
          }
          if (p.autoDetectMihomo !== undefined) {
            if (typeof p.autoDetectMihomo !== 'boolean') {
              throw new IpcValidationError('autoDetectMihomo 必须是布尔值');
            }
            draft.paths.autoDetectMihomo = p.autoDetectMihomo;
          }
        }

        if (patch.network !== undefined) {
          const n = assertPlainObject(patch.network, '网络设置');
          if (n.mihomoApiHost !== undefined) {
            draft.network.mihomoApiHost = assertValidProxyHost(n.mihomoApiHost, 'Mihomo API 主机');
          }
          if (n.mihomoApiPort !== undefined) {
            draft.network.mihomoApiPort = assertIntInRange(n.mihomoApiPort, 'Mihomo API 端口', 1024, 65535);
          }
          if (n.mihomoIsolationMode !== undefined) {
            draft.network.mihomoIsolationMode = assertEnum(n.mihomoIsolationMode, '隔离模式', [
              'single_core',
              'per_channel',
            ]);
          }
          if (n.githubMirrorPrefix !== undefined) {
            draft.network.githubMirrorPrefix = assertHttpOrHttpsUrl(
              n.githubMirrorPrefix,
              'GitHub 镜像前缀',
              true,
            );
          }
          if (n.subscriptionProxyChannelId !== undefined) {
            draft.network.subscriptionProxyChannelId = assertSingleLineString(
              n.subscriptionProxyChannelId,
              '订阅默认代理通道',
              { maxLen: 128 },
            );
          }
          if (n.ipCollisionGuard !== undefined) {
            draft.network.ipCollisionGuard = assertEnum(n.ipCollisionGuard, '防撞 IP 护栏模式', [
              'warn',
              'strict',
            ]);
          }
          if (n.allowSharedDirectIp !== undefined) {
            if (typeof n.allowSharedDirectIp !== 'boolean') {
              throw new IpcValidationError('allowSharedDirectIp 必须是布尔值');
            }
            draft.network.allowSharedDirectIp = n.allowSharedDirectIp;
          }
          if (n.autoProbeEgressOnStart !== undefined) {
            if (typeof n.autoProbeEgressOnStart !== 'boolean') {
              throw new IpcValidationError('autoProbeEgressOnStart 必须是布尔值');
            }
            draft.network.autoProbeEgressOnStart = n.autoProbeEgressOnStart;
          }
          if (n.periodicEgressProbeSec !== undefined) {
            const sec = assertIntInRange(n.periodicEgressProbeSec, '周期出口探测间隔(秒)', 0, 86400);
            if (sec !== 0 && sec < 10) {
              throw new IpcValidationError('周期出口探测间隔需为 0（关闭）或不少于 10 秒');
            }
            draft.network.periodicEgressProbeSec = sec;
          }
          if (n.delayTestUrl !== undefined) {
            draft.network.delayTestUrl = assertHttpOrHttpsUrl(n.delayTestUrl, '测速目标 URL');
          }
          if (n.delayTestTimeoutMs !== undefined) {
            draft.network.delayTestTimeoutMs = assertIntInRange(
              n.delayTestTimeoutMs,
              '测速超时(ms)',
              500,
              60000,
            );
          }
          if (n.gatewayRetryOnBusySse !== undefined) {
            if (typeof n.gatewayRetryOnBusySse !== 'boolean') {
              throw new IpcValidationError('gatewayRetryOnBusySse 必须是布尔值');
            }
            draft.network.gatewayRetryOnBusySse = n.gatewayRetryOnBusySse;
          }
          if (n.gatewayRetryOnHttpTransient !== undefined) {
            if (typeof n.gatewayRetryOnHttpTransient !== 'boolean') {
              throw new IpcValidationError('gatewayRetryOnHttpTransient 必须是布尔值');
            }
            draft.network.gatewayRetryOnHttpTransient = n.gatewayRetryOnHttpTransient;
          }
          if (n.gatewayRetryMaxAttempts !== undefined) {
            draft.network.gatewayRetryMaxAttempts = assertIntInRange(
              n.gatewayRetryMaxAttempts,
              '网关重连最大次数',
              0,
              100,
            );
          }
          if (n.gatewayRetryInitialDelayMs !== undefined) {
            draft.network.gatewayRetryInitialDelayMs = assertIntInRange(
              n.gatewayRetryInitialDelayMs,
              '网关重连初始间隔(ms)',
              50,
              10000,
            );
          }
          if (n.gatewayRetryMaxDelayMs !== undefined) {
            draft.network.gatewayRetryMaxDelayMs = assertIntInRange(
              n.gatewayRetryMaxDelayMs,
              '网关重连最大间隔(ms)',
              100,
              30000,
            );
          }
          if (draft.network.gatewayRetryInitialDelayMs > draft.network.gatewayRetryMaxDelayMs) {
            throw new IpcValidationError('网关重连初始间隔不能大于最大间隔');
          }
          if (n.dshRetryMaxRetries !== undefined) {
            draft.network.dshRetryMaxRetries = assertIntInRange(
              n.dshRetryMaxRetries,
              'DSH 原生重试最大次数',
              0,
              100,
            );
          }
          if (n.dshRetryInitialDelayMs !== undefined) {
            draft.network.dshRetryInitialDelayMs = assertIntInRange(
              n.dshRetryInitialDelayMs,
              'DSH 原生重试初始间隔(ms)',
              50,
              10000,
            );
          }
          if (n.dshRetryMaxDelayMs !== undefined) {
            draft.network.dshRetryMaxDelayMs = assertIntInRange(
              n.dshRetryMaxDelayMs,
              'DSH 原生重试最大间隔(ms)',
              100,
              60000,
            );
          }
          if (draft.network.dshRetryInitialDelayMs > draft.network.dshRetryMaxDelayMs) {
            throw new IpcValidationError('DSH 原生重试初始间隔不能大于最大间隔');
          }
          if (n.dshRetryIncludePiAiError !== undefined) {
            if (typeof n.dshRetryIncludePiAiError !== 'boolean') {
              throw new IpcValidationError('dshRetryIncludePiAiError 必须是布尔值');
            }
            draft.network.dshRetryIncludePiAiError = n.dshRetryIncludePiAiError;
          }
        }
      });

      if (patch.paths !== undefined) {
        await refreshDshDetectCache().catch(() => undefined);
      }
      if (deps.onSettingsApplied) {
        await deps.onSettingsApplied(prevConfig, nextConfig);
      }
      return nextConfig;
    },

    'app:selectFileOrDirectory': async (_event, rawOpts) => {
      const obj = assertPlainObject(rawOpts, '文件选择选项');
      const mode = assertEnum(obj.mode, '选择模式', ['openFile', 'openDirectory']);
      const title =
        obj.title !== undefined
          ? assertSingleLineString(obj.title, '对话框标题', { maxLen: 256 })
          : undefined;
      const defaultPath =
        obj.defaultPath !== undefined
          ? assertSingleLineString(obj.defaultPath, '默认路径', { maxLen: 1024 })
          : undefined;
      let filters: FileDialogOptions['filters'];
      if (obj.filters !== undefined) {
        if (!Array.isArray(obj.filters)) {
          throw new IpcValidationError('filters 必须是数组');
        }
        filters = obj.filters.map((item, idx) => {
          const f = assertPlainObject(item, `filters[${idx}]`);
          const name = assertSingleLineString(f.name, `filters[${idx}].name`, {
            required: true,
            maxLen: 128,
          });
          if (!Array.isArray(f.extensions) || f.extensions.length === 0) {
            throw new IpcValidationError(`filters[${idx}].extensions 不能为空`);
          }
          const extensions = f.extensions.map((ext) => {
            const s = assertSingleLineString(ext, '文件扩展名', { required: true, maxLen: 16 });
            if (!VALID_EXT_RE.test(s)) {
              throw new IpcValidationError(`非法文件扩展名过滤器: ${s}`);
            }
            return s;
          });
          return { name, extensions };
        });
      }
      return deps.selectFileOrDirectory({ mode, title, defaultPath, filters });
    },

    'app:copyText': async (_event, rawText) => {
      if (typeof rawText !== 'string') {
        throw new IpcValidationError('复制内容必须是字符串');
      }
      if (MULTI_LINE_CTRL_RE.test(rawText)) {
        throw new IpcValidationError('复制内容包含非法控制字符');
      }
      return deps.copyText(rawText);
    },

    'app:getAppInfo': async () => deps.getAppInfo(),

    // ---- DSH 探测、主端接管与多开实例控制（11 个） ----
    'dsh:detect': async (_event, customExePath) => {
      const cleaned =
        customExePath !== undefined
          ? assertSingleLineString(customExePath, 'DSH 可执行文件路径')
          : undefined;
      const res = await deps.dshManager.detectDshInstallation(cleaned || undefined);
      if (!cleaned) {
        cachedDshDetect = res;
      }
      return res;
    },

    'dsh:takeoverPrimary': async (_event, enable) => {
      if (typeof enable !== 'boolean') {
        throw new IpcValidationError('takeoverPrimary 参数必须是布尔值');
      }
      const res = await deps.dshManager.takeoverPrimaryGateway(enable);
      await refreshDshDetectCache().catch(() => undefined);
      deps.onFullStateNeeded?.();
      return res;
    },

    'instance:create': async (_event, rawInput) => {
      const obj = assertPlainObject(rawInput, '新建实例参数');
      const mode = assertEnum(obj.mode, '建库模式', ['clone', 'clean']);
      const storageStrategy = assertEnum(obj.storageStrategy, '存储策略', ['junction', 'copy']);
      const proxyMode = assertEnum(obj.proxyMode, '代理模式', ['direct', 'vpn_channel', 'custom']);
      if (typeof obj.shareRuntimes !== 'boolean') {
        throw new IpcValidationError('shareRuntimes 必须是布尔值');
      }
      const input: CreateInstanceInput = {
        name: assertSingleLineString(obj.name, '实例名称', { required: true, maxLen: 120 }),
        mode,
        storageStrategy,
        shareRuntimes: obj.shareRuntimes,
        templateInstanceId:
          obj.templateInstanceId !== undefined
            ? assertSingleLineString(obj.templateInstanceId, '模板实例 ID', { maxLen: 128 }) ||
              undefined
            : undefined,
        proxyMode,
        vpnChannelId:
          obj.vpnChannelId !== undefined
            ? assertSingleLineString(obj.vpnChannelId, 'VPN 通道 ID', { maxLen: 128 }) || undefined
            : undefined,
        customProxyUrl:
          obj.customProxyUrl !== undefined
            ? assertProxyUrlString(obj.customProxyUrl, '自定义代理地址', true) || undefined
            : undefined,
        autoBypassSystemProxy: assertOptionalBoolean(
          obj.autoBypassSystemProxy,
          'autoBypassSystemProxy',
          true,
        ),
        providerId:
          obj.providerId !== undefined
            ? assertSingleLineString(obj.providerId, '供应商 ID', { maxLen: 128 }) || undefined
            : undefined,
        keyScheduleMode:
          obj.keyScheduleMode !== undefined
            ? assertEnum<KeyScheduleMode>(obj.keyScheduleMode, 'Key 调度模式', [
                'exclusive',
                'failover',
                'round_robin',
              ])
            : undefined,
        primaryKeyId:
          obj.primaryKeyId !== undefined
            ? assertSingleLineString(obj.primaryKeyId, '主 Key ID', { maxLen: 128 }) || undefined
            : undefined,
        keyPoolIds: Array.isArray(obj.keyPoolIds)
          ? obj.keyPoolIds.map((id) => assertSingleLineString(id, 'Key ID', { required: true, maxLen: 128 }))
          : undefined,
        colorBadge:
          obj.colorBadge !== undefined
            ? assertSingleLineString(obj.colorBadge, '颜色角标', { maxLen: 32 }) || undefined
            : undefined,
        note:
          obj.note !== undefined
            ? assertSingleLineString(obj.note, '实例备注', { maxLen: 500 }) || undefined
            : undefined,
        defaultWorkDir:
          obj.defaultWorkDir !== undefined
            ? assertSingleLineString(obj.defaultWorkDir, '默认工作目录', { maxLen: 1024 }) ||
              undefined
            : undefined,
      };
      return deps.dshManager.createInstance(input);
    },

    'instance:update': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '更新实例请求');
      const id = assertSingleLineString(req.id, '实例 ID', { required: true, maxLen: 128 });
      const rawPatch = assertPlainObject(req.patch, '实例更新字段');
      const patch: UpdateInstanceInput = {};

      if (rawPatch.name !== undefined) {
        patch.name = assertSingleLineString(rawPatch.name, '实例名称', { required: true, maxLen: 120 });
      }
      if (rawPatch.storageStrategy !== undefined) {
        patch.storageStrategy = assertEnum<'junction' | 'copy'>(rawPatch.storageStrategy, '存储策略', [
          'junction',
          'copy',
        ]);
      }
      if (rawPatch.shareRuntimes !== undefined) {
        if (typeof rawPatch.shareRuntimes !== 'boolean') {
          throw new IpcValidationError('shareRuntimes 必须是布尔值');
        }
        patch.shareRuntimes = rawPatch.shareRuntimes;
      }
      if (rawPatch.proxyMode !== undefined) {
        patch.proxyMode = assertEnum<'direct' | 'vpn_channel' | 'custom'>(
          rawPatch.proxyMode,
          '代理模式',
          ['direct', 'vpn_channel', 'custom'],
        );
      }
      if (rawPatch.vpnChannelId !== undefined) {
        patch.vpnChannelId =
          assertSingleLineString(rawPatch.vpnChannelId, 'VPN 通道 ID', { maxLen: 128 }) || undefined;
      }
      if (rawPatch.customProxyUrl !== undefined) {
        patch.customProxyUrl =
          assertProxyUrlString(rawPatch.customProxyUrl, '自定义代理地址', true) || undefined;
      }
      if (rawPatch.autoBypassSystemProxy !== undefined) {
        patch.autoBypassSystemProxy = assertBoolean(
          rawPatch.autoBypassSystemProxy,
          'autoBypassSystemProxy',
        );
      }
      if (rawPatch.providerId !== undefined) {
        patch.providerId = assertSingleLineString(rawPatch.providerId, '供应商 ID', { maxLen: 128 });
      }
      if (rawPatch.keyScheduleMode !== undefined) {
        patch.keyScheduleMode = assertEnum<KeyScheduleMode>(
          rawPatch.keyScheduleMode,
          'Key 调度模式',
          ['exclusive', 'failover', 'round_robin'],
        );
      }
      if (rawPatch.primaryKeyId !== undefined) {
        patch.primaryKeyId =
          assertSingleLineString(rawPatch.primaryKeyId, '主 Key ID', { maxLen: 128 }) || undefined;
      }
      if (rawPatch.keyPoolIds !== undefined) {
        if (!Array.isArray(rawPatch.keyPoolIds)) {
          throw new IpcValidationError('keyPoolIds 必须是字符串数组');
        }
        patch.keyPoolIds = rawPatch.keyPoolIds.map((kid) =>
          assertSingleLineString(kid, 'Key ID', { required: true, maxLen: 128 }),
        );
      }
      if (rawPatch.colorBadge !== undefined) {
        patch.colorBadge = assertSingleLineString(rawPatch.colorBadge, '颜色角标', {
          required: true,
          maxLen: 32,
        });
      }
      if (rawPatch.note !== undefined) {
        patch.note = assertSingleLineString(rawPatch.note, '实例备注', { maxLen: 500 }) || undefined;
      }
      if (rawPatch.defaultWorkDir !== undefined) {
        patch.defaultWorkDir =
          assertSingleLineString(rawPatch.defaultWorkDir, '默认工作目录', { maxLen: 1024 }) ||
          undefined;
      }
      if (rawPatch.gatewayHost !== undefined) {
        patch.gatewayHost = assertValidProxyHost(rawPatch.gatewayHost, '网关监听主机');
      }
      if (rawPatch.gatewayPort !== undefined) {
        patch.gatewayPort = assertIntInRange(rawPatch.gatewayPort, '网关监听端口', 1024, 65535);
      }
      if (rawPatch.syncPrimaryProfile !== undefined) {
        patch.syncPrimaryProfile = assertBoolean(rawPatch.syncPrimaryProfile, 'syncPrimaryProfile');
      }

      return deps.dshManager.updateInstance(id, patch);
    },

    'instance:delete': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '删除实例请求');
      const id = assertSingleLineString(req.id, '实例 ID', { required: true, maxLen: 128 });
      const removeFiles = assertOptionalBoolean(req.removeFiles, 'removeFiles', false);
      const res = await deps.dshManager.deleteInstance(id, removeFiles);
      if (res.deleted) {
        deps.onInstanceStoppedByDeck?.(id);
      }
      return res;
    },

    'instance:start': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '启动实例请求');
      const id = assertSingleLineString(req.id, '实例 ID', { required: true, maxLen: 128 });
      const ignoreCollisionOnce = assertOptionalBoolean(
        req.ignoreCollisionOnce,
        'ignoreCollisionOnce',
        false,
      );
      const rt = await deps.dshManager.startInstance(id, { ignoreCollisionOnce });
      deps.onInstanceStartedByDeck?.(id);
      const gw = deps.gatewayManager.getInstanceGatewayStatus(id);
      rt.activeKeyId = gw.activeKeyId;
      return rt;
    },

    'instance:stop': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '实例 ID', { required: true, maxLen: 128 });
      const rt = await deps.dshManager.stopInstance(id);
      deps.onInstanceStoppedByDeck?.(id);
      return rt;
    },

    'instance:startAll': async () => {
      const results = await deps.dshManager.startAllInstances();
      for (const item of results) {
        if (item.ok) {
          deps.onInstanceStartedByDeck?.(item.id);
        }
      }
      return results;
    },

    'instance:stopAll': async () => {
      const results = await deps.dshManager.stopAllInstances();
      for (const item of results) {
        if (item.ok) {
          deps.onInstanceStoppedByDeck?.(item.id);
        }
      }
      return results;
    },

    'instance:focusWindow': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '实例 ID', { required: true, maxLen: 128 });
      return deps.dshManager.focusInstanceWindow(id);
    },

    'instance:createDesktopShortcut': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '实例 ID', { required: true, maxLen: 128 });
      return deps.dshManager.createInstanceDesktopShortcut(id);
    },

    // ---- 插件与技能可视化对比及按项同步（2 个） ----
    'plugin:compare': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '插件对比请求');
      const sourceInstanceId = assertSingleLineString(req.sourceInstanceId, '源实例 ID', {
        required: true,
        maxLen: 128,
      });
      const targetInstanceId = assertSingleLineString(req.targetInstanceId, '目标实例 ID', {
        required: true,
        maxLen: 128,
      });
      return deps.dshManager.comparePluginsAndSkills(sourceInstanceId, targetInstanceId);
    },

    'plugin:sync': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '插件同步请求');
      const sourceInstanceId = assertSingleLineString(req.sourceInstanceId, '源实例 ID', {
        required: true,
        maxLen: 128,
      });
      const targetInstanceId = assertSingleLineString(req.targetInstanceId, '目标实例 ID', {
        required: true,
        maxLen: 128,
      });
      if (!Array.isArray(req.pluginNames) || !Array.isArray(req.skillNames)) {
        throw new IpcValidationError('pluginNames 与 skillNames 必须是数组');
      }
      const pluginNames = req.pluginNames.map((n) =>
        assertSingleLineString(n, '插件名', { required: true, maxLen: 256 }),
      );
      const skillNames = req.skillNames.map((n) =>
        assertSingleLineString(n, '技能名', { required: true, maxLen: 256 }),
      );
      const syncAssets = Array.isArray(req.syncAssets)
        ? req.syncAssets.map((a) =>
            assertEnum<'agent-presets' | 'prompt-inject' | 'cordis-patch-prefs'>(a, '预设资产项', [
              'agent-presets',
              'prompt-inject',
              'cordis-patch-prefs',
            ]),
          )
        : undefined;
      const storageStrategy =
        req.storageStrategy !== undefined
          ? assertEnum(req.storageStrategy, '同步存储策略', ['junction', 'copy'])
          : undefined;
      const syncReq: SyncSelectionRequest = {
        sourceInstanceId,
        targetInstanceId,
        pluginNames,
        skillNames,
        syncAssets,
        storageStrategy,
        overwriteExisting: assertOptionalBoolean(req.overwriteExisting, 'overwriteExisting', true),
      };
      const res = await deps.dshManager.syncPluginsAndSkills(syncReq);
      deps.onSyncCompleted?.();
      return res;
    },

    // ---- VPN 节点解析、订阅、本机导入与通道管理（17 个） ----
    'vpn:parseShareLinks': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '分享链接解析请求');
      const input = assertMultiLineString(req.input, '分享链接文本', { required: true });
      const saveToPool = assertOptionalBoolean(req.saveToPool, 'saveToPool', true);
      const parsedOut = parseShareLinks(input);
      const added = saveToPool
        ? await saveParsedNodesToPool(deps.configStore, parsedOut.proxies, 'link')
        : [];
      if (added.length > 0) {
        await syncMihomoIfActive();
      }
      return { added, parsed: parsedOut.proxies, errors: parsedOut.errors };
    },

    'vpn:parseYamlNodes': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, 'YAML 节点解析请求');
      const yamlText = assertMultiLineString(req.yamlText, 'Clash YAML 文本', { required: true });
      const saveToPool = assertOptionalBoolean(req.saveToPool, 'saveToPool', true);
      const parsedOut = parseYamlNodes(yamlText);
      const added = saveToPool
        ? await saveParsedNodesToPool(deps.configStore, parsedOut.proxies, 'yaml')
        : [];
      if (added.length > 0) {
        await syncMihomoIfActive();
      }
      return { added, parsed: parsedOut.proxies, errors: parsedOut.errors };
    },

    'vpn:importLocalClient': async (_event, rawReq) => {
      const req = rawReq !== undefined ? assertPlainObject(rawReq, '本地导入选项') : {};
      const client =
        req.client !== undefined
          ? assertEnum(req.client, '代理客户端类型', ['clash-verge-rev'])
          : 'clash-verge-rev';
      const saveToPool = assertOptionalBoolean(req.saveToPool, 'saveToPool', true);
      const result = await importLocalProxyClientNodes(client);
      const added = saveToPool
        ? await saveParsedNodesToPool(deps.configStore, result.proxies, 'local_client')
        : [];
      if (added.length > 0) {
        await syncMihomoIfActive();
      }
      return { added, result };
    },

    'vpn:removeNodes': async (_event, rawIds) => {
      if (!Array.isArray(rawIds)) {
        throw new IpcValidationError('nodeIds 必须是字符串数组');
      }
      const idSet = new Set(
        rawIds.map((id) => assertSingleLineString(id, '节点 ID', { required: true, maxLen: 128 })),
      );
      if (idSet.size === 0) {
        return { removed: 0 };
      }
      let removed = 0;
      await deps.configStore.updateConfig((draft) => {
        const before = draft.clashProxies.length;
        draft.clashProxies = draft.clashProxies.filter((n) => !idSet.has(n.id));
        removed = before - draft.clashProxies.length;
        if (removed > 0) {
          cleanupOrphanChannelReferences(draft);
        }
      });
      if (removed > 0) {
        await syncMihomoIfActive();
      }
      return { removed };
    },

    'vpn:addSubscription': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '添加订阅请求');
      const url = assertHttpOrHttpsUrl(req.url, '订阅 URL');
      const nameInput =
        req.name !== undefined ? assertSingleLineString(req.name, '订阅名称', { maxLen: 120 }) : '';
      const userAgent =
        req.userAgent !== undefined
          ? assertSingleLineString(req.userAgent, 'User-Agent', { maxLen: 256 }) || undefined
          : undefined;
      const useProxyChannelId =
        req.useProxyChannelId !== undefined
          ? assertSingleLineString(req.useProxyChannelId, '代理通道 ID', { maxLen: 128 }) ||
            undefined
          : undefined;
      const autoUpdateHours =
        req.autoUpdateHours !== undefined
          ? assertIntInRange(req.autoUpdateHours, '自动更新周期(小时)', 0, 720)
          : undefined;

      const proxyUrl = useProxyChannelId
        ? deps.mihomoManager.getChannelProxyUrl(useProxyChannelId) ?? undefined
        : undefined;
      const fetched = await fetchAndDecodeSubscription(url, {
        userAgent,
        proxyUrl,
      });

      const subId = `sub-${randomUUID().slice(0, 8)}`;
      const finalName = nameInput || fetched.name || new URL(url).hostname;
      let savedSub!: SubscriptionSource;

      await deps.configStore.updateConfig((draft) => {
        const existingNames = draft.clashProxies.map((n) => n.name);
        const resolved = resolveUniquePoolProxies(fetched.proxies, existingNames);
        const added = buildClashProxyNodes(resolved, 'subscription', {
          subscriptionId: subId,
        });
        draft.clashProxies.push(...added);
        savedSub = {
          id: subId,
          name: finalName,
          url,
          enabled: true,
          userAgent,
          useProxyChannelId,
          autoUpdateHours: autoUpdateHours ?? fetched.updateIntervalHours,
          nodeCount: added.length,
          userInfo: fetched.userInfo,
          lastUpdatedAt: Date.now(),
        };
        draft.subscriptions.push(savedSub);
      });

      await syncMihomoIfActive();
      return {
        subscription: structuredClone(savedSub),
        nodeCount: savedSub.nodeCount,
        errors: fetched.errors,
      };
    },

    'vpn:updateSubscription': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '更新订阅请求');
      const id = assertSingleLineString(req.id, '订阅 ID', { required: true, maxLen: 128 });
      const patch = assertPlainObject(req.patch, '订阅更新字段');
      let updated!: SubscriptionSource;

      await deps.configStore.updateConfig((draft) => {
        const sub = draft.subscriptions.find((s) => s.id === id);
        if (!sub) {
          throw new IpcValidationError(`未找到订阅源: ${id}`);
        }
        if (patch.name !== undefined) {
          sub.name = assertSingleLineString(patch.name, '订阅名称', { required: true, maxLen: 120 });
        }
        if (patch.url !== undefined) {
          sub.url = assertHttpOrHttpsUrl(patch.url, '订阅 URL');
        }
        if (patch.enabled !== undefined) {
          sub.enabled = assertBoolean(patch.enabled, 'enabled');
        }
        if (patch.userAgent !== undefined) {
          sub.userAgent =
            assertSingleLineString(patch.userAgent, 'User-Agent', { maxLen: 256 }) || undefined;
        }
        if (patch.useProxyChannelId !== undefined) {
          sub.useProxyChannelId =
            assertSingleLineString(patch.useProxyChannelId, '代理通道 ID', { maxLen: 128 }) ||
            undefined;
        }
        if (patch.autoUpdateHours !== undefined) {
          sub.autoUpdateHours = assertIntInRange(patch.autoUpdateHours, '自动更新周期(小时)', 0, 720);
        }
        updated = structuredClone(sub);
      });

      return updated;
    },

    'vpn:refreshSubscription': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '订阅 ID', { required: true, maxLen: 128 });
      const cfg = deps.configStore.getConfig();
      const sub = cfg.subscriptions.find((s) => s.id === id);
      if (!sub) {
        throw new DshManagerError('NOT_FOUND', `未找到订阅源: ${id}`);
      }

      const effectiveChannelId =
        sub.useProxyChannelId || cfg.network.subscriptionProxyChannelId || '';
      const proxyUrl = effectiveChannelId
        ? deps.mihomoManager.getChannelProxyUrl(effectiveChannelId) ?? undefined
        : undefined;

      try {
        const fetched = await fetchAndDecodeSubscription(sub.url, {
          userAgent: sub.userAgent,
          proxyUrl,
        });

        let updatedSub!: SubscriptionSource;
        await deps.configStore.updateConfig((draft) => {
          const target = draft.subscriptions.find((s) => s.id === id);
          if (!target) {
            throw new DshManagerError('NOT_FOUND', `未找到订阅源: ${id}`);
          }
          draft.clashProxies = draft.clashProxies.filter((n) => n.subscriptionId !== id);
          const existingNames = draft.clashProxies.map((n) => n.name);
          const resolved = resolveUniquePoolProxies(fetched.proxies, existingNames);
          const added = buildClashProxyNodes(resolved, 'subscription', {
            subscriptionId: id,
          });
          draft.clashProxies.push(...added);

          target.nodeCount = added.length;
          target.userInfo = fetched.userInfo;
          target.lastUpdatedAt = Date.now();
          target.lastError = undefined;
          if (!target.name && fetched.name) {
            target.name = fetched.name;
          }
          cleanupOrphanChannelReferences(draft);
          updatedSub = structuredClone(target);
        });

        await syncMihomoIfActive();
        return {
          subscription: updatedSub,
          nodeCount: updatedSub.nodeCount,
          errors: fetched.errors,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        await deps.configStore.updateConfig((draft) => {
          const target = draft.subscriptions.find((s) => s.id === id);
          if (target) {
            target.lastError = msg;
          }
        });
        throw err;
      }
    },

    'vpn:deleteSubscription': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '删除订阅请求');
      const id = assertSingleLineString(req.id, '订阅 ID', { required: true, maxLen: 128 });
      const removeNodes = assertOptionalBoolean(req.removeNodes, 'removeNodes', true);
      let deleted = false;

      await deps.configStore.updateConfig((draft) => {
        const before = draft.subscriptions.length;
        draft.subscriptions = draft.subscriptions.filter((s) => s.id !== id);
        deleted = draft.subscriptions.length < before;
        if (deleted && removeNodes) {
          draft.clashProxies = draft.clashProxies.filter((n) => n.subscriptionId !== id);
          cleanupOrphanChannelReferences(draft);
        }
      });

      if (deleted && removeNodes) {
        await syncMihomoIfActive();
      }
      return { deleted };
    },

    'vpn:upsertChannel': async (_event, rawInput) => {
      const obj = assertPlainObject(rawInput, 'VPN 通道参数');
      const id =
        obj.id !== undefined
          ? assertSingleLineString(obj.id, '通道 ID', { maxLen: 128 }) || undefined
          : undefined;
      const prevChannel = id
        ? deps.configStore.getConfig().vpnChannels.find((c) => c.id === id)
        : undefined;
      const name = assertSingleLineString(obj.name, '通道名称', { required: true, maxLen: 120 });
      const listenHostRaw =
        obj.listenHost !== undefined
          ? assertSingleLineString(obj.listenHost, '监听主机', { maxLen: 255 })
          : '';
      let listenHost = listenHostRaw ? assertValidProxyHost(listenHostRaw, '监听主机') : '';
      let listenPort =
        obj.listenPort === undefined || obj.listenPort === 0
          ? 0
          : assertIntInRange(obj.listenPort, '监听端口', 1024, 65535);
      // 编辑已有通道时，留空监听地址或端口填 0 保留原有有效端点，防止将 "" / 0 写死落盘
      if (prevChannel) {
        if (!listenHost) {
          listenHost = prevChannel.listenHost;
        }
        if (listenPort <= 0) {
          listenPort = prevChannel.listenPort;
        }
      }
      const selectedNodeName =
        obj.selectedNodeName !== undefined
          ? assertSingleLineString(obj.selectedNodeName, '选中节点', { maxLen: 256 })
          : '';
      const chainedResidentialId =
        obj.chainedResidentialId !== undefined
          ? assertSingleLineString(obj.chainedResidentialId, '住宅落地代理 ID', { maxLen: 128 }) ||
            undefined
          : undefined;
      const fallbackNodeNames = Array.isArray(obj.fallbackNodeNames)
        ? obj.fallbackNodeNames.map((n) =>
            assertSingleLineString(n, '备用节点名', { required: true, maxLen: 256 }),
          )
        : [];
      const failoverThreshold =
        obj.failoverThreshold !== undefined
          ? assertIntInRange(obj.failoverThreshold, '切备故障阈值', 1, 20)
          : 3;

      const input: Omit<VpnChannel, 'id' | 'index'> & { id?: string } = {
        ...(id ? { id } : {}),
        name,
        enabled: assertOptionalBoolean(obj.enabled, 'enabled', true),
        listenHost,
        listenPort,
        selectedNodeName,
        chainedResidentialId,
        fallbackNodeNames,
        autoRegionFallback: assertOptionalBoolean(
          obj.autoRegionFallback,
          'autoRegionFallback',
          true,
        ),
        autoFailoverEnabled: assertOptionalBoolean(
          obj.autoFailoverEnabled,
          'autoFailoverEnabled',
          true,
        ),
        failoverThreshold,
        note:
          obj.note !== undefined
            ? assertSingleLineString(obj.note, '通道备注', { maxLen: 500 }) || undefined
            : undefined,
      };

      const saved = await deps.mihomoManager.upsertChannel(input);
      await syncMihomoIfActive();
      return saved;
    },

    'vpn:deleteChannel': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '通道 ID', { required: true, maxLen: 128 });
      const res = await deps.mihomoManager.deleteChannel(id);
      if (res.deleted) {
        await deps.configStore.updateConfig((draft) => {
          for (const inst of draft.instances) {
            if (inst.vpnChannelId === id) {
              inst.vpnChannelId = undefined;
              if (inst.proxyMode === 'vpn_channel') {
                inst.proxyMode = 'direct';
              }
            }
          }
        });
        await syncMihomoIfActive();
      }
      return res;
    },

    'vpn:selectChannelNode': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '切换通道节点请求');
      const channelId = assertSingleLineString(req.channelId, '通道 ID', {
        required: true,
        maxLen: 128,
      });
      const nodeName = assertSingleLineString(req.nodeName, '节点名称', {
        required: true,
        maxLen: 256,
      });
      const ignoreCollisionOnce = assertOptionalBoolean(
        req.ignoreCollisionOnce,
        'ignoreCollisionOnce',
        false,
      );
      return deps.mihomoManager.selectChannelNode(channelId, nodeName, { ignoreCollisionOnce });
    },

    'vpn:selectNonCollidingFallback': async (_event, rawId) => {
      const channelId = assertSingleLineString(rawId, '通道 ID', { required: true, maxLen: 128 });
      return deps.mihomoManager.selectNonCollidingFallback(channelId);
    },

    'vpn:testNodeDelay': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '节点测速请求');
      const nodeName = assertSingleLineString(req.nodeName, '节点名称', {
        required: true,
        maxLen: 256,
      });
      const channelId =
        req.channelId !== undefined
          ? assertSingleLineString(req.channelId, '通道 ID', { maxLen: 128 }) || undefined
          : undefined;
      return deps.mihomoManager.testNodeDelay(nodeName, channelId);
    },

    'vpn:testAllNodesDelay': async (_event, rawReq) => {
      const req = rawReq !== undefined ? assertPlainObject(rawReq, '批量测速参数') : {};
      const subscriptionId =
        req.subscriptionId !== undefined
          ? assertSingleLineString(req.subscriptionId, '订阅 ID', { maxLen: 128 }) || undefined
          : undefined;
      const limit =
        req.limit !== undefined ? assertIntInRange(req.limit, '测速数量上限', 1, 500) : undefined;
      return deps.mihomoManager.testAllNodesDelay({ subscriptionId, limit });
    },

    'vpn:probeChannelEgress': async (_event, rawId) => {
      const channelId = assertSingleLineString(rawId, '通道 ID', { required: true, maxLen: 128 });
      const egress = await deps.mihomoManager.probeChannelEgress(channelId, { fresh: true });
      const collision = deps.mihomoManager.checkIpCollision(channelId);
      return { egress, collision };
    },

    'vpn:probeAllEgress': async () => deps.mihomoManager.probeAllEgress(),

    'vpn:triggerChannelFailover': async (_event, rawId) => {
      const channelId = assertSingleLineString(rawId, '通道 ID', { required: true, maxLen: 128 });
      return deps.mihomoManager.triggerChannelFailover(channelId, '手动触发故障切换');
    },

    // ---- Mihomo 内核管理（5 个） ----
    'mihomo:detect': async (_event, customPath) => {
      const cleaned =
        customPath !== undefined
          ? assertSingleLineString(customPath, 'Mihomo 内核路径') || undefined
          : undefined;
      return deps.mihomoManager.detectMihomoBinary(cleaned);
    },

    'mihomo:downloadOfficial': async (_event, rawReq) => {
      const req = rawReq !== undefined ? assertPlainObject(rawReq, '下载内核参数') : {};
      const variant =
        req.variant !== undefined
          ? assertEnum<MihomoVariant>(req.variant, 'Mihomo 架构变体', [
              'auto',
              'v3',
              'v2',
              'v1',
              'compatible',
            ])
          : 'auto';
      const mirrorPrefix =
        req.mirrorPrefix !== undefined
          ? assertHttpOrHttpsUrl(req.mirrorPrefix, 'GitHub 镜像前缀', true) || undefined
          : undefined;
      try {
        return await deps.mihomoManager.downloadOfficialMihomo({ variant, mirrorPrefix });
      } catch (err) {
        if (err instanceof MihomoError) {
          throw err;
        }
        throw new MihomoError(
          'MIHOMO_ERROR',
          err instanceof Error ? err.message : String(err),
        );
      }
    },

    'mihomo:start': async () => deps.mihomoManager.ensureStarted(),
    'mihomo:stop': async () => deps.mihomoManager.stop(),
    'mihomo:restart': async () => deps.mihomoManager.restart(),

    // ---- 住宅/落地代理（4 个） ----
    'residential:upsert': async (_event, rawInput) => {
      const obj = assertPlainObject(rawInput, '住宅代理参数');
      const id =
        obj.id !== undefined
          ? assertSingleLineString(obj.id, '住宅代理 ID', { maxLen: 128 }) || undefined
          : undefined;
      const name = assertSingleLineString(obj.name, '住宅代理名称', { required: true, maxLen: 120 });
      const protocol = assertEnum(obj.protocol, '住宅代理协议', ['socks5', 'http']);
      const host = assertValidProxyHost(obj.host, '住宅代理主机');
      const port = assertIntInRange(obj.port, '住宅代理端口', 1, 65535);
      const username =
        obj.username !== undefined
          ? assertSingleLineString(obj.username, '用户名', { maxLen: 256 }) || undefined
          : undefined;
      let passwordInput: string | undefined;
      if (obj.password !== undefined) {
        if (typeof obj.password !== 'string') {
          throw new IpcValidationError('密码必须是字符串');
        }
        if (SINGLE_LINE_CTRL_RE.test(obj.password)) {
          throw new IpcValidationError('密码包含非法控制字符');
        }
        passwordInput = obj.password;
      }
      const note =
        obj.note !== undefined
          ? assertSingleLineString(obj.note, '备注', { maxLen: 500 }) || undefined
          : undefined;

      let saved!: ResidentialProxy;
      await deps.configStore.updateConfig((draft) => {
        const idx = id ? draft.residentialProxies.findIndex((r) => r.id === id) : -1;
        const existing = idx >= 0 ? draft.residentialProxies[idx] : undefined;
        // 编辑态若前端未传入密码或留空，则保留原有密码，防止误清空
        const finalPassword =
          existing && (passwordInput === undefined || passwordInput === '')
            ? existing.password
            : passwordInput || undefined;

        saved = {
          id: existing ? existing.id : id || `res-${randomUUID().slice(0, 8)}`,
          name,
          protocol,
          host,
          port,
          username,
          password: finalPassword,
          tls: assertOptionalBoolean(obj.tls, 'tls', false),
          skipCertVerify: assertOptionalBoolean(obj.skipCertVerify, 'skipCertVerify', false),
          udp: assertOptionalBoolean(obj.udp, 'udp', true),
          note,
          lastDelayMs: existing?.lastDelayMs,
          lastEgress: existing?.lastEgress,
          createdAt: existing ? existing.createdAt : Date.now(),
        };

        if (idx >= 0) {
          draft.residentialProxies[idx] = saved;
        } else {
          draft.residentialProxies.push(saved);
        }
      });

      await syncMihomoIfActive();
      return toResidentialProxyView(saved);
    },

    'residential:delete': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '住宅代理 ID', { required: true, maxLen: 128 });
      let deleted = false;
      await deps.configStore.updateConfig((draft) => {
        const before = draft.residentialProxies.length;
        draft.residentialProxies = draft.residentialProxies.filter((r) => r.id !== id);
        deleted = draft.residentialProxies.length < before;
        if (deleted) {
          cleanupOrphanChannelReferences(draft);
        }
      });
      if (deleted) {
        await syncMihomoIfActive();
      }
      return { deleted };
    },

    'residential:revealPassword': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '住宅代理 ID', { required: true, maxLen: 128 });
      const target = deps.configStore
        .getConfig()
        .residentialProxies.find((r) => r.id === id);
      if (!target) {
        throw new DshManagerError('NOT_FOUND', `未找到住宅代理: ${id}`);
      }
      return { password: target.password ?? '' };
    },

    'residential:test': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '住宅代理 ID', { required: true, maxLen: 128 });
      return deps.mihomoManager.testResidentialProxy(id);
    },

    // ---- 多上游供应商与 Key 池（9 个） ----
    'provider:upsert': async (_event, rawInput) => {
      const obj = assertPlainObject(rawInput, '供应商参数');
      const id =
        obj.id !== undefined
          ? assertSingleLineString(obj.id, '供应商 ID', { maxLen: 128 }) || undefined
          : undefined;
      const name = assertSingleLineString(obj.name, '供应商名称', { required: true, maxLen: 120 });
      const baseUrl = assertHttpOrHttpsUrl(obj.baseUrl, 'Base URL');
      const userAgent =
        obj.userAgent !== undefined
          ? assertSingleLineString(obj.userAgent, 'User-Agent', { maxLen: 256 }) || undefined
          : undefined;
      const defaultModel =
        obj.defaultModel !== undefined
          ? assertSingleLineString(obj.defaultModel, '默认模型', { maxLen: 256 }) || undefined
          : undefined;

      let customHeaders: Record<string, string> | undefined;
      if (obj.customHeaders !== undefined) {
        const hdrObj = assertPlainObject(obj.customHeaders, '自定义请求头');
        customHeaders = {};
        for (const [k, v] of Object.entries(hdrObj)) {
          const hk = assertSingleLineString(k, '请求头名称', { required: true, maxLen: 128 });
          if (!VALID_HEADER_NAME_RE.test(hk)) {
            throw new IpcValidationError(`非法 HTTP 请求头名称: ${hk}`);
          }
          customHeaders[hk] = assertSingleLineString(v, `请求头 ${hk} 值`, { maxLen: 2048 });
        }
      }

      const models = Array.isArray(obj.models)
        ? obj.models.map((item, idx) => {
            const m = assertPlainObject(item, `models[${idx}]`);
            return {
              id: assertSingleLineString(m.id, `models[${idx}].id`, { required: true, maxLen: 256 }),
              name:
                m.name !== undefined
                  ? assertSingleLineString(m.name, `models[${idx}].name`, { maxLen: 256 }) ||
                    String(m.id)
                  : String(m.id),
              contextWindow:
                m.contextWindow !== undefined
                  ? assertIntInRange(m.contextWindow, 'contextWindow', 1, 10_000_000)
                  : undefined,
              maxTokens:
                m.maxTokens !== undefined
                  ? assertIntInRange(m.maxTokens, 'maxTokens', 1, 1_000_000)
                  : undefined,
            };
          })
        : [];

      const timeoutMs =
        obj.timeoutMs !== undefined
          ? assertIntInRange(obj.timeoutMs, '请求超时(ms)', 1000, 3_600_000)
          : undefined;
      const streamIdleTimeoutMs =
        obj.streamIdleTimeoutMs !== undefined
          ? assertIntInRange(obj.streamIdleTimeoutMs, '流式空闲超时(ms)', 0, 3_600_000)
          : undefined;

      return deps.gatewayManager.upsertProvider({
        ...(id ? { id } : {}),
        name,
        baseUrl,
        userAgent,
        models,
        defaultModel,
        customHeaders,
        timeoutMs,
        streamIdleTimeoutMs,
        enabled: assertOptionalBoolean(obj.enabled, 'enabled', true),
      });
    },

    'provider:delete': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, '供应商 ID', { required: true, maxLen: 128 });
      return deps.gatewayManager.deleteProvider(id);
    },

    'key:upsert': async (_event, rawInput) => {
      const obj = assertPlainObject(rawInput, 'API Key 参数');
      const id =
        obj.id !== undefined
          ? assertSingleLineString(obj.id, 'Key ID', { maxLen: 128 }) || undefined
          : undefined;
      const providerId = assertSingleLineString(obj.providerId, '供应商 ID', {
        required: true,
        maxLen: 128,
      });
      const name = assertSingleLineString(obj.name, 'Key 名称', { required: true, maxLen: 120 });

      let rawKey =
        obj.key !== undefined ? assertSingleLineString(obj.key, 'API Key 内容', { maxLen: 2048 }) : '';
      // 编辑态若留空则保留原 Key
      if (id && !rawKey) {
        const existing = deps.configStore.getConfig().keys.find((k) => k.id === id);
        if (existing) {
          rawKey = existing.key;
        }
      }
      if (!rawKey) {
        throw new IpcValidationError('API Key 内容不能为空');
      }

      const rpm = obj.rpm !== undefined ? assertIntInRange(obj.rpm, 'RPM 限制', 0, 1_000_000) : 0;
      const concurrency =
        obj.concurrency !== undefined
          ? assertIntInRange(obj.concurrency, '并发上限', 0, 100_000)
          : 0;
      const priority =
        obj.priority !== undefined ? assertIntInRange(obj.priority, '优先级', 0, 100_000) : 100;
      const note =
        obj.note !== undefined
          ? assertSingleLineString(obj.note, 'Key 备注', { maxLen: 500 }) || undefined
          : undefined;

      return deps.gatewayManager.upsertKey({
        ...(id ? { id } : {}),
        providerId,
        name,
        key: rawKey,
        rpm,
        concurrency,
        priority,
        disabled: assertOptionalBoolean(obj.disabled, 'disabled', false),
        note,
      });
    },

    'key:delete': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, 'Key ID', { required: true, maxLen: 128 });
      return deps.gatewayManager.deleteKey(id);
    },

    'key:toggleDisabled': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '切换 Key 启用状态请求');
      const id = assertSingleLineString(req.id, 'Key ID', { required: true, maxLen: 128 });
      if (typeof req.disabled !== 'boolean') {
        throw new IpcValidationError('disabled 必须是布尔值');
      }
      return deps.gatewayManager.toggleKeyDisabled({ id, disabled: req.disabled });
    },

    'key:resetRuntime': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, 'Key ID', { required: true, maxLen: 128 });
      const res = await deps.gatewayManager.resetKeyRuntime(id);
      deps.onStateTickNeeded?.();
      return res;
    },

    'key:reveal': async (_event, rawId) => {
      const id = assertSingleLineString(rawId, 'Key ID', { required: true, maxLen: 128 });
      return deps.gatewayManager.revealKey(id);
    },

    'key:probeQuota': async (_event, rawReq) => {
      const req = assertPlainObject(rawReq, '查额度请求');
      const providerId = assertSingleLineString(req.providerId, '供应商 ID', {
        required: true,
        maxLen: 128,
      });
      const keyId = assertSingleLineString(req.keyId, 'Key ID', { required: true, maxLen: 128 });
      const mode =
        req.mode !== undefined
          ? assertEnum(req.mode, '查额度模式', ['models', 'auto'])
          : 'models';
      const res = await deps.gatewayManager.probeKeyQuota(providerId, keyId, mode);
      deps.onStateTickNeeded?.();
      return res;
    },

    'key:probeAll': async (_event, rawProviderId) => {
      const providerId =
        rawProviderId !== undefined
          ? assertSingleLineString(rawProviderId, '供应商 ID', { maxLen: 128 }) || undefined
          : undefined;
      const res = await deps.gatewayManager.probeAllKeys(providerId);
      deps.onStateTickNeeded?.();
      return res;
    },

    // ---- 用量统计趋势与诊断日志（3 个） ----
    'diagnostics:getUsageSeries': async (_event, rawFilter): Promise<UsageSeriesBucket[]> => {
      const f = assertPlainObject(rawFilter, '用量趋势筛选');
      const range = assertEnum<UsageTimeRange>(f.range, '时间范围', ['1h', '24h', '7d']);
      const instanceId =
        f.instanceId !== undefined
          ? assertSingleLineString(f.instanceId, '实例 ID', { maxLen: 128 }) || undefined
          : undefined;
      const keyId =
        f.keyId !== undefined
          ? assertSingleLineString(f.keyId, 'Key ID', { maxLen: 128 }) || undefined
          : undefined;
      const providerId =
        f.providerId !== undefined
          ? assertSingleLineString(f.providerId, '供应商 ID', { maxLen: 128 }) || undefined
          : undefined;
      return deps.gatewayManager.getUsageSeries({ range, instanceId, keyId, providerId });
    },

    'diagnostics:queryLogs': async (_event, rawFilter) => {
      const f = rawFilter !== undefined ? assertPlainObject(rawFilter, '日志筛选条件') : {};
      const filter: LogFilter = {};
      if (f.level !== undefined) {
        filter.level = assertEnum<'all' | 'debug' | 'info' | 'warn' | 'error'>(f.level, '日志级别', [
          'all',
          'debug',
          'info',
          'warn',
          'error',
        ]);
      }
      if (f.source !== undefined) {
        filter.source = assertEnum<
          'all' | 'system' | 'mihomo' | 'vpn' | 'gateway' | 'dsh' | 'probe' | 'ipc'
        >(f.source, '日志来源', [
          'all',
          'system',
          'mihomo',
          'vpn',
          'gateway',
          'dsh',
          'probe',
          'ipc',
        ]);
      }
      if (f.instanceId !== undefined) {
        filter.instanceId =
          assertSingleLineString(f.instanceId, '实例 ID', { maxLen: 128 }) || undefined;
      }
      if (f.channelId !== undefined) {
        filter.channelId =
          assertSingleLineString(f.channelId, '通道 ID', { maxLen: 128 }) || undefined;
      }
      if (f.providerId !== undefined) {
        filter.providerId =
          assertSingleLineString(f.providerId, '供应商 ID', { maxLen: 128 }) || undefined;
      }
      if (f.keyId !== undefined) {
        filter.keyId = assertSingleLineString(f.keyId, 'Key ID', { maxLen: 128 }) || undefined;
      }
      if (f.onlyErrors !== undefined) {
        filter.onlyErrors = assertBoolean(f.onlyErrors, 'onlyErrors');
      }
      if (f.slowOnly !== undefined) {
        filter.slowOnly = assertBoolean(f.slowOnly, 'slowOnly');
      }
      if (f.minLatencyMs !== undefined) {
        filter.minLatencyMs = assertIntInRange(f.minLatencyMs, '最小耗时(ms)', 0, 3_600_000);
      }
      if (f.since !== undefined) {
        filter.since = assertIntInRange(f.since, '起始时间戳', 0, Number.MAX_SAFE_INTEGER);
      }
      if (f.until !== undefined) {
        filter.until = assertIntInRange(f.until, '结束时间戳', 0, Number.MAX_SAFE_INTEGER);
      }
      if (f.search !== undefined) {
        filter.search = assertSingleLineString(f.search, '搜索关键词', { maxLen: 256 }) || undefined;
      }
      if (f.limit !== undefined) {
        filter.limit = assertIntInRange(f.limit, '分页大小', 1, 500);
      }
      if (f.offset !== undefined) {
        filter.offset = assertIntInRange(f.offset, '分页偏移', 0, 100_000);
      }
      return deps.gatewayManager.queryDiagnosticLogsPaged(filter);
    },

    'diagnostics:clearLogs': async () => {
      deps.gatewayManager.clearDiagnosticLogs();
      return { cleared: true };
    },
  };

  for (const channel of IPC_INVOKE_CHANNELS) {
    const fn = handlers[channel] as (
      event: IpcMainInvokeEvent,
      ...args: unknown[]
    ) => Promise<unknown>;

    deps.ipcMain.handle(channel, async (event, ...args): Promise<IpcResult<unknown>> => {
      if (deps.verifySender && !deps.verifySender(event)) {
        return {
          ok: false,
          error: {
            code: 'FORBIDDEN_CHANNEL',
            message: '拒绝来自未授权上下文的 IPC 调用',
          },
        };
      }
      try {
        const data = await fn(event, ...args);
        return { ok: true, data };
      } catch (err) {
        const secrets = [
          ...collectSecrets(deps.configStore),
          ...collectTransientSecrets(channel, args),
        ];
        const mapped = mapErrorToIpc(err, secrets);
        return { ok: false, error: mapped };
      }
    });
  }

  return {
    dispose(): void {
      for (const channel of IPC_INVOKE_CHANNELS) {
        deps.ipcMain.removeHandler(channel);
      }
    },
    getCachedDshDetect(): DshDetectResult | null {
      return cachedDshDetect;
    },
    refreshDshDetectCache,
  };
}
