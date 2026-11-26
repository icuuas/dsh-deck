/**
 * DSH Deck 全系统共享强类型领域模型
 */

// ==================== 基础枚举与联合类型 ====================

export type ThemeMode = 'system' | 'dark' | 'light';
export type IpCollisionGuardMode = 'warn' | 'strict';
export type MihomoIsolationMode = 'single_core' | 'per_channel';

export type ClashProxyType =
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'ss'
  | 'hysteria2'
  | 'anytls'
  | 'tuic'
  | 'socks5'
  | 'http';

export type ProxyNodeSource = 'link' | 'yaml' | 'subscription' | 'local_client';
export type ChannelFailoverState = 'healthy' | 'switching' | 'degraded';

export type KeyScheduleMode = 'exclusive' | 'failover' | 'round_robin';
export type KeyStatus = 'ready' | 'cooling' | 'exhausted' | 'dead' | 'disabled';

export type DshInstanceCreateMode = 'clone' | 'clean';
export type DshStorageStrategy = 'junction' | 'copy';
export type InstanceProxyMode = 'direct' | 'vpn_channel' | 'custom';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
export type LogSource = 'system' | 'mihomo' | 'vpn' | 'gateway' | 'dsh' | 'probe' | 'ipc';
export type UsageTimeRange = '1h' | '24h' | '7d';

// ==================== VPN 节点、订阅与解析模型（M2） ====================

export interface ClashProxy {
  name: string;
  type: ClashProxyType | string;
  server: string;
  port: number;
  ports?: string;
  udp?: boolean;
  tls?: boolean;
  servername?: string;
  sni?: string;
  'skip-cert-verify'?: boolean;
  'client-fingerprint'?: string;
  alpn?: string[];
  network?: string;
  uuid?: string;
  password?: string;
  alterId?: number;
  cipher?: string;
  flow?: string;
  token?: string;
  username?: string;
  'packet-encoding'?: string;
  encryption?: string;
  'reality-opts'?: {
    'public-key': string;
    'short-id'?: string;
    'support-x25519mlkem768'?: boolean;
  };
  'ws-opts'?: {
    path?: string;
    headers?: Record<string, string>;
    'v2ray-http-upgrade'?: boolean;
  };
  'grpc-opts'?: {
    'grpc-service-name'?: string;
  };
  'h2-opts'?: {
    host?: string[];
    path?: string;
  };
  'http-opts'?: {
    method?: string;
    path?: string[];
    headers?: Record<string, string[]>;
  };
  'xhttp-opts'?: {
    path?: string;
    host?: string;
    mode?: string;
  };
  plugin?: string;
  'plugin-opts'?: Record<string, unknown>;
  obfs?: string;
  'obfs-password'?: string;
  fingerprint?: string;
  up?: string;
  down?: string;
  'congestion-controller'?: string;
  'udp-relay-mode'?: string;
  'disable-sni'?: boolean;
  'reduce-rtt'?: boolean;
  'udp-over-tcp'?: boolean;
  'idle-session-check-interval'?: number;
  'idle-session-timeout'?: number;
  'min-idle-session'?: number;
  'dialer-proxy'?: string;
  [extra: string]: unknown;
}

export interface ClashProxyNode {
  id: string;
  name: string;
  type: ClashProxyType | string;
  server: string;
  port: number;
  source: ProxyNodeSource;
  subscriptionId?: string;
  region?: string;
  raw: ClashProxy;
  lastDelayMs?: number | null;
  lastTestedAt?: number;
  delayError?: string;
  addedAt: number;
}

export interface ParseLineError {
  line: number;
  input: string;
  scheme?: string;
  reason: string;
}

export interface ProxyParseOutput {
  proxies: ClashProxy[];
  errors: ParseLineError[];
}

export interface SubscriptionUserInfo {
  upload: number;
  download: number;
  total: number;
  expire: number;
}

export interface SubscriptionFetchOptions {
  userAgent?: string;
  proxyUrl?: string;
  timeoutMs?: number;
}

export interface SubscriptionResult {
  name?: string;
  proxies: ClashProxy[];
  errors: ParseLineError[];
  userInfo?: SubscriptionUserInfo;
  updateIntervalHours?: number;
  format: 'clash_yaml' | 'share_links' | 'base64_yaml' | 'base64_links';
}

export interface SubscriptionSource {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  userAgent?: string;
  useProxyChannelId?: string;
  autoUpdateHours?: number;
  nodeCount: number;
  userInfo?: SubscriptionUserInfo;
  lastUpdatedAt?: number;
  lastError?: string;
}

export interface LocalClientImportResult {
  client: 'clash-verge-rev';
  proxies: ClashProxy[];
  sourcePath: string;
  filteredInfoCount: number;
}

// ==================== 住宅落地代理、VPN 通道与防撞 IP（M2） ====================

export interface ResidentialProxy {
  id: string;
  name: string;
  protocol: 'socks5' | 'http';
  host: string;
  port: number;
  username?: string;
  password?: string;
  tls?: boolean;
  skipCertVerify?: boolean;
  udp?: boolean;
  note?: string;
  lastDelayMs?: number | null;
  lastEgress?: EgressProbeResult;
  createdAt: number;
}

export interface ResidentialProxyView extends Omit<ResidentialProxy, 'password'> {
  hasPassword: boolean;
}

export interface VpnChannel {
  id: string;
  index: number;
  name: string;
  enabled: boolean;
  listenHost: string;
  listenPort: number;
  selectedNodeName: string;
  chainedResidentialId?: string;
  fallbackNodeNames: string[];
  autoRegionFallback: boolean;
  autoFailoverEnabled: boolean;
  failoverThreshold: number;
  note?: string;
}

export interface EgressProbeResult {
  ok: boolean;
  ip: string;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  isp?: string;
  source: string;
  latencyMs: number;
  via: string;
  probedAt: number;
  error?: string;
}

export interface VpnChannelRuntime {
  channelId: string;
  proxyUrl: string;
  socksUrl: string;
  failoverState: ChannelFailoverState;
  consecutiveFailures: number;
  lastSwitchedAt?: number;
  lastSwitchReason?: string;
  blacklistedNodes: Record<string, number>;
  egress?: EgressProbeResult;
  frontDelayMs?: number | null;
  chainDelayMs?: number | null;
}

export interface IpCollisionItem {
  ip: string;
  ownerIds: string[];
  ownerNames: string[];
  severity: 'conflict' | 'shared_direct_notice';
}

export interface IpCollisionState {
  checkedAt: number;
  guardMode: IpCollisionGuardMode;
  hasConflict: boolean;
  collisions: IpCollisionItem[];
  ipOwnersMap: Record<string, string[]>;
}

export interface MihomoDetectResult {
  found: boolean;
  exePath: string;
  version?: string;
  source: 'config' | 'bundled' | 'path' | 'common_dir' | 'registry' | 'none';
  candidates: Array<{
    path: string;
    source: string;
    version?: string;
  }>;
}

export interface MihomoProcessStatus {
  running: boolean;
  pid?: number;
  version?: string;
  exePath?: string;
  apiBase?: string;
  error?: string;
  startedAt?: number;
}

export interface DownloadProgress {
  taskId: string;
  stage: 'resolving' | 'downloading' | 'verifying' | 'extracting' | 'done' | 'error';
  percent: number;
  receivedBytes: number;
  totalBytes: number;
  version?: string;
  message?: string;
}

// ==================== 多上游供应商、Key 池与用量统计（M3） ====================

export interface ModelDefinition {
  id: string;
  name: string;
  contextWindow?: number;
  maxTokens?: number;
}

export interface UpstreamProvider {
  id: string;
  name: string;
  baseUrl: string;
  userAgent?: string;
  models: ModelDefinition[];
  defaultModel?: string;
  customHeaders?: Record<string, string>;
  timeoutMs?: number;
  streamIdleTimeoutMs?: number;
  enabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface ApiKeyEntry {
  id: string;
  providerId: string;
  name: string;
  key: string;
  rpm: number;
  concurrency: number;
  priority: number;
  disabled: boolean;
  note?: string;
  createdAt: number;
}

export interface KeyRuntimeState {
  keyId: string;
  status: KeyStatus;
  inflight: number;
  rpmUsed: number;
  limit: number;
  used: number;
  remaining: number | null;
  resetAt: string;
  exhaustedUntil: number;
  dead: boolean;
  lastStatus: number;
  lastError: string;
  totalRequests: number;
  successRequests: number;
  errorRequests: number;
  avgLatencyMs: number;
  lastUsedAt: number;
}

export interface ApiKeyView extends Omit<ApiKeyEntry, 'key'> {
  maskedKey: string;
  hasKey: boolean;
  runtime: KeyRuntimeState;
}

export interface KeyProbeResult {
  ok: boolean;
  keyId: string;
  providerId: string;
  status: number;
  latencyMs: number;
  probeMethod: 'models' | 'chat_stream';
  quotaSupported: boolean;
  via: string;
  error?: string;
  runtime: KeyRuntimeState;
}

export interface UsageRecordInput {
  timestamp?: number;
  instanceId: string;
  providerId: string;
  keyId: string;
  model?: string;
  path: string;
  statusCode: number;
  ok: boolean;
  latencyMs: number;
  quotaDelta?: number;
  errorCode?: string;
}

export interface UsageBucket {
  bucketStart: number;
  granularity: '1m' | '1h';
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

export interface UsageSeriesBucket {
  bucketStart: number;
  label: string;
  requests: number;
  successes: number;
  failures: number;
  successRate: number;
  avgLatencyMs: number;
  quotaConsumed: number;
}

export interface DiagnosticLogEntry {
  id: string;
  timestamp: number;
  level: LogLevel;
  source: LogSource;
  instanceId?: string;
  instanceName?: string;
  channelId?: string;
  providerId?: string;
  keyId?: string;
  statusCode?: number;
  latencyMs?: number;
  slow?: boolean;
  message: string;
  detail?: string;
}

export interface LogFilter {
  level?: LogLevel | 'all';
  source?: LogSource | 'all';
  instanceId?: string;
  channelId?: string;
  providerId?: string;
  keyId?: string;
  onlyErrors?: boolean;
  slowOnly?: boolean;
  minLatencyMs?: number;
  since?: number;
  until?: number;
  search?: string;
  limit?: number;
  offset?: number;
}

// ==================== DSH 多开实例与插件技能同步（M4） ====================

export interface DshInstance {
  id: string;
  index: number;
  name: string;
  isPrimary: boolean;
  dshHome: string;
  userDataDir: string;
  createMode: DshInstanceCreateMode;
  storageStrategy: DshStorageStrategy;
  shareRuntimes: boolean;
  templateInstanceId?: string;
  gatewayHost: string;
  gatewayPort: number;
  proxyMode: InstanceProxyMode;
  vpnChannelId?: string;
  customProxyUrl?: string;
  autoBypassSystemProxy: boolean;
  providerId: string;
  keyScheduleMode: KeyScheduleMode;
  primaryKeyId?: string;
  keyPoolIds: string[];
  syncPrimaryProfile: boolean;
  colorBadge: string;
  note?: string;
  defaultWorkDir?: string;
  createdAt: number;
}

export interface DshInstanceRuntime {
  instanceId: string;
  running: boolean;
  pids: number[];
  mainPid?: number;
  hostPid?: number;
  gatewayListening: boolean;
  gatewayBaseUrl: string;
  gatewayError?: string;
  primaryBackedUp?: boolean;
  effectiveEgress?: EgressProbeResult;
  ipDuplicate: boolean;
  ipDuplicateWith: string[];
  activeKeyId?: string;
  lastStartedAt?: number;
}

export interface CreateInstanceInput {
  name: string;
  mode: DshInstanceCreateMode;
  storageStrategy: DshStorageStrategy;
  shareRuntimes: boolean;
  templateInstanceId?: string;
  proxyMode: InstanceProxyMode;
  vpnChannelId?: string;
  customProxyUrl?: string;
  autoBypassSystemProxy?: boolean;
  providerId?: string;
  keyScheduleMode?: KeyScheduleMode;
  primaryKeyId?: string;
  keyPoolIds?: string[];
  colorBadge?: string;
  note?: string;
  defaultWorkDir?: string;
}

export type UpdateInstanceInput = Partial<
  Omit<DshInstance, 'id' | 'index' | 'isPrimary' | 'createdAt'>
>;

export interface DshDetectResult {
  found: boolean;
  exePath: string;
  primaryDshHome: string;
  primaryDshHomeExists: boolean;
  primaryUserDataDir: string;
  primaryBackedUp: boolean;
  primaryTakenOver: boolean;
  version?: string;
}

export interface PluginItemInfo {
  name: string;
  version?: string;
  isBundle: boolean;
  isBaseBundle: boolean;
  inSource: boolean;
  inTarget: boolean;
  sourceVersion?: string;
  targetVersion?: string;
  status: 'same' | 'source_only' | 'target_only' | 'version_diff';
}

export interface SkillItemInfo {
  name: string;
  inSource: boolean;
  inTarget: boolean;
  sourceModifiedAt?: number;
  targetModifiedAt?: number;
  status: 'same' | 'source_only' | 'target_only' | 'modified';
}

export interface PresetAssetInfo {
  kind: 'agent-presets' | 'prompt-inject' | 'cordis-patch-prefs';
  label: string;
  inSource: boolean;
  inTarget: boolean;
}

export interface PluginSkillDiff {
  sourceInstanceId: string;
  targetInstanceId: string;
  plugins: PluginItemInfo[];
  skills: SkillItemInfo[];
  assets: PresetAssetInfo[];
  scannedAt: number;
}

export interface SyncSelectionRequest {
  sourceInstanceId: string;
  targetInstanceId: string;
  pluginNames: string[];
  skillNames: string[];
  syncAssets?: Array<'agent-presets' | 'prompt-inject' | 'cordis-patch-prefs'>;
  storageStrategy?: DshStorageStrategy;
  overwriteExisting?: boolean;
}

export interface SyncResult {
  ok: boolean;
  syncedPlugins: string[];
  syncedSkills: string[];
  syncedAssets: string[];
  skipped: string[];
  errors: string[];
}

// ==================== 全局配置、运行态持久化与推送载荷 ====================

export interface GeneralSettings {
  theme: ThemeMode;
  closeToTray: boolean;
  launchAtStartup: boolean;
  language: 'zh-CN';
  autoStartInstancesOnLaunch: boolean;
  maxLogEntries: number;
}

export interface PathSettings {
  dshExe: string;
  primaryDshHome: string;
  primaryUserDataDir: string;
  mihomoExe: string;
  autoDetectDsh: boolean;
  autoDetectMihomo: boolean;
}

export interface NetworkSettings {
  mihomoApiHost: string;
  mihomoApiPort: number;
  mihomoIsolationMode: MihomoIsolationMode;
  githubMirrorPrefix: string;
  subscriptionProxyChannelId: string;
  ipCollisionGuard: IpCollisionGuardMode;
  allowSharedDirectIp: boolean;
  autoProbeEgressOnStart: boolean;
  periodicEgressProbeSec: number;
  delayTestUrl: string;
  delayTestTimeoutMs: number;
  /** 本地网关拦截 HTTP 200 SSE 首包繁忙/错误事件并自动高频重连 */
  gatewayRetryOnBusySse: boolean;
  /** 本地网关在单 Key 模式下对瞬时 408/429/5xx 额外原地重连 */
  gatewayRetryOnHttpTransient: boolean;
  /** 本地网关单次请求最大高频重连次数 */
  gatewayRetryMaxAttempts: number;
  /** 本地网关重连初始退避毫秒数 */
  gatewayRetryInitialDelayMs: number;
  /** 本地网关重连最大退避毫秒数 */
  gatewayRetryMaxDelayMs: number;
  /** 写入 DSH 实例配置的原生最大重试次数 */
  dshRetryMaxRetries: number;
  /** 写入 DSH 实例配置的原生初始退避毫秒数 */
  dshRetryInitialDelayMs: number;
  /** 写入 DSH 实例配置的原生最大退避毫秒数 */
  dshRetryMaxDelayMs: number;
  /** 将 PI_AI_ERROR 加入 DSH 原生可重试错误码（解决流内繁忙报错直接中断） */
  dshRetryIncludePiAiError: boolean;
}

export interface AppConfig {
  version: number;
  general: GeneralSettings;
  paths: PathSettings;
  network: NetworkSettings;
  vpnChannels: VpnChannel[];
  subscriptions: SubscriptionSource[];
  clashProxies: ClashProxyNode[];
  residentialProxies: ResidentialProxy[];
  providers: UpstreamProvider[];
  keys: ApiKeyEntry[];
  instances: DshInstance[];
}

export interface RuntimeState {
  keys: Record<string, KeyRuntimeState>;
  usageBuckets: UsageBucket[];
  channelEgress: Record<string, EgressProbeResult>;
  directEgress?: EgressProbeResult;
  updatedAt: number;
}

export interface FullOverviewPayload {
  general: GeneralSettings;
  paths: PathSettings;
  network: NetworkSettings;
  instances: DshInstance[];
  vpnChannels: VpnChannel[];
  subscriptions: SubscriptionSource[];
  clashProxies: ClashProxyNode[];
  residentialProxies: ResidentialProxyView[];
  providers: UpstreamProvider[];
  keys: ApiKeyView[];
  instanceRuntimes: Record<string, DshInstanceRuntime>;
  channelRuntimes: Record<string, VpnChannelRuntime>;
  mihomo: MihomoProcessStatus;
  dshDetect: DshDetectResult;
  ipCollision: IpCollisionState;
  recentLogs: DiagnosticLogEntry[];
  timestamp: number;
}

export type OverviewPayload = FullOverviewPayload;

export interface StateTickPayload {
  instanceRuntimes: Record<string, DshInstanceRuntime>;
  channelRuntimes: Record<string, VpnChannelRuntime>;
  keyRuntimes: Record<string, KeyRuntimeState>;
  mihomo: MihomoProcessStatus;
  ipCollision: IpCollisionState;
  timestamp: number;
}

export type LiteTickPayload = StateTickPayload;

export interface FileDialogOptions {
  title?: string;
  mode: 'openFile' | 'openDirectory';
  defaultPath?: string;
  filters?: Array<{ name: string; extensions: string[] }>;
}
