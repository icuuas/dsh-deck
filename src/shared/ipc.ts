/**
 * DSH Deck 类型化 IPC 白名单契约（主进程 ↔ 预加载脚本 ↔ 渲染进程）
 */
import type {
  ApiKeyEntry,
  ApiKeyView,
  AppConfig,
  ClashProxy,
  ClashProxyNode,
  CreateInstanceInput,
  DiagnosticLogEntry,
  DownloadProgress,
  DshDetectResult,
  DshInstance,
  DshInstanceRuntime,
  EgressProbeResult,
  FileDialogOptions,
  FullOverviewPayload,
  GeneralSettings,
  IpCollisionState,
  KeyProbeResult,
  KeyRuntimeState,
  LocalClientImportResult,
  LogFilter,
  MihomoDetectResult,
  MihomoProcessStatus,
  NetworkSettings,
  ParseLineError,
  PathSettings,
  PluginSkillDiff,
  ResidentialProxy,
  ResidentialProxyView,
  StateTickPayload,
  SubscriptionSource,
  SyncResult,
  SyncSelectionRequest,
  UpdateInstanceInput,
  UpstreamProvider,
  UsageSeriesBucket,
  UsageTimeRange,
  VpnChannel,
  VpnChannelRuntime,
} from './types';

// ==================== 统一结果与错误模型 ====================

export type IpcErrorCode =
  | 'VALIDATION_ERROR'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'IP_COLLISION'
  | 'MIHOMO_ERROR'
  | 'DSH_ERROR'
  | 'GATEWAY_ERROR'
  | 'NETWORK_ERROR'
  | 'FORBIDDEN_CHANNEL'
  | 'INTERNAL_ERROR';

export interface IpcError {
  code: IpcErrorCode | string;
  message: string;
  details?: unknown;
}

export type IpcResult<T> =
  | { ok: true; data: T }
  | { ok: false; error: IpcError };

// ==================== 请求-响应白名单映射表 ====================

export interface IpcInvokeMap {
  // ---- 总览与通用设置 ----
  'app:getOverview': {
    args: [];
    return: FullOverviewPayload;
  };
  'app:updateSettings': {
    args: [
      patch: {
        general?: Partial<GeneralSettings>;
        paths?: Partial<PathSettings>;
        network?: Partial<NetworkSettings>;
      },
    ];
    return: AppConfig;
  };
  'app:selectFileOrDirectory': {
    args: [opts: FileDialogOptions];
    return: { canceled: boolean; paths: string[] };
  };
  'app:copyText': {
    args: [text: string];
    return: { copied: boolean };
  };
  'app:getAppInfo': {
    args: [];
    return: { version: string; electron: string; node: string; dataDir: string };
  };

  // ---- DSH 探测、主端接管与多开实例控制 ----
  'dsh:detect': {
    args: [customExePath?: string];
    return: DshDetectResult;
  };
  'dsh:takeoverPrimary': {
    args: [enable: boolean];
    return: { backedUp: boolean; takenOver: boolean };
  };
  'instance:create': {
    args: [input: CreateInstanceInput];
    return: DshInstance;
  };
  'instance:update': {
    args: [req: { id: string; patch: UpdateInstanceInput }];
    return: DshInstance;
  };
  'instance:delete': {
    args: [req: { id: string; removeFiles?: boolean }];
    return: { deleted: boolean };
  };
  'instance:start': {
    args: [req: { id: string; ignoreCollisionOnce?: boolean }];
    return: DshInstanceRuntime;
  };
  'instance:stop': {
    args: [id: string];
    return: DshInstanceRuntime;
  };
  'instance:startAll': {
    args: [];
    return: Array<{ id: string; ok: boolean; error?: string }>;
  };
  'instance:stopAll': {
    args: [];
    return: Array<{ id: string; ok: boolean; error?: string }>;
  };
  'instance:focusWindow': {
    args: [id: string];
    return: { ok: boolean; hwnd?: number; reason?: string };
  };
  'instance:createDesktopShortcut': {
    args: [id: string];
    return: { ok: boolean; path: string };
  };

  // ---- 插件与技能可视化对比及按项同步 ----
  'plugin:compare': {
    args: [req: { sourceInstanceId: string; targetInstanceId: string }];
    return: PluginSkillDiff;
  };
  'plugin:sync': {
    args: [req: SyncSelectionRequest];
    return: SyncResult;
  };

  // ---- VPN 节点解析、订阅、本机导入与通道管理 ----
  'vpn:parseShareLinks': {
    args: [req: { input: string; saveToPool?: boolean }];
    return: { added: ClashProxyNode[]; parsed: ClashProxy[]; errors: ParseLineError[] };
  };
  'vpn:parseYamlNodes': {
    args: [req: { yamlText: string; saveToPool?: boolean }];
    return: { added: ClashProxyNode[]; parsed: ClashProxy[]; errors: ParseLineError[] };
  };
  'vpn:importLocalClient': {
    args: [req?: { client?: 'clash-verge-rev'; saveToPool?: boolean }];
    return: { added: ClashProxyNode[]; result: LocalClientImportResult };
  };
  'vpn:removeNodes': {
    args: [nodeIds: string[]];
    return: { removed: number };
  };
  'vpn:addSubscription': {
    args: [
      req: {
        name?: string;
        url: string;
        userAgent?: string;
        useProxyChannelId?: string;
        autoUpdateHours?: number;
      },
    ];
    return: { subscription: SubscriptionSource; nodeCount: number; errors: ParseLineError[] };
  };
  'vpn:updateSubscription': {
    args: [
      req: {
        id: string;
        patch: Partial<
          Pick<
            SubscriptionSource,
            'name' | 'url' | 'enabled' | 'userAgent' | 'useProxyChannelId' | 'autoUpdateHours'
          >
        >;
      },
    ];
    return: SubscriptionSource;
  };
  'vpn:refreshSubscription': {
    args: [id: string];
    return: { subscription: SubscriptionSource; nodeCount: number; errors: ParseLineError[] };
  };
  'vpn:deleteSubscription': {
    args: [req: { id: string; removeNodes?: boolean }];
    return: { deleted: boolean };
  };
  'vpn:upsertChannel': {
    args: [input: Omit<VpnChannel, 'id' | 'index'> & { id?: string }];
    return: VpnChannel;
  };
  'vpn:deleteChannel': {
    args: [id: string];
    return: { deleted: boolean };
  };
  'vpn:selectChannelNode': {
    args: [req: { channelId: string; nodeName: string; ignoreCollisionOnce?: boolean }];
    return: { runtime: VpnChannelRuntime; collision: IpCollisionState };
  };
  'vpn:selectNonCollidingFallback': {
    args: [channelId: string];
    return: { switched: boolean; nodeName?: string; egress?: EgressProbeResult; reason?: string };
  };
  'vpn:testNodeDelay': {
    args: [req: { nodeName: string; channelId?: string }];
    return: { nodeName: string; delayMs: number | null; error?: string };
  };
  'vpn:testAllNodesDelay': {
    args: [req?: { subscriptionId?: string; limit?: number }];
    return: Array<{ nodeName: string; delayMs: number | null; error?: string }>;
  };
  'vpn:probeChannelEgress': {
    args: [channelId: string];
    return: { egress: EgressProbeResult; collision: IpCollisionState };
  };
  'vpn:probeAllEgress': {
    args: [];
    return: {
      channelEgress: Record<string, EgressProbeResult>;
      directEgress?: EgressProbeResult;
      collision: IpCollisionState;
    };
  };
  'vpn:triggerChannelFailover': {
    args: [channelId: string];
    return: { switched: boolean; newNode?: string; reason?: string };
  };

  // ---- Mihomo 内核管理 ----
  'mihomo:detect': {
    args: [customPath?: string];
    return: MihomoDetectResult;
  };
  'mihomo:downloadOfficial': {
    args: [req?: { variant?: 'auto' | 'v3' | 'v2' | 'v1' | 'compatible'; mirrorPrefix?: string }];
    return: { path: string; version: string; sha256: string };
  };
  'mihomo:start': {
    args: [];
    return: MihomoProcessStatus;
  };
  'mihomo:stop': {
    args: [];
    return: MihomoProcessStatus;
  };
  'mihomo:restart': {
    args: [];
    return: MihomoProcessStatus;
  };

  // ---- 住宅/落地代理 ----
  'residential:upsert': {
    args: [input: Omit<ResidentialProxy, 'id' | 'createdAt'> & { id?: string }];
    return: ResidentialProxyView;
  };
  'residential:delete': {
    args: [id: string];
    return: { deleted: boolean };
  };
  'residential:revealPassword': {
    args: [id: string];
    return: { password: string };
  };
  'residential:test': {
    args: [id: string];
    return: { ok: boolean; latencyMs: number; egress?: EgressProbeResult; error?: string };
  };

  // ---- 多上游供应商与 Key 池 ----
  'provider:upsert': {
    args: [input: Omit<UpstreamProvider, 'id' | 'createdAt' | 'updatedAt'> & { id?: string }];
    return: UpstreamProvider;
  };
  'provider:delete': {
    args: [id: string];
    return: { deleted: boolean };
  };
  'key:upsert': {
    args: [input: Omit<ApiKeyEntry, 'id' | 'createdAt'> & { id?: string }];
    return: ApiKeyView;
  };
  'key:delete': {
    args: [id: string];
    return: { deleted: boolean };
  };
  'key:toggleDisabled': {
    args: [req: { id: string; disabled: boolean }];
    return: ApiKeyView;
  };
  'key:resetRuntime': {
    args: [id: string];
    return: KeyRuntimeState;
  };
  'key:reveal': {
    args: [id: string];
    return: { key: string };
  };
  'key:probeQuota': {
    args: [req: { providerId: string; keyId: string; mode?: 'models' | 'auto' }];
    return: KeyProbeResult;
  };
  'key:probeAll': {
    args: [providerId?: string];
    return: KeyProbeResult[];
  };

  // ---- 用量统计趋势与诊断日志 ----
  'diagnostics:getUsageSeries': {
    args: [filter: { range: UsageTimeRange; instanceId?: string; keyId?: string; providerId?: string }];
    return: UsageSeriesBucket[];
  };
  'diagnostics:queryLogs': {
    args: [filter: LogFilter];
    return: { items: DiagnosticLogEntry[]; total: number };
  };
  'diagnostics:clearLogs': {
    args: [];
    return: { cleared: boolean };
  };
}

export type IpcInvokeChannel = keyof IpcInvokeMap;
export type IpcInvokeArgs<K extends IpcInvokeChannel> = IpcInvokeMap[K]['args'];
export type IpcInvokeReturn<K extends IpcInvokeChannel> = IpcInvokeMap[K]['return'];

// ==================== 单向推送事件白名单映射表 ====================

export interface IpcEventMap {
  'event:stateTick': StateTickPayload;
  'event:fullState': FullOverviewPayload;
  'event:logBatch': DiagnosticLogEntry[];
  'event:downloadProgress': DownloadProgress;
}

export type IpcEventChannel = keyof IpcEventMap;

// ==================== 运行时白名单单一真源（编译期强制与映射表同步） ====================

const INVOKE_CHANNEL_SET: Record<IpcInvokeChannel, true> = {
  'app:getOverview': true,
  'app:updateSettings': true,
  'app:selectFileOrDirectory': true,
  'app:copyText': true,
  'app:getAppInfo': true,
  'dsh:detect': true,
  'dsh:takeoverPrimary': true,
  'instance:create': true,
  'instance:update': true,
  'instance:delete': true,
  'instance:start': true,
  'instance:stop': true,
  'instance:startAll': true,
  'instance:stopAll': true,
  'instance:focusWindow': true,
  'instance:createDesktopShortcut': true,
  'plugin:compare': true,
  'plugin:sync': true,
  'vpn:parseShareLinks': true,
  'vpn:parseYamlNodes': true,
  'vpn:importLocalClient': true,
  'vpn:removeNodes': true,
  'vpn:addSubscription': true,
  'vpn:updateSubscription': true,
  'vpn:refreshSubscription': true,
  'vpn:deleteSubscription': true,
  'vpn:upsertChannel': true,
  'vpn:deleteChannel': true,
  'vpn:selectChannelNode': true,
  'vpn:selectNonCollidingFallback': true,
  'vpn:testNodeDelay': true,
  'vpn:testAllNodesDelay': true,
  'vpn:probeChannelEgress': true,
  'vpn:probeAllEgress': true,
  'vpn:triggerChannelFailover': true,
  'mihomo:detect': true,
  'mihomo:downloadOfficial': true,
  'mihomo:start': true,
  'mihomo:stop': true,
  'mihomo:restart': true,
  'residential:upsert': true,
  'residential:delete': true,
  'residential:revealPassword': true,
  'residential:test': true,
  'provider:upsert': true,
  'provider:delete': true,
  'key:upsert': true,
  'key:delete': true,
  'key:toggleDisabled': true,
  'key:resetRuntime': true,
  'key:reveal': true,
  'key:probeQuota': true,
  'key:probeAll': true,
  'diagnostics:getUsageSeries': true,
  'diagnostics:queryLogs': true,
  'diagnostics:clearLogs': true,
};

const EVENT_CHANNEL_SET: Record<IpcEventChannel, true> = {
  'event:stateTick': true,
  'event:fullState': true,
  'event:logBatch': true,
  'event:downloadProgress': true,
};

export const IPC_INVOKE_CHANNELS: readonly IpcInvokeChannel[] = Object.freeze(
  Object.keys(INVOKE_CHANNEL_SET) as IpcInvokeChannel[],
);

export const IPC_EVENT_CHANNELS: readonly IpcEventChannel[] = Object.freeze(
  Object.keys(EVENT_CHANNEL_SET) as IpcEventChannel[],
);

// ==================== Preload 暴露契约（window.dshDeck） ====================

export interface DshDeckPreloadApi {
  invoke<K extends IpcInvokeChannel>(
    channel: K,
    ...args: IpcInvokeArgs<K>
  ): Promise<IpcResult<IpcInvokeReturn<K>>>;
  onStateTick(listener: (payload: StateTickPayload) => void): () => void;
  onFullState(listener: (payload: FullOverviewPayload) => void): () => void;
  onLogBatch(listener: (entries: DiagnosticLogEntry[]) => void): () => void;
  onDownloadProgress(listener: (progress: DownloadProgress) => void): () => void;
}
