/**
 * DSH Deck 全局共享常量定义（零硬编码密钥与个人路径）
 * 严禁在此文件写入任何个人绝对路径、私人域名、API 密钥或机场信息。
 */

/** 配置版本与网关/代理标识 */
export const CONFIG_SCHEMA_VERSION = 1;
export const DSH_GATEWAY_PROVIDER_ID = 'dshdeck';
export const DSH_PLACEHOLDER_KEY_ENV = 'DSH_DECK_PLACEHOLDER_KEY';
export const DSH_PRIMARY_BACKUP_SUFFIX = '.bak-dsh-deck';

/** DSH 官方程序与目录约定（仅通用名称，实际路径由自动探测或用户配置决定） */
export const DSH_EXE_NAME = 'DeepSeek Harness.exe';
export const DSH_DEFAULT_HOME_DIR_NAME = '.dsh';
export const DSH_DEFAULT_USER_DATA_SUBDIR = ['@deepseek-ai', 'dsh-desktop'] as const;
export const DSH_PROFILE_SUBPATH = ['profiles', 'desktop'] as const;
export const DSH_RUNTIMES_DIR = 'dsh-runtimes';

/** 全新干净模式初始化的官方基础核心包（不可缺少） */
export const DSH_BASE_BUNDLES = [
  '@deepseek-ai/dsh-base',
  '@deepseek-ai/dsh-web-app',
] as const;

/**
 * 克隆与插件同步时必须严格隔离的账号、凭据、会话与缓存条目
 * 无论克隆或同步操作，绝不允许复制或联接下列路径。
 */
export const DSH_ISOLATED_ENTRIES = [
  '.credentials.yaml',
  'sessions',
  'storages',
  'our-free-model',
  'attachments',
  'cache',
  '.anonymous-user-id',
  '.cc-switch-profile-sync.json',
] as const;

/** 允许按需克隆或同步的通用资产条目 */
export const DSH_CLONABLE_ASSETS = [
  'skills',
  '.agent-presets',
  'prompt-inject.md',
] as const;

/** 克隆原版模式时从主端保留的非敏感界面与策略配置条目标识 */
export const DSH_KEEP_CORDIS_PATCH_IDS = [
  'ui-settings-account',
  'ui-chat',
  'ui-settings',
  'ui-conversation',
  'compaction-basic',
  'tool-result-pruner',
  'spill-policy',
  'permission',
  'agent-preset-registry',
] as const;

/** 由 DSH Deck 网关接管维护的策略配置条目标识 */
export const DSH_GATEWAY_CORDIS_IDS = [
  'agent-default-model',
  'llm-pi-ai',
] as const;

/** 默认端口与回环地址起点 */
export const DEFAULT_PROXY_LISTEN_HOST_PREFIX = '127.0.0.';
export const DEFAULT_PROXY_LISTEN_HOST_START = '127.0.0.2';
export const DEFAULT_PROXY_LISTEN_PORT_START = 17892;

export const DEFAULT_GATEWAY_HOST_START = '127.0.0.1';
export const DEFAULT_GATEWAY_PORT_START = 19100;

export const DEFAULT_MIHOMO_API_HOST = '127.0.0.1';
export const DEFAULT_MIHOMO_API_PORT = 19098;

/**
 * DSH 子进程代理注入安全参数红线：
 * 1. 代理模式必须使用 DSH_SAFE_PROXY_BYPASS_LIST，严禁附加反向排除回环标记，
 *    否则回环请求会被送进代理导致桌面端无法连接本地网关。
 * 2. 直连模式传入 DSH_DIRECT_NO_PROXY_ARG，并清理所有代理环境变量。
 */
export const DSH_SAFE_PROXY_BYPASS_LIST = '127.0.0.0/8;localhost;::1';
export const DSH_DIRECT_NO_PROXY_ARG = '--no-proxy-server';
export const DSH_DEFAULT_NO_PROXY_ENV = '127.0.0.0/8,localhost,::1';

export const DSH_PROXY_ENV_VARS_TO_CLEAR = [
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'all_proxy',
  'no_proxy',
] as const;

/** VPN 分享链接与 Mihomo 支持的协议白名单 */
export const SUPPORTED_VPN_SCHEMES = [
  'vless',
  'vmess',
  'trojan',
  'ss',
  'hysteria2',
  'hy2',
  'anytls',
  'tuic',
  'socks5',
  'socks',
  'socks5s',
  'http',
  'https',
] as const;

export const SUPPORTED_CLASH_PROXY_TYPES = [
  'vless',
  'vmess',
  'trojan',
  'ss',
  'hysteria2',
  'anytls',
  'tuic',
  'socks5',
  'http',
] as const;

/** 从外部导入 Clash YAML 节点时必须剥离的潜在冲突或危险字段 */
export const DANGEROUS_CLASH_PROXY_FIELDS = [
  'dialer-proxy',
  'interface-name',
  'routing-mark',
] as const;

/** 订阅中常见非真实节点的流量或到期提示过滤正则 */
export const INFO_NODE_NAME_REGEX =
  /剩余流量|套餐到期|距离下次重置|到期时间|官网|网址|过期|续费|重置|Traffic|Expire|Reset|Website/i;

/** Mihomo 官方仓库与发布地址 */
export const MIHOMO_GITHUB_REPO = 'MetaCubeX/mihomo';
export const MIHOMO_RELEASE_API_URL =
  'https://api.github.com/repos/MetaCubeX/mihomo/releases/latest';
export const MIHOMO_RELEASE_LATEST_URL =
  'https://github.com/MetaCubeX/mihomo/releases/latest';
export const MIHOMO_EXPANDED_ASSETS_BASE_URL =
  'https://github.com/MetaCubeX/mihomo/releases/expanded_assets';

/** 真实公网出口 IP 多源探测列表（按优先级串联） */
export const EGRESS_PROBE_SOURCES = [
  { id: 'ip.sb', url: 'https://api.ip.sb/geoip', timeoutMs: 6000 },
  { id: 'ipwho.is', url: 'https://ipwho.is/', timeoutMs: 6500 },
  { id: 'ipapi.co', url: 'https://ipapi.co/json/', timeoutMs: 6500 },
  { id: 'ipify', url: 'https://api.ipify.org?format=json', timeoutMs: 5000 },
] as const;

/** 默认通用 User-Agent 与测速地址 */
export const DEFAULT_SUBSCRIPTION_USER_AGENT = 'clash.meta/v1.19.0';
export const DEFAULT_GATEWAY_USER_AGENT = 'OpenAI/Python 1.68.0';
export const DEFAULT_DELAY_TEST_URL = 'http://www.gstatic.com/generate_204';

/** OpenAI 兼容网关需要透传暴露的配额头与需过滤的逐跳头 */
export const QUOTA_RESPONSE_HEADERS = [
  'x-quota-limit',
  'x-quota-used',
  'x-quota-remaining',
  'x-quota-reset',
] as const;

export const HOP_BY_HOP_HEADERS = new Set<string>([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'content-length',
]);

/** 推流节流、防抖与状态机默认参数 */
export const PUSH_STATE_TICK_THROTTLE_MS = 550;
export const PUSH_LOG_BATCH_THROTTLE_MS = 300;
export const TRAY_REFRESH_DEBOUNCE_MS = 800;

export const DEFAULT_FAILOVER_THRESHOLD = 3;
export const DEFAULT_NODE_COOLDOWN_MS = 120_000;
export const DEFAULT_MIN_SWITCH_INTERVAL_MS = 15_000;
export const DEFAULT_DEGRADED_BACKOFF_MS = 60_000;
export const DEFAULT_SLOW_REQUEST_THRESHOLD_MS = 8_000;
export const DEFAULT_MAX_LOG_ENTRIES = 500;
