/**
 * DSH Deck 多上游供应商、全能 Key 池与 OpenAI 兼容本地网关引擎（M3）
 *
 * 核心职责：
 * - 多上游供应商通用 CRUD 与合法性校验（F11，零硬编码预置域名）
 * - Key 池管理、运行态校准、60 秒滑动 RPM 窗口与 0.5s 闪电查额度/优雅降级（F12）
 * - 三种调度模式（exclusive / failover / round_robin）、本地 HTTP 网关与 SSE 零缓冲透传（F13）
 * - ProxyAgent 代理转发与真实传输层故障解耦（HTTP 401/429 绝不误报 VPN 断连）（F13）
 * - 请求用量聚合与脱敏诊断日志记录/多维查询委派（F14）
 */
import { randomUUID } from 'node:crypto';
import http, { type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { request as undiciRequest, ProxyAgent, type Dispatcher } from 'undici';
import {
  DEFAULT_GATEWAY_HOST_START,
  DEFAULT_GATEWAY_PORT_START,
  DEFAULT_GATEWAY_USER_AGENT,
  DEFAULT_SLOW_REQUEST_THRESHOLD_MS,
  HOP_BY_HOP_HEADERS,
  QUOTA_RESPONSE_HEADERS,
} from '../shared/constants';
import type {
  ApiKeyEntry,
  ApiKeyView,
  DiagnosticLogEntry,
  DshInstance,
  KeyProbeResult,
  KeyRuntimeState,
  KeyScheduleMode,
  KeyStatus,
  LogFilter,
  ModelDefinition,
  UpstreamProvider,
  UsageSeriesBucket,
} from '../shared/types';
import { ConfigStore, type UsageSeriesFilter, createInitialKeyRuntime } from './config-store';

/** 代理通道与故障解耦回调钩子（由 M2 MihomoManager 或测试注入） */
export interface GatewayProxyHooks {
  getChannelProxyUrl?: (channelId: string) => string | null | undefined;
  onChannelNetworkFailure?: (channelId: string, err: unknown) => void | Promise<void>;
  onChannelSuccess?: (channelId: string) => void | Promise<void>;
}

/** GatewayManager 构造配置 */
export interface GatewayManagerOptions extends GatewayProxyHooks {
  configStore: ConfigStore;
  slowThresholdMs?: number;
  probeTimeoutMs?: number;
  probeChatTimeoutMs?: number;
  defaultCooldownMs?: number;
  maxRequestBodyBytes?: number;
  defaultRequestTimeoutMs?: number;
  defaultStreamIdleTimeoutMs?: number;
}

/** 单实例本地网关运行状态视图 */
export interface InstanceGatewayStatus {
  instanceId: string;
  gatewayListening: boolean;
  gatewayBaseUrl: string;
  host: string;
  port: number;
  gatewayError?: string;
  activeKeyId?: string;
}

interface RunningGatewayServer {
  instanceId: string;
  server: http.Server;
  host: string;
  port: number;
  baseUrl: string;
  configuredPort: number;
}

interface BufferedUpstreamResponse {
  statusCode: number;
  headers: IncomingHttpHeaders;
  bodyBuffer: Buffer;
  bodyText: string;
}

const DEFAULT_PROBE_TIMEOUT_MS = 8_000;
const DEFAULT_PROBE_CHAT_TIMEOUT_MS = 10_000;
const DEFAULT_COOLDOWN_MS = 60_000;
const MAX_COOLDOWN_MS = 24 * 60 * 60 * 1000;
const MAX_ECMA_DATE_MS = 8_640_000_000_000_000;
const DEFAULT_MAX_REQUEST_BODY_BYTES = 50 * 1024 * 1024; // 50 MiB
const MAX_ERROR_BODY_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_REQUEST_TIMEOUT_MS = 120_000;
const DEFAULT_STREAM_IDLE_TIMEOUT_MS = 120_000;
const RPM_WINDOW_MS = 60_000;
const VALID_HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const SENSITIVE_QUERY_KEYS = new Set<string>([
  'key',
  'api_key',
  'apikey',
  'api-key',
  'x-api-key',
  'x_api_key',
  'token',
  'access_token',
  'access-token',
  'auth_token',
  'refresh_token',
  'id_token',
  'secret',
  'client_secret',
  'app_secret',
  'authorization',
  'auth',
  'password',
  'passwd',
  'pwd',
  'sig',
  'signature',
]);

const CONTROLLED_REQUEST_HEADERS = new Set<string>([
  'host',
  'authorization',
  'x-api-key',
  'accept-encoding',
  'proxy-authorization',
  'proxy-connection',
  'content-length',
]);

const TRANSPORT_ERR_CODES = new Set<string>([
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EHOSTDOWN',
  'ENETDOWN',
  'EPIPE',
  'ECONNABORTED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_PRX_CONN',
  'UND_ERR_PRX_TLS',
  'Socks5ProxyError',
  'CERT_HAS_EXPIRED',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
]);

const noop = (): void => {};

const TRANSIENT_HTTP_RETRY_STATUSES = new Set<number>([408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524]);
const FATAL_GATEWAY_ERROR_RE =
  /daily_quota_exceeded|invalid_api_key|authentication_error|insufficient_quota|context_length_exceeded|context_window_exceeded|invalid_request_error|model_not_found/i;
const BUSY_GATEWAY_ERROR_RE =
  /service is busy|server is busy|temporarily unavailable|too many requests|rate.?limit|overloaded|try again|capacity|upstream error|bad gateway|gateway timeout|session_limit_reached/i;

export interface FirstPayloadInspection {
  verdict: 'healthy' | 'retry' | 'pending';
  reason?: string;
  sawRoleOnly?: boolean;
}

/** 计算带随机抖动的高频指数退避延迟 */
export function computeRetryBackoffMs(
  attempt: number,
  initialDelayMs = 300,
  maxDelayMs = 2000,
  jitterRatio = 0.15,
  randomFn: () => number = Math.random,
): number {
  const safeInitial = Math.max(50, Math.floor(initialDelayMs));
  const safeMax = Math.max(safeInitial, Math.floor(maxDelayMs));
  const safeJitter = Math.min(1, Math.max(0, jitterRatio));
  const base = Math.min(safeInitial * 2 ** Math.min(Math.max(0, attempt), 16), safeMax);
  const factor = 1 - safeJitter + 2 * safeJitter * randomFn();
  return Math.max(50, Math.min(Math.round(base * factor), safeMax));
}

function isFatalGatewayErrorText(text: string): boolean {
  return FATAL_GATEWAY_ERROR_RE.test(text);
}

/**
 * 探测 HTTP 2xx 响应首包是否属于伪 200 上游繁忙/错误事件。
 * 严格区分模型正常输出（choices[].delta.content/reasoning_content/tool_calls 或普通业务帧）与上游错误体，
 * 绝不把正常内容误判为繁忙重试，同时对正常响应实现首帧 0ms 立即放行。
 */
export function inspectFirstResponsePayload(rawText: string, isSse: boolean): FirstPayloadInspection {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { verdict: 'pending' };
  }

  if (!isSse) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        if (obj.error || obj.type === 'error' || obj.object === 'error') {
          const errField = obj.error;
          const msg =
            typeof errField === 'string'
              ? errField
              : errField && typeof errField === 'object' && typeof (errField as Record<string, unknown>).message === 'string'
                ? String((errField as Record<string, unknown>).message)
                : typeof obj.message === 'string'
                  ? obj.message
                  : trimmed.slice(0, 160);
          if (isFatalGatewayErrorText(msg) || isFatalGatewayErrorText(trimmed)) {
            return { verdict: 'healthy' };
          }
          return { verdict: 'retry', reason: `HTTP 200 错误响应: ${msg.slice(0, 120)}` };
        }
        return { verdict: 'healthy' };
      }
    } catch {
      return rawText.length < 4096 ? { verdict: 'pending' } : { verdict: 'healthy' };
    }
    return { verdict: 'healthy' };
  }

  const normalized = rawText.replace(/\r\n/g, '\n');
  const frames = normalized.split('\n\n');
  const completeCount = normalized.endsWith('\n\n') ? frames.length : frames.length - 1;
  if (completeCount <= 0) {
    if (trimmed.startsWith('{')) {
      try {
        const obj = JSON.parse(trimmed) as Record<string, unknown>;
        if (obj?.error || obj?.type === 'error' || obj?.object === 'error') {
          const errField = obj.error;
          const msg =
            typeof errField === 'string'
              ? errField
              : errField && typeof errField === 'object' && typeof (errField as Record<string, unknown>).message === 'string'
                ? String((errField as Record<string, unknown>).message)
                : typeof obj.message === 'string'
                  ? obj.message
                  : trimmed.slice(0, 120);
          return isFatalGatewayErrorText(msg) || isFatalGatewayErrorText(trimmed)
            ? { verdict: 'healthy' }
            : { verdict: 'retry', reason: `SSE 裸错误体: ${msg.slice(0, 120)}` };
        }
      } catch {
        // 等待后续字节凑齐帧
      }
    }
    return rawText.length >= 16_384 ? { verdict: 'healthy' } : { verdict: 'pending' };
  }

  let sawRoleOnly = false;
  for (let i = 0; i < completeCount; i += 1) {
    const frame = frames[i].trim();
    if (!frame) continue;
    let eventName = '';
    const dataLines: string[] = [];
    for (const line of frame.split('\n')) {
      if (line.startsWith(':')) continue;
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim().toLowerCase();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    const dataStr = dataLines.join('\n').trim();
    if (eventName === 'error') {
      if (isFatalGatewayErrorText(dataStr)) {
        return { verdict: 'healthy' };
      }
      return { verdict: 'retry', reason: `SSE error 事件: ${(dataStr || 'upstream error').slice(0, 120)}` };
    }
    if (!dataStr) continue;
    if (dataStr === '[DONE]') {
      return { verdict: 'healthy' };
    }

    try {
      const parsed: unknown = JSON.parse(dataStr);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        if (obj.error || obj.type === 'error' || obj.object === 'error') {
          const errField = obj.error;
          const msg =
            typeof errField === 'string'
              ? errField
              : errField && typeof errField === 'object' && typeof (errField as Record<string, unknown>).message === 'string'
                ? String((errField as Record<string, unknown>).message)
                : typeof obj.message === 'string'
                  ? obj.message
                  : dataStr.slice(0, 120);
          if (isFatalGatewayErrorText(msg) || isFatalGatewayErrorText(dataStr)) {
            return { verdict: 'healthy' };
          }
          return { verdict: 'retry', reason: `SSE 流内繁忙/错误: ${msg.slice(0, 120)}` };
        }

        if (Array.isArray(obj.choices) && obj.choices.length > 0) {
          const c0 = obj.choices[0] as Record<string, unknown> | undefined;
          const delta = (c0?.delta ?? c0?.message) as Record<string, unknown> | undefined;
          const hasRealPayload = Boolean(
            (typeof delta?.content === 'string' && delta.content.length > 0) ||
              (typeof delta?.reasoning_content === 'string' && delta.reasoning_content.length > 0) ||
              (typeof delta?.reasoning === 'string' && delta.reasoning.length > 0) ||
              (Array.isArray(delta?.tool_calls) && delta.tool_calls.length > 0) ||
              (typeof c0?.finish_reason === 'string' && c0.finish_reason !== 'error'),
          );
          if (hasRealPayload) {
            return { verdict: 'healthy' };
          }
          sawRoleOnly = true;
          continue;
        }

        if (typeof obj.message === 'string' && BUSY_GATEWAY_ERROR_RE.test(obj.message) && !isFatalGatewayErrorText(obj.message)) {
          return { verdict: 'retry', reason: `SSE 流内繁忙: ${obj.message.slice(0, 120)}` };
        }
        return { verdict: 'healthy' };
      }
      return { verdict: 'healthy' };
    } catch {
      if (BUSY_GATEWAY_ERROR_RE.test(dataStr) && !isFatalGatewayErrorText(dataStr)) {
        return { verdict: 'retry', reason: `SSE 错误文本帧: ${dataStr.slice(0, 120)}` };
      }
      return { verdict: 'healthy' };
    }
  }

  return rawText.length >= 16_384 ? { verdict: 'healthy' } : { verdict: 'pending', sawRoleOnly };
}

function cancellableSleep(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, Math.max(0, ms));
    timer.unref?.();
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function stripHostBrackets(host: string): string {
  return host.replace(/^\[|\]$/g, '');
}

function formatUrlHost(host: string): string {
  const clean = stripHostBrackets(host);
  return clean.includes(':') ? `[${clean}]` : clean;
}

function normalizeHttpStatusCode(status: number, fallback = 502): number {
  return Number.isInteger(status) && status >= 100 && status <= 999 ? status : fallback;
}

/** 脱敏展示 API Key，避免日志或视图泄露完整密钥 */
export function maskApiKey(rawKey: string): string {
  const key = rawKey.trim();
  if (!key) return '';
  if (key.length <= 4) {
    return '*'.repeat(key.length);
  }
  if (key.length <= 8) {
    return `${key.slice(0, 2)}${'*'.repeat(key.length - 4)}${key.slice(-2)}`;
  }
  const head = key.length >= 14 ? key.slice(0, 6) : key.slice(0, 4);
  const tail = key.slice(-4);
  return `${head}****${tail}`;
}

function maskAuthorityPasswordInUrl(rawUrl: string): string {
  const schemeMatch = rawUrl.match(/^([a-z][a-z0-9+.-]*:\/\/)(.*)$/i);
  if (!schemeMatch) return rawUrl;
  const [, schemePrefix, rest] = schemeMatch;
  const sepIdx = rest.search(/[/?]/);
  const authority = sepIdx >= 0 ? rest.slice(0, sepIdx) : rest;
  const suffix = sepIdx >= 0 ? rest.slice(sepIdx) : '';
  const authMatch = authority.match(/^([^:@#/\s]+):(.+)@([^@#/\s]+)$/);
  if (!authMatch) return rawUrl;
  return `${schemePrefix}${authMatch[1]}:***@${authMatch[3]}${suffix}`;
}

function sanitizeQueryRegexFallback(text: string): string {
  return text.replace(
    /([?&](?:api[-_]?key|apikey|x[-_]?api[-_]?key|key|access[-_]?token|auth[-_]?token|refresh[-_]?token|id[-_]?token|token|client[-_]?secret|app[-_]?secret|secret|authorization|auth|password|passwd|pwd|signature|sig)=)([^&#\s"']*)/gi,
    '$1***',
  );
}

/** 清理 URL 中的密码与敏感查询参数，同时保留 api-version 等正常业务参数 */
export function sanitizeUrlForLog(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return trimmed;

  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  const preMasked = hasScheme ? maskAuthorityPasswordInUrl(trimmed) : trimmed;

  try {
    const parsed = hasScheme ? new URL(preMasked) : new URL(preMasked, 'http://placeholder.invalid');
    if (parsed.password) {
      parsed.password = '***';
    }
    const keys = Array.from(parsed.searchParams.keys());
    for (const k of keys) {
      if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase())) {
        parsed.searchParams.set(k, '***');
      }
    }
    if (hasScheme) {
      return parsed.toString();
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    const maskedAuth = preMasked.replace(
      /([a-z][a-z0-9+.-]*:\/\/[^/\s:@#]+:)([^/\s]+)(@[^@#/\s]+)/gi,
      '$1***$3',
    );
    return sanitizeQueryRegexFallback(maskedAuth);
  }
}

/** 清理文本中的明文密钥（支持单串或全池集合、短 Key 与特殊字符）、Bearer 令牌、代理密码及 URL 敏感参数 */
export function sanitizeSecretText(text: string, secrets?: string | Iterable<string>): string {
  let out = text;

  const secretList: string[] = [];
  if (typeof secrets === 'string') {
    secretList.push(secrets);
  } else if (secrets) {
    for (const s of secrets) {
      if (typeof s === 'string') secretList.push(s);
    }
  }

  const replacements = new Map<string, string>();
  for (const raw of secretList) {
    const trimmed = raw.trim();
    if (trimmed.length < 3) continue;
    const masked = maskApiKey(trimmed);
    replacements.set(trimmed, masked);
    try {
      const encoded = encodeURIComponent(trimmed);
      if (encoded && encoded !== trimmed && encoded.length >= 3) {
        replacements.set(encoded, masked);
      }
    } catch {
      // 忽略异常编码
    }
  }

  const orderedSecrets = Array.from(replacements.keys()).sort((a, b) => b.length - a.length);
  for (const needle of orderedSecrets) {
    const masked = replacements.get(needle)!;
    const re = new RegExp(escapeRegExp(needle), 'g');
    out = out.replace(re, masked);
  }

  out = out.replace(/Bearer\s+[A-Za-z0-9._\-+/=]{4,}/gi, 'Bearer [REDACTED]');
  out = out.replace(
    /([a-z][a-z0-9+.-]*:\/\/[^/\s:@#]+:)([^/\s"']+)(@[^@#/\s"']+)/gi,
    '$1***$3',
  );
  out = sanitizeQueryRegexFallback(out);
  return out;
}

/** 规范拼接上游 Base URL 与请求路径，保留 Base URL 查询参数并安全合并客户端查询参数 */
export function joinUpstreamUrl(baseUrl: string, targetPath: string): string {
  const parsedBase = new URL(baseUrl.trim());
  const basePath = parsedBase.pathname.replace(/\/+$/, '');

  const rawTarget = targetPath.startsWith('/') ? targetPath : `/${targetPath}`;
  const qIdx = rawTarget.indexOf('?');
  const hashIdx = rawTarget.indexOf('#');
  const pathEnd =
    qIdx >= 0 && hashIdx >= 0 ? Math.min(qIdx, hashIdx) : qIdx >= 0 ? qIdx : hashIdx >= 0 ? hashIdx : rawTarget.length;
  const pathPart = rawTarget.slice(0, pathEnd);
  const queryPart = qIdx >= 0 ? rawTarget.slice(qIdx + 1, hashIdx >= 0 && hashIdx > qIdx ? hashIdx : undefined) : '';

  let normalizedTargetPath = pathPart.replace(/\/{2,}/g, '/');
  if (/\/v1$/i.test(basePath)) {
    if (/^\/v1$/i.test(normalizedTargetPath)) {
      normalizedTargetPath = '';
    } else if (/^\/v1\//i.test(normalizedTargetPath)) {
      normalizedTargetPath = normalizedTargetPath.slice(3);
    }
  }

  const combinedPath = `${basePath}${normalizedTargetPath}` || '/';
  parsedBase.pathname = combinedPath;

  const mergedParams = new URLSearchParams(parsedBase.search);
  if (queryPart.length > 0) {
    const reqParams = new URLSearchParams(queryPart);
    const reqKeys = new Set<string>();
    for (const [k] of reqParams) {
      reqKeys.add(k);
    }
    // 客户端显式传入同名键覆盖 baseUrl 默认值，同时保留 baseUrl 其他业务参数（如 api-version）
    for (const k of reqKeys) {
      mergedParams.delete(k);
    }
    for (const [k, v] of reqParams) {
      mergedParams.append(k, v);
    }
  }
  const mergedSearch = mergedParams.toString();
  parsedBase.search = mergedSearch ? `?${mergedSearch}` : '';
  return parsedBase.toString();
}

/** 提取非空单值响应头，严格过滤空字符串、空白字符串及全空数组 */
function extractHeaderString(headers: IncomingHttpHeaders, name: string): string | undefined {
  const target = name.toLowerCase();
  let raw = headers[target];
  if (raw === undefined) {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === target) {
        raw = v;
        break;
      }
    }
  }
  if (raw === undefined) return undefined;
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === 'string') {
        const trimmed = item.trim();
        if (trimmed.length > 0) {
          return trimmed;
        }
      }
    }
    return undefined;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  return undefined;
}

function parseHeaderFiniteNumber(headers: IncomingHttpHeaders, name: string): number | undefined {
  const str = extractHeaderString(headers, name);
  if (str === undefined) return undefined;
  const num = Number(str);
  return Number.isFinite(num) ? num : undefined;
}

/**
 * 解析配额重置时间或 Retry-After 文本为绝对时间戳（毫秒）
 * 支持：纯数字秒/毫秒（含 <= 7 天相对秒判断）、ISO-8601 或 HTTP-date，并限制 ECMAScript Date 合法范围
 */
function parseResetTimestampMs(raw: string, now: number): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  let ms: number | null = null;
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const num = Number(trimmed);
    if (!Number.isFinite(num) || num < 0) return null;
    // 小于 10^9 视为相对秒数（例如 "60" 或 "300"）
    if (num < 1_000_000_000) {
      ms = now + Math.round(num * 1000);
    } else {
      // 10 位级为 Unix 秒，13 位级为 Unix 毫秒
      ms = num < 10_000_000_000 ? Math.round(num * 1000) : Math.round(num);
    }
  } else {
    const parsed = Date.parse(trimmed);
    if (Number.isFinite(parsed)) {
      ms = parsed;
    }
  }

  if (ms === null || !Number.isFinite(ms) || Math.abs(ms) > MAX_ECMA_DATE_MS) {
    return null;
  }
  return ms;
}

/** 解析 Retry-After 头为等待毫秒数 */
function parseRetryAfterMs(raw: string | undefined, now: number): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.round(secs * 1000);
    }
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, dateMs - now);
  }
  return null;
}

/** 判断异常是否属于传输层、DNS、TLS 或代理隧道握手故障（绝不把上游 HTTP 4xx/5xx 判为通道故障） */
export function isTransportOrProxyFailure(err: unknown, clientAborted: boolean): boolean {
  if (clientAborted) return false;
  let current: unknown = err;
  for (let depth = 0; depth < 6 && current !== null && current !== undefined; depth += 1) {
    if (typeof current === 'object') {
      const obj = current as {
        code?: unknown;
        name?: unknown;
        message?: unknown;
        cause?: unknown;
      };
      const code = typeof obj.code === 'string' ? obj.code : '';
      const name = typeof obj.name === 'string' ? obj.name : '';
      const message = typeof obj.message === 'string' ? obj.message : '';

      if (name === 'Socks5ProxyError' || code.startsWith('UND_ERR_SOCKS5')) {
        return true;
      }
      if (code && TRANSPORT_ERR_CODES.has(code)) {
        return true;
      }
      if (code.startsWith('ERR_TLS_') || code.startsWith('ERR_SSL_')) {
        return true;
      }
      if (code === 'UND_ERR_ABORTED' && /when HTTP Tunneling|Proxy response/i.test(message)) {
        return true;
      }
      if (code === 'UND_ERR_INVALID_ARG' && /Proxy Authentication Required/i.test(message)) {
        return true;
      }
      if (name === 'TimeoutError' || code === 'ABORT_ERR') {
        return true;
      }
      if (
        /Proxy response .* !== 200|ECONNREFUSED|ECONNRESET|ETIMEDOUT|socket hang up|Socks5/i.test(
          message,
        )
      ) {
        return true;
      }
      current = obj.cause;
    } else {
      break;
    }
  }
  return false;
}

function normalizeProxyUrlForUndici(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  const parsed = new URL(trimmed);
  const proto = parsed.protocol.toLowerCase();
  if (!['http:', 'https:', 'socks5:', 'socks:', 'socks5h:'].includes(proto)) {
    throw new Error(`不支持的代理协议: ${parsed.protocol}`);
  }
  if (proto === 'socks5h:') {
    parsed.protocol = 'socks5:';
  }
  return parsed.toString();
}

export class GatewayManager {
  private readonly configStore: ConfigStore;
  private readonly getChannelProxyUrlHook?: (channelId: string) => string | null | undefined;
  private readonly onChannelNetworkFailureHook?: (channelId: string, err: unknown) => void | Promise<void>;
  private readonly onChannelSuccessHook?: (channelId: string) => void | Promise<void>;

  private readonly slowThresholdMs: number;
  private readonly probeTimeoutMs: number;
  private readonly probeChatTimeoutMs: number;
  private readonly defaultCooldownMs: number;
  private readonly maxRequestBodyBytes: number;
  private readonly defaultRequestTimeoutMs: number;
  private readonly defaultStreamIdleTimeoutMs: number;

  /** 每把 Key 近 60 秒请求时间戳滑动窗口（仅内存态） */
  private readonly rpmTimestamps = new Map<string, number[]>();
  /** 每个实例在 round_robin 模式下的轮换游标 */
  private readonly rrCursors = new Map<string, number>();
  /** 每个实例当前实时活跃接管 Key */
  private readonly instanceActiveKey = new Map<string, string>();
  /** 已启动的本地 HTTP 网关服务器 */
  private readonly servers = new Map<string, RunningGatewayServer>();
  /** 实例网关启动错误信息 */
  private readonly gatewayErrors = new Map<string, string>();
  /** 进行中的实例网关启动 Promise，防止并发重复绑定端口 */
  private readonly pendingServerStarts = new Map<string, Promise<InstanceGatewayStatus>>();
  /** 按标准化代理 URL 缓存的 ProxyAgent 池 */
  private readonly proxyAgents = new Map<string, Dispatcher>();
  private disposed = false;

  constructor(options: GatewayManagerOptions) {
    this.configStore = options.configStore;
    this.getChannelProxyUrlHook = options.getChannelProxyUrl;
    this.onChannelNetworkFailureHook = options.onChannelNetworkFailure;
    this.onChannelSuccessHook = options.onChannelSuccess;

    this.slowThresholdMs = Math.max(100, options.slowThresholdMs ?? DEFAULT_SLOW_REQUEST_THRESHOLD_MS);
    this.probeTimeoutMs = Math.max(50, options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS);
    this.probeChatTimeoutMs = Math.max(100, options.probeChatTimeoutMs ?? DEFAULT_PROBE_CHAT_TIMEOUT_MS);
    this.defaultCooldownMs = Math.max(50, options.defaultCooldownMs ?? DEFAULT_COOLDOWN_MS);
    this.maxRequestBodyBytes = Math.max(1024, options.maxRequestBodyBytes ?? DEFAULT_MAX_REQUEST_BODY_BYTES);
    this.defaultRequestTimeoutMs = Math.max(500, options.defaultRequestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS);
    this.defaultStreamIdleTimeoutMs = Math.max(
      500,
      options.defaultStreamIdleTimeoutMs ?? DEFAULT_STREAM_IDLE_TIMEOUT_MS,
    );

    this.calibrateRuntimeStateOnInit();
  }

  /** 启动校准：清除上次运行异常残留的 inflight/rpmUsed 并恢复已到期冷却 */
  private calibrateRuntimeStateOnInit(): void {
    const now = Date.now();
    const cfg = this.configStore.getConfig();
    const keyMap = new Map(cfg.keys.map((k) => [k.id, k]));
    const runtimeState = this.configStore.getRuntimeState();

    for (const [keyId, rt] of Object.entries(runtimeState.keys)) {
      const entry = keyMap.get(keyId);
      const expiredCooldown =
        rt.exhaustedUntil > 0 && rt.exhaustedUntil <= now && !rt.dead && !(entry?.disabled ?? false);
      if (rt.inflight !== 0 || rt.rpmUsed !== 0 || expiredCooldown) {
        this.configStore.updateKeyRuntime(keyId, (draft) => {
          draft.inflight = 0;
          draft.rpmUsed = 0;
          if (draft.exhaustedUntil > 0 && draft.exhaustedUntil <= now) {
            draft.exhaustedUntil = 0;
            if (draft.remaining === 0) {
              draft.remaining = null;
            }
            if (entry?.disabled) {
              draft.status = 'disabled';
            } else if (draft.dead) {
              draft.status = 'dead';
            } else {
              draft.status = 'ready';
            }
          }
        });
      }
    }
  }

  // ==================== F11: 多上游供应商管理 ====================

  public listProviders(): UpstreamProvider[] {
    return this.configStore.getConfig().providers;
  }

  public getProvider(id: string): UpstreamProvider | undefined {
    return this.configStore.getConfig().providers.find((p) => p.id === id);
  }

  /** 获取默认兜底供应商（返回第一个 enabled === true 的供应商，绝不硬编码私人域名） */
  public getDefaultProvider(): UpstreamProvider | undefined {
    return this.configStore.getConfig().providers.find((p) => p.enabled);
  }

  public async upsertProvider(
    input: Omit<UpstreamProvider, 'id' | 'createdAt' | 'updatedAt'> & { id?: string },
  ): Promise<UpstreamProvider> {
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    if (!name) {
      throw new Error('供应商名称不能为空');
    }
    const rawBaseUrl = typeof input.baseUrl === 'string' ? input.baseUrl.trim() : '';
    if (!rawBaseUrl) {
      throw new Error('供应商 Base URL 不能为空');
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawBaseUrl);
    } catch {
      throw new Error(`供应商 Base URL 格式无效: ${sanitizeUrlForLog(rawBaseUrl)}`);
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error(`供应商 Base URL 必须使用 http 或 https 协议: ${parsedUrl.protocol}`);
    }
    const normalizedBaseUrl = rawBaseUrl.replace(/\/+$/, '');

    const cleanModels: ModelDefinition[] = Array.isArray(input.models)
      ? input.models
          .filter((m) => m && typeof m.id === 'string' && m.id.trim().length > 0)
          .map((m) => ({
            id: m.id.trim(),
            name: typeof m.name === 'string' && m.name.trim() ? m.name.trim() : m.id.trim(),
            ...(typeof m.contextWindow === 'number' && Number.isFinite(m.contextWindow) && m.contextWindow > 0
              ? { contextWindow: Math.floor(m.contextWindow) }
              : {}),
            ...(typeof m.maxTokens === 'number' && Number.isFinite(m.maxTokens) && m.maxTokens > 0
              ? { maxTokens: Math.floor(m.maxTokens) }
              : {}),
          }))
      : [];

    const cleanCustomHeaders: Record<string, string> | undefined =
      input.customHeaders && typeof input.customHeaders === 'object'
        ? Object.fromEntries(
            Object.entries(input.customHeaders)
              .filter(([k, v]) => k.trim().length > 0 && typeof v === 'string')
              .map(([k, v]) => [k.trim(), v]),
          )
        : undefined;

    const now = Date.now();
    let savedProvider!: UpstreamProvider;

    await this.configStore.updateConfig((draft) => {
      const targetId = input.id?.trim() || randomUUID();
      const idx = draft.providers.findIndex((p) => p.id === targetId);
      const existing = idx >= 0 ? draft.providers[idx] : undefined;

      savedProvider = {
        id: targetId,
        name,
        baseUrl: normalizedBaseUrl,
        userAgent: typeof input.userAgent === 'string' && input.userAgent.trim() ? input.userAgent.trim() : undefined,
        models: cleanModels,
        defaultModel:
          typeof input.defaultModel === 'string' && input.defaultModel.trim()
            ? input.defaultModel.trim()
            : undefined,
        customHeaders: cleanCustomHeaders && Object.keys(cleanCustomHeaders).length > 0 ? cleanCustomHeaders : undefined,
        timeoutMs:
          typeof input.timeoutMs === 'number' && Number.isFinite(input.timeoutMs) && input.timeoutMs > 0
            ? Math.floor(input.timeoutMs)
            : undefined,
        streamIdleTimeoutMs:
          typeof input.streamIdleTimeoutMs === 'number' &&
          Number.isFinite(input.streamIdleTimeoutMs) &&
          input.streamIdleTimeoutMs >= 0
            ? Math.floor(input.streamIdleTimeoutMs)
            : undefined,
        enabled: input.enabled ?? true,
        createdAt: existing ? existing.createdAt : now,
        updatedAt: now,
      };

      if (idx >= 0) {
        draft.providers[idx] = savedProvider;
      } else {
        draft.providers.push(savedProvider);
      }
    });

    return structuredClone(savedProvider);
  }

  public async deleteProvider(id: string): Promise<{ deleted: boolean }> {
    const targetId = id.trim();
    if (!targetId) {
      return { deleted: false };
    }

    let deleted = false;
    const removedKeyIds = new Set<string>();

    await this.configStore.updateConfig((draft) => {
      const before = draft.providers.length;
      draft.providers = draft.providers.filter((p) => p.id !== targetId);
      if (draft.providers.length === before) {
        return;
      }
      deleted = true;

      const remainingKeys: ApiKeyEntry[] = [];
      for (const k of draft.keys) {
        if (k.providerId === targetId) {
          removedKeyIds.add(k.id);
        } else {
          remainingKeys.push(k);
        }
      }
      draft.keys = remainingKeys;

      for (const inst of draft.instances) {
        if (inst.providerId === targetId) {
          inst.providerId = '';
        }
        if (inst.primaryKeyId && removedKeyIds.has(inst.primaryKeyId)) {
          inst.primaryKeyId = undefined;
        }
        if (Array.isArray(inst.keyPoolIds)) {
          inst.keyPoolIds = inst.keyPoolIds.filter((kid) => !removedKeyIds.has(kid));
        }
      }
    });

    for (const kid of removedKeyIds) {
      this.rpmTimestamps.delete(kid);
      for (const [instId, activeId] of this.instanceActiveKey.entries()) {
        if (activeId === kid) {
          this.instanceActiveKey.delete(instId);
        }
      }
    }

    return { deleted };
  }

  // ==================== F12: Key 池与闪电查额度 ====================

  private getRpmUsed(keyId: string, now: number): number {
    const arr = this.rpmTimestamps.get(keyId);
    if (!arr || arr.length === 0) return 0;
    const cutoff = now - RPM_WINDOW_MS;
    let firstValid = 0;
    while (firstValid < arr.length && arr[firstValid] <= cutoff) {
      firstValid += 1;
    }
    if (firstValid > 0) {
      arr.splice(0, firstValid);
    }
    if (arr.length === 0) {
      this.rpmTimestamps.delete(keyId);
      return 0;
    }
    return arr.length;
  }

  private recordRpmHit(keyId: string, now: number): number {
    const arr = this.rpmTimestamps.get(keyId) ?? [];
    const cutoff = now - RPM_WINDOW_MS;
    while (arr.length > 0 && arr[0] <= cutoff) {
      arr.shift();
    }
    arr.push(now);
    this.rpmTimestamps.set(keyId, arr);
    return arr.length;
  }

  /** 将最新状态同步进运行态对象（不写盘，按需由调用方落盘） */
  private computeSyncedRuntime(entry: ApiKeyEntry, rawRt: KeyRuntimeState | undefined, now: number): KeyRuntimeState {
    const rt = rawRt ? structuredClone(rawRt) : createInitialKeyRuntime(entry.id, entry.disabled);
    rt.rpmUsed = this.getRpmUsed(entry.id, now);

    if (entry.disabled) {
      rt.status = 'disabled';
      return rt;
    }
    if (rt.dead) {
      rt.status = 'dead';
      return rt;
    }
    if (rt.exhaustedUntil > 0) {
      if (now >= rt.exhaustedUntil) {
        rt.exhaustedUntil = 0;
        if (rt.remaining === 0) {
          rt.remaining = null;
        }
        rt.status = 'ready';
      } else {
        rt.status = rt.remaining === 0 ? 'exhausted' : 'cooling';
      }
      return rt;
    }
    if (rt.remaining === 0 && rt.status === 'exhausted') {
      rt.status = 'exhausted';
    } else {
      rt.status = 'ready';
    }
    return rt;
  }

  private toApiKeyView(entry: ApiKeyEntry, rt: KeyRuntimeState): ApiKeyView {
    const { key, ...rest } = entry;
    return {
      ...structuredClone(rest),
      maskedKey: maskApiKey(key),
      hasKey: key.trim().length > 0,
      runtime: structuredClone(rt),
    };
  }

  public listKeyViews(providerId?: string): ApiKeyView[] {
    const cfg = this.configStore.getConfig();
    const rtMap = this.configStore.getRuntimeState().keys;
    const now = Date.now();

    return cfg.keys
      .filter((k) => !providerId || k.providerId === providerId)
      .map((k) => {
        const synced = this.computeSyncedRuntime(k, rtMap[k.id], now);
        return this.toApiKeyView(k, synced);
      });
  }

  public getKeyRuntime(id: string): KeyRuntimeState | undefined {
    const cfg = this.configStore.getConfig();
    const entry = cfg.keys.find((k) => k.id === id);
    if (!entry) return undefined;
    const rt = this.configStore.getRuntimeState().keys[id];
    const synced = this.computeSyncedRuntime(entry, rt, Date.now());
    if (rt && rt.exhaustedUntil > 0 && synced.exhaustedUntil === 0) {
      this.configStore.updateKeyRuntime(id, (draft) => {
        draft.exhaustedUntil = 0;
        draft.remaining = synced.remaining;
        draft.status = synced.status;
        draft.rpmUsed = synced.rpmUsed;
      });
    }
    return synced;
  }

  public async upsertKey(
    input: Omit<ApiKeyEntry, 'id' | 'createdAt'> & { id?: string },
  ): Promise<ApiKeyView> {
    const providerId = typeof input.providerId === 'string' ? input.providerId.trim() : '';
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    const rawKey = typeof input.key === 'string' ? input.key.trim() : '';
    if (!providerId) {
      throw new Error('必须指定关联的上游供应商');
    }
    if (!name) {
      throw new Error('API Key 名称不能为空');
    }
    if (!rawKey) {
      throw new Error('API Key 内容不能为空');
    }

    const rpm = typeof input.rpm === 'number' && Number.isFinite(input.rpm) && input.rpm >= 0 ? Math.floor(input.rpm) : 0;
    const concurrency =
      typeof input.concurrency === 'number' && Number.isFinite(input.concurrency) && input.concurrency >= 0
        ? Math.floor(input.concurrency)
        : 0;
    const priority =
      typeof input.priority === 'number' && Number.isFinite(input.priority) ? Math.floor(input.priority) : 100;

    let savedEntry!: ApiKeyEntry;
    let secretChanged = false;
    const now = Date.now();

    await this.configStore.updateConfig((draft) => {
      if (!draft.providers.some((p) => p.id === providerId)) {
        throw new Error(`关联的上游供应商不存在: ${providerId}`);
      }
      const targetId = input.id?.trim() || randomUUID();
      const idx = draft.keys.findIndex((k) => k.id === targetId);
      const existing = idx >= 0 ? draft.keys[idx] : undefined;

      if (existing && existing.key !== rawKey) {
        secretChanged = true;
      }

      savedEntry = {
        id: targetId,
        providerId,
        name,
        key: rawKey,
        rpm,
        concurrency,
        priority,
        disabled: Boolean(input.disabled),
        note: typeof input.note === 'string' && input.note.trim() ? input.note.trim() : undefined,
        createdAt: existing ? existing.createdAt : now,
      };

      if (idx >= 0) {
        draft.keys[idx] = savedEntry;
      } else {
        draft.keys.push(savedEntry);
      }
    });

    if (secretChanged) {
      this.rpmTimestamps.delete(savedEntry.id);
      this.configStore.updateKeyRuntime(savedEntry.id, (draft) => {
        draft.dead = false;
        draft.exhaustedUntil = 0;
        draft.lastError = '';
        draft.lastStatus = 0;
        draft.remaining = null;
        draft.status = savedEntry.disabled ? 'disabled' : 'ready';
      });
    }

    const rt = this.getKeyRuntime(savedEntry.id) ?? createInitialKeyRuntime(savedEntry.id, savedEntry.disabled);
    return this.toApiKeyView(savedEntry, rt);
  }

  public async deleteKey(id: string): Promise<{ deleted: boolean }> {
    const targetId = id.trim();
    if (!targetId) return { deleted: false };

    let deleted = false;
    await this.configStore.updateConfig((draft) => {
      const before = draft.keys.length;
      draft.keys = draft.keys.filter((k) => k.id !== targetId);
      if (draft.keys.length === before) return;
      deleted = true;

      for (const inst of draft.instances) {
        if (inst.primaryKeyId === targetId) {
          inst.primaryKeyId = undefined;
        }
        if (Array.isArray(inst.keyPoolIds)) {
          inst.keyPoolIds = inst.keyPoolIds.filter((kid) => kid !== targetId);
        }
      }
    });

    if (deleted) {
      this.rpmTimestamps.delete(targetId);
      for (const [instId, activeId] of this.instanceActiveKey.entries()) {
        if (activeId === targetId) {
          this.instanceActiveKey.delete(instId);
        }
      }
    }

    return { deleted };
  }

  public async toggleKeyDisabled(req: { id: string; disabled: boolean }): Promise<ApiKeyView> {
    const targetId = req.id.trim();
    let updatedEntry: ApiKeyEntry | undefined;

    await this.configStore.updateConfig((draft) => {
      const target = draft.keys.find((k) => k.id === targetId);
      if (!target) {
        throw new Error(`API Key 不存在: ${targetId}`);
      }
      target.disabled = Boolean(req.disabled);
      updatedEntry = structuredClone(target);
    });

    if (!updatedEntry) {
      throw new Error(`API Key 不存在: ${targetId}`);
    }
    const rt = this.getKeyRuntime(targetId) ?? createInitialKeyRuntime(targetId, updatedEntry.disabled);
    return this.toApiKeyView(updatedEntry, rt);
  }

  public async resetKeyRuntime(id: string): Promise<KeyRuntimeState> {
    const targetId = id.trim();
    const cfg = this.configStore.getConfig();
    const entry = cfg.keys.find((k) => k.id === targetId);
    if (!entry) {
      throw new Error(`API Key 不存在: ${targetId}`);
    }
    this.rpmTimestamps.delete(targetId);

    const updated = this.configStore.updateKeyRuntime(targetId, (draft) => {
      draft.dead = false;
      draft.exhaustedUntil = 0;
      draft.lastError = '';
      draft.lastStatus = 0;
      draft.inflight = 0;
      draft.rpmUsed = 0;
      draft.remaining = null;
      draft.status = entry.disabled ? 'disabled' : 'ready';
    });
    return updated;
  }

  public revealKey(id: string): { key: string } {
    const entry = this.configStore.getConfig().keys.find((k) => k.id === id);
    if (!entry) {
      throw new Error(`API Key 不存在: ${id}`);
    }
    return { key: entry.key };
  }

  /** 解析并吸收 x-quota-* 响应头，严格忽略空字符串与非法数组值，返回本次配额增量 */
  public absorbQuota(
    keyId: string,
    headers: IncomingHttpHeaders,
    now = Date.now(),
  ): { quotaDelta: number; hasQuotaHeaders: boolean; runtime: KeyRuntimeState } {
    const limit = parseHeaderFiniteNumber(headers, 'x-quota-limit');
    const used = parseHeaderFiniteNumber(headers, 'x-quota-used');
    const remaining = parseHeaderFiniteNumber(headers, 'x-quota-remaining');
    const resetRaw = extractHeaderString(headers, 'x-quota-reset');

    const hasQuotaHeaders =
      (limit !== undefined && limit > 0) ||
      (used !== undefined && used >= 0) ||
      (remaining !== undefined && remaining >= 0) ||
      resetRaw !== undefined;

    let quotaDelta = 0;
    const updated = this.configStore.updateKeyRuntime(keyId, (draft) => {
      const prevUsed = draft.used;
      const prevRemaining = draft.remaining;

      if (limit !== undefined && limit > 0) {
        draft.limit = limit;
      }
      if (used !== undefined && used >= 0) {
        draft.used = used;
        if (used >= prevUsed) {
          quotaDelta = used - prevUsed;
        }
      }
      if (remaining !== undefined && remaining >= 0) {
        draft.remaining = remaining;
        if (quotaDelta === 0 && prevRemaining !== null && prevRemaining > remaining) {
          quotaDelta = prevRemaining - remaining;
        }
        if (remaining > 0 && !draft.dead && draft.status !== 'disabled') {
          draft.exhaustedUntil = 0;
          draft.status = 'ready';
        }
      }
      if (resetRaw !== undefined) {
        const resetMs = parseResetTimestampMs(resetRaw, now);
        if (resetMs !== null && Math.abs(resetMs) <= MAX_ECMA_DATE_MS) {
          const d = new Date(resetMs);
          draft.resetAt = Number.isFinite(d.getTime()) ? d.toISOString() : resetRaw;
        } else {
          draft.resetAt = resetRaw;
        }
        if (draft.remaining === 0 && resetMs !== null && resetMs > now && !draft.dead && draft.status !== 'disabled') {
          draft.exhaustedUntil = Math.min(now + MAX_COOLDOWN_MS, resetMs);
          draft.status = 'exhausted';
        }
      }

      if (draft.remaining === 0 && !draft.dead && draft.status !== 'disabled') {
        if (draft.exhaustedUntil <= now) {
          const resetMs = resetRaw ? parseResetTimestampMs(resetRaw, now) : null;
          draft.exhaustedUntil =
            resetMs !== null && resetMs > now
              ? Math.min(now + MAX_COOLDOWN_MS, resetMs)
              : now + this.defaultCooldownMs;
        }
        draft.status = 'exhausted';
      }
    });

    return { quotaDelta, hasQuotaHeaders, runtime: updated };
  }

  /** 汇总配置池中全部 API Key、住宅代理密码与实例自定义代理密码，供统一脱敏 */
  private collectPoolSecrets(extraSecrets?: string[]): string[] {
    const cfg = this.configStore.getConfig();
    const collected: string[] = [];
    for (const k of cfg.keys) {
      if (k.key) collected.push(k.key);
    }
    for (const proxy of cfg.residentialProxies) {
      if (proxy.password) collected.push(proxy.password);
    }
    for (const inst of cfg.instances) {
      const rawUrl = inst.customProxyUrl?.trim();
      if (!rawUrl) continue;
      try {
        const u = new URL(rawUrl);
        if (u.password) {
          collected.push(u.password);
          try {
            const decoded = decodeURIComponent(u.password);
            if (decoded && decoded !== u.password) collected.push(decoded);
          } catch {
            // 忽略异常编码
          }
        }
      } catch {
        // 非法 URL 由 sanitizeSecretText 兜底正则处理
      }
    }
    if (extraSecrets) {
      for (const s of extraSecrets) {
        if (s) collected.push(s);
      }
    }
    return collected;
  }

  private sanitizeLogText(text: string, extraSecrets?: string[]): string {
    return sanitizeSecretText(text, this.collectPoolSecrets(extraSecrets));
  }

  private computeNextAvgLatencyMs(prevAvg: number, totalRequests: number, latencyMs: number): number {
    const safe = Math.max(0, Math.round(latencyMs));
    return totalRequests <= 1 ? safe : Math.round((prevAvg * (totalRequests - 1) + safe) / totalRequests);
  }

  /** 根据 401 / 429 / 403 / 5xx 响应更新 Key 状态（严格区分 401 dead 与 403 非 dead），并透出唯一一次 absorbQuota 结果 */
  private applyErrorResponseToKey(
    entry: ApiKeyEntry,
    statusCode: number,
    headers: IncomingHttpHeaders,
    bodyText: string,
    latencyMs: number,
    now: number,
  ): { runtime: KeyRuntimeState; quotaDelta: number; hasQuotaHeaders: boolean } {
    const safeBody = this.sanitizeLogText(bodyText, [entry.key]);
    const headerQuota = this.absorbQuota(entry.id, headers, now);

    const runtime = this.configStore.updateKeyRuntime(entry.id, (draft) => {
      draft.lastStatus = statusCode;
      draft.lastUsedAt = now;
      draft.totalRequests += 1;
      draft.errorRequests += 1;
      draft.avgLatencyMs = this.computeNextAvgLatencyMs(draft.avgLatencyMs, draft.totalRequests, latencyMs);

      if (statusCode === 401) {
        draft.dead = true;
        draft.status = 'dead';
        draft.lastError = 'invalid_api_key (401)';
        return;
      }

      if (statusCode === 429) {
        let parsedJson: Record<string, unknown> | null = null;
        try {
          const obj = JSON.parse(safeBody) as unknown;
          if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
            const root = obj as Record<string, unknown>;
            parsedJson =
              root.error && typeof root.error === 'object' && !Array.isArray(root.error)
                ? (root.error as Record<string, unknown>)
                : root;
          }
        } catch {
          parsedJson = null;
        }

        const retryHeader = extractHeaderString(headers, 'retry-after');
        const resetHeader = extractHeaderString(headers, 'x-quota-reset');
        const bodyResetAt = typeof parsedJson?.reset_at === 'string' ? parsedJson.reset_at : undefined;
        const bodyRetryS =
          typeof parsedJson?.retry_after_s === 'number' && Number.isFinite(parsedJson.retry_after_s)
            ? parsedJson.retry_after_s
            : undefined;

        const isDailyQuota = /daily_quota_exceeded/i.test(safeBody);
        const isSessionLimit = /session_limit_reached/i.test(safeBody);

        let waitMs: number | null = null;
        const retryHeaderMs = parseRetryAfterMs(retryHeader, now);
        if (retryHeaderMs !== null && retryHeaderMs > 0) {
          waitMs = retryHeaderMs;
        }
        if (waitMs === null && bodyResetAt) {
          const ts = parseResetTimestampMs(bodyResetAt, now);
          if (ts !== null && ts > now) {
            waitMs = ts - now;
          }
        }
        if (waitMs === null && bodyRetryS !== undefined && bodyRetryS > 0) {
          waitMs = Math.round(bodyRetryS * 1000);
        }
        if (waitMs === null && resetHeader) {
          const ts = parseResetTimestampMs(resetHeader, now);
          if (ts !== null && ts > now) {
            waitMs = ts - now;
          }
        }
        if (waitMs === null || waitMs <= 0) {
          waitMs = isSessionLimit ? Math.min(this.defaultCooldownMs, 2_000) : this.defaultCooldownMs;
        }
        waitMs = Math.min(MAX_COOLDOWN_MS, Math.max(50, waitMs));

        draft.exhaustedUntil = now + waitMs;
        if (isDailyQuota) {
          draft.remaining = 0;
          draft.status = 'exhausted';
          draft.lastError = 'daily_quota_exceeded';
        } else if (isSessionLimit) {
          draft.status = draft.remaining === 0 ? 'exhausted' : 'cooling';
          draft.lastError = 'session_limit_reached';
        } else {
          draft.status = draft.remaining === 0 ? 'exhausted' : 'cooling';
          draft.lastError = 'rate_limited (429)';
        }
        return;
      }

      // 403 及其他业务/服务端错误绝不标记 dead
      const snippet = safeBody.replace(/\s+/g, ' ').trim().slice(0, 160);
      draft.lastError = snippet ? `HTTP ${statusCode}: ${snippet}` : `HTTP ${statusCode}`;
    });

    return {
      runtime,
      quotaDelta: headerQuota.quotaDelta,
      hasQuotaHeaders: headerQuota.hasQuotaHeaders,
    };
  }

  private recordKeySuccessMetrics(entry: ApiKeyEntry, statusCode: number, latencyMs: number, now: number): KeyRuntimeState {
    return this.configStore.updateKeyRuntime(entry.id, (draft) => {
      draft.lastStatus = statusCode;
      draft.lastError = '';
      draft.lastUsedAt = now;
      draft.totalRequests += 1;
      draft.successRequests += 1;
      draft.avgLatencyMs = this.computeNextAvgLatencyMs(draft.avgLatencyMs, draft.totalRequests, latencyMs);
      if (!entry.disabled && !draft.dead && draft.exhaustedUntil <= now && draft.remaining !== 0) {
        draft.status = 'ready';
      }
    });
  }

  /** 统一记录请求失败或客户端中止的 Key 运行态统计，绝不改动 status/dead/exhaustedUntil */
  private recordKeyFailureMetrics(
    keyId: string,
    statusCode: number,
    lastError: string,
    latencyMs: number,
    now: number,
  ): KeyRuntimeState {
    return this.configStore.updateKeyRuntime(keyId, (draft) => {
      draft.lastStatus = statusCode;
      draft.lastUsedAt = now;
      draft.totalRequests += 1;
      draft.errorRequests += 1;
      draft.avgLatencyMs = this.computeNextAvgLatencyMs(draft.avgLatencyMs, draft.totalRequests, latencyMs);
      draft.lastError = lastError;
    });
  }

  /** 为探测寻找关联实例的代理通道：严格禁止纯非直连绑定且通道未就绪时回落直连 */
  private resolveProbeDispatcher(
    keyId: string,
    providerId: string,
  ):
    | { ok: true; dispatcher?: Dispatcher; via: string }
    | { ok: false; via: string; error: string } {
    const cfg = this.configStore.getConfig();
    const boundInstances = cfg.instances.filter(
      (inst) => inst.providerId === providerId && (inst.primaryKeyId === keyId || inst.keyPoolIds.includes(keyId)),
    );
    if (boundInstances.length === 0) {
      return { ok: true, via: 'direct' };
    }

    const nonDirectInstances = boundInstances.filter((inst) => inst.proxyMode !== 'direct');
    if (nonDirectInstances.length === 0) {
      return { ok: true, via: 'direct' };
    }

    let lastVia = 'proxy';
    let lastError = '绑定的代理通道均未就绪';

    for (const inst of nonDirectInstances) {
      if (inst.proxyMode === 'vpn_channel') {
        const channelId = inst.vpnChannelId?.trim();
        lastVia = channelId ? `vpn_channel:${channelId}` : 'vpn_channel';
        if (!channelId) {
          lastError = `实例 ${inst.name} 绑定为 VPN 通道模式但未选择通道`;
          continue;
        }
        const url = this.getChannelProxyUrlHook?.(channelId);
        if (!url || !url.trim()) {
          lastError = `VPN 通道 ${channelId} 未就绪，已拒绝回落直连以防止真实 IP 泄露`;
          continue;
        }
        try {
          return { ok: true, dispatcher: this.getOrCreateProxyAgent(url), via: `vpn_channel:${channelId}` };
        } catch (err) {
          lastError =
            err instanceof Error
              ? this.sanitizeLogText(sanitizeUrlForLog(err.message))
              : `VPN 通道 ${channelId} 代理地址无效`;
          continue;
        }
      }

      if (inst.proxyMode === 'custom') {
        lastVia = 'custom_proxy';
        const rawUrl = inst.customProxyUrl?.trim();
        if (!rawUrl) {
          lastError = `实例 ${inst.name} 配置为自定义代理模式但未填写代理地址`;
          continue;
        }
        try {
          return { ok: true, dispatcher: this.getOrCreateProxyAgent(rawUrl), via: 'custom_proxy' };
        } catch (err) {
          lastError =
            err instanceof Error
              ? this.sanitizeLogText(sanitizeUrlForLog(err.message))
              : '自定义代理地址无效';
          continue;
        }
      }
    }

    if (boundInstances.some((inst) => inst.proxyMode === 'direct')) {
      return { ok: true, via: 'direct' };
    }

    return { ok: false, via: lastVia, error: lastError };
  }

  /**
   * 闪电查额度（F12）：
   * 1. 优先使用 0.5s 快速 GET /v1/models 零消耗探测
   * 2. 若返回 2xx 但无 x-quota-* 头且 mode === 'models'，优雅降级返回 ok: true, quotaSupported: false
   * 3. 若 mode === 'auto' 且 /models 返回 404/405 或 2xx 无配额头，回退最小 stream chat/completions 并在收到 2xx 头后先挂 error 再 destroy()
   */
  public async probeKeyQuota(
    providerId: string,
    keyId: string,
    mode: 'models' | 'auto' = 'models',
  ): Promise<KeyProbeResult> {
    const cfg = this.configStore.getConfig();
    const provider = cfg.providers.find((p) => p.id === providerId);
    if (!provider) {
      throw new Error(`上游供应商不存在: ${providerId}`);
    }
    const entry = cfg.keys.find((k) => k.id === keyId && k.providerId === providerId);
    if (!entry) {
      throw new Error(`供应商 ${providerId} 下未找到 Key: ${keyId}`);
    }

    const dispRes = this.resolveProbeDispatcher(keyId, providerId);
    if (!dispRes.ok) {
      const nowErr = Date.now();
      const safeErr = this.sanitizeLogText(dispRes.error, [entry.key]);
      const rt = this.configStore.updateKeyRuntime(entry.id, (draft) => {
        draft.lastError = safeErr;
      });
      this.configStore.appendDiagnosticLog({
        level: 'warn',
        source: 'probe',
        providerId,
        keyId,
        message: `Key ${entry.name} 额度探测已中止：代理通道未就绪`,
        detail: safeErr,
      });
      return {
        ok: false,
        keyId,
        providerId,
        status: 0,
        latencyMs: 0,
        probeMethod: 'models',
        quotaSupported: false,
        via: dispRes.via,
        error: safeErr,
        runtime: this.computeSyncedRuntime(entry, rt, nowErr),
      };
    }

    const { dispatcher, via } = dispRes;
    const startAt = Date.now();
    const modelsUrl = joinUpstreamUrl(provider.baseUrl, '/v1/models');
    const headers = this.buildUpstreamHeaders({}, entry.key, provider, 0, false);

    try {
      const res1 = await undiciRequest(modelsUrl, {
        method: 'GET',
        headers,
        dispatcher,
        headersTimeout: this.probeTimeoutMs,
        bodyTimeout: this.probeTimeoutMs,
        signal: AbortSignal.timeout(this.probeTimeoutMs),
      });

      const body1 = await this.drainAndReadText(res1.body, MAX_ERROR_BODY_BYTES);
      const now1 = Date.now();
      const latency1 = Math.max(1, now1 - startAt);

      if (res1.statusCode >= 200 && res1.statusCode < 300) {
        const absorbed = this.absorbQuota(entry.id, res1.headers, now1);
        if (absorbed.hasQuotaHeaders) {
          const rt = this.configStore.updateKeyRuntime(entry.id, (draft) => {
            draft.lastStatus = res1.statusCode;
            draft.lastError = '';
            if (!entry.disabled && !draft.dead && draft.exhaustedUntil <= now1 && draft.remaining !== 0) {
              draft.status = 'ready';
            }
          });
          this.configStore.appendDiagnosticLog({
            level: 'info',
            source: 'probe',
            providerId,
            keyId,
            statusCode: res1.statusCode,
            latencyMs: latency1,
            message: `Key ${entry.name} 额度探测成功（/v1/models）`,
          });
          return {
            ok: true,
            keyId,
            providerId,
            status: res1.statusCode,
            latencyMs: latency1,
            probeMethod: 'models',
            quotaSupported: true,
            via,
            runtime: this.computeSyncedRuntime(entry, rt, now1),
          };
        }

        // 无 x-quota-* 头：在 models 模式下优雅降级
        if (mode === 'models') {
          const rt = this.configStore.updateKeyRuntime(entry.id, (draft) => {
            draft.lastStatus = res1.statusCode;
            draft.lastError = '';
            if (!entry.disabled && !draft.dead && draft.exhaustedUntil <= now1 && draft.remaining !== 0) {
              draft.status = 'ready';
            }
          });
          const fallbackMsg = '上游支持连通但未返回 x-quota-* 额度头';
          this.configStore.appendDiagnosticLog({
            level: 'info',
            source: 'probe',
            providerId,
            keyId,
            statusCode: res1.statusCode,
            latencyMs: latency1,
            message: `Key ${entry.name} 连通正常，${fallbackMsg}`,
          });
          return {
            ok: true,
            keyId,
            providerId,
            status: res1.statusCode,
            latencyMs: latency1,
            probeMethod: 'models',
            quotaSupported: false,
            via,
            error: fallbackMsg,
            runtime: this.computeSyncedRuntime(entry, rt, now1),
          };
        }
        // mode === 'auto' 且无配额头：继续回退到第二阶段最小流探测
      } else if (!(mode === 'auto' && (res1.statusCode === 404 || res1.statusCode === 405))) {
        const { runtime: rt } = this.applyErrorResponseToKey(
          entry,
          res1.statusCode,
          res1.headers,
          body1,
          latency1,
          now1,
        );
        this.configStore.appendDiagnosticLog({
          level: res1.statusCode === 401 ? 'error' : 'warn',
          source: 'probe',
          providerId,
          keyId,
          statusCode: res1.statusCode,
          latencyMs: latency1,
          message: `Key ${entry.name} 探测返回 HTTP ${res1.statusCode}`,
          detail: rt.lastError,
        });
        return {
          ok: false,
          keyId,
          providerId,
          status: res1.statusCode,
          latencyMs: latency1,
          probeMethod: 'models',
          quotaSupported: false,
          via,
          error: rt.lastError || `HTTP ${res1.statusCode}`,
          runtime: this.computeSyncedRuntime(entry, rt, now1),
        };
      }
    } catch (err) {
      const latency = Math.max(1, Date.now() - startAt);
      const errMsg = this.sanitizeLogText(err instanceof Error ? err.message : String(err), [entry.key]);
      const rt = this.configStore.updateKeyRuntime(entry.id, (draft) => {
        draft.lastError = `探测失败: ${errMsg}`;
      });
      this.configStore.appendDiagnosticLog({
        level: 'warn',
        source: 'probe',
        providerId,
        keyId,
        latencyMs: latency,
        message: `Key ${entry.name} 闪电探测异常`,
        detail: errMsg,
      });
      return {
        ok: false,
        keyId,
        providerId,
        status: 0,
        latencyMs: latency,
        probeMethod: 'models',
        quotaSupported: false,
        via,
        error: errMsg,
        runtime: this.computeSyncedRuntime(entry, rt, Date.now()),
      };
    }

    // 第二阶段：mode === 'auto' 回退最小 POST /v1/chat/completions（stream: true, max_tokens: 1）
    const chatUrl = joinUpstreamUrl(provider.baseUrl, '/v1/chat/completions');
    const chatPayload = Buffer.from(
      JSON.stringify({
        model: provider.defaultModel || provider.models[0]?.id || 'gpt-4o-mini',
        stream: true,
        max_tokens: 1,
        messages: [{ role: 'user', content: 'hi' }],
      }),
      'utf8',
    );
    const chatHeaders = this.buildUpstreamHeaders(
      { 'content-type': 'application/json', accept: 'text/event-stream' },
      entry.key,
      provider,
      chatPayload.length,
      true,
    );

    const chatStartAt = Date.now();
    try {
      const res2 = await undiciRequest(chatUrl, {
        method: 'POST',
        headers: chatHeaders,
        body: chatPayload,
        dispatcher,
        headersTimeout: this.probeChatTimeoutMs,
        bodyTimeout: this.probeChatTimeoutMs,
        signal: AbortSignal.timeout(this.probeChatTimeoutMs),
      });

      const now2 = Date.now();
      const totalLatency = Math.max(1, now2 - startAt);

      if (res2.statusCode >= 200 && res2.statusCode < 300) {
        // 关键安全防护：必须先挂 error 监听再销毁未消费的 BodyReadable，防止 RequestAbortedError 崩溃主进程
        res2.body.on('error', noop);
        res2.body.destroy();

        const absorbed = this.absorbQuota(entry.id, res2.headers, now2);
        const rt = this.configStore.updateKeyRuntime(entry.id, (draft) => {
          draft.lastStatus = res2.statusCode;
          draft.lastError = '';
          if (!entry.disabled && !draft.dead && draft.exhaustedUntil <= now2 && draft.remaining !== 0) {
            draft.status = 'ready';
          }
        });

        const fallbackMsg = absorbed.hasQuotaHeaders ? undefined : '上游支持连通但未返回 x-quota-* 额度头';
        this.configStore.appendDiagnosticLog({
          level: 'info',
          source: 'probe',
          providerId,
          keyId,
          statusCode: res2.statusCode,
          latencyMs: totalLatency,
          message: absorbed.hasQuotaHeaders
            ? `Key ${entry.name} 回退流式探测配额成功`
            : `Key ${entry.name} 回退流式探测连通，${fallbackMsg}`,
        });

        return {
          ok: true,
          keyId,
          providerId,
          status: res2.statusCode,
          latencyMs: totalLatency,
          probeMethod: 'chat_stream',
          quotaSupported: absorbed.hasQuotaHeaders,
          via,
          ...(fallbackMsg ? { error: fallbackMsg } : {}),
          runtime: this.computeSyncedRuntime(entry, rt, now2),
        };
      }

      const body2 = await this.drainAndReadText(res2.body, MAX_ERROR_BODY_BYTES);
      const chatLatency = Math.max(1, Date.now() - chatStartAt);
      const { runtime: rt } = this.applyErrorResponseToKey(
        entry,
        res2.statusCode,
        res2.headers,
        body2,
        chatLatency,
        Date.now(),
      );
      return {
        ok: false,
        keyId,
        providerId,
        status: res2.statusCode,
        latencyMs: Math.max(1, Date.now() - startAt),
        probeMethod: 'chat_stream',
        quotaSupported: false,
        via,
        error: rt.lastError || `HTTP ${res2.statusCode}`,
        runtime: this.computeSyncedRuntime(entry, rt, Date.now()),
      };
    } catch (err) {
      const latency = Math.max(1, Date.now() - startAt);
      const errMsg = this.sanitizeLogText(err instanceof Error ? err.message : String(err), [entry.key]);
      const rt = this.configStore.updateKeyRuntime(entry.id, (draft) => {
        draft.lastError = `流探测失败: ${errMsg}`;
      });
      return {
        ok: false,
        keyId,
        providerId,
        status: 0,
        latencyMs: latency,
        probeMethod: 'chat_stream',
        quotaSupported: false,
        via,
        error: errMsg,
        runtime: this.computeSyncedRuntime(entry, rt, Date.now()),
      };
    }
  }

  public async probeAllKeys(providerId?: string, mode: 'models' | 'auto' = 'models'): Promise<KeyProbeResult[]> {
    const cfg = this.configStore.getConfig();
    const targets = cfg.keys.filter((k) => !k.disabled && (!providerId || k.providerId === providerId));
    const results: KeyProbeResult[] = [];
    const concurrencyLimit = 4;

    for (let i = 0; i < targets.length; i += concurrencyLimit) {
      const batch = targets.slice(i, i + concurrencyLimit);
      const batchRes = await Promise.all(
        batch.map((k) => this.probeKeyQuota(k.providerId, k.id, mode)),
      );
      results.push(...batchRes);
    }
    return results;
  }

  // ==================== F13: 本地 HTTP 网关启停管理 ====================

  public getInstanceGatewayStatus(instanceId: string): InstanceGatewayStatus {
    const running = this.servers.get(instanceId);
    const activeKeyId = this.instanceActiveKey.get(instanceId);
    const err = this.gatewayErrors.get(instanceId);
    if (running) {
      return {
        instanceId,
        gatewayListening: true,
        gatewayBaseUrl: running.baseUrl,
        host: running.host,
        port: running.port,
        ...(err ? { gatewayError: err } : {}),
        ...(activeKeyId ? { activeKeyId } : {}),
      };
    }
    return {
      instanceId,
      gatewayListening: false,
      gatewayBaseUrl: '',
      host: '',
      port: 0,
      ...(err ? { gatewayError: err } : {}),
      ...(activeKeyId ? { activeKeyId } : {}),
    };
  }

  public async ensureInstanceGateway(instanceId: string): Promise<{ host: string; port: number; baseUrl: string }> {
    if (this.disposed) {
      throw new Error('GatewayManager 已销毁，无法启动实例网关');
    }

    const cfg = this.configStore.getConfig();
    const inst = cfg.instances.find((i) => i.id === instanceId);
    if (!inst) {
      throw new Error(`实例不存在: ${instanceId}`);
    }

    const desiredHost = inst.gatewayHost?.trim() || DEFAULT_GATEWAY_HOST_START;
    const desiredPort =
      typeof inst.gatewayPort === 'number' && Number.isFinite(inst.gatewayPort) && inst.gatewayPort >= 0
        ? Math.floor(inst.gatewayPort)
        : DEFAULT_GATEWAY_PORT_START;

    const existing = this.servers.get(instanceId);
    if (existing) {
      const hostChanged = stripHostBrackets(existing.host) !== stripHostBrackets(desiredHost);
      const portChanged = desiredPort > 0 && existing.port !== desiredPort;
      if (!hostChanged && !portChanged) {
        return { host: existing.host, port: existing.port, baseUrl: existing.baseUrl };
      }
      await this.stopInstanceGateway(instanceId);
    }

    const inflightStart = this.pendingServerStarts.get(instanceId);
    if (inflightStart) {
      const status = await inflightStart;
      return { host: status.host, port: status.port, baseUrl: status.gatewayBaseUrl };
    }

    const startPromise = this.startGatewayServerInternal(inst, desiredHost, desiredPort);
    this.pendingServerStarts.set(instanceId, startPromise);
    try {
      const status = await startPromise;
      return { host: status.host, port: status.port, baseUrl: status.gatewayBaseUrl };
    } finally {
      this.pendingServerStarts.delete(instanceId);
    }
  }

  private startGatewayServerInternal(
    inst: DshInstance,
    host: string,
    port: number,
  ): Promise<InstanceGatewayStatus> {
    return new Promise((resolve, reject) => {
      const server = http.createServer((req, res) => {
        void this.handleHttpRequest(inst.id, req, res);
      });

      // 禁止 Node HTTP 默认 300s 请求超时掐断长推理 SSE
      server.requestTimeout = 0;
      server.headersTimeout = 130_000;
      server.keepAliveTimeout = 120_000;

      const listenHost = stripHostBrackets(host);
      const onStartupError = (err: Error): void => {
        const msg = `实例 ${inst.name} 本地网关绑定失败 (${formatUrlHost(listenHost)}:${port}): ${err.message}`;
        this.gatewayErrors.set(inst.id, msg);
        this.configStore.appendDiagnosticLog({
          level: 'error',
          source: 'gateway',
          instanceId: inst.id,
          instanceName: inst.name,
          message: msg,
        });
        reject(err);
      };

      server.once('error', onStartupError);
      server.listen(port, listenHost, () => {
        server.off('error', onStartupError);
        const addr = server.address() as AddressInfo | null;
        const actualPort = addr ? addr.port : port;
        const actualHost = addr?.address && addr.address !== '::' ? addr.address : listenHost;
        const baseUrl = `http://${formatUrlHost(actualHost)}:${actualPort}`;

        this.gatewayErrors.delete(inst.id);
        this.servers.set(inst.id, {
          instanceId: inst.id,
          server,
          host: actualHost,
          port: actualPort,
          baseUrl,
          configuredPort: port,
        });

        server.on('error', (runtimeErr) => {
          const msg = `实例 ${inst.name} 本地网关运行异常: ${runtimeErr.message}`;
          this.gatewayErrors.set(inst.id, msg);
          this.configStore.appendDiagnosticLog({
            level: 'error',
            source: 'gateway',
            instanceId: inst.id,
            instanceName: inst.name,
            message: msg,
          });
        });

        this.configStore.appendDiagnosticLog({
          level: 'info',
          source: 'gateway',
          instanceId: inst.id,
          instanceName: inst.name,
          message: `实例本地网关已就绪: ${baseUrl}`,
        });

        resolve({
          instanceId: inst.id,
          gatewayListening: true,
          gatewayBaseUrl: baseUrl,
          host: actualHost,
          port: actualPort,
        });
      });
    });
  }

  public async startAllGateways(): Promise<Array<{ instanceId: string; ok: boolean; baseUrl?: string; error?: string }>> {
    const instances = this.configStore.getConfig().instances;
    const results: Array<{ instanceId: string; ok: boolean; baseUrl?: string; error?: string }> = [];
    for (const inst of instances) {
      try {
        const res = await this.ensureInstanceGateway(inst.id);
        results.push({ instanceId: inst.id, ok: true, baseUrl: res.baseUrl });
      } catch (err) {
        results.push({
          instanceId: inst.id,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return results;
  }

  public async stopInstanceGateway(instanceId: string): Promise<void> {
    const running = this.servers.get(instanceId);
    if (!running) return;
    this.servers.delete(instanceId);

    await new Promise<void>((resolve) => {
      try {
        running.server.close(() => resolve());
        running.server.closeAllConnections?.();
      } catch {
        resolve();
      }
    });
  }

  public async stopAllGateways(): Promise<void> {
    const ids = Array.from(this.servers.keys());
    await Promise.all(ids.map((id) => this.stopInstanceGateway(id)));

    const agents = Array.from(this.proxyAgents.values());
    this.proxyAgents.clear();
    await Promise.all(
      agents.map((agent) =>
        agent.close().catch(() => {
          // 忽略代理池关闭异常
        }),
      ),
    );
  }

  public async dispose(): Promise<void> {
    this.disposed = true;
    await this.stopAllGateways();
    this.rpmTimestamps.clear();
    this.rrCursors.clear();
    this.instanceActiveKey.clear();
    this.gatewayErrors.clear();
  }

  // ==================== F13: 代理缓冲、请求转发、三模式调度与流式透传 ====================

  private getOrCreateProxyAgent(rawProxyUrl: string): Dispatcher {
    const normalized = normalizeProxyUrlForUndici(rawProxyUrl);
    const cached = this.proxyAgents.get(normalized);
    if (cached) return cached;
    const agent = new ProxyAgent(normalized);
    this.proxyAgents.set(normalized, agent);
    return agent;
  }

  private resolveInstanceDispatcher(
    instance: DshInstance,
  ): { ok: true; dispatcher?: Dispatcher; channelId?: string } | { ok: false; status: number; code: string; message: string } {
    if (instance.proxyMode === 'direct') {
      return { ok: true };
    }

    if (instance.proxyMode === 'custom') {
      const rawUrl = instance.customProxyUrl?.trim();
      if (!rawUrl) {
        return {
          ok: false,
          status: 503,
          code: 'invalid_custom_proxy',
          message: '实例配置为自定义代理模式但未填写代理地址',
        };
      }
      try {
        const agent = this.getOrCreateProxyAgent(rawUrl);
        return { ok: true, dispatcher: agent };
      } catch (err) {
        return {
          ok: false,
          status: 503,
          code: 'invalid_custom_proxy',
          message: err instanceof Error ? this.sanitizeLogText(sanitizeUrlForLog(err.message)) : '自定义代理地址无效',
        };
      }
    }

    // vpn_channel：绝不静默直连
    const channelId = instance.vpnChannelId?.trim();
    if (!channelId) {
      return {
        ok: false,
        status: 503,
        code: 'vpn_channel_missing',
        message: '实例绑定为 VPN 通道模式但未选择通道',
      };
    }

    const proxyUrl = this.getChannelProxyUrlHook?.(channelId);
    if (!proxyUrl || !proxyUrl.trim()) {
      return {
        ok: false,
        status: 503,
        code: 'vpn_channel_unavailable',
        message: `VPN 通道 ${channelId} 未就绪，已拒绝请求以防止真实 IP 泄露`,
      };
    }

    try {
      const agent = this.getOrCreateProxyAgent(proxyUrl);
      return { ok: true, dispatcher: agent, channelId };
    } catch (err) {
      return {
        ok: false,
        status: 503,
        code: 'vpn_channel_invalid_proxy',
        message: err instanceof Error ? this.sanitizeLogText(sanitizeUrlForLog(err.message)) : 'VPN 通道代理地址无效',
      };
    }
  }

  private resolveInstanceProvider(instance: DshInstance): UpstreamProvider | undefined {
    const cfg = this.configStore.getConfig();
    if (instance.providerId) {
      return cfg.providers.find((p) => p.id === instance.providerId);
    }
    return cfg.providers.find((p) => p.enabled);
  }

  private isKeySelectable(entry: ApiKeyEntry, rt: KeyRuntimeState): boolean {
    if (entry.disabled || rt.dead || rt.status !== 'ready') {
      return false;
    }
    if (entry.concurrency > 0 && rt.inflight >= entry.concurrency) {
      return false;
    }
    if (entry.rpm > 0 && rt.rpmUsed >= entry.rpm) {
      return false;
    }
    return true;
  }

  private selectNextKey(
    instance: DshInstance,
    providerId: string,
    attemptedKeyIds: Set<string>,
    now: number,
  ):
    | { ok: true; entry: ApiKeyEntry; runtime: KeyRuntimeState }
    | { ok: false; status: number; code: string; message: string; retryAfterSec?: number } {
    const cfg = this.configStore.getConfig();
    const rtMap = this.configStore.getRuntimeState().keys;
    const providerKeys = new Map<string, ApiKeyEntry>();
    for (const k of cfg.keys) {
      if (k.providerId === providerId) {
        providerKeys.set(k.id, k);
      }
    }

    const mode: KeyScheduleMode = instance.keyScheduleMode || 'exclusive';

    if (mode === 'exclusive') {
      const primaryId = instance.primaryKeyId?.trim();
      const entry = primaryId ? providerKeys.get(primaryId) : undefined;
      if (!entry) {
        return {
          ok: false,
          status: 503,
          code: 'no_primary_key',
          message: '当前实例未配置属于所选供应商的主 API Key',
        };
      }
      if (attemptedKeyIds.has(entry.id)) {
        return {
          ok: false,
          status: 503,
          code: 'exclusive_already_attempted',
          message: '独占主 Key 已尝试且失败',
        };
      }

      const rt = this.computeSyncedRuntime(entry, rtMap[entry.id], now);
      if (entry.disabled) {
        return { ok: false, status: 503, code: 'key_disabled', message: `主 Key ${entry.name} 已停用` };
      }
      if (rt.dead) {
        return { ok: false, status: 503, code: 'key_dead', message: `主 Key ${entry.name} 已失效 (401)` };
      }
      if (rt.status === 'cooling' || rt.status === 'exhausted') {
        const retryAfterSec = Math.max(1, Math.ceil((rt.exhaustedUntil - now) / 1000));
        return {
          ok: false,
          status: 429,
          code: 'key_cooling',
          message: `主 Key ${entry.name} 处于冷却/耗尽状态`,
          retryAfterSec,
        };
      }
      if (entry.concurrency > 0 && rt.inflight >= entry.concurrency) {
        return {
          ok: false,
          status: 429,
          code: 'key_concurrency_limit',
          message: `主 Key ${entry.name} 已达到并发上限 (${entry.concurrency})`,
          retryAfterSec: 1,
        };
      }
      if (entry.rpm > 0 && rt.rpmUsed >= entry.rpm) {
        return {
          ok: false,
          status: 429,
          code: 'key_rpm_limit',
          message: `主 Key ${entry.name} 已达到每分钟请求上限 (${entry.rpm} RPM)`,
          retryAfterSec: 5,
        };
      }

      return { ok: true, entry, runtime: rt };
    }

    if (mode === 'failover') {
      const queue: ApiKeyEntry[] = [];
      const seen = new Set<string>();
      if (instance.primaryKeyId) {
        const primary = providerKeys.get(instance.primaryKeyId);
        if (primary) {
          queue.push(primary);
          seen.add(primary.id);
        }
      }

      const backups: Array<{ entry: ApiKeyEntry; order: number }> = [];
      let orderIdx = 0;
      for (const kid of instance.keyPoolIds) {
        if (seen.has(kid)) continue;
        const k = providerKeys.get(kid);
        if (k) {
          seen.add(kid);
          backups.push({ entry: k, order: orderIdx });
          orderIdx += 1;
        }
      }
      backups.sort((a, b) => (a.entry.priority !== b.entry.priority ? a.entry.priority - b.entry.priority : a.order - b.order));
      for (const b of backups) {
        queue.push(b.entry);
      }

      if (queue.length === 0) {
        return {
          ok: false,
          status: 503,
          code: 'no_available_keys',
          message: '当前主备队列中未配置任何有效 API Key',
        };
      }

      let hasCoolingOrRateLimited = false;
      let minRetrySec = Number.POSITIVE_INFINITY;

      for (const candidate of queue) {
        if (attemptedKeyIds.has(candidate.id)) continue;
        const rt = this.computeSyncedRuntime(candidate, rtMap[candidate.id], now);
        if (this.isKeySelectable(candidate, rt)) {
          return { ok: true, entry: candidate, runtime: rt };
        }
        if (!candidate.disabled && !rt.dead) {
          if (rt.status === 'cooling' || rt.status === 'exhausted') {
            hasCoolingOrRateLimited = true;
            const sec = Math.max(1, Math.ceil((rt.exhaustedUntil - now) / 1000));
            minRetrySec = Math.min(minRetrySec, sec);
          } else if (
            (candidate.concurrency > 0 && rt.inflight >= candidate.concurrency) ||
            (candidate.rpm > 0 && rt.rpmUsed >= candidate.rpm)
          ) {
            hasCoolingOrRateLimited = true;
            minRetrySec = Math.min(minRetrySec, 1);
          }
        }
      }

      if (hasCoolingOrRateLimited) {
        return {
          ok: false,
          status: 429,
          code: 'all_keys_rate_limited',
          message: '主备队列中所有可用 Key 均处于冷却或限流状态',
          retryAfterSec: Number.isFinite(minRetrySec) ? minRetrySec : 5,
        };
      }
      return {
        ok: false,
        status: 503,
        code: 'all_keys_unavailable',
        message: '主备队列中所有 Key 均已停用或失效',
      };
    }

    // round_robin：聚合去重池内属于当前供应商的 Key，按「并发比 + RPM 比 + 配额惩罚 + 游标」平滑调度
    const poolIds: string[] = [];
    const poolSeen = new Set<string>();
    const rawIds = [...instance.keyPoolIds, ...(instance.primaryKeyId ? [instance.primaryKeyId] : [])];
    for (const kid of rawIds) {
      if (poolSeen.has(kid)) continue;
      if (providerKeys.has(kid)) {
        poolSeen.add(kid);
        poolIds.push(kid);
      }
    }

    if (poolIds.length === 0) {
      return {
        ok: false,
        status: 503,
        code: 'empty_key_pool',
        message: '共享轮换池中未配置属于所选供应商的 Key',
      };
    }

    const startCursor = (this.rrCursors.get(instance.id) ?? 0) % poolIds.length;
    let bestCandidate: { entry: ApiKeyEntry; runtime: KeyRuntimeState; idx: number; score: number } | null = null;
    let hasCoolingOrRateLimited = false;
    let minRetrySec = Number.POSITIVE_INFINITY;

    for (let offset = 0; offset < poolIds.length; offset += 1) {
      const idx = (startCursor + offset) % poolIds.length;
      const entry = providerKeys.get(poolIds[idx])!;
      if (attemptedKeyIds.has(entry.id)) continue;
      const rt = this.computeSyncedRuntime(entry, rtMap[entry.id], now);

      if (!this.isKeySelectable(entry, rt)) {
        if (!entry.disabled && !rt.dead) {
          if (rt.status === 'cooling' || rt.status === 'exhausted') {
            hasCoolingOrRateLimited = true;
            minRetrySec = Math.min(minRetrySec, Math.max(1, Math.ceil((rt.exhaustedUntil - now) / 1000)));
          } else if (
            (entry.concurrency > 0 && rt.inflight >= entry.concurrency) ||
            (entry.rpm > 0 && rt.rpmUsed >= entry.rpm)
          ) {
            hasCoolingOrRateLimited = true;
            minRetrySec = Math.min(minRetrySec, 1);
          }
        }
        continue;
      }

      const concurrencyPenalty =
        (entry.concurrency > 0 ? rt.inflight / entry.concurrency : rt.inflight * 0.25) * 100;
      const rpmPenalty = (entry.rpm > 0 ? rt.rpmUsed / entry.rpm : rt.rpmUsed * 0.02) * 40;
      const quotaPenalty =
        rt.remaining !== null && rt.limit > 0
          ? (1 - Math.max(0, Math.min(1, rt.remaining / rt.limit))) * 20
          : 0;
      const score = concurrencyPenalty + rpmPenalty + quotaPenalty;

      if (!bestCandidate || score < bestCandidate.score) {
        bestCandidate = { entry, runtime: rt, idx, score };
      }
    }

    if (bestCandidate) {
      this.rrCursors.set(instance.id, (bestCandidate.idx + 1) % poolIds.length);
      return { ok: true, entry: bestCandidate.entry, runtime: bestCandidate.runtime };
    }

    if (hasCoolingOrRateLimited) {
      return {
        ok: false,
        status: 429,
        code: 'pool_keys_rate_limited',
        message: '共享轮换池中可用 Key 均处于冷却或限流状态',
        retryAfterSec: Number.isFinite(minRetrySec) ? minRetrySec : 5,
      };
    }

    return {
      ok: false,
      status: 503,
      code: 'pool_keys_unavailable',
      message: '共享轮换池中所有 Key 均已停用或失效',
    };
  }

  private buildUpstreamHeaders(
    incomingHeaders: IncomingHttpHeaders,
    apiKey: string,
    provider: UpstreamProvider,
    bodyLength: number,
    hasBody: boolean,
  ): Record<string, string> {
    const out: Record<string, string> = {};

    for (const [rawName, rawVal] of Object.entries(incomingHeaders)) {
      if (rawVal === undefined) continue;
      const lower = rawName.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower) || CONTROLLED_REQUEST_HEADERS.has(lower)) {
        continue;
      }
      out[lower] = Array.isArray(rawVal) ? rawVal.join(', ') : rawVal;
    }

    if (hasBody && !out['content-type']) {
      out['content-type'] = 'application/json';
    }
    if (!out['accept']) {
      out['accept'] = 'application/json, text/event-stream';
    }

    if (provider.customHeaders) {
      for (const [rawName, rawVal] of Object.entries(provider.customHeaders)) {
        const lower = rawName.trim().toLowerCase();
        if (!lower || HOP_BY_HOP_HEADERS.has(lower) || CONTROLLED_REQUEST_HEADERS.has(lower)) {
          continue;
        }
        out[lower] = rawVal;
      }
    }

    out['authorization'] = `Bearer ${apiKey}`;
    out['user-agent'] = provider.userAgent?.trim() || DEFAULT_GATEWAY_USER_AGENT;
    out['accept-encoding'] = 'identity';

    if (hasBody) {
      out['content-length'] = String(bodyLength);
    }

    return out;
  }

  private buildClientResponseHeaders(
    upstreamHeaders: IncomingHttpHeaders,
    options?: { stripContentEncoding?: boolean },
  ): Record<string, string> {
    const out: Record<string, string> = {};
    const exposedSet = new Set<string>(QUOTA_RESPONSE_HEADERS);
    const dynamicHopByHop = new Set<string>();

    const rawConnection = upstreamHeaders['connection'];
    if (rawConnection !== undefined) {
      const connList = Array.isArray(rawConnection) ? rawConnection : [rawConnection];
      for (const item of connList) {
        if (typeof item !== 'string') continue;
        for (const token of item.split(',')) {
          const cleanToken = token.trim().toLowerCase();
          if (cleanToken) dynamicHopByHop.add(cleanToken);
        }
      }
    }

    for (const [rawName, rawVal] of Object.entries(upstreamHeaders)) {
      if (rawVal === undefined) continue;
      const lower = rawName.trim().toLowerCase();
      if (!lower || !VALID_HTTP_HEADER_NAME_RE.test(lower)) {
        continue;
      }
      if (HOP_BY_HOP_HEADERS.has(lower) || dynamicHopByHop.has(lower)) {
        continue;
      }
      if (options?.stripContentEncoding && lower === 'content-encoding') {
        continue;
      }
      const valueStr = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal);
      const sanitizedVal = valueStr.replace(/[\r\n\x00-\x08\x0b-\x1f\x7f]/g, '').trim();
      if (lower === 'access-control-expose-headers') {
        for (const item of sanitizedVal.split(',')) {
          const trimmed = item.trim().toLowerCase();
          if (trimmed) exposedSet.add(trimmed);
        }
        continue;
      }
      out[lower] = sanitizedVal;
    }

    out['access-control-expose-headers'] = Array.from(exposedSet).join(', ');
    return out;
  }

  private safeWriteHead(
    res: ServerResponse,
    statusCode: number,
    headers: Record<string, string>,
  ): boolean {
    if (res.headersSent || res.destroyed || res.writableEnded) {
      return !res.destroyed && !res.writableEnded;
    }
    const safeStatus = normalizeHttpStatusCode(statusCode, 502);
    try {
      res.writeHead(safeStatus, headers);
      return true;
    } catch {
      if (!res.destroyed && !res.writableEnded) {
        res.destroy();
      }
      return false;
    }
  }

  private async readRequestBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
    const rawCl = req.headers['content-length'];
    const declaredLen = typeof rawCl === 'string' && /^\d+$/.test(rawCl.trim()) ? Number(rawCl.trim()) : NaN;
    if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
      req.on('error', noop);
      req.resume();
      const err = new Error(`请求体超过最大限制 (${maxBytes} bytes)`) as Error & { code?: string };
      err.code = 'PAYLOAD_TOO_LARGE';
      throw err;
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;

    return new Promise<Buffer>((resolve, reject) => {
      let settled = false;
      const cleanup = (): void => {
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('error', onError);
        req.off('close', onClose);
      };
      const onData = (chunk: Buffer | string): void => {
        if (settled) return;
        const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
        totalBytes += buf.length;
        if (totalBytes > maxBytes) {
          settled = true;
          cleanup();
          // 排空剩余流而不存储，保持底层 Socket 可写以完整发回 413 响应
          req.on('error', noop);
          req.resume();
          const err = new Error(`请求体超过最大限制 (${maxBytes} bytes)`) as Error & { code?: string };
          err.code = 'PAYLOAD_TOO_LARGE';
          reject(err);
          return;
        }
        chunks.push(buf);
      };
      const onEnd = (): void => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks));
      };
      const onError = (err: Error): void => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };
      const onClose = (): void => {
        if (settled) return;
        if (!req.complete) {
          settled = true;
          cleanup();
          const err = new Error('客户端在请求体接收完成前断开连接') as Error & { code?: string };
          err.code = 'REQUEST_ABORTED';
          reject(err);
        }
      };

      req.on('data', onData);
      req.on('end', onEnd);
      req.on('error', onError);
      req.on('close', onClose);
    });
  }

  private scheduleOversizedRequestDrainCleanup(
    req: IncomingMessage,
    res: ServerResponse,
    drainTimeoutMs = 1500,
  ): void {
    req.on('error', noop);
    req.resume();
    if (req.complete || req.destroyed) return;

    let timer: NodeJS.Timeout | null = null;
    const cleanup = (): void => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      req.off('end', onDone);
      req.off('close', onDone);
    };
    const onDone = (): void => {
      cleanup();
    };
    req.once('end', onDone);
    req.once('close', onDone);

    const startTimer = (): void => {
      if (req.complete || req.destroyed) {
        cleanup();
        return;
      }
      timer = setTimeout(() => {
        cleanup();
        if (!req.destroyed) {
          req.destroy();
        }
      }, drainTimeoutMs);
      timer.unref?.();
    };

    if (res.writableFinished) {
      startTimer();
    } else {
      res.once('finish', startTimer);
    }
  }

  private async drainAndReadBuffer(
    stream: NodeJS.ReadableStream & { destroy?: () => void; on: Function; off?: Function },
    maxBytes: number,
  ): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let collected = 0;

    return new Promise<Buffer>((resolve, reject) => {
      let settled = false;
      let endedNormally = false;

      const cleanup = (): void => {
        if (typeof stream.off === 'function') {
          stream.off('data', onData);
          stream.off('end', onEnd);
          stream.off('close', onClose);
          stream.off('error', onError);
        }
      };

      const finishResolve = (): void => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks));
      };

      const finishReject = (err: unknown): void => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      const onData = (chunk: Buffer | string): void => {
        if (settled) return;
        const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
        if (collected < maxBytes) {
          const remain = maxBytes - collected;
          chunks.push(buf.length <= remain ? buf : buf.subarray(0, remain));
        }
        collected += buf.length;
        if (collected > maxBytes * 4) {
          endedNormally = true;
          finishResolve();
          if (typeof stream.destroy === 'function') {
            stream.on('error', noop);
            stream.destroy();
          }
        }
      };

      const onEnd = (): void => {
        endedNormally = true;
        finishResolve();
      };

      const onClose = (): void => {
        if (endedNormally) {
          finishResolve();
        } else {
          finishReject(new Error('上游响应流在完整结束前被关闭'));
        }
      };

      const onError = (err: unknown): void => {
        finishReject(err);
      };

      stream.on('data', onData);
      stream.on('end', onEnd);
      stream.on('close', onClose);
      stream.on('error', onError);
    });
  }

  private async drainAndReadText(
    stream: NodeJS.ReadableStream & { destroy?: () => void; on: Function; off?: Function },
    maxBytes: number,
  ): Promise<string> {
    const buf = await this.drainAndReadBuffer(stream, maxBytes);
    return buf.toString('utf8');
  }

  private sendJsonError(
    res: ServerResponse,
    status: number,
    code: string,
    message: string,
    extraHeaders?: Record<string, string>,
  ): void {
    if (res.writableEnded || res.destroyed) return;
    const payload = JSON.stringify({
      error: {
        message,
        type: 'dsh_deck_gateway_error',
        code,
      },
    });
    if (!res.headersSent) {
      this.safeWriteHead(res, status, {
        'content-type': 'application/json; charset=utf-8',
        ...(extraHeaders ?? {}),
      });
    }
    if (!res.writableEnded && !res.destroyed) {
      res.end(payload);
    }
  }

  private async handleHttpRequest(instanceId: string, req: IncomingMessage, res: ServerResponse): Promise<void> {
    const reqStartAt = Date.now();
    const reqPath = req.url || '/';
    const safeReqPath = this.sanitizeLogText(sanitizeUrlForLog(reqPath));

    const clientAbortController = new AbortController();
    let clientAborted = false;
    res.on('close', () => {
      if (!res.writableEnded) {
        clientAborted = true;
        clientAbortController.abort(new Error('客户端提前断开连接'));
      }
    });

    const cfg = this.configStore.getConfig();
    const inst = cfg.instances.find((i) => i.id === instanceId);
    if (!inst) {
      this.sendJsonError(res, 404, 'instance_not_found', `实例不存在: ${instanceId}`);
      return;
    }

    const provider = this.resolveInstanceProvider(inst);
    if (!provider || !provider.enabled) {
      this.configStore.appendDiagnosticLog({
        level: 'error',
        source: 'gateway',
        instanceId: inst.id,
        instanceName: inst.name,
        message: '未找到已启用的上游供应商，拒绝转发请求',
      });
      this.sendJsonError(res, 503, 'provider_unavailable', '未配置或未启用可用的上游供应商');
      return;
    }

    const proxyRes = this.resolveInstanceDispatcher(inst);
    if (!proxyRes.ok) {
      const safeProxyMsg = this.sanitizeLogText(sanitizeUrlForLog(proxyRes.message));
      this.configStore.appendDiagnosticLog({
        level: 'error',
        source: 'gateway',
        instanceId: inst.id,
        instanceName: inst.name,
        channelId: inst.vpnChannelId,
        providerId: provider.id,
        statusCode: proxyRes.status,
        message: safeProxyMsg,
      });
      this.sendJsonError(res, proxyRes.status, proxyRes.code, safeProxyMsg);
      return;
    }

    let bodyBuffer: Buffer;
    try {
      bodyBuffer = await this.readRequestBody(req, this.maxRequestBodyBytes);
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (code === 'PAYLOAD_TOO_LARGE') {
        this.sendJsonError(res, 413, 'payload_too_large', '请求体体积超过网关安全限制');
        this.scheduleOversizedRequestDrainCleanup(req, res);
      } else if (code === 'REQUEST_ABORTED' || clientAborted || res.destroyed) {
        return;
      } else {
        this.sendJsonError(res, 400, 'invalid_request_body', '读取客户端请求体失败');
      }
      return;
    }

    if (clientAborted) return;

    const method = (req.method || 'GET').toUpperCase();
    const hasBody = bodyBuffer.length > 0 && method !== 'GET' && method !== 'HEAD';
    const targetUrl = joinUpstreamUrl(provider.baseUrl, reqPath);
    const requestTimeoutMs = provider.timeoutMs ?? this.defaultRequestTimeoutMs;
    const streamIdleTimeoutMs = provider.streamIdleTimeoutMs ?? this.defaultStreamIdleTimeoutMs;

    const attemptedKeyIds = new Set<string>();
    const mode: KeyScheduleMode = inst.keyScheduleMode || 'exclusive';
    const canRetryFailover = mode === 'failover' || mode === 'round_robin';
    let lastBufferedErrorResponse: BufferedUpstreamResponse | null = null;
    let lastAttemptedKeyEntry: ApiKeyEntry | null = null;

    while (true) {
      if (clientAborted) return;

      const attemptNow = Date.now();
      const selection = this.selectNextKey(inst, provider.id, attemptedKeyIds, attemptNow);
      if (!selection.ok) {
        if (lastBufferedErrorResponse) {
          this.configStore.appendDiagnosticLog({
            level: lastBufferedErrorResponse.statusCode === 401 ? 'error' : 'warn',
            source: 'gateway',
            instanceId: inst.id,
            instanceName: inst.name,
            channelId: proxyRes.channelId,
            providerId: provider.id,
            keyId: lastAttemptedKeyEntry?.id,
            statusCode: lastBufferedErrorResponse.statusCode,
            latencyMs: Math.max(1, Date.now() - reqStartAt),
            message: `调度池已无更多可用 Key，返回最后一次上游响应 (${lastBufferedErrorResponse.statusCode})`,
          });
          if (clientAborted || res.destroyed || res.writableEnded) {
            return;
          }
          const outHeaders = this.buildClientResponseHeaders(lastBufferedErrorResponse.headers);
          if (this.safeWriteHead(res, lastBufferedErrorResponse.statusCode, outHeaders)) {
            res.end(lastBufferedErrorResponse.bodyBuffer);
          }
          return;
        }

        const extraHeaders =
          selection.retryAfterSec !== undefined
            ? { 'retry-after': String(selection.retryAfterSec) }
            : undefined;
        this.configStore.appendDiagnosticLog({
          level: selection.status >= 500 ? 'error' : 'warn',
          source: 'gateway',
          instanceId: inst.id,
          instanceName: inst.name,
          channelId: proxyRes.channelId,
          providerId: provider.id,
          statusCode: selection.status,
          latencyMs: Math.max(1, Date.now() - reqStartAt),
          message: selection.message,
        });
        this.sendJsonError(res, selection.status, selection.code, selection.message, extraHeaders);
        return;
      }

      const selectedKey = selection.entry;
      attemptedKeyIds.add(selectedKey.id);
      this.instanceActiveKey.set(inst.id, selectedKey.id);

      // 如果有上一次切换告警，在此记录从上一把切换到当前备用 Key 的日志
      if (lastAttemptedKeyEntry && lastBufferedErrorResponse) {
        this.configStore.appendDiagnosticLog({
          level: 'warn',
          source: 'gateway',
          instanceId: inst.id,
          instanceName: inst.name,
          channelId: proxyRes.channelId,
          providerId: provider.id,
          keyId: selectedKey.id,
          statusCode: lastBufferedErrorResponse.statusCode,
          message: `Key ${lastAttemptedKeyEntry.name} 返回 ${lastBufferedErrorResponse.statusCode}，已自动切换至备用 Key ${selectedKey.name}`,
        });
      }

      const attemptStartAt = Date.now();
      const rpmNow = this.recordRpmHit(selectedKey.id, attemptStartAt);
      this.configStore.updateKeyRuntime(selectedKey.id, (draft) => {
        draft.inflight += 1;
        draft.rpmUsed = rpmNow;
        draft.lastUsedAt = attemptStartAt;
      });

      let inflightReleased = false;
      const releaseInflight = (): void => {
        if (inflightReleased) return;
        inflightReleased = true;
        this.configStore.updateKeyRuntime(selectedKey.id, (draft) => {
          draft.inflight = Math.max(0, draft.inflight - 1);
          draft.rpmUsed = this.getRpmUsed(selectedKey.id, Date.now());
        });
      };

      const upstreamHeaders = this.buildUpstreamHeaders(
        req.headers,
        selectedKey.key,
        provider,
        bodyBuffer.length,
        hasBody,
      );

      const netCfg = this.configStore.getConfig().network;
      const gatewayRetryOnBusySse = netCfg.gatewayRetryOnBusySse !== false;
      const gatewayRetryOnHttpTransient = Boolean(netCfg.gatewayRetryOnHttpTransient);
      const maxSameKeyRetries = Math.min(100, Math.max(0, Math.floor(netCfg.gatewayRetryMaxAttempts ?? 15)));
      const retryInitialDelayMs = Math.max(50, Math.floor(netCfg.gatewayRetryInitialDelayMs ?? 300));
      const retryMaxDelayMs = Math.max(retryInitialDelayMs, Math.floor(netCfg.gatewayRetryMaxDelayMs ?? 2000));
      let sameKeyRetriesDone = 0;

      try {
        let shouldContinueNextKey = false;

        for (let sameKeyRetry = 0; sameKeyRetry <= maxSameKeyRetries; sameKeyRetry += 1) {
          if (clientAborted || res.destroyed || res.writableEnded) {
            releaseInflight();
            return;
          }

          // 首包阶段专用可撤销定时器：收到响应头后立即清除，绝不误杀长 SSE 流
          const headerAbortController = new AbortController();
          let headerTimer: NodeJS.Timeout | null = null;
          if (requestTimeoutMs > 0) {
            headerTimer = setTimeout(() => {
              const timeoutErr = new Error(`等待上游响应头超时 (${requestTimeoutMs}ms)`) as Error & {
                code?: string;
              };
              timeoutErr.name = 'TimeoutError';
              timeoutErr.code = 'UND_ERR_HEADERS_TIMEOUT';
              headerAbortController.abort(timeoutErr);
            }, requestTimeoutMs);
            headerTimer.unref?.();
          }

          const combinedSignal =
            requestTimeoutMs > 0
              ? AbortSignal.any([clientAbortController.signal, headerAbortController.signal])
              : clientAbortController.signal;

          let upstreamRes: Dispatcher.ResponseData;
          try {
            upstreamRes = await undiciRequest(targetUrl, {
              method: method as Dispatcher.HttpMethod,
              headers: upstreamHeaders,
              body: hasBody ? bodyBuffer : undefined,
              dispatcher: proxyRes.dispatcher,
              headersTimeout: requestTimeoutMs > 0 ? requestTimeoutMs : 0,
              bodyTimeout: streamIdleTimeoutMs > 0 ? streamIdleTimeoutMs : 0,
              signal: combinedSignal,
            });
          } finally {
            if (headerTimer) {
              clearTimeout(headerTimer);
              headerTimer = null;
            }
          }

          // 写头前竞态窗口拦截：若客户端在等待首包期间已断开，立即清理流与统计并返回
          if (clientAborted || res.destroyed || res.writableEnded) {
            upstreamRes.body.on('error', noop);
            upstreamRes.body.destroy();
            releaseInflight();
            const cancelLatency = Math.max(1, Date.now() - attemptStartAt);
            this.recordKeyFailureMetrics(selectedKey.id, 499, 'client_aborted', cancelLatency, Date.now());
            this.configStore.recordUsageEvent({
              instanceId: inst.id,
              providerId: provider.id,
              keyId: selectedKey.id,
              path: safeReqPath,
              statusCode: 499,
              ok: false,
              latencyMs: cancelLatency,
              errorCode: 'client_aborted',
            });
            this.configStore.appendDiagnosticLog({
              level: 'info',
              source: 'gateway',
              instanceId: inst.id,
              instanceName: inst.name,
              channelId: proxyRes.channelId,
              providerId: provider.id,
              keyId: selectedKey.id,
              statusCode: 499,
              latencyMs: cancelLatency,
              message: `客户端在收到上游响应头前已断开连接 (${method} ${safeReqPath})`,
            });
            return;
          }

          // 2xx / 3xx 成功响应：单生命周期无竞态首包探测 + 背压控制零缓冲透传流
          if (upstreamRes.statusCode >= 200 && upstreamRes.statusCode < 400) {
            const headerLatency = Math.max(1, Date.now() - attemptStartAt);
            const quotaRes = this.absorbQuota(selectedKey.id, upstreamRes.headers, Date.now());
            const outHeaders = this.buildClientResponseHeaders(upstreamRes.headers);

            const contentEncoding = extractHeaderString(upstreamRes.headers, 'content-encoding');
            const contentType = (extractHeaderString(upstreamRes.headers, 'content-type') || '').toLowerCase();
            const isSse = contentType.includes('text/event-stream');
            const shouldProbeFirstChunk =
              gatewayRetryOnBusySse &&
              maxSameKeyRetries > 0 &&
              method === 'POST' &&
              !contentEncoding &&
              (isSse || contentType.includes('application/json') || contentType === '');

            type StreamPumpOutcome =
              | { kind: 'done' }
              | { kind: 'retry'; retryReason: string; rawChunks: Buffer[] };

            const pumpOutcome = await new Promise<StreamPumpOutcome>((resolve) => {
              let phase: 'probing' | 'streaming' = shouldProbeFirstChunk ? 'probing' : 'streaming';
              const probeChunks: Buffer[] = [];
              let probeBytes = 0;
              let roleTimer: NodeJS.Timeout | null = null;
              let streamSettled = false;
              let streamFailedByTransport = false;
              let pausedForBackpressure = false;

              const clearRoleTimer = (): void => {
                if (roleTimer) {
                  clearTimeout(roleTimer);
                  roleTimer = null;
                }
              };

              const onResDrain = (): void => {
                if (pausedForBackpressure && !streamSettled && !res.destroyed && !res.writableEnded) {
                  pausedForBackpressure = false;
                  upstreamRes.body.resume();
                }
              };

              const cleanupStreamListeners = (): void => {
                clearRoleTimer();
                res.off('close', onResClose);
                res.off('drain', onResDrain);
              };

              const finishStream = (transportErr?: unknown): void => {
                if (streamSettled) return;
                streamSettled = true;
                cleanupStreamListeners();
                releaseInflight();

                const totalLatency = Math.max(headerLatency, Date.now() - attemptStartAt);
                if (transportErr) {
                  streamFailedByTransport = isTransportOrProxyFailure(transportErr, clientAborted);
                  if (streamFailedByTransport && proxyRes.channelId) {
                    void this.onChannelNetworkFailureHook?.(proxyRes.channelId, transportErr);
                  }
                  const errCode = (transportErr as { code?: unknown })?.code;
                  const isBodyTimeout = !clientAborted && errCode === 'UND_ERR_BODY_TIMEOUT';
                  const errMsg = this.sanitizeLogText(
                    transportErr instanceof Error ? transportErr.message : String(transportErr),
                    [selectedKey.key],
                  );
                  const failureStatus = clientAborted ? 499 : isBodyTimeout ? 504 : 502;
                  this.recordKeyFailureMetrics(
                    selectedKey.id,
                    failureStatus,
                    clientAborted ? 'client_aborted' : errMsg,
                    totalLatency,
                    Date.now(),
                  );
                  this.configStore.recordUsageEvent({
                    instanceId: inst.id,
                    providerId: provider.id,
                    keyId: selectedKey.id,
                    path: safeReqPath,
                    statusCode: upstreamRes.statusCode,
                    ok: false,
                    latencyMs: totalLatency,
                    quotaDelta: quotaRes.quotaDelta,
                    errorCode: clientAborted
                      ? 'client_aborted'
                      : isBodyTimeout
                        ? 'stream_idle_timeout'
                        : 'stream_transport_error',
                  });
                  this.configStore.appendDiagnosticLog({
                    level: clientAborted ? 'info' : 'error',
                    source: 'gateway',
                    instanceId: inst.id,
                    instanceName: inst.name,
                    channelId: proxyRes.channelId,
                    providerId: provider.id,
                    keyId: selectedKey.id,
                    statusCode: upstreamRes.statusCode,
                    latencyMs: totalLatency,
                    message: clientAborted
                      ? `客户端中途取消流式请求 (${method} ${safeReqPath})`
                      : isBodyTimeout
                        ? `SSE 流式响应空闲超时 (${streamIdleTimeoutMs}ms)`
                        : `流式透传中途异常: ${errMsg}`,
                  });
                  if (!res.writableEnded && !res.destroyed) {
                    res.destroy();
                  }
                } else {
                  if (proxyRes.channelId && !clientAborted) {
                    void this.onChannelSuccessHook?.(proxyRes.channelId);
                  }
                  this.recordKeySuccessMetrics(selectedKey, upstreamRes.statusCode, totalLatency, Date.now());
                  this.configStore.recordUsageEvent({
                    instanceId: inst.id,
                    providerId: provider.id,
                    keyId: selectedKey.id,
                    path: safeReqPath,
                    statusCode: upstreamRes.statusCode,
                    ok: true,
                    latencyMs: totalLatency,
                    quotaDelta: quotaRes.quotaDelta,
                  });
                  this.configStore.appendDiagnosticLog({
                    level: 'info',
                    source: 'gateway',
                    instanceId: inst.id,
                    instanceName: inst.name,
                    channelId: proxyRes.channelId,
                    providerId: provider.id,
                    keyId: selectedKey.id,
                    statusCode: upstreamRes.statusCode,
                    latencyMs: totalLatency,
                    slow: totalLatency >= this.slowThresholdMs,
                    message:
                      sameKeyRetriesDone > 0
                        ? `请求转发成功（高频重连 ${sameKeyRetriesDone} 次后恢复 · ${method} ${safeReqPath}）`
                        : `请求转发成功 (${method} ${safeReqPath})`,
                  });
                }
                resolve({ kind: 'done' });
              };

              const finishForRetry = (retryReason: string): void => {
                if (streamSettled) return;
                streamSettled = true;
                cleanupStreamListeners();
                upstreamRes.body.on('error', noop);
                upstreamRes.body.destroy();
                resolve({ kind: 'retry', retryReason, rawChunks: probeChunks });
              };

              const enterStreaming = (): boolean => {
                clearRoleTimer();
                phase = 'streaming';
                if (!this.safeWriteHead(res, upstreamRes.statusCode, outHeaders)) {
                  upstreamRes.body.on('error', noop);
                  upstreamRes.body.destroy();
                  streamSettled = true;
                  cleanupStreamListeners();
                  releaseInflight();
                  const writeFailLatency = Math.max(headerLatency, Date.now() - attemptStartAt);
                  this.recordKeyFailureMetrics(selectedKey.id, 499, 'client_aborted', writeFailLatency, Date.now());
                  this.configStore.recordUsageEvent({
                    instanceId: inst.id,
                    providerId: provider.id,
                    keyId: selectedKey.id,
                    path: safeReqPath,
                    statusCode: 499,
                    ok: false,
                    latencyMs: writeFailLatency,
                    quotaDelta: quotaRes.quotaDelta,
                    errorCode: 'client_aborted',
                  });
                  resolve({ kind: 'done' });
                  return false;
                }
                if (probeChunks.length > 0 && !res.destroyed && !res.writableEnded) {
                  for (const buffered of probeChunks) {
                    const canContinue = res.write(buffered);
                    if (!canContinue && !pausedForBackpressure) {
                      pausedForBackpressure = true;
                      upstreamRes.body.pause();
                    }
                  }
                  probeChunks.length = 0;
                }
                return true;
              };

              const onResClose = (): void => {
                if (!res.writableEnded && !streamSettled) {
                  upstreamRes.body.on('error', noop);
                  upstreamRes.body.destroy();
                  finishStream(new Error('客户端断开流式响应'));
                }
              };

              res.once('close', onResClose);
              res.on('drain', onResDrain);

              if (phase === 'streaming') {
                if (!enterStreaming()) {
                  return;
                }
              }

              upstreamRes.body.on('data', (chunk: Buffer) => {
                if (streamSettled) return;
                const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
                if (phase === 'probing') {
                  probeChunks.push(buf);
                  probeBytes += buf.length;
                  const text = Buffer.concat(probeChunks).toString('utf8');
                  const check = inspectFirstResponsePayload(text, isSse);
                  if (check.verdict === 'retry') {
                    finishForRetry(check.reason || 'upstream_busy');
                    return;
                  }
                  if (check.verdict === 'healthy' || probeBytes >= 16_384) {
                    enterStreaming();
                    return;
                  }
                  if (check.sawRoleOnly && !roleTimer) {
                    roleTimer = setTimeout(() => {
                      if (!streamSettled && phase === 'probing') {
                        enterStreaming();
                      }
                    }, 2500);
                    roleTimer.unref?.();
                  }
                  return;
                }

                if (res.writableEnded || res.destroyed) return;
                const canContinue = res.write(buf);
                if (!canContinue && !pausedForBackpressure) {
                  pausedForBackpressure = true;
                  upstreamRes.body.pause();
                }
              });

              upstreamRes.body.once('end', () => {
                if (streamSettled) return;
                if (phase === 'probing') {
                  const text = Buffer.concat(probeChunks).toString('utf8');
                  if (!text.trim()) {
                    finishForRetry('上游返回空响应体');
                    return;
                  }
                  const check = inspectFirstResponsePayload(text, isSse);
                  if (check.verdict === 'retry') {
                    finishForRetry(check.reason || 'upstream_busy');
                    return;
                  }
                  if (!enterStreaming()) {
                    return;
                  }
                }
                if (!res.writableEnded && !res.destroyed) {
                  res.end();
                }
                finishStream();
              });

              upstreamRes.body.once('error', (err) => {
                if (streamSettled) return;
                if (phase === 'probing' && !clientAborted && sameKeyRetry < maxSameKeyRetries) {
                  const msg = err instanceof Error ? err.message : String(err);
                  finishForRetry(`首包读取异常: ${msg}`);
                  return;
                }
                finishStream(err);
              });
            });

            if (pumpOutcome.kind === 'done') {
              return;
            }

            // 首包探测命中伪 200 繁忙/错误事件
            if (proxyRes.channelId) {
              void this.onChannelSuccessHook?.(proxyRes.channelId);
            }
            if (sameKeyRetry < maxSameKeyRetries && !clientAborted) {
              sameKeyRetriesDone += 1;
              const delayMs = computeRetryBackoffMs(sameKeyRetry, retryInitialDelayMs, retryMaxDelayMs);
              this.configStore.appendDiagnosticLog({
                level: 'warn',
                source: 'gateway',
                instanceId: inst.id,
                instanceName: inst.name,
                channelId: proxyRes.channelId,
                providerId: provider.id,
                keyId: selectedKey.id,
                statusCode: upstreamRes.statusCode,
                latencyMs: Math.max(1, Date.now() - attemptStartAt),
                message: `拦截伪 200 繁忙/错误首包，${delayMs}ms 后第 ${sameKeyRetriesDone}/${maxSameKeyRetries} 次高频重连 (${method} ${safeReqPath})`,
                detail: this.sanitizeLogText(pumpOutcome.retryReason, [selectedKey.key]),
              });
              const woke = await cancellableSleep(delayMs, clientAbortController.signal);
              if (!woke || clientAborted) {
                releaseInflight();
                return;
              }
              continue;
            }

            // 达到网关首包重连上限：将原始首包交回 DSH，由 DSH 第二道 retryPolicy 接力
            releaseInflight();
            const totalLatency = Math.max(headerLatency, Date.now() - attemptStartAt);
            const busyReason = this.sanitizeLogText(pumpOutcome.retryReason, [selectedKey.key]);
            this.recordKeyFailureMetrics(selectedKey.id, 503, busyReason, totalLatency, Date.now());
            this.configStore.recordUsageEvent({
              instanceId: inst.id,
              providerId: provider.id,
              keyId: selectedKey.id,
              path: safeReqPath,
              statusCode: upstreamRes.statusCode,
              ok: false,
              latencyMs: totalLatency,
              quotaDelta: quotaRes.quotaDelta,
              errorCode: 'upstream_busy_sse',
            });
            this.configStore.appendDiagnosticLog({
              level: 'warn',
              source: 'gateway',
              instanceId: inst.id,
              instanceName: inst.name,
              channelId: proxyRes.channelId,
              providerId: provider.id,
              keyId: selectedKey.id,
              statusCode: upstreamRes.statusCode,
              latencyMs: totalLatency,
              message: `首包繁忙重连 ${sameKeyRetriesDone} 次仍未恢复，交回 DSH 接力重试 (${method} ${safeReqPath})`,
              detail: busyReason,
            });
            if (!clientAborted && !res.destroyed && !res.writableEnded) {
              if (this.safeWriteHead(res, upstreamRes.statusCode, outHeaders)) {
                res.end(pumpOutcome.rawChunks.length > 0 ? Buffer.concat(pumpOutcome.rawChunks) : Buffer.alloc(0));
              }
            }
            return;
          }

          // 非 2xx HTTP 响应：绝不误判为代理/VPN 通道网络故障
          const errBuf = await this.drainAndReadBuffer(upstreamRes.body, MAX_ERROR_BODY_BYTES);
          const errText = errBuf.toString('utf8');

          // 只要成功收到上游 HTTP 响应，证明代理链路畅通
          if (proxyRes.channelId) {
            void this.onChannelSuccessHook?.(proxyRes.channelId);
          }

          const canRetryTransientHttp =
            gatewayRetryOnHttpTransient &&
            !canRetryFailover &&
            sameKeyRetry < maxSameKeyRetries &&
            TRANSIENT_HTTP_RETRY_STATUSES.has(upstreamRes.statusCode) &&
            !isFatalGatewayErrorText(errText) &&
            !clientAborted;

          if (canRetryTransientHttp) {
            sameKeyRetriesDone += 1;
            const delayMs = computeRetryBackoffMs(sameKeyRetry, retryInitialDelayMs, retryMaxDelayMs);
            this.configStore.appendDiagnosticLog({
              level: 'warn',
              source: 'gateway',
              instanceId: inst.id,
              instanceName: inst.name,
              channelId: proxyRes.channelId,
              providerId: provider.id,
              keyId: selectedKey.id,
              statusCode: upstreamRes.statusCode,
              latencyMs: Math.max(1, Date.now() - attemptStartAt),
              message: `上游返回瞬时 HTTP ${upstreamRes.statusCode}，${delayMs}ms 后第 ${sameKeyRetriesDone}/${maxSameKeyRetries} 次原地重连 (${method} ${safeReqPath})`,
            });
            const woke = await cancellableSleep(delayMs, clientAbortController.signal);
            if (!woke || clientAborted) {
              releaseInflight();
              return;
            }
            continue;
          }

          releaseInflight();
          const errLatency = Math.max(1, Date.now() - attemptStartAt);

          const { runtime: updatedRt, quotaDelta: errQuotaDelta } = this.applyErrorResponseToKey(
            selectedKey,
            upstreamRes.statusCode,
            upstreamRes.headers,
            errText,
            errLatency,
            Date.now(),
          );

          this.configStore.recordUsageEvent({
            instanceId: inst.id,
            providerId: provider.id,
            keyId: selectedKey.id,
            path: safeReqPath,
            statusCode: upstreamRes.statusCode,
            ok: false,
            latencyMs: errLatency,
            quotaDelta: errQuotaDelta,
            errorCode: this.sanitizeLogText(updatedRt.lastError || `http_${upstreamRes.statusCode}`, [selectedKey.key]),
          });

          const shouldRetryWithNextKey =
            canRetryFailover && (upstreamRes.statusCode === 401 || upstreamRes.statusCode === 429);

          if (shouldRetryWithNextKey) {
            lastBufferedErrorResponse = {
              statusCode: upstreamRes.statusCode,
              headers: upstreamRes.headers,
              bodyBuffer: errBuf,
              bodyText: errText,
            };
            lastAttemptedKeyEntry = selectedKey;
            shouldContinueNextKey = true;
            break;
          }

          // 不可切换的状态码（400/403/404/5xx）或 exclusive 模式：直接原样写回
          this.configStore.appendDiagnosticLog({
            level: upstreamRes.statusCode === 401 || upstreamRes.statusCode >= 500 ? 'error' : 'warn',
            source: 'gateway',
            instanceId: inst.id,
            instanceName: inst.name,
            channelId: proxyRes.channelId,
            providerId: provider.id,
            keyId: selectedKey.id,
            statusCode: upstreamRes.statusCode,
            latencyMs: errLatency,
            message:
              sameKeyRetriesDone > 0
                ? `上游返回 HTTP ${upstreamRes.statusCode}（已重连 ${sameKeyRetriesDone} 次 · ${method} ${safeReqPath}）`
                : `上游返回 HTTP ${upstreamRes.statusCode} (${method} ${safeReqPath})`,
            detail: this.sanitizeLogText(updatedRt.lastError, [selectedKey.key]),
          });

          if (clientAborted || res.destroyed || res.writableEnded) {
            return;
          }
          const outHeaders = this.buildClientResponseHeaders(upstreamRes.headers);
          if (sameKeyRetriesDone > 0) {
            delete outHeaders['retry-after'];
          }
          if (this.safeWriteHead(res, upstreamRes.statusCode, outHeaders)) {
            res.end(errBuf);
          }
          return;
        }

        if (shouldContinueNextKey) {
          continue;
        }
        releaseInflight();
        return;
      } catch (err) {
        releaseInflight();
        const errLatency = Math.max(1, Date.now() - attemptStartAt);
        const isTransport = isTransportOrProxyFailure(err, clientAborted);
        const errMsg = this.sanitizeLogText(err instanceof Error ? err.message : String(err), [selectedKey.key]);
        const isTimeout =
          !clientAborted &&
          ((err as { name?: string })?.name === 'TimeoutError' ||
            (err as { code?: string })?.code === 'UND_ERR_HEADERS_TIMEOUT' ||
            (err as { code?: string })?.code === 'UND_ERR_CONNECT_TIMEOUT');
        const errStatusCode = clientAborted ? 499 : isTimeout ? 504 : 502;

        if (isTransport && proxyRes.channelId) {
          void this.onChannelNetworkFailureHook?.(proxyRes.channelId, err);
        }

        this.recordKeyFailureMetrics(
          selectedKey.id,
          errStatusCode,
          clientAborted ? 'client_aborted' : errMsg,
          errLatency,
          Date.now(),
        );

        this.configStore.recordUsageEvent({
          instanceId: inst.id,
          providerId: provider.id,
          keyId: selectedKey.id,
          path: safeReqPath,
          statusCode: errStatusCode,
          ok: false,
          latencyMs: errLatency,
          errorCode: clientAborted
            ? 'client_aborted'
            : isTimeout
              ? 'upstream_timeout'
              : isTransport
                ? 'transport_error'
                : 'gateway_error',
        });

        this.configStore.appendDiagnosticLog({
          level: clientAborted ? 'info' : 'error',
          source: 'gateway',
          instanceId: inst.id,
          instanceName: inst.name,
          channelId: proxyRes.channelId,
          providerId: provider.id,
          keyId: selectedKey.id,
          statusCode: errStatusCode,
          latencyMs: errLatency,
          message: clientAborted
            ? `请求等待期间客户端断开 (${method} ${safeReqPath})`
            : isTimeout
              ? `上游响应头超时 (${method} ${safeReqPath}): ${errMsg}`
              : `上游网络或代理异常 (${method} ${safeReqPath}): ${errMsg}`,
        });

        if (!clientAborted && !res.destroyed && !res.writableEnded) {
          this.sendJsonError(
            res,
            isTimeout ? 504 : 502,
            isTimeout ? 'upstream_timeout' : 'upstream_transport_error',
            errMsg,
          );
        }
        return;
      }
    }
  }

  // ==================== F14: 用量统计与诊断日志查询委派 ====================

  public getUsageSeries(filter: UsageSeriesFilter): UsageSeriesBucket[] {
    return this.configStore.getUsageSeries(filter);
  }

  public queryDiagnosticLogs(filter: LogFilter = {}): DiagnosticLogEntry[] {
    return this.configStore.queryDiagnosticLogs(filter);
  }

  public queryDiagnosticLogsPaged(filter: LogFilter = {}): {
    items: DiagnosticLogEntry[];
    total: number;
  } {
    return this.configStore.queryDiagnosticLogsPaged(filter);
  }

  public clearDiagnosticLogs(): void {
    this.configStore.clearDiagnosticLogs();
  }
}
