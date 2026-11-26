/**
 * DSH Deck 通用 VPN 节点解析与订阅解码引擎
 *
 * 支持能力：
 * - 9 种主流分享链接解析（vless / vmess / trojan / ss / hysteria2(hy2) / anytls / tuic / socks5(s) / http(s)）
 * - Clash / Mihomo YAML 三种粘贴形态解析与危险字段安全清洗
 * - 远程订阅拉取（UA / 代理 / subscription-userinfo / 4 级自动解码流水线）
 * - 本机 Clash Verge Rev 节点纯只读导入（支持目录注入与路径穿越防护）
 */
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import { isIPv4, isIPv6 } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import yaml from 'js-yaml';
import { fetch as undiciFetch, ProxyAgent } from 'undici';
import {
  DANGEROUS_CLASH_PROXY_FIELDS,
  DEFAULT_SUBSCRIPTION_USER_AGENT,
  INFO_NODE_NAME_REGEX,
  SUPPORTED_CLASH_PROXY_TYPES,
} from '../shared/constants';
import type {
  ClashProxy,
  ClashProxyNode,
  ClashProxyType,
  LocalClientImportResult,
  ParseLineError,
  ProxyNodeSource,
  ProxyParseOutput,
  SubscriptionFetchOptions,
  SubscriptionResult,
  SubscriptionUserInfo,
} from '../shared/types';

export class VpnParseError extends Error {
  public readonly scheme?: string;
  public readonly reason: string;
  public readonly line?: number;

  constructor(reason: string, scheme?: string, line?: number) {
    super(reason);
    this.name = 'VpnParseError';
    this.reason = reason;
    this.scheme = scheme;
    this.line = line;
  }
}

export interface ParseNodesOptions {
  existingNames?: Iterable<string>;
  preserveDangerousFields?: boolean;
}

export interface LocalClientImportOptions {
  appDataDir?: string;
}

export interface SubscriptionFetchExtendedOptions extends SubscriptionFetchOptions {
  fetchFn?: typeof undiciFetch;
}

const SUPPORTED_CLASH_TYPE_SET = new Set<string>(SUPPORTED_CLASH_PROXY_TYPES);
const PROTOTYPE_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SHARE_LINK_LINE_REGEX =
  /^(vless|vmess|trojan|ss|ssr|hysteria2|hy2|anytls|tuic|socks5|socks|socks5s|https?):\/\//i;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Date);
}

/** 清理零宽字符与 BOM */
function stripInvisibleChars(input: string): string {
  return input.replace(/[\u200B-\u200D\uFEFF]/g, '');
}

/**
 * 安全百分号解码：
 * - 绝不把 '+' 转为空格（避免损坏 pbk/path/密码）
 * - 遇到非法 '%' 序列时不崩溃，保留字面 '%' 并正确解码合法 UTF-8 多字节序列
 */
export function safeDecodeURIComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        return seq;
      }
    });
  }
}

/**
 * 兼容标准 Base64 与 URL-Safe Base64 的柔性 UTF-8 解码
 */
export function decodeBase64Flexible(raw: string): string {
  const compact = stripInvisibleChars(raw).replace(/\s+/g, '');
  if (!compact) {
    throw new VpnParseError('Base64 内容为空');
  }

  const normalized = compact.replace(/-/g, '+').replace(/_/g, '/');
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new VpnParseError('无效的 Base64 长度');
  }

  const padded = mod === 0 ? normalized : normalized + '='.repeat(4 - mod);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(padded)) {
    throw new VpnParseError('包含非法 Base64 字符');
  }

  const buf = Buffer.from(padded, 'base64');
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buf);
  } catch {
    throw new VpnParseError('Base64 解码结果不是有效的 UTF-8 文本');
  }
}

function parseBool(v: unknown): boolean {
  if (typeof v === 'boolean') return v;
  if (typeof v === 'number') return v === 1;
  if (typeof v !== 'string') return false;
  const s = v.trim().toLowerCase();
  return s === '1' || s === 'true' || s === 'yes' || s === 'on';
}

function splitComma(v: unknown): string[] | undefined {
  if (Array.isArray(v)) {
    const items = v.map((item) => String(item).trim()).filter(Boolean);
    return items.length > 0 ? items : undefined;
  }
  if (typeof v !== 'string') return undefined;
  const items = v
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function parsePortNumber(rawPort: string | number, scheme?: string): number {
  const num =
    typeof rawPort === 'number'
      ? rawPort
      : /^\d+$/.test(rawPort.trim())
        ? Number(rawPort.trim())
        : NaN;
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new VpnParseError(`无效端口号: ${String(rawPort)}`, scheme);
  }
  return num;
}

// 常见控制字符、百分号编码控制字符、IPv6 Zone ID 与点分纯数字主机正则
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const PERCENT_CONTROL_CHAR_RE = /%(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])/;
const IPV6_WITH_ZONE_RE = /^([^%]+)(?:%([0-9a-zA-Z._-]+))?$/;
const NUMERIC_DOTTED_HOST_RE = /^\d+(?:\.\d+)+\.?$/;

/**
 * 校验方括号内或 YAML 无括号 IPv6 地址（禁止做百分号解码，避免误伤 Windows 数字接口索引如 %12）
 */
function validateBracketedOrPlainIpv6(inner: string, scheme?: string): string {
  const m = IPV6_WITH_ZONE_RE.exec(inner);
  if (!inner || !m || !isIPv6(m[1])) {
    throw new VpnParseError(`无效的 IPv6 地址: ${inner}`, scheme);
  }
  return inner;
}

/**
 * 校验非 IPv6 服务器主机名/IPv4 地址（拦截空白、控制字符、%00-%1f/%7f 与非法点分 IPv4）
 */
function validateNonBracketedHost(server: string, scheme?: string): string {
  if (!server || /\s/.test(server)) {
    throw new VpnParseError('缺少有效服务器地址', scheme);
  }
  if (CONTROL_CHAR_RE.test(server) || PERCENT_CONTROL_CHAR_RE.test(server)) {
    throw new VpnParseError('服务器地址包含非法控制字符', scheme);
  }
  if (NUMERIC_DOTTED_HOST_RE.test(server) && !isIPv4(server)) {
    throw new VpnParseError(`无效的 IPv4 地址: ${server}`, scheme);
  }
  return server;
}

/**
 * 统一校验服务器地址（用于 VMess JSON add 与 Clash YAML server）
 */
function validateServerHost(
  rawServer: string,
  scheme?: string,
  allowUnbracketedIpv6 = false,
): string {
  if (CONTROL_CHAR_RE.test(rawServer)) {
    throw new VpnParseError('服务器地址包含非法控制字符', scheme);
  }
  const server = rawServer.trim();
  if (!server) {
    throw new VpnParseError('缺少服务器地址', scheme);
  }
  if (server.startsWith('[')) {
    if (!server.endsWith(']')) {
      throw new VpnParseError('IPv6 服务器地址缺少右括号 "]"', scheme);
    }
    return validateBracketedOrPlainIpv6(server.slice(1, -1).trim(), scheme);
  }
  if (server.includes(':')) {
    if (!allowUnbracketedIpv6) {
      throw new VpnParseError('IPv6 地址必须使用方括号包裹，如 [::1]:443', scheme);
    }
    return validateBracketedOrPlainIpv6(server, scheme);
  }
  return validateNonBracketedHost(server, scheme);
}

function parseHostPort(
  hostPortRaw: string,
  defaultPort?: number,
  scheme?: string,
): { server: string; port: number } {
  if (CONTROL_CHAR_RE.test(hostPortRaw)) {
    throw new VpnParseError('服务器地址包含非法控制字符', scheme);
  }
  const hostPort = hostPortRaw.trim();
  if (!hostPort) {
    throw new VpnParseError('缺少服务器地址', scheme);
  }

  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx === -1) {
      throw new VpnParseError('IPv6 服务器地址缺少右括号 "]"', scheme);
    }
    const server = validateBracketedOrPlainIpv6(hostPort.slice(1, closeIdx).trim(), scheme);
    const rest = hostPort.slice(closeIdx + 1).trim();
    if (!rest) {
      if (defaultPort !== undefined) {
        return { server, port: defaultPort };
      }
      throw new VpnParseError('缺少端口号', scheme);
    }
    if (!rest.startsWith(':')) {
      throw new VpnParseError(`服务器端口格式无效: ${hostPort}`, scheme);
    }
    return { server, port: parsePortNumber(rest.slice(1), scheme) };
  }

  const firstColon = hostPort.indexOf(':');
  if (firstColon === -1) {
    const server = validateNonBracketedHost(hostPort, scheme);
    if (defaultPort !== undefined) {
      return { server, port: defaultPort };
    }
    throw new VpnParseError('缺少端口号', scheme);
  }

  const lastColon = hostPort.lastIndexOf(':');
  if (firstColon !== lastColon) {
    throw new VpnParseError('IPv6 地址必须使用方括号包裹，如 [::1]:443', scheme);
  }

  const server = validateNonBracketedHost(hostPort.slice(0, firstColon).trim(), scheme);
  const portStr = hostPort.slice(firstColon + 1).trim();
  return { server, port: parsePortNumber(portStr, scheme) };
}

interface SplitUriParts {
  scheme: string;
  body: string;
  userinfo?: string;
  hostPort: string;
  path: string;
  query: Record<string, string>;
  fragment: string;
}

// 强主机特征：方括号 IPv6（支持 IPv4-mapped IPv6 与 Zone ID）、IPv4、带点域名、或 localhost
const IPV6_BRACKET_SRC =
  '\\[(?:[0-9a-fA-F:]+:(?:\\d{1,3}\\.){3}\\d{1,3}|[0-9a-fA-F:]+)(?:%[0-9a-zA-Z._-]+)?\\]';
const STRONG_HOST_SRC = `(?:${IPV6_BRACKET_SRC}|(?:\\d{1,3}\\.){3}\\d{1,3}|[a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)+|localhost)`;
const SINGLE_LABEL_HOST_SRC = '[a-zA-Z0-9-]+';

// 必须显式指定端口的协议（缺省端口不存在，无端口的 @host 不视为闭合权威）
const PORT_REQUIRED_SCHEMES = new Set(['vless', 'vmess', 'trojan', 'ss']);
// 允许省略 userinfo ('@') 的协议（支持无认证端点直连）
const USERINFO_OPTIONAL_SCHEMES = new Set(['socks', 'socks5', 'socks5s', 'http', 'https']);

function requiresPortForScheme(scheme?: string): boolean {
  return scheme !== undefined && PORT_REQUIRED_SCHEMES.has(scheme);
}

const STRONG_HOST_WITH_PORT_RE = new RegExp(`^(${STRONG_HOST_SRC}:\\d{1,5})(?=[/?#]|$)`);
const STRONG_HOST_ANY_RE = new RegExp(`^(${STRONG_HOST_SRC}(?::\\d{1,5})?)(?=[/?#]|$)`);
const SINGLE_HOST_WITH_PORT_RE = new RegExp(`^(${SINGLE_LABEL_HOST_SRC}:\\d{1,5})(?=[/?#]|$)`);
const SINGLE_HOST_ANY_RE = new RegExp(`^(${SINGLE_LABEL_HOST_SRC}(?::\\d{1,5})?)(?=[/?#]|$)`);

interface AuthorityPrefixMatch {
  tier: 'strong' | 'single';
  hasPort: boolean;
  matchLen: number;
}

function matchAuthorityPrefix(
  str: string,
  requirePort: boolean,
): AuthorityPrefixMatch | null {
  const mStrongPort = STRONG_HOST_WITH_PORT_RE.exec(str);
  if (mStrongPort) {
    return { tier: 'strong', hasPort: true, matchLen: mStrongPort[1].length };
  }
  if (!requirePort) {
    const mStrongAny = STRONG_HOST_ANY_RE.exec(str);
    if (mStrongAny) {
      return { tier: 'strong', hasPort: false, matchLen: mStrongAny[1].length };
    }
  }
  const mSinglePort = SINGLE_HOST_WITH_PORT_RE.exec(str);
  if (mSinglePort) {
    return { tier: 'single', hasPort: true, matchLen: mSinglePort[1].length };
  }
  if (!requirePort) {
    const mSingleAny = SINGLE_HOST_ANY_RE.exec(str);
    if (mSingleAny) {
      return { tier: 'single', hasPort: false, matchLen: mSingleAny[1].length };
    }
  }
  return null;
}

/**
 * 判定前缀是否为合法 VMess 形态 A（Base64/Base64url JSON 且含 add 或 port 字段，不含 ':'/'@'/'?'/空白）
 */
function isValidVmessBase64JsonPrefix(str: string): boolean {
  if (!str || /[:@?\s]/.test(str)) {
    return false;
  }
  try {
    const decoded = decodeBase64Flexible(str);
    const parsed: unknown = JSON.parse(decoded);
    return isPlainObject(parsed) && ('add' in parsed || 'port' in parsed);
  } catch {
    return false;
  }
}

/**
 * 判定无 '@' 前缀是否为 Legacy 全 Base64 Shadowsocks 载荷（解码后同时包含 '@' 与 ':'）
 */
function isLegacySsHeadlessPayload(beforeQueryOrHash: string): boolean {
  // 剥离末尾仅作 query 分隔符的单一 '/'
  const candidate = beforeQueryOrHash === '/' ? '' : beforeQueryOrHash.replace(/\/$/, '');
  if (!candidate || candidate.includes(':')) return false;
  try {
    const decoded = decodeBase64Flexible(candidate);
    return decoded.includes('@') && decoded.includes(':');
  } catch {
    return false;
  }
}

/**
 * 判定无 '@' 前缀是否为 Legacy 全 Base64 SOCKS 载荷
 */
function isLegacySocksHeadlessPayload(beforeQueryOrHash: string): boolean {
  const candidate = beforeQueryOrHash === '/' ? '' : beforeQueryOrHash.replace(/\/$/, '');
  if (!candidate || /[:.\[\]]/.test(candidate)) return false;
  try {
    const decoded = decodeBase64Flexible(candidate);
    return decoded.includes('@') || decoded.includes(':');
  } catch {
    return false;
  }
}

/**
 * 直接复用 matchAuthorityPrefix 扫描 str 中是否存在强主机权威且其后带有 '#'
 * 不限制 '@' 左侧出现 '#'，天然兼容凭据含多 '#' 场景
 */
function hasStrongAuthorityWithFollowingHash(str: string, requirePort: boolean): boolean {
  for (let i = 0; i < str.length; i += 1) {
    if (str[i] !== '@') continue;
    const afterAt = str.slice(i + 1);
    const m = matchAuthorityPrefix(afterAt, requirePort);
    if (m && m.tier === 'strong') {
      const tail = afterAt.slice(m.matchLen);
      if (tail.includes('#')) return true;
    }
  }
  return false;
}

/**
 * 第 1 步：检测是否存在先于任何 '@' 闭合的无 userinfo 载体或直连端点
 */
function checkHeadlessAuthorityClosed(
  rest: string,
  scheme: string,
): { closed: boolean; fragHashIdx: number } {
  const firstAt = rest.indexOf('@');
  const firstHash = rest.indexOf('#');

  // 全串无 '@' 时必为无 userinfo 形态，首个 '#' 即为 fragment
  if (firstAt === -1) {
    return { closed: true, fragHashIdx: firstHash };
  }

  const isOptionalUserinfo = USERINFO_OPTIONAL_SCHEMES.has(scheme);

  // 其余协议均强制要求 '@'，无论首个 '@' 与 '#' 相对位置如何，一律交由第 2 步仲裁
  if (scheme !== 'vmess' && scheme !== 'ss' && !isOptionalUserinfo) {
    return { closed: false, fragHashIdx: -1 };
  }

  if (scheme === 'vmess') {
    if (firstHash !== -1 && firstHash < firstAt) {
      const beforeHash = rest.slice(0, firstHash);
      const qInBefore = beforeHash.indexOf('?');
      if (
        isValidVmessBase64JsonPrefix(beforeHash) ||
        (qInBefore !== -1 && isValidVmessBase64JsonPrefix(beforeHash.slice(0, qInBefore).replace(/\/$/, '')))
      ) {
        return { closed: true, fragHashIdx: firstHash };
      }
      // 仅当具备明确形态 B 特征（含 ':' 或 '#' 后存在带端口强权威及后续 '#'）时才放行至第 2 步
      if (
        beforeHash.includes(':') ||
        hasStrongAuthorityWithFollowingHash(rest.slice(firstHash + 1), true)
      ) {
        return { closed: false, fragHashIdx: -1 };
      }
      return { closed: true, fragHashIdx: firstHash };
    }

    // firstHash === -1 || firstAt < firstHash：合法形态 A 附带 ?query 含 '@' 时直接闭合
    const qIdx = rest.indexOf('?');
    if (
      qIdx !== -1 &&
      firstAt > qIdx &&
      (firstHash === -1 || qIdx < firstHash) &&
      isValidVmessBase64JsonPrefix(rest.slice(0, qIdx).replace(/\/$/, ''))
    ) {
      return { closed: true, fragHashIdx: firstHash };
    }
    return { closed: false, fragHashIdx: -1 };
  }

  if (scheme === 'ss') {
    if (firstHash !== -1 && firstHash < firstAt) {
      // '#' 之前为全 Base64 载荷（允许带 /?plugin=...）且不含 ':' -> Legacy SS
      const beforeHash = rest.slice(0, firstHash);
      const qIdx = beforeHash.indexOf('?');
      const rawHead = qIdx === -1 ? beforeHash : beforeHash.slice(0, qIdx);
      const cleanHead = rawHead === '/' ? '' : rawHead.replace(/\/$/, '');
      if (!cleanHead.includes(':')) {
        return { closed: true, fragHashIdx: firstHash };
      }
      return { closed: false, fragHashIdx: -1 };
    }

    // 无论有无 '#'（含 firstAt < firstHash），只要首个 '@' 出现在 '?' 之后且 '?' 前为 Legacy SS 载荷即闭合
    const qIdx = rest.indexOf('?');
    if (
      qIdx !== -1 &&
      firstAt > qIdx &&
      (firstHash === -1 || qIdx < firstHash) &&
      isLegacySsHeadlessPayload(rest.slice(0, qIdx))
    ) {
      return { closed: true, fragHashIdx: firstHash };
    }
    return { closed: false, fragHashIdx: -1 };
  }

  // 至此：USERINFO_OPTIONAL_SCHEMES（socks / socks5 / socks5s / http / https）
  if (firstHash === -1 || firstAt < firstHash) {
    const qIdx = rest.indexOf('?');
    if (
      scheme.startsWith('socks') &&
      qIdx !== -1 &&
      firstAt > qIdx &&
      (firstHash === -1 || qIdx < firstHash) &&
      isLegacySocksHeadlessPayload(rest.slice(0, qIdx))
    ) {
      return { closed: true, fragHashIdx: firstHash };
    }

    const beforeFirstAt = rest.slice(0, firstAt);
    const m = matchAuthorityPrefix(beforeFirstAt, false);
    if (m) {
      const tail = beforeFirstAt.slice(m.matchLen);
      if (tail.startsWith('/') || tail.startsWith('?')) {
        return { closed: true, fragHashIdx: firstHash };
      }
    }
    return { closed: false, fragHashIdx: -1 };
  }

  // 至此：isOptionalUserinfo 且 firstHash !== -1 && firstHash < firstAt
  const prefix = rest.slice(0, firstHash);

  // socks/socks5/socks5s 全 Base64 形式
  if (scheme.startsWith('socks')) {
    const qIdx = prefix.indexOf('?');
    const head = qIdx === -1 ? prefix : prefix.slice(0, qIdx);
    if (isLegacySocksHeadlessPayload(head)) {
      return { closed: true, fragHashIdx: firstHash };
    }
  }

  // 按无 '@' 直连端点匹配前缀（前瞻 (?=[/?#]|$) 保证不会匹配 user@host 的 user）
  const m = matchAuthorityPrefix(prefix, false);
  if (!m) return { closed: false, fragHashIdx: -1 };

  // 强主机（IPv6/IPv4/带点域名/localhost）：无论有无端口、有无非空 /path，一律立即闭合
  if (m.tier === 'strong') {
    return { closed: true, fragHashIdx: firstHash };
  }

  // 单标签主机：若带端口、非空/空 /path 或 ?query，立即闭合
  const tail = prefix.slice(m.matchLen);
  if (m.hasPort || tail.startsWith('/') || tail.startsWith('?')) {
    return { closed: true, fragHashIdx: firstHash };
  }

  // 仅剩单标签无端口无路径紧跟 '#'：仅当 '#' 右侧存在强权威且其后还有 '#' 时才视为用户名退让
  if (hasStrongAuthorityWithFollowingHash(rest.slice(firstHash + 1), false)) {
    return { closed: false, fragHashIdx: -1 };
  }
  return { closed: true, fragHashIdx: firstHash };
}

/**
 * 第 2 步：全局收集 '@' 候选并单向锁定唯一真实 authAtIdx 与 fragHashIdx
 */
function locateAuthorityAndFragment(
  rest: string,
  scheme: string,
): { authAtIdx: number; fragHashIdx: number } {
  const headless = checkHeadlessAuthorityClosed(rest, scheme);
  if (headless.closed) {
    return { authAtIdx: -1, fragHashIdx: headless.fragHashIdx };
  }

  const requirePort = requiresPortForScheme(scheme);
  const candidates: Array<{
    idx: number;
    tier: 'strong' | 'single';
    hasPort: boolean;
    hostEnd: number;
    tail: string;
  }> = [];

  for (let i = 0; i < rest.length; i += 1) {
    if (rest[i] !== '@') continue;
    const afterAt = rest.slice(i + 1);
    const m = matchAuthorityPrefix(afterAt, requirePort);
    if (m) {
      candidates.push({
        idx: i,
        tier: m.tier,
        hasPort: m.hasPort,
        hostEnd: i + 1 + m.matchLen,
        tail: afterAt.slice(m.matchLen),
      });
    }
  }

  // 无合法 '@' 候选（如缺端口或畸形主机）：回退至首个 '#' 前的最后一个 '@'，交由 parseHostPort 给出明确错误
  if (candidates.length === 0) {
    const firstHash = rest.indexOf('#');
    const beforeHash = firstHash === -1 ? rest : rest.slice(0, firstHash);
    return { authAtIdx: beforeHash.lastIndexOf('@'), fragHashIdx: firstHash };
  }

  for (const c of candidates) {
    // 规则 1：强主机（无论是否带端口、是否带非空 /path）立即锁定，绝不退让
    if (c.tier === 'strong') {
      const relHash = c.tail.indexOf('#');
      return {
        authAtIdx: c.idx,
        fragHashIdx: relHash === -1 ? -1 : c.hostEnd + relHash,
      };
    }

    const relHash = c.tail.indexOf('#');
    const beforeNextHash = relHash === -1 ? c.tail : c.tail.slice(0, relHash);

    // 规则 2：单标签无端口主机（仅 requirePort === false 时存在）
    if (!c.hasPort) {
      // 只要 '#' 前存在 '/' 或 '?' 或无 '#'，立即锁定，防止路径/片段中 @evil.com:80 劫持
      if (relHash === -1 || beforeNextHash.startsWith('/') || beforeNextHash.startsWith('?')) {
        return {
          authAtIdx: c.idx,
          fragHashIdx: relHash === -1 ? -1 : c.hostEnd + relHash,
        };
      }
      // 仅剩 @single#... 无路径：仅在 '#' 右侧存在强权威且其后还有 '#' 时退让
      const afterHash = c.tail.slice(relHash + 1);
      if (!hasStrongAuthorityWithFollowingHash(afterHash, false)) {
        return { authAtIdx: c.idx, fragHashIdx: c.hostEnd + relHash };
      }
      continue;
    }

    // 规则 3：单标签带端口主机（@single:port）
    const qPos = beforeNextHash.indexOf('?');
    if (qPos !== -1 || beforeNextHash === '' || beforeNextHash === '/') {
      return {
        authAtIdx: c.idx,
        fragHashIdx: relHash === -1 ? -1 : c.hostEnd + relHash,
      };
    }

    // 仅当同时满足：必须端口协议 + 非空无 '?' /path + '#' 后存在带端口强权威及后续 '#' 时退让（精准隔离 T6 与 R2-F2）
    if (
      requirePort &&
      relHash !== -1 &&
      hasStrongAuthorityWithFollowingHash(c.tail.slice(relHash + 1), true)
    ) {
      continue;
    }

    return {
      authAtIdx: c.idx,
      fragHashIdx: relHash === -1 ? -1 : c.hostEnd + relHash,
    };
  }

  const last = candidates[candidates.length - 1];
  const relHash = last.tail.indexOf('#');
  return {
    authAtIdx: last.idx,
    fragHashIdx: relHash === -1 ? -1 : last.hostEnd + relHash,
  };
}

function parseQueryString(queryRaw: string): Record<string, string> {
  const result = Object.create(null) as Record<string, string>;
  if (!queryRaw) return result;
  for (const part of queryRaw.split('&')) {
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      const k = safeDecodeURIComponent(part).trim();
      if (k && !PROTOTYPE_POLLUTION_KEYS.has(k)) result[k] = '';
    } else {
      const k = safeDecodeURIComponent(part.slice(0, eqIdx)).trim();
      const v = safeDecodeURIComponent(part.slice(eqIdx + 1));
      if (k && !PROTOTYPE_POLLUTION_KEYS.has(k)) result[k] = v;
    }
  }
  return result;
}

/**
 * 分段词法解析器：两步单向流水线定位权威与片段，允许 userinfo 内存在未编码的 ':' / '@' / '/' / '#' / '?'
 */
function splitGenericUri(rawLine: string): SplitUriParts {
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/s.exec(rawLine);
  if (!match) {
    throw new VpnParseError('无效的分享链接格式，缺少协议头');
  }

  const scheme = match[1].toLowerCase();
  const rest = match[2];
  const { authAtIdx, fragHashIdx } = locateAuthorityAndFragment(rest, scheme);

  const withoutFragment = fragHashIdx === -1 ? rest : rest.slice(0, fragHashIdx);
  const fragment = fragHashIdx === -1 ? '' : safeDecodeURIComponent(rest.slice(fragHashIdx + 1));

  const userinfo = authAtIdx === -1 ? undefined : withoutFragment.slice(0, authAtIdx);
  const hostAndTail = authAtIdx === -1 ? withoutFragment : withoutFragment.slice(authAtIdx + 1);

  const qIdx = hostAndTail.indexOf('?');
  const beforeQuery = qIdx === -1 ? hostAndTail : hostAndTail.slice(0, qIdx);
  const queryRaw = qIdx === -1 ? '' : hostAndTail.slice(qIdx + 1);
  const query = parseQueryString(queryRaw);

  const slashIdx = beforeQuery.indexOf('/');
  const hostPort = slashIdx === -1 ? beforeQuery : beforeQuery.slice(0, slashIdx);
  const uriPath = slashIdx === -1 ? '' : beforeQuery.slice(slashIdx);

  return {
    scheme,
    body: withoutFragment,
    userinfo,
    hostPort,
    path: uriPath,
    query,
    fragment,
  };
}

function getQueryAny(query: Record<string, string>, ...keys: string[]): string | undefined {
  for (const k of keys) {
    if (Object.prototype.hasOwnProperty.call(query, k) && query[k] !== undefined && query[k] !== '') {
      return query[k];
    }
  }
  const lowerMap = new Map<string, string>();
  for (const [k, v] of Object.entries(query)) {
    lowerMap.set(k.toLowerCase(), v);
  }
  for (const k of keys) {
    const val = lowerMap.get(k.toLowerCase());
    if (val !== undefined && val !== '') return val;
  }
  return undefined;
}

function hasQueryAny(query: Record<string, string>, ...keys: string[]): boolean {
  const lowerKeys = new Set(Object.keys(query).map((k) => k.toLowerCase()));
  return keys.some((k) => lowerKeys.has(k.toLowerCase()));
}

function defaultNodeName(type: string, server: string, port: number): string {
  return `${type}-${server}:${port}`;
}

/** 构造传输层选项（供 vless / trojan / vmess 复用） */
function applyTransportOptions(
  proxy: ClashProxy,
  netRaw: string | undefined,
  opts: {
    headerType?: string;
    host?: string;
    path?: string;
    serviceName?: string;
    mode?: string;
    scheme: string;
    protocolName: string;
  },
): void {
  const net = (netRaw || 'tcp').trim().toLowerCase();
  const headerType = (opts.headerType || '').trim().toLowerCase();

  if (net === 'tcp' || net === 'raw' || net === '') {
    if (headerType === 'http') {
      proxy.network = 'http';
      const hosts = splitComma(opts.host);
      proxy['http-opts'] = {
        method: 'GET',
        path: [opts.path || '/'],
        ...(hosts ? { headers: { Host: hosts } } : {}),
      };
    } else {
      proxy.network = 'tcp';
    }
    return;
  }

  if (net === 'ws') {
    proxy.network = 'ws';
    proxy['ws-opts'] = {
      path: opts.path || '/',
      ...(opts.host ? { headers: { Host: opts.host } } : {}),
    };
    return;
  }

  if (net === 'httpupgrade') {
    proxy.network = 'ws';
    proxy['ws-opts'] = {
      path: opts.path || '/',
      ...(opts.host ? { headers: { Host: opts.host } } : {}),
      'v2ray-http-upgrade': true,
    };
    return;
  }

  if (net === 'grpc') {
    proxy.network = 'grpc';
    proxy['grpc-opts'] = {
      'grpc-service-name': opts.serviceName || opts.path || '',
    };
    return;
  }

  if (net === 'h2' || net === 'http') {
    proxy.network = 'h2';
    const hosts = splitComma(opts.host);
    proxy['h2-opts'] = {
      ...(hosts ? { host: hosts } : {}),
      path: opts.path || '/',
    };
    return;
  }

  if ((net === 'xhttp' || net === 'splithttp') && opts.scheme === 'vless') {
    proxy.network = 'xhttp';
    proxy['xhttp-opts'] = {
      path: opts.path || '/',
      ...(opts.host ? { host: opts.host } : {}),
      mode: opts.mode || 'auto',
    };
    return;
  }

  throw new VpnParseError(
    `Mihomo 不支持 ${opts.protocolName} ${net} 传输层`,
    opts.scheme,
  );
}

// ==================== 9 种协议解析实现 ====================

function parseVlessUri(parts: SplitUriParts): ClashProxy {
  const uuid = safeDecodeURIComponent(parts.userinfo ?? '').trim();
  if (!uuid) {
    throw new VpnParseError('VLESS 节点缺少 UUID', 'vless');
  }
  const { server, port } = parseHostPort(parts.hostPort, undefined, 'vless');
  const q = parts.query;
  const security = (getQueryAny(q, 'security') || '').toLowerCase();

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('vless', server, port),
    type: 'vless',
    server,
    port,
    uuid,
    udp: true,
    tls: security === 'tls' || security === 'reality',
  };

  const sni = getQueryAny(q, 'sni');
  if (sni) proxy.servername = sni;

  const fp = getQueryAny(q, 'fp');
  if (fp) proxy['client-fingerprint'] = fp;

  const flow = getQueryAny(q, 'flow');
  if (flow) proxy.flow = flow;

  const alpn = splitComma(getQueryAny(q, 'alpn'));
  if (alpn) proxy.alpn = alpn;

  if (hasQueryAny(q, 'allowInsecure', 'insecure')) {
    proxy['skip-cert-verify'] = parseBool(getQueryAny(q, 'allowInsecure', 'insecure'));
  }

  const packetEncoding = getQueryAny(q, 'packetEncoding', 'packet-encoding');
  if (packetEncoding) proxy['packet-encoding'] = packetEncoding;

  const encryption = getQueryAny(q, 'encryption');
  if (encryption && encryption.toLowerCase() !== 'none') {
    proxy.encryption = encryption;
  }

  if (security === 'reality') {
    const pbk = getQueryAny(q, 'pbk');
    if (!pbk) {
      throw new VpnParseError('VLESS Reality 节点缺少 pbk 公钥', 'vless');
    }
    const sid = getQueryAny(q, 'sid');
    const pqv = getQueryAny(q, 'pqv');
    proxy['reality-opts'] = {
      'public-key': pbk,
      ...(sid !== undefined ? { 'short-id': sid } : {}),
      ...(pqv ? { 'support-x25519mlkem768': true } : {}),
    };
  }

  // 显式忽略 spx (SpiderX)，不将其视为未知错误
  applyTransportOptions(proxy, getQueryAny(q, 'type'), {
    headerType: getQueryAny(q, 'headerType'),
    host: getQueryAny(q, 'host'),
    path: getQueryAny(q, 'path'),
    serviceName: getQueryAny(q, 'serviceName'),
    mode: getQueryAny(q, 'mode'),
    scheme: 'vless',
    protocolName: 'VLESS',
  });

  return proxy;
}

function parseVmessUri(parts: SplitUriParts): ClashProxy {
  // 形态 B：vmess://<uuid>@<server>:<port>?...#name 或 vmess://<cipher>:<uuid>@<server>:<port>?...
  if (parts.userinfo !== undefined) {
    const userinfo = parts.userinfo;
    let cipher = 'auto';
    let uuid = '';
    const colonIdx = userinfo.indexOf(':');
    if (colonIdx !== -1) {
      cipher = safeDecodeURIComponent(userinfo.slice(0, colonIdx)).trim() || 'auto';
      uuid = safeDecodeURIComponent(userinfo.slice(colonIdx + 1)).trim();
    } else {
      uuid = safeDecodeURIComponent(userinfo).trim();
    }
    if (!uuid) {
      throw new VpnParseError('VMess URI 缺少 UUID', 'vmess');
    }

    const { server, port } = parseHostPort(parts.hostPort, undefined, 'vmess');
    const q = parts.query;
    const security = (getQueryAny(q, 'security') || '').toLowerCase();
    const isTls = security === 'tls' || parseBool(getQueryAny(q, 'tls'));
    const host = getQueryAny(q, 'host');
    const sni = getQueryAny(q, 'sni') || (isTls && host ? host.split(',')[0].trim() : undefined);
    const aidRaw = getQueryAny(q, 'alterId', 'aid');
    const alterId = aidRaw && /^\d+$/.test(aidRaw) ? Number(aidRaw) : 0;

    const proxy: ClashProxy = {
      name: parts.fragment.trim() || defaultNodeName('vmess', server, port),
      type: 'vmess',
      server,
      port,
      uuid,
      alterId,
      cipher: getQueryAny(q, 'encryption', 'cipher', 'scy') || cipher,
      udp: true,
      tls: isTls,
    };

    if (sni) proxy.servername = sni;
    const fp = getQueryAny(q, 'fp');
    if (fp) proxy['client-fingerprint'] = fp;
    const alpn = splitComma(getQueryAny(q, 'alpn'));
    if (alpn) proxy.alpn = alpn;
    if (hasQueryAny(q, 'allowInsecure', 'insecure')) {
      proxy['skip-cert-verify'] = parseBool(getQueryAny(q, 'allowInsecure', 'insecure'));
    }

    applyTransportOptions(proxy, getQueryAny(q, 'type', 'net'), {
      headerType: getQueryAny(q, 'headerType'),
      host,
      path: getQueryAny(q, 'path'),
      serviceName: getQueryAny(q, 'serviceName'),
      scheme: 'vmess',
      protocolName: 'VMess',
    });

    return proxy;
  }

  // 形态 A：vmess://<base64(json)>[?query][#name]
  const rawBody = parts.body;
  const qIdx = rawBody.indexOf('?');
  let b64Part = rawBody;
  if (qIdx !== -1) {
    const beforeQuery = rawBody.slice(0, qIdx).replace(/\/$/, '');
    if (isValidVmessBase64JsonPrefix(beforeQuery)) {
      b64Part = beforeQuery;
    }
  }
  const fallbackName = parts.fragment;

  let jsonText: string;
  try {
    jsonText = decodeBase64Flexible(b64Part);
  } catch (err) {
    throw new VpnParseError(
      `VMess Base64 解码失败: ${(err as Error).message}`,
      'vmess',
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new VpnParseError('VMess JSON 解析失败', 'vmess');
  }
  if (!isPlainObject(parsed)) {
    throw new VpnParseError('VMess 载荷不是有效的 JSON 对象', 'vmess');
  }

  if (typeof parsed.add !== 'string' || !parsed.add.trim()) {
    throw new VpnParseError('VMess JSON 缺少有效服务器地址 (add)', 'vmess');
  }
  const server = validateServerHost(parsed.add, 'vmess', true);
  const portVal = parsed.port;
  if (typeof portVal !== 'number' && typeof portVal !== 'string') {
    throw new VpnParseError('VMess JSON 缺少端口号 (port)', 'vmess');
  }
  const port = parsePortNumber(portVal, 'vmess');
  const uuid = typeof parsed.id === 'string' ? parsed.id.trim() : '';
  if (!uuid) {
    throw new VpnParseError('VMess JSON 缺少 UUID (id)', 'vmess');
  }

  const aidNum = Number(parsed.aid ?? 0);
  const alterId = Number.isInteger(aidNum) && aidNum >= 0 ? aidNum : 0;
  const cipher = typeof parsed.scy === 'string' && parsed.scy.trim() ? parsed.scy.trim() : 'auto';
  const host = typeof parsed.host === 'string' ? parsed.host.trim() : '';
  const pathStr = typeof parsed.path === 'string' ? parsed.path : '';
  const tlsRaw = String(parsed.tls ?? '').trim().toLowerCase();
  const isTls = tlsRaw === 'tls' || tlsRaw === '1' || tlsRaw === 'true';
  const sniRaw = typeof parsed.sni === 'string' ? parsed.sni.trim() : '';
  const sni = sniRaw || (isTls && host ? host.split(',')[0].trim() : '');
  const psName = typeof parsed.ps === 'string' ? parsed.ps.trim() : '';

  const proxy: ClashProxy = {
    name: psName || fallbackName.trim() || defaultNodeName('vmess', server, port),
    type: 'vmess',
    server,
    port,
    uuid,
    alterId,
    cipher,
    udp: true,
    tls: isTls,
  };

  if (sni) proxy.servername = sni;
  if (typeof parsed.fp === 'string' && parsed.fp.trim()) {
    proxy['client-fingerprint'] = parsed.fp.trim();
  }
  const alpn = splitComma(parsed.alpn);
  if (alpn) proxy.alpn = alpn;
  if (parsed.insecure !== undefined || parsed.allowInsecure !== undefined) {
    proxy['skip-cert-verify'] = parseBool(parsed.insecure ?? parsed.allowInsecure);
  }

  const net = typeof parsed.net === 'string' ? parsed.net : 'tcp';
  const headerType = typeof parsed.type === 'string' ? parsed.type : '';
  applyTransportOptions(proxy, net, {
    headerType,
    host,
    path: pathStr,
    serviceName: typeof parsed.serviceName === 'string' ? parsed.serviceName : undefined,
    scheme: 'vmess',
    protocolName: 'VMess',
  });

  return proxy;
}

function parseTrojanUri(parts: SplitUriParts): ClashProxy {
  const password = safeDecodeURIComponent(parts.userinfo ?? '');
  if (!password) {
    throw new VpnParseError('Trojan 节点缺少密码', 'trojan');
  }
  const { server, port } = parseHostPort(parts.hostPort, undefined, 'trojan');
  const q = parts.query;

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('trojan', server, port),
    type: 'trojan',
    server,
    port,
    password,
    udp: true,
  };

  const sni = getQueryAny(q, 'sni', 'peer');
  if (sni) proxy.sni = sni;

  if (hasQueryAny(q, 'allowInsecure', 'insecure')) {
    proxy['skip-cert-verify'] = parseBool(getQueryAny(q, 'allowInsecure', 'insecure'));
  }

  const fp = getQueryAny(q, 'fp');
  if (fp) proxy['client-fingerprint'] = fp;

  const alpn = splitComma(getQueryAny(q, 'alpn'));
  if (alpn) proxy.alpn = alpn;

  const security = (getQueryAny(q, 'security') || '').toLowerCase();
  if (security === 'reality') {
    const pbk = getQueryAny(q, 'pbk');
    if (!pbk) {
      throw new VpnParseError('Trojan Reality 节点缺少 pbk 公钥', 'trojan');
    }
    const sid = getQueryAny(q, 'sid');
    proxy['reality-opts'] = {
      'public-key': pbk,
      ...(sid !== undefined ? { 'short-id': sid } : {}),
    };
  }

  applyTransportOptions(proxy, getQueryAny(q, 'type'), {
    headerType: getQueryAny(q, 'headerType'),
    host: getQueryAny(q, 'host'),
    path: getQueryAny(q, 'path'),
    serviceName: getQueryAny(q, 'serviceName'),
    scheme: 'trojan',
    protocolName: 'Trojan',
  });

  return proxy;
}

function applySip003Plugin(proxy: ClashProxy, pluginRaw: string): void {
  const parts = pluginRaw.split(';');
  const pluginName = parts[0]?.trim();
  if (!pluginName || CONTROL_CHAR_RE.test(pluginName)) return;

  const opts = Object.create(null) as Record<string, string>;
  for (const rawItem of parts.slice(1)) {
    if (!rawItem) continue;
    const eqIdx = rawItem.indexOf('=');
    const rawKey = eqIdx === -1 ? rawItem.trim() : rawItem.slice(0, eqIdx).trim();
    if (!rawKey || PROTOTYPE_POLLUTION_KEYS.has(rawKey)) continue;
    opts[rawKey] = eqIdx === -1 ? 'true' : rawItem.slice(eqIdx + 1);
  }

  if (pluginName === 'obfs-local' || pluginName === 'simple-obfs') {
    proxy.plugin = 'obfs';
    proxy['plugin-opts'] = {
      ...(opts.obfs ? { mode: opts.obfs } : {}),
      ...(opts['obfs-host'] ? { host: opts['obfs-host'] } : {}),
    };
    return;
  }

  if (pluginName === 'v2ray-plugin') {
    proxy.plugin = 'v2ray-plugin';
    const pluginOpts: Record<string, unknown> = {};
    if (opts.mode) pluginOpts.mode = opts.mode;
    if (opts.host) pluginOpts.host = opts.host;
    if (opts.path) pluginOpts.path = opts.path;
    if (opts.tls !== undefined) pluginOpts.tls = parseBool(opts.tls);
    if (opts.mux !== undefined) pluginOpts.mux = parseBool(opts.mux);
    if (opts['skip-cert-verify'] !== undefined || opts.allowInsecure !== undefined) {
      pluginOpts['skip-cert-verify'] = parseBool(opts['skip-cert-verify'] ?? opts.allowInsecure);
    }
    proxy['plugin-opts'] = pluginOpts;
    return;
  }

  if (pluginName === 'shadow-tls') {
    proxy.plugin = 'shadow-tls';
    const pluginOpts: Record<string, unknown> = {};
    if (opts.host) pluginOpts.host = opts.host;
    if (opts.password) pluginOpts.password = opts.password;
    if (opts.version !== undefined) {
      const verNum = Number(opts.version);
      pluginOpts.version = Number.isInteger(verNum) ? verNum : opts.version;
    }
    proxy['plugin-opts'] = pluginOpts;
    return;
  }

  proxy.plugin = pluginName;
  const safeOpts: Record<string, string> = {};
  for (const [k, v] of Object.entries(opts)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(k)) continue;
    safeOpts[k] = v;
  }
  if (Object.keys(safeOpts).length > 0) {
    proxy['plugin-opts'] = safeOpts;
  }
}

function parseSsUri(parts: SplitUriParts): ClashProxy {
  let cipher = '';
  let password = '';
  let hostPort = parts.hostPort;

  if (parts.userinfo === undefined) {
    // 形态 3：Legacy 全 Base64 ss://<base64(method:password@server:port)>#name（剥离末尾仅作 query 分隔符的单一 '/'）
    const pathPart = parts.path === '/' ? '' : parts.path.replace(/\/$/, '');
    const b64Raw = parts.hostPort + pathPart;
    const decoded = decodeBase64Flexible(b64Raw);
    const lastAt = decoded.lastIndexOf('@');
    if (lastAt === -1) {
      throw new VpnParseError('Legacy SS Base64 格式无效，缺少 @ 分隔符', 'ss');
    }
    const credPart = decoded.slice(0, lastAt);
    hostPort = decoded.slice(lastAt + 1);
    const firstColon = credPart.indexOf(':');
    if (firstColon === -1) {
      throw new VpnParseError('SS 凭据格式无效，缺少加密方法与密码分隔符 ":"', 'ss');
    }
    cipher = credPart.slice(0, firstColon).trim();
    password = credPart.slice(firstColon + 1);
  } else if (!parts.userinfo.includes(':')) {
    // 形态 1：SIP002 Base64 userinfo
    const decodedUser = decodeBase64Flexible(safeDecodeURIComponent(parts.userinfo));
    const firstColon = decodedUser.indexOf(':');
    if (firstColon === -1) {
      throw new VpnParseError('SS Base64 凭据格式无效，缺少 ":"', 'ss');
    }
    cipher = decodedUser.slice(0, firstColon).trim();
    password = decodedUser.slice(firstColon + 1);
  } else {
    // 形态 2：SIP002 明文 userinfo
    const firstColon = parts.userinfo.indexOf(':');
    cipher = safeDecodeURIComponent(parts.userinfo.slice(0, firstColon)).trim();
    password = safeDecodeURIComponent(parts.userinfo.slice(firstColon + 1));
  }

  if (!cipher || !password) {
    throw new VpnParseError('SS 节点缺少加密方法 (cipher) 或密码 (password)', 'ss');
  }

  const { server, port } = parseHostPort(hostPort, undefined, 'ss');
  const q = parts.query;

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('ss', server, port),
    type: 'ss',
    server,
    port,
    cipher,
    password,
    udp: true,
  };

  if (parseBool(getQueryAny(q, 'uot'))) {
    proxy['udp-over-tcp'] = true;
  }

  const plugin = getQueryAny(q, 'plugin');
  if (plugin) {
    applySip003Plugin(proxy, plugin);
  }

  return proxy;
}

function normalizeBandwidth(val: string | undefined): string | undefined {
  if (!val) return undefined;
  const trimmed = val.trim();
  if (!trimmed) return undefined;
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    return `${trimmed} Mbps`;
  }
  return trimmed;
}

function parseHysteria2Uri(parts: SplitUriParts): ClashProxy {
  const password = safeDecodeURIComponent(parts.userinfo ?? '');
  if (!password) {
    throw new VpnParseError('Hysteria2 节点缺少密码', 'hysteria2');
  }
  const { server, port } = parseHostPort(parts.hostPort, 443, 'hysteria2');
  const q = parts.query;

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('hysteria2', server, port),
    type: 'hysteria2',
    server,
    port,
    password,
  };

  const mport = getQueryAny(q, 'mport');
  if (mport) proxy.ports = mport;

  const obfs = getQueryAny(q, 'obfs');
  if (obfs) {
    proxy.obfs = obfs;
    const obfsPassword = getQueryAny(q, 'obfs-password');
    if (obfsPassword) proxy['obfs-password'] = obfsPassword;
  }

  const sni = getQueryAny(q, 'sni');
  if (sni) proxy.sni = sni;

  if (hasQueryAny(q, 'insecure', 'allowInsecure')) {
    proxy['skip-cert-verify'] = parseBool(getQueryAny(q, 'insecure', 'allowInsecure'));
  }

  const pinSha256 = getQueryAny(q, 'pinSHA256');
  if (pinSha256) proxy.fingerprint = pinSha256;

  const alpn = splitComma(getQueryAny(q, 'alpn'));
  if (alpn) proxy.alpn = alpn;

  const up = normalizeBandwidth(getQueryAny(q, 'upmbps', 'up'));
  if (up) proxy.up = up;

  const down = normalizeBandwidth(getQueryAny(q, 'downmbps', 'down'));
  if (down) proxy.down = down;

  // 显式忽略非标准参数如 fm，防止污染 Mihomo 配置
  return proxy;
}

function parseAnytlsUri(parts: SplitUriParts): ClashProxy {
  const q = parts.query;
  const security = (getQueryAny(q, 'security') || '').toLowerCase();
  if (security === 'reality' || hasQueryAny(q, 'pbk')) {
    throw new VpnParseError('Mihomo 官方不支持 AnyTLS + Reality', 'anytls');
  }

  const password = safeDecodeURIComponent(parts.userinfo ?? '');
  if (!password) {
    throw new VpnParseError('AnyTLS 节点缺少密码', 'anytls');
  }
  const { server, port } = parseHostPort(parts.hostPort, 443, 'anytls');

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('anytls', server, port),
    type: 'anytls',
    server,
    port,
    password,
    udp: true,
  };

  const sni = getQueryAny(q, 'sni');
  if (sni) proxy.sni = sni;

  if (hasQueryAny(q, 'insecure', 'allowInsecure')) {
    proxy['skip-cert-verify'] = parseBool(getQueryAny(q, 'insecure', 'allowInsecure'));
  }

  const fp = getQueryAny(q, 'fp');
  if (fp) proxy['client-fingerprint'] = fp;

  const alpn = splitComma(getQueryAny(q, 'alpn'));
  if (alpn) proxy.alpn = alpn;

  const checkInterval = getQueryAny(q, 'idle-session-check-interval');
  if (checkInterval && /^\d+$/.test(checkInterval)) {
    proxy['idle-session-check-interval'] = Number(checkInterval);
  }
  const sessionTimeout = getQueryAny(q, 'idle-session-timeout');
  if (sessionTimeout && /^\d+$/.test(sessionTimeout)) {
    proxy['idle-session-timeout'] = Number(sessionTimeout);
  }
  const minIdle = getQueryAny(q, 'min-idle-session');
  if (minIdle && /^\d+$/.test(minIdle)) {
    proxy['min-idle-session'] = Number(minIdle);
  }

  return proxy;
}

function parseTuicUri(parts: SplitUriParts): ClashProxy {
  const rawUser = parts.userinfo ?? '';
  if (!rawUser) {
    throw new VpnParseError('TUIC 节点缺少 uuid/token 凭据', 'tuic');
  }
  const { server, port } = parseHostPort(parts.hostPort, 443, 'tuic');
  const q = parts.query;

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('tuic', server, port),
    type: 'tuic',
    server,
    port,
  };

  const colonIdx = rawUser.indexOf(':');
  if (colonIdx !== -1) {
    const uuid = safeDecodeURIComponent(rawUser.slice(0, colonIdx)).trim();
    const password = safeDecodeURIComponent(rawUser.slice(colonIdx + 1));
    if (!uuid || !password) {
      throw new VpnParseError('TUIC v5 节点缺少 uuid 或 password', 'tuic');
    }
    proxy.uuid = uuid;
    proxy.password = password;
  } else {
    const token = safeDecodeURIComponent(rawUser).trim();
    if (!token) {
      throw new VpnParseError('TUIC v4 节点缺少 token', 'tuic');
    }
    proxy.token = token;
  }

  proxy['congestion-controller'] =
    getQueryAny(q, 'congestion_control', 'congestion') || 'bbr';
  proxy['udp-relay-mode'] = getQueryAny(q, 'udp_relay_mode') || 'native';
  proxy.alpn = splitComma(getQueryAny(q, 'alpn')) ?? ['h3'];

  const sni = getQueryAny(q, 'sni');
  if (sni) proxy.sni = sni;

  if (parseBool(getQueryAny(q, 'disable_sni'))) {
    proxy['disable-sni'] = true;
  }
  if (parseBool(getQueryAny(q, 'reduce_rtt'))) {
    proxy['reduce-rtt'] = true;
  }
  if (hasQueryAny(q, 'allow_insecure', 'insecure', 'allowInsecure')) {
    proxy['skip-cert-verify'] = parseBool(
      getQueryAny(q, 'allow_insecure', 'insecure', 'allowInsecure'),
    );
  }

  return proxy;
}

function parseSocksUri(parts: SplitUriParts): ClashProxy {
  let hostPort = parts.hostPort;
  let username: string | undefined;
  let password: string | undefined;

  if (parts.userinfo === undefined) {
    // 兼容 socks://BASE64(user:pass@server:port) 全 Base64 形式（剥离末尾仅作 query 分隔符的单一 '/'）
    const pathPart = parts.path === '/' ? '' : parts.path.replace(/\/$/, '');
    const rawTarget = (parts.hostPort + pathPart).trim();
    const looksLikePlainEndpoint =
      rawTarget.includes('.') || rawTarget.includes(':') || rawTarget.startsWith('[');
    if (!looksLikePlainEndpoint && rawTarget) {
      try {
        const decoded = decodeBase64Flexible(rawTarget);
        const lastAt = decoded.lastIndexOf('@');
        if (lastAt !== -1) {
          const cred = decoded.slice(0, lastAt);
          hostPort = decoded.slice(lastAt + 1);
          const colonIdx = cred.indexOf(':');
          if (colonIdx !== -1) {
            username = cred.slice(0, colonIdx);
            password = cred.slice(colonIdx + 1);
          } else if (cred) {
            username = cred;
          }
        } else if (decoded.includes(':')) {
          hostPort = decoded;
        }
      } catch {
        // 保持原始 hostPort 交给 parseHostPort 给出明确错误
      }
    }
  } else if (parts.userinfo !== '') {
    if (parts.userinfo.includes(':')) {
      const colonIdx = parts.userinfo.indexOf(':');
      username = safeDecodeURIComponent(parts.userinfo.slice(0, colonIdx));
      password = safeDecodeURIComponent(parts.userinfo.slice(colonIdx + 1));
    } else if (parts.scheme === 'socks') {
      // 仅对 socks:// 兼容 BASE64(user:pass)@server:port，避免将标准 socks5:// 巧合 Base64 的单用户名误拆
      let decodedCred: string | null = null;
      try {
        const candidate = decodeBase64Flexible(safeDecodeURIComponent(parts.userinfo));
        if (candidate.includes(':')) {
          decodedCred = candidate;
        }
      } catch {
        decodedCred = null;
      }
      if (decodedCred !== null) {
        const colonIdx = decodedCred.indexOf(':');
        username = decodedCred.slice(0, colonIdx);
        password = decodedCred.slice(colonIdx + 1);
      } else {
        username = safeDecodeURIComponent(parts.userinfo);
      }
    } else {
      username = safeDecodeURIComponent(parts.userinfo);
    }
  }

  const { server, port } = parseHostPort(hostPort, 1080, parts.scheme);
  const q = parts.query;

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('socks5', server, port),
    type: 'socks5',
    server,
    port,
    udp: true,
  };

  if (username) proxy.username = username;
  if (password) proxy.password = password;

  const isTls = parseBool(getQueryAny(q, 'tls')) || parts.scheme === 'socks5s';
  if (isTls) {
    proxy.tls = true;
    const sni = getQueryAny(q, 'sni');
    if (sni) proxy.sni = sni;
  }
  if (hasQueryAny(q, 'insecure', 'allowInsecure')) {
    proxy['skip-cert-verify'] = parseBool(getQueryAny(q, 'insecure', 'allowInsecure'));
  }

  return proxy;
}

function parseHttpUri(parts: SplitUriParts): ClashProxy {
  const defaultPort = parts.scheme === 'https' ? 443 : 80;
  const { server, port } = parseHostPort(parts.hostPort, defaultPort, parts.scheme);
  const q = parts.query;

  const proxy: ClashProxy = {
    name: parts.fragment.trim() || defaultNodeName('http', server, port),
    type: 'http',
    server,
    port,
  };

  if (parts.userinfo) {
    const colonIdx = parts.userinfo.indexOf(':');
    if (colonIdx !== -1) {
      const u = safeDecodeURIComponent(parts.userinfo.slice(0, colonIdx));
      const p = safeDecodeURIComponent(parts.userinfo.slice(colonIdx + 1));
      if (u) proxy.username = u;
      if (p) proxy.password = p;
    } else {
      const u = safeDecodeURIComponent(parts.userinfo);
      if (u) proxy.username = u;
    }
  }

  if (parts.scheme === 'https') {
    proxy.tls = true;
    const sni = getQueryAny(q, 'sni');
    if (sni) proxy.sni = sni;
    if (hasQueryAny(q, 'insecure', 'allowInsecure')) {
      proxy['skip-cert-verify'] = parseBool(getQueryAny(q, 'insecure', 'allowInsecure'));
    }
  }

  return proxy;
}

/** 解析单条分享链接为 ClashProxy 对象 */
export function parseSingleShareLink(line: string): ClashProxy {
  const cleaned = stripInvisibleChars(line).trim();
  if (!cleaned) {
    throw new VpnParseError('链接为空');
  }

  const parts = splitGenericUri(cleaned);
  switch (parts.scheme) {
    case 'vless':
      return parseVlessUri(parts);
    case 'vmess':
      return parseVmessUri(parts);
    case 'trojan':
      return parseTrojanUri(parts);
    case 'ss':
      return parseSsUri(parts);
    case 'ssr':
      throw new VpnParseError(
        '暂不支持 SSR (ShadowsocksR) 协议，请使用 SS/VLESS/Trojan 等主流协议',
        'ssr',
      );
    case 'hysteria2':
    case 'hy2':
      return parseHysteria2Uri(parts);
    case 'anytls':
      return parseAnytlsUri(parts);
    case 'tuic':
      return parseTuicUri(parts);
    case 'socks5':
    case 'socks':
    case 'socks5s':
      return parseSocksUri(parts);
    case 'http':
    case 'https':
      return parseHttpUri(parts);
    default:
      throw new VpnParseError(`不支持的协议: ${parts.scheme}://`, parts.scheme);
  }
}

/** 对节点列表执行重名去重（重复节点追加 " #2", " #3"...） */
export function deduplicateProxyNames(
  proxies: ClashProxy[],
  existingNames?: Iterable<string>,
): ClashProxy[] {
  const used = new Set<string>();
  if (existingNames) {
    for (const n of existingNames) {
      if (n) used.add(n);
    }
  }

  return proxies.map((proxy) => {
    const baseName = proxy.name.trim() || defaultNodeName(String(proxy.type), proxy.server, proxy.port);
    let candidate = baseName;
    if (used.has(candidate)) {
      let counter = 2;
      while (used.has(`${baseName} #${counter}`)) {
        counter += 1;
      }
      candidate = `${baseName} #${counter}`;
    }
    used.add(candidate);
    if (candidate === proxy.name) {
      return proxy;
    }
    return { ...proxy, name: candidate };
  });
}

function parseShareLinksWithStats(
  input: string,
  opts?: ParseNodesOptions,
): ProxyParseOutput & { filteredInfoCount: number } {
  const lines = stripInvisibleChars(input).split(/\r?\n/);
  const rawProxies: ClashProxy[] = [];
  const errors: ParseLineError[] = [];
  let filteredInfoCount = 0;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const raw = lines[idx].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('//')) {
      continue;
    }
    try {
      const proxy = parseSingleShareLink(raw);
      if (INFO_NODE_NAME_REGEX.test(proxy.name)) {
        filteredInfoCount += 1;
        continue;
      }
      rawProxies.push(proxy);
    } catch (err) {
      const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(raw);
      const scheme = err instanceof VpnParseError && err.scheme ? err.scheme : schemeMatch?.[1]?.toLowerCase();
      errors.push({
        line: idx + 1,
        input: raw.slice(0, 200),
        scheme,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return {
    proxies: deduplicateProxyNames(rawProxies, opts?.existingNames),
    errors,
    filteredInfoCount,
  };
}

/** 批量解析多行分享链接 */
export function parseShareLinks(input: string, opts?: ParseNodesOptions): ProxyParseOutput {
  const { proxies, errors } = parseShareLinksWithStats(input, opts);
  return { proxies, errors };
}

// ==================== Clash YAML 解析与安全清洗 ====================

function sanitizePlainValue(val: unknown): unknown {
  if (val instanceof Date) {
    return Number.isNaN(val.getTime()) ? String(val) : val.toISOString().slice(0, 10);
  }
  if (Array.isArray(val)) {
    return val.map((item) => sanitizePlainValue(item));
  }
  if (typeof val === 'object' && val !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(k)) continue;
      out[k] = sanitizePlainValue(v);
    }
    return out;
  }
  return val;
}

function scalarToString(val: unknown): string {
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  if (val instanceof Date && !Number.isNaN(val.getTime())) {
    return val.toISOString().slice(0, 10);
  }
  return '';
}

function extractFirstPortFromPortsField(portsVal: unknown): number | null {
  const text = scalarToString(portsVal).trim();
  if (!text) return null;
  const firstToken = text.split(/[,/]/)[0]?.trim() || '';
  const startStr = firstToken.split('-')[0]?.trim() || '';
  if (!/^\d+$/.test(startStr)) return null;
  const num = Number(startStr);
  return Number.isInteger(num) && num >= 1 && num <= 65535 ? num : null;
}

function normalizeYamlProxyObject(
  rawItem: unknown,
  index: number,
  preserveDangerousFields: boolean,
): { proxy?: ClashProxy; filteredInfo?: boolean; error?: ParseLineError } {
  if (!isPlainObject(rawItem)) {
    return {
      error: {
        line: index + 1,
        input: String(rawItem).slice(0, 120),
        reason: '节点条目不是有效的 YAML 对象',
      },
    };
  }

  const clean = sanitizePlainValue(rawItem) as Record<string, unknown>;
  const name = scalarToString(clean.name).trim();
  if (!name) {
    return {
      error: {
        line: index + 1,
        input: JSON.stringify(clean).slice(0, 120),
        reason: '节点缺少名称 (name)',
      },
    };
  }

  if (INFO_NODE_NAME_REGEX.test(name)) {
    return { filteredInfo: true };
  }

  const rawType = scalarToString(clean.type).trim().toLowerCase();
  const type = (rawType === 'hy2' ? 'hysteria2' : rawType) as ClashProxyType;
  if (!SUPPORTED_CLASH_TYPE_SET.has(type)) {
    return {
      error: {
        line: index + 1,
        input: name,
        scheme: rawType || undefined,
        reason: `不支持的节点协议类型: ${rawType || '(空)'}`,
      },
    };
  }

  let server = '';
  try {
    server = validateServerHost(scalarToString(clean.server), type, true);
  } catch (err) {
    return {
      error: {
        line: index + 1,
        input: name,
        scheme: type,
        reason: err instanceof Error ? err.message : '节点缺少有效服务器地址 (server)',
      },
    };
  }

  let port: number | null = null;
  if (clean.port !== undefined && clean.port !== null && clean.port !== '') {
    const candidate =
      typeof clean.port === 'number'
        ? clean.port
        : /^\d+$/.test(String(clean.port).trim())
          ? Number(String(clean.port).trim())
          : NaN;
    if (Number.isInteger(candidate) && candidate >= 1 && candidate <= 65535) {
      port = candidate;
    }
  } else if (type === 'hysteria2' && clean.ports !== undefined) {
    port = extractFirstPortFromPortsField(clean.ports);
  }

  if (port === null) {
    return {
      error: {
        line: index + 1,
        input: name,
        scheme: type,
        reason: `节点端口无效: ${String(clean.port ?? '')}`,
      },
    };
  }

  // AnyTLS + Reality 明确拒绝
  if (
    type === 'anytls' &&
    (clean['reality-opts'] !== undefined ||
      String(clean.security ?? '').trim().toLowerCase() === 'reality')
  ) {
    return {
      error: {
        line: index + 1,
        input: name,
        scheme: 'anytls',
        reason: 'Mihomo 官方不支持 AnyTLS + Reality',
      },
    };
  }

  if (!preserveDangerousFields) {
    for (const field of DANGEROUS_CLASH_PROXY_FIELDS) {
      delete clean[field];
    }
  }

  // 常见标量字符串字段标准化（防止 YAML 解析出数字）
  clean.name = name;
  clean.type = type;
  clean.server = server;
  clean.port = port;
  for (const strKey of [
    'uuid',
    'password',
    'obfs-password',
    'sni',
    'servername',
    'token',
    'username',
    'fingerprint',
  ]) {
    if (clean[strKey] !== undefined && clean[strKey] !== null && typeof clean[strKey] !== 'string') {
      clean[strKey] = scalarToString(clean[strKey]);
    }
  }
  if (isPlainObject(clean['reality-opts']) && clean['reality-opts']['short-id'] !== undefined) {
    clean['reality-opts']['short-id'] = scalarToString(clean['reality-opts']['short-id']);
  }

  return { proxy: clean as unknown as ClashProxy };
}

function parseYamlNodesWithStats(
  yamlText: string,
  opts?: ParseNodesOptions,
): ProxyParseOutput & { filteredInfoCount: number } {
  const trimmed = stripInvisibleChars(yamlText).trim();
  if (!trimmed) {
    return { proxies: [], errors: [], filteredInfoCount: 0 };
  }

  let doc: unknown;
  try {
    doc = yaml.load(trimmed, { schema: yaml.DEFAULT_SCHEMA });
  } catch (err) {
    const yamlErr = err as yaml.YAMLException;
    const line =
      yamlErr?.mark && typeof yamlErr.mark.line === 'number' ? yamlErr.mark.line + 1 : 1;
    return {
      proxies: [],
      errors: [
        {
          line,
          input: trimmed.slice(0, 120),
          reason: `YAML 语法解析失败: ${yamlErr?.message || String(err)}`,
        },
      ],
      filteredInfoCount: 0,
    };
  }

  let rawItems: unknown[] = [];
  if (Array.isArray(doc)) {
    rawItems = doc;
  } else if (isPlainObject(doc)) {
    if (Array.isArray(doc.proxies)) {
      rawItems = doc.proxies;
    } else if (doc.proxies !== undefined) {
      return {
        proxies: [],
        errors: [{ line: 1, input: 'proxies', reason: 'YAML 中 proxies 字段必须是数组' }],
        filteredInfoCount: 0,
      };
    } else if (doc.type !== undefined || doc.server !== undefined || doc.name !== undefined) {
      rawItems = [doc];
    } else {
      return {
        proxies: [],
        errors: [{ line: 1, input: trimmed.slice(0, 120), reason: 'YAML 中未找到 proxies 节点定义' }],
        filteredInfoCount: 0,
      };
    }
  } else {
    return {
      proxies: [],
      errors: [{ line: 1, input: trimmed.slice(0, 120), reason: 'YAML 内容不是有效的节点配置' }],
      filteredInfoCount: 0,
    };
  }

  const preserveDangerous = opts?.preserveDangerousFields === true;
  const rawProxies: ClashProxy[] = [];
  const errors: ParseLineError[] = [];
  let filteredInfoCount = 0;

  for (let i = 0; i < rawItems.length; i += 1) {
    const res = normalizeYamlProxyObject(rawItems[i], i, preserveDangerous);
    if (res.filteredInfo) {
      filteredInfoCount += 1;
    } else if (res.error) {
      errors.push(res.error);
    } else if (res.proxy) {
      rawProxies.push(res.proxy);
    }
  }

  return {
    proxies: deduplicateProxyNames(rawProxies, opts?.existingNames),
    errors,
    filteredInfoCount,
  };
}

/** 解析 Clash / Mihomo YAML 节点片段（支持完整配置 / proxies 片段 / 单节点或节点数组） */
export function parseYamlNodes(yamlText: string, opts?: ParseNodesOptions): ProxyParseOutput {
  const { proxies, errors } = parseYamlNodesWithStats(yamlText, opts);
  return { proxies, errors };
}

// ==================== 远程订阅响应头与 4 级自动解码 ====================

/** 解析 Clash 标准 `subscription-userinfo` 响应头 */
export function parseSubscriptionUserInfo(
  headerValue: string | null | undefined,
): SubscriptionUserInfo | undefined {
  if (!headerValue) return undefined;
  const info: SubscriptionUserInfo = {
    upload: 0,
    download: 0,
    total: 0,
    expire: 0,
  };
  let matched = false;
  for (const part of headerValue.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const rawVal = part.slice(eqIdx + 1).trim();
    const num = Number(rawVal);
    if (!Number.isFinite(num) || num < 0) continue;
    if (key === 'upload' || key === 'download' || key === 'total' || key === 'expire') {
      info[key] = num;
      matched = true;
    }
  }
  return matched ? info : undefined;
}

/** 解析 `content-disposition` 响应头中的订阅文件名 */
export function parseContentDispositionFilename(
  headerValue: string | null | undefined,
): string | undefined {
  if (!headerValue) return undefined;
  const starMatch = /filename\*\s*=\s*(?:["']?utf-8'[^']*')([^;\r\n]+)/i.exec(headerValue);
  if (starMatch?.[1]) {
    const decoded = safeDecodeURIComponent(starMatch[1].trim().replace(/^["']|["']$/g, '')).trim();
    if (decoded) return decoded;
  }
  const plainMatch = /filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;\r\n]+)/i.exec(headerValue);
  const rawName = (plainMatch?.[1] ?? plainMatch?.[2] ?? '').trim();
  if (!rawName) return undefined;
  return safeDecodeURIComponent(rawName).trim() || undefined;
}

function tryDetectClashYamlDoc(rawText: string): boolean {
  const trimmed = stripInvisibleChars(rawText).trim();
  if (!trimmed) return false;
  // 若首行就是分享链接，不按 YAML 尝试以免误判
  if (SHARE_LINK_LINE_REGEX.test(trimmed)) return false;

  try {
    const doc = yaml.load(trimmed, { schema: yaml.DEFAULT_SCHEMA });
    if (isPlainObject(doc)) {
      if (Array.isArray(doc.proxies)) return true;
      if (doc.name !== undefined && doc.type !== undefined && doc.server !== undefined) return true;
    }
    if (
      Array.isArray(doc) &&
      doc.length > 0 &&
      doc.some((item) => isPlainObject(item) && item.type !== undefined && item.server !== undefined)
    ) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function hasShareLinkLines(rawText: string): boolean {
  const lines = stripInvisibleChars(rawText).split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;
    if (SHARE_LINK_LINE_REGEX.test(trimmed)) return true;
  }
  return false;
}

/** 4 级自动识别解码订阅载荷 */
export function decodeSubscriptionPayload(
  rawText: string,
  httpStatus?: number,
): {
  proxies: ClashProxy[];
  errors: ParseLineError[];
  format: SubscriptionResult['format'];
  filteredInfoCount: number;
} {
  const cleaned = stripInvisibleChars(rawText).trim();

  // 第 1 级：直接识别为 Clash YAML
  if (tryDetectClashYamlDoc(cleaned)) {
    const res = parseYamlNodesWithStats(cleaned);
    return { ...res, format: 'clash_yaml' };
  }

  // 第 2 级：明文多行分享链接
  if (hasShareLinkLines(cleaned)) {
    const res = parseShareLinksWithStats(cleaned);
    return { ...res, format: 'share_links' };
  }

  // 第 3 级：Base64 全文解码后递归识别
  try {
    const decoded = decodeBase64Flexible(cleaned);
    if (tryDetectClashYamlDoc(decoded)) {
      const res = parseYamlNodesWithStats(decoded);
      return { ...res, format: 'base64_yaml' };
    }
    if (hasShareLinkLines(decoded)) {
      const res = parseShareLinksWithStats(decoded);
      return { ...res, format: 'base64_links' };
    }
  } catch {
    // 非法 Base64 落入第 4 级诊断报错
  }

  // 第 4 级：均不匹配抛出明确诊断摘要
  const preview = cleaned.replace(/\s+/g, ' ').slice(0, 120);
  const statusTag = httpStatus ? ` (HTTP ${httpStatus})` : '';
  throw new VpnParseError(
    `无法识别订阅内容格式${statusTag}，响应摘要: ${preview || '(空响应)'}`,
  );
}

/** 远程拉取并自动解码订阅（支持自定义 UA 与 HTTP/HTTPS 代理通道） */
export async function fetchAndDecodeSubscription(
  url: string,
  opts?: SubscriptionFetchExtendedOptions,
): Promise<SubscriptionResult> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new VpnParseError(`无效的订阅 URL: ${url}`);
  }
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new VpnParseError(`订阅 URL 仅支持 http/https 协议，收到: ${parsedUrl.protocol}`);
  }

  let agent: ProxyAgent | undefined;
  if (opts?.proxyUrl && opts.proxyUrl.trim()) {
    let proxyParsed: URL;
    try {
      proxyParsed = new URL(opts.proxyUrl.trim());
    } catch {
      throw new VpnParseError(`无效的代理 URL: ${opts.proxyUrl}`);
    }
    if (proxyParsed.protocol !== 'http:' && proxyParsed.protocol !== 'https:') {
      throw new VpnParseError(
        `订阅拉取代理仅支持 http:// 或 https:// 入口，收到: ${proxyParsed.protocol}`,
      );
    }
    agent = new ProxyAgent(proxyParsed.toString());
  }

  const fetchImpl = opts?.fetchFn ?? undiciFetch;
  const userAgent = opts?.userAgent?.trim() || DEFAULT_SUBSCRIPTION_USER_AGENT;
  const timeoutMs = opts?.timeoutMs ?? 15_000;

  try {
    const res = await fetchImpl(parsedUrl.toString(), {
      method: 'GET',
      headers: {
        'User-Agent': userAgent,
        Accept: '*/*',
      },
      ...(agent ? { dispatcher: agent } : {}),
      signal: AbortSignal.timeout(timeoutMs),
    });

    const bodyText = await res.text();
    if (!res.ok) {
      const preview = bodyText.replace(/\s+/g, ' ').slice(0, 120);
      throw new VpnParseError(`订阅请求失败 (HTTP ${res.status}): ${preview}`);
    }

    const userInfo = parseSubscriptionUserInfo(res.headers.get('subscription-userinfo'));
    const updateRaw = res.headers.get('profile-update-interval');
    const updateNum = updateRaw ? Number(updateRaw.trim()) : NaN;
    const updateIntervalHours =
      Number.isFinite(updateNum) && updateNum > 0 ? updateNum : undefined;
    const name = parseContentDispositionFilename(res.headers.get('content-disposition'));

    const decoded = decodeSubscriptionPayload(bodyText, res.status);
    return {
      ...(name ? { name } : {}),
      proxies: decoded.proxies,
      errors: decoded.errors,
      ...(userInfo ? { userInfo } : {}),
      ...(updateIntervalHours !== undefined ? { updateIntervalHours } : {}),
      format: decoded.format,
    };
  } finally {
    if (agent) {
      await agent.close().catch(() => undefined);
    }
  }
}

// ==================== 本机 Clash Verge Rev 纯只读导入 ====================

/** 精确段边界判断相对路径是否越出基准目录（避免误伤同级 "..legit.yaml"） */
function isOutsideBase(rel: string): boolean {
  return (
    !rel ||
    rel === '..' ||
    rel.startsWith(`..${path.sep}`) ||
    rel.startsWith('../') ||
    path.isAbsolute(rel)
  );
}

/**
 * 纯只读导入本机已有 Clash Verge Rev 节点配置（绝不写入原目录，绝不泄露订阅 URL）
 */
export async function importLocalProxyClientNodes(
  client: 'clash-verge-rev' = 'clash-verge-rev',
  opts?: LocalClientImportOptions,
): Promise<LocalClientImportResult> {
  if (client !== 'clash-verge-rev') {
    throw new VpnParseError(`暂不支持的本地代理客户端: ${String(client)}`);
  }

  const baseAppData =
    opts?.appDataDir?.trim() ||
    process.env.APPDATA ||
    path.join(os.homedir(), 'AppData', 'Roaming');
  const vergeDir = path.join(baseAppData, 'io.github.clash-verge-rev.clash-verge-rev');

  let targetFile: string | undefined;
  const profilesYamlPath = path.join(vergeDir, 'profiles.yaml');
  if (fs.existsSync(profilesYamlPath)) {
    try {
      const realVergeDir = fs.realpathSync(vergeDir);
      const realProfilesYaml = fs.realpathSync(profilesYamlPath);
      if (
        fs.lstatSync(profilesYamlPath).isSymbolicLink() ||
        isOutsideBase(path.relative(realVergeDir, realProfilesYaml))
      ) {
        throw new VpnParseError('检测到非法的本地客户端配置路径穿越');
      }

      const profilesText = fs.readFileSync(profilesYamlPath, 'utf8');
      const profilesDoc = yaml.load(profilesText, { schema: yaml.DEFAULT_SCHEMA });
      if (isPlainObject(profilesDoc) && typeof profilesDoc.current === 'string') {
        const currentUid = profilesDoc.current;
        const items = Array.isArray(profilesDoc.items) ? profilesDoc.items : [];
        const matched = items.find(
          (item) => isPlainObject(item) && item.uid === currentUid && typeof item.file === 'string',
        ) as Record<string, unknown> | undefined;
        if (matched && typeof matched.file === 'string' && matched.file.trim()) {
          const profilesDir = path.resolve(vergeDir, 'profiles');
          const resolvedTarget = path.resolve(profilesDir, matched.file.trim());
          const rel = path.relative(profilesDir, resolvedTarget);
          if (isOutsideBase(rel)) {
            throw new VpnParseError('检测到非法的本地客户端配置路径穿越');
          }

          // 物理路径基准锚定在 realVergeDir，禁止 profiles 目录自身为 Junction/Symlink 逃逸
          let profilesExists = false;
          try {
            const profilesStat = fs.lstatSync(profilesDir);
            if (profilesStat.isSymbolicLink()) {
              throw new VpnParseError('检测到非法的本地客户端配置路径穿越');
            }
            profilesExists = true;
          } catch (statErr) {
            if (statErr instanceof VpnParseError) throw statErr;
            profilesExists = false;
          }

          if (profilesExists && fs.existsSync(resolvedTarget)) {
            const expectedProfilesDir = path.join(realVergeDir, 'profiles');
            const realProfilesDir = fs.realpathSync(profilesDir);
            if (path.relative(expectedProfilesDir, realProfilesDir) !== '') {
              throw new VpnParseError('检测到非法的本地客户端配置路径穿越');
            }
            const realTarget = fs.realpathSync(resolvedTarget);
            const realRel = path.relative(expectedProfilesDir, realTarget);
            if (isOutsideBase(realRel)) {
              throw new VpnParseError('检测到非法的本地客户端配置路径穿越');
            }
            targetFile = resolvedTarget;
          }
        }
      }
    } catch (err) {
      if (err instanceof VpnParseError) throw err;
      // profiles.yaml 解析失败时继续尝试兜底 clash-verge.yaml
    }
  }

  if (!targetFile) {
    const fallbackPath = path.join(vergeDir, 'clash-verge.yaml');
    if (fs.existsSync(fallbackPath)) {
      const realVergeDir = fs.realpathSync(vergeDir);
      const realFallback = fs.realpathSync(fallbackPath);
      const fallbackRel = path.relative(realVergeDir, realFallback);
      if (isOutsideBase(fallbackRel)) {
        throw new VpnParseError('检测到非法的本地客户端配置路径穿越');
      }
      targetFile = fallbackPath;
    }
  }

  if (!targetFile) {
    throw new VpnParseError(`未在目录 ${vergeDir} 找到可用的 Clash Verge Rev 节点配置`);
  }

  const yamlContent = fs.readFileSync(targetFile, 'utf8');
  const parsed = parseYamlNodesWithStats(yamlContent);
  return {
    client: 'clash-verge-rev',
    proxies: parsed.proxies,
    sourcePath: targetFile,
    filteredInfoCount: parsed.filteredInfoCount,
  };
}

// ==================== 地区推断与节点池条目构建 ====================

const REGION_PATTERNS: Array<{ code: string; pattern: RegExp }> = [
  { code: 'HK', pattern: /🇭🇰|香港|(?:^|[^A-Za-z])(HK|Hong\s*Kong)(?:$|[^A-Za-z])/i },
  { code: 'TW', pattern: /🇹🇼|台湾|台北|新北|高雄|(?:^|[^A-Za-z])(TW|Taiwan|Taipei)(?:$|[^A-Za-z])/i },
  { code: 'JP', pattern: /🇯🇵|日本|东京|大阪|名古屋|(?:^|[^A-Za-z])(JP|Japan|Tokyo|Osaka)(?:$|[^A-Za-z])/i },
  { code: 'SG', pattern: /🇸🇬|新加坡|狮城|(?:^|[^A-Za-z])(SG|Singapore)(?:$|[^A-Za-z])/i },
  {
    code: 'US',
    pattern:
      /🇺🇸|美国|洛杉矶|圣何塞|西雅图|纽约|芝加哥|达拉斯|硅谷|(?:^|[^A-Za-z])(US|USA|United\s*States|America|Los\s*Angeles|San\s*Jose|Seattle|New\s*York)(?:$|[^A-Za-z])/i,
  },
  { code: 'KR', pattern: /🇰🇷|韩国|首尔|釜山|(?:^|[^A-Za-z])(KR|Korea|Seoul)(?:$|[^A-Za-z])/i },
  { code: 'UK', pattern: /🇬🇧|英国|伦敦|(?:^|[^A-Za-z])(UK|GB|United\s*Kingdom|Britain|London)(?:$|[^A-Za-z])/i },
  { code: 'DE', pattern: /🇩🇪|德国|法兰克福|(?:^|[^A-Za-z])(DE|Germany|Frankfurt)(?:$|[^A-Za-z])/i },
  { code: 'FR', pattern: /🇫🇷|法国|巴黎|(?:^|[^A-Za-z])(FR|France|Paris)(?:$|[^A-Za-z])/i },
  { code: 'CA', pattern: /🇨🇦|加拿大|多伦多|温哥华|(?:^|[^A-Za-z])(CA|Canada|Toronto|Vancouver)(?:$|[^A-Za-z])/i },
  { code: 'AU', pattern: /🇦🇺|澳大利亚|澳洲|悉尼|墨尔本|(?:^|[^A-Za-z])(AU|Australia|Sydney)(?:$|[^A-Za-z])/i },
  { code: 'NL', pattern: /🇳🇱|荷兰|阿姆斯特丹|(?:^|[^A-Za-z])(NL|Netherlands|Amsterdam)(?:$|[^A-Za-z])/i },
];

/** 从节点名称推断国家/地区简码（用于同地区自动备选） */
export function inferProxyRegion(name: string): string | undefined {
  for (const { code, pattern } of REGION_PATTERNS) {
    if (pattern.test(name)) {
      return code;
    }
  }
  return undefined;
}

/** 将解析出的 ClashProxy[] 封装为节点池持久化项 ClashProxyNode[] */
export function buildClashProxyNodes(
  proxies: ClashProxy[],
  source: ProxyNodeSource,
  options?: { subscriptionId?: string; existingNames?: Iterable<string> },
): ClashProxyNode[] {
  const deduped = deduplicateProxyNames(proxies, options?.existingNames);
  const now = Date.now();
  return deduped.map((raw) => ({
    id: `node-${randomBytes(6).toString('hex')}`,
    name: raw.name,
    type: raw.type,
    server: raw.server,
    port: raw.port,
    source,
    ...(options?.subscriptionId ? { subscriptionId: options.subscriptionId } : {}),
    region: inferProxyRegion(raw.name),
    raw,
    addedAt: now,
  }));
}
