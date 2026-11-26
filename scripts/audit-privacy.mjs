/**
 * DSH Deck 静态敏感信息与开发红线审计脚本
 * 零第三方依赖，支持 CLI 直接运行与单元测试导入调用。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const EXCLUDE_DIRS = new Set([
  'node_modules',
  'dist',
  'dist-electron',
  'dist-renderer',
  'release',
  'out',
  '.git',
  'coverage',
  '.vitest',
  'test-results',
  'playwright-report',
]);

const RESIDUAL_CHECK_DIRS = [
  'data',
  'e2e/.sandbox',
  '.sandbox',
  '.tmp-unit-tests',
  '.tmp-int-tests',
];

const DEFAULT_ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const EXCLUDE_CONTENT_FILES = new Set(['package-lock.json']);

const SELF_AUDIT_EXEMPT_FILES = new Set([
  'scripts/audit-privacy.mjs',
  'tests/unit/audit-privacy.test.ts',
]);

const BINARY_EXTS = new Set([
  '.ico',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.exe',
  '.dll',
  '.node',
  '.zip',
  '.7z',
  '.woff',
  '.woff2',
  '.ttf',
  '.asar',
  '.blockmap',
]);

const RESIDUAL_FILE_PATTERNS = [
  /^\.env(?:\..+)?$/i,
  /^\.credentials\.yaml$/i,
  /^our-free-model$/i,
  /\.(?:log|bak|bak\.[^.]+|db|sqlite|sqlite3|tmp|temp|lnk|pfx|p12|pem|key)$/i,
];

// 核准的开源生态与通用公共服务域名白名单
const ALLOWED_EXTERNAL_HOSTNAMES = new Set([
  'github.com',
  'api.github.com',
  'raw.githubusercontent.com',
  'docs.github.com',
  'api.ip.sb',
  'ipwho.is',
  'ipapi.co',
  'api.ipify.org',
  'www.gstatic.com',
  'nodejs.org',
  'electronjs.org',
  'www.electronjs.org',
  'electron.build',
  'www.electron.build',
  'vitejs.dev',
  'vite.dev',
  'react.dev',
  'opensource.org',
  'img.shields.io',
  'shields.io',
  'npmmirror.com',
  'registry.npmmirror.com',
  'cdn.npmmirror.com',
  'www.typescriptlang.org',
  'mermaid.js.org',
  'deepseek.com',
  'www.deepseek.com',
]);

const ALLOWED_TEST_PROXY_HOSTS = new Set([
  'localhost',
  'gateway',
  'example.com',
  'example.org',
  'evil.com',
  'ws.com',
  'apple.com',
  'a.com',
  'proxy.sni',
]);

// 动态拼接敏感标识常量，避免脚本自身包含明文特征字面量
const FORBIDDEN_USER_ID = '317' + '45';
const FORBIDDEN_LEGACY_RE = new RegExp(`\\b${'dsh'}[-_]${'controller'}\\b`, 'gi');
const FORBIDDEN_LOOPBACK_TOKEN = '<-loop' + 'back>';

function toPosixRel(rootDir, fullPath) {
  return path.relative(rootDir, fullPath).split(path.sep).join('/');
}

function isTestFile(relPath) {
  return relPath.startsWith('tests/') || relPath.startsWith('e2e/');
}

function isDocFile(relPath) {
  return relPath.endsWith('.md');
}

function isAllowedTestDrivePath(sliceFromDrive) {
  return /^(?:C:(?:\\|\/){1,2}(?:Windows|Program Files|mock(?:-node|-app)?|old-work|evil\.exe|secret\.yaml)|D:(?:\\|\/){1,2}Apps(?:\\|\/){1,2}Nyanpasu)/i.test(
    sliceFromDrive,
  );
}

const SAFE_DOC_USER_SUB_SEGMENTS = new Set([
  '.dsh',
  'appdata',
  'roaming',
  'local',
  'locallow',
  'temp',
  'dsh-deck',
  'deepseek harness',
  'clash-verge',
  'clash verge',
  '.config',
  '.local',
  'desktop',
  'documents',
  'downloads',
  '...',
  '.',
  'path',
  'app',
  'workspace',
  'project',
  'projects',
  'dsh',
]);

const KNOWN_SPACED_DOC_SEGMENTS = ['deepseek harness', 'clash verge'];
const PORT_REQUIRED_PROXY_SCHEMES = new Set(['vless', 'vmess', 'trojan', 'ss']);
const TPL_TOKEN_RE = /\uE000\d+\uE001/g;
const TPL_TOKEN_SRC = '\\uE000\\d+\\uE001';
const HEX_00_1F_7F = '(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])';
const HEX_0_1F_7F_VAR = '0*(?:[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])';
const JS_CTRL_ESCAPE_SRC = `\\\\x${HEX_00_1F_7F}|\\\\u00${HEX_00_1F_7F}|\\\\u\\{${HEX_0_1F_7F_VAR}\\}|\\\\(?:0(?![0-7])|[tnrvfb])`;
const PCT_CTRL_ESCAPE_SRC = `%${HEX_00_1F_7F}`;
const RAW_CTRL_CHAR_SRC = '[\\x00-\\x1f\\x7f]';
const CTRL_TOKEN_NO_PCT_SRC = `${JS_CTRL_ESCAPE_SRC}|${RAW_CTRL_CHAR_SRC}`;
const CTRL_TOKEN_SRC = `${JS_CTRL_ESCAPE_SRC}|${PCT_CTRL_ESCAPE_SRC}|${RAW_CTRL_CHAR_SRC}`;
const CTRL_IN_HOST_RE = new RegExp(CTRL_TOKEN_SRC);
const CTRL_OR_WS_IN_HOST_RE = new RegExp(`${CTRL_TOKEN_SRC}|\\s`);
const CTRL_PREFIX_STRIP_RE = new RegExp(`(?:${CTRL_TOKEN_SRC}).*`);
const CTRL_STRIP_ALL_RE = new RegExp(CTRL_TOKEN_SRC, 'g');
const CTRL_STRIP_NO_PCT_RE = new RegExp(CTRL_TOKEN_NO_PCT_SRC, 'g');
// 仅保留真实路径/查询/锚点/反斜杠分隔符作为 URL 边界；严禁把空白或控制转义（\x09-\x0d/\x20/\u0009-\u000d/\u0020/\t/\n/\r/\v/\f/\0）视作截断边界
// \uE002 表示由 decodeJsPrintableEscapes 还原的双反斜杠 \\ 或 \x5c/\u005c/\u{5c}，防止与后续字符拼接成伪转义
const URI_SEP_HEX_SRC = '(?:2[fF]|3[fF]|23|5[cC])';
const URI_ESCAPE_SEP_RE = new RegExp(
  `[/?#\\uE002]|\\\\x${URI_SEP_HEX_SRC}|\\\\u00${URI_SEP_HEX_SRC}|\\\\u\\{0*${URI_SEP_HEX_SRC}\\}|\\\\(?![xutnrvfb0])`,
);
const PROXY_BEFORE_HASH_SEP_RE = new RegExp(
  `\\uE002|\\\\x${URI_SEP_HEX_SRC}|\\\\u00${URI_SEP_HEX_SRC}|\\\\u\\{0*${URI_SEP_HEX_SRC}\\}|\\\\(?![xutnrvfb0])`,
);

/**
 * 通用 JS 可打印字符串转义还原（保留控制字符转义、模板占位符 \uE000..\uE001 与普通非转义反斜杠）：
 * 将 \x20-\x7e、\u0020-\uffff（含 UTF-16 代理对）及 \u{...} 可打印字符转义还原为真实字符，
 * 其中 \\ 与 \x5c/\u005c/\u{5c} 统一标记为 \uE002，避免与后续 x/u/t 等字母拼成伪转义。
 */
function decodeJsPrintableEscapes(input) {
  if (!input.includes('\\')) return input;
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    if (input[i] !== '\\' || i + 1 >= input.length) {
      out += input[i];
      continue;
    }
    const next = input[i + 1];
    if (next === '\\') {
      out += '\uE002';
      i += 1;
      continue;
    }
    if (next === 'x') {
      const hex = input.slice(i + 2, i + 4);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        const code = Number.parseInt(hex, 16);
        if (code === 0x5c) {
          out += '\uE002';
          i += 3;
          continue;
        }
        if (code >= 0x20 && code <= 0x7e) {
          out += String.fromCharCode(code);
          i += 3;
          continue;
        }
      }
      out += input[i];
      continue;
    }
    if (next === 'u') {
      if (input[i + 2] === '{') {
        const closeIdx = input.indexOf('}', i + 3);
        if (closeIdx > i + 3) {
          const hex = input.slice(i + 3, closeIdx);
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            const cp = Number.parseInt(hex, 16);
            if (cp <= 0x10ffff && cp >= 0x20 && cp !== 0x7f) {
              if (cp === 0x5c) {
                out += '\uE002';
              } else if (cp === 0xe000 || cp === 0xe001 || cp === 0xe002) {
                out += '\uFFFD';
              } else {
                out += String.fromCodePoint(cp);
              }
              i = closeIdx;
              continue;
            }
          }
        }
        out += input[i];
        continue;
      }
      const hex = input.slice(i + 2, i + 6);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        const code = Number.parseInt(hex, 16);
        if (
          code >= 0xd800 &&
          code <= 0xdbff &&
          input[i + 6] === '\\' &&
          input[i + 7] === 'u'
        ) {
          const lowHex = input.slice(i + 8, i + 12);
          if (/^[0-9a-fA-F]{4}$/.test(lowHex)) {
            const low = Number.parseInt(lowHex, 16);
            if (low >= 0xdc00 && low <= 0xdfff) {
              const cp = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
              out += String.fromCodePoint(cp);
              i += 11;
              continue;
            }
          }
        }
        if (code >= 0x20 && code !== 0x7f) {
          if (code === 0x5c) {
            out += '\uE002';
          } else if (code === 0xe000 || code === 0xe001 || code === 0xe002) {
            out += '\uFFFD';
          } else {
            out += String.fromCharCode(code);
          }
          i += 5;
          continue;
        }
      }
      out += input[i];
      continue;
    }
    out += input[i];
  }
  return out;
}

function extractDocPathToken(sliceFromHome) {
  let i = 0;
  while (i < sliceFromHome.length) {
    const ch = sliceFromHome[i];
    if (/['"`|;*,)\r\n、，。]/.test(ch)) break;
    if (/\s/.test(ch)) {
      const beforeSpace = sliceFromHome.slice(0, i);
      const lastSep = Math.max(beforeSpace.lastIndexOf('\\'), beforeSpace.lastIndexOf('/'));
      if (lastSep >= 0) {
        const afterSep = sliceFromHome.slice(lastSep + 1);
        const matchedSpaced = KNOWN_SPACED_DOC_SEGMENTS.find((seg) => {
          if (!afterSep.toLowerCase().startsWith(seg)) return false;
          const nextCh = afterSep[seg.length];
          return !nextCh || /[\\/\s'"`|;*,)<>、，。]/.test(nextCh);
        });
        if (matchedSpaced) {
          const segEnd = lastSep + 1 + matchedSpaced.length;
          if (segEnd > i) {
            i = segEnd;
            continue;
          }
        }
      }
      break;
    }
    i += 1;
  }
  return sliceFromHome.slice(0, i);
}

function isGenericUserHomePlaceholder(sliceFromHome, requireDrive = false) {
  const pathToken = extractDocPathToken(sliceFromHome);
  // 严禁路径回跳段（如 ..）
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(pathToken)) {
    return false;
  }
  const re = requireDrive
    ? /^[A-Za-z]:(?:\\|\/){1,2}Users(?:\\|\/){1,2}(<user>|<username>|<your-name>|your-name|%username%)(.*)$/i
    : /^(?:[A-Za-z]:(?:\\|\/){1,2}Users(?:\\|\/){1,2}|\/Users\/|\/home\/)(<user>|<username>|<your-name>|your-name|%username%)(.*)$/i;
  const m = pathToken.match(re);
  if (!m) return false;
  const tail = m[2];
  if (!tail) return true;
  if (!/^[\\/]/.test(tail)) return false;
  const segments = tail.split(/[\\/]+/).filter(Boolean);
  return segments.every(
    (seg) =>
      SAFE_DOC_USER_SUB_SEGMENTS.has(seg.toLowerCase()) ||
      /^<[^<>\s]+>$/.test(seg) ||
      /^%[^%\s]+%$/.test(seg),
  );
}

function isDocGenericUserPlaceholderPath(sliceFromDrive) {
  return isGenericUserHomePlaceholder(sliceFromDrive, true);
}

function tokenizeTemplateExpressions(input) {
  const expressions = [];
  let tokenized = '';
  for (let i = 0; i < input.length; i += 1) {
    if (input[i] === '$' && input[i + 1] === '{') {
      let depth = 1;
      let j = i + 2;
      let quote = null;
      while (j < input.length && depth > 0) {
        const ch = input[j];
        if (quote) {
          if (ch === '\\' && j + 1 < input.length) {
            j += 2;
            continue;
          }
          if (ch === quote) quote = null;
        } else if (ch === "'" || ch === '"' || ch === '`') {
          quote = ch;
        } else if (ch === '{') {
          depth += 1;
        } else if (ch === '}') {
          depth -= 1;
          if (depth === 0) break;
        }
        j += 1;
      }
      const id = expressions.length;
      if (depth === 0) {
        expressions.push(input.slice(i, j + 1));
        tokenized += `\uE000${id}\uE001`;
        i = j;
        continue;
      }
      // 到达串尾仍未闭合（如跨行模板），将尾部整体替换为占位令牌，防止吞入后续 @localhost 欺骗
      expressions.push(input.slice(i));
      tokenized += `\uE000${id}\uE001`;
      break;
    }
    tokenized += input[i];
  }
  return { tokenized, expressions };
}

function normalizeTrailingDnsDot(host) {
  // 仅剥离域名/单标签关键字/IPv4 末尾的单个根域点（如 evil.airport.vip. -> evil.airport.vip）
  if (/^\[[^\]]+\]$/.test(host)) return host;
  if (/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.$/.test(host)) {
    return host.slice(0, -1);
  }
  return host;
}

function isAllowedPartialIpv4Prefix(prefixWithoutDot) {
  const parts = prefixWithoutDot.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  const [a, b, c] = parts;
  if (parts.length === 2) {
    return (
      a === 127 ||
      a === 10 ||
      (a === 0 && b === 0) ||
      (a === 192 && b === 168) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 198 && b === 51) ||
      (a === 203 && b === 0) ||
      (a === 192 && b === 0) ||
      (a === 1 && b === 2)
    );
  }
  if (parts.length === 3) {
    return isAllowedIpv4(`${a}.${b}.${c}.0`);
  }
  return false;
}

function isReservedIpv4PrefixChunk(part) {
  if (!part) return false;
  const trimmed = part.replace(/^\.+|\.+$/g, '');
  if (!trimmed) return false;
  if (/^\d{1,3}$/.test(trimmed)) {
    const n = Number.parseInt(trimmed, 10);
    // 仅 127.0.0.0/8 与 10.0.0.0/8 属于单段保留前缀；172./192./0. 不可直接豁免后续 2 段公网数字
    return n === 127 || n === 10;
  }
  if (/^\d{1,3}\.\d{1,3}$/.test(trimmed)) {
    return isAllowedPartialIpv4Prefix(trimmed);
  }
  return false;
}

function isValidIpv6Literal(addr) {
  if (!addr || !addr.includes(':') || addr.includes(':::')) return false;
  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) return false;
  let working = addr;
  if (addr.includes('.')) {
    const lastColon = addr.lastIndexOf(':');
    const v4Part = addr.slice(lastColon + 1);
    const octets = v4Part.split('.');
    if (
      octets.length !== 4 ||
      octets.some((o) => !/^\d{1,3}$/.test(o) || Number.parseInt(o, 10) > 255)
    ) {
      return false;
    }
    working = `${addr.slice(0, lastColon + 1)}0:0`;
  }
  const halves = working.split('::');
  const leftGroups = halves[0] ? halves[0].split(':') : [];
  const rightGroups = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const allGroups = [...leftGroups, ...rightGroups];
  if (allGroups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return false;
  if (halves.length === 2) {
    return allGroups.length < 8;
  }
  return allGroups.length === 8;
}

function isValidIpv6ZoneId(zone) {
  if (!zone || !/^[A-Za-z0-9_-]+$/.test(zone)) return false;
  // 排除空字节（0/00）与含十六进制字母的低位控制字符转义（%0a/%0d/%0b/%0c/%0e/%0f/%1a-%1f/%7f）
  // 同时放行合法正整数网卡索引（如 %1、%08、%12、%15、%20）与接口名称（如 %eth0、%wlan0）
  if (/^0+(?:[^0-9]|$)|^(?:0[0a-f]|1[a-f]|7f)/i.test(zone)) return false;
  return true;
}

function stripValidIpv6Zone(hostNoBrackets) {
  const pctIdx = hostNoBrackets.indexOf('%');
  if (pctIdx === -1) return { baseHost: hostNoBrackets, hasZone: false, validZone: true };
  if (!hostNoBrackets.includes(':')) {
    return { baseHost: hostNoBrackets, hasZone: true, validZone: false };
  }
  const baseHost = hostNoBrackets.slice(0, pctIdx);
  const zone = hostNoBrackets.slice(pctIdx + 1);
  if (!isValidIpv6Literal(baseHost) || !isValidIpv6ZoneId(zone)) {
    return { baseHost: hostNoBrackets, hasZone: true, validZone: false };
  }
  return { baseHost, hasZone: true, validZone: true };
}

function hasPortSuffixLeak(rawPortCandidate, inDoc = false) {
  if (!rawPortCandidate) return false;
  if (inDoc && /^\d+x$/i.test(rawPortCandidate)) return false;
  const portRest = rawPortCandidate.replace(/^(?:\d+|\uE000\d+\uE001)+/, '');
  if (!portRest) return false;
  return (
    /[.@\s\uE002\\]/.test(portRest) ||
    CTRL_IN_HOST_RE.test(portRest) ||
    /%[0-9a-f]{2}/i.test(portRest)
  );
}

function extractHardcodedHostSegments(rawOrTokenizedHost) {
  let tokenized = rawOrTokenizedHost.includes('${')
    ? tokenizeTemplateExpressions(rawOrTokenizedHost).tokenized
    : rawOrTokenizedHost;
  // 兼容行末未闭合的 ${...}（如多行模板字面量），将其视为末端占位令牌
  if (tokenized.includes('${')) {
    tokenized = tokenized.replace(/\$\{.*$/, '\uE0009999\uE001');
  }
  const segments = [];
  if (tokenized.startsWith('[')) {
    const closeIdx = tokenized.indexOf(']');
    if (closeIdx > 0) {
      const inner = tokenized.slice(1, closeIdx);
      const isSingleBracketedHost = new RegExp(
        `^\\[[^\\]]+\\](?::(?:\\d+|${TPL_TOKEN_SRC}))?$`,
      ).test(tokenized);
      if (inner) {
        if (/\uE000\d+\uE001/.test(inner)) {
          segments.push(...extractHardcodedHostSegments(inner));
        } else {
          segments.push(inner);
        }
      }
      if (isSingleBracketedHost) {
        return segments;
      }
      // 存在 ']' 之后的复合主机后缀（如 [${a}].evil.airport.vip 或 [::1]:${port}.evil.airport.vip），继续拆分后续部分
      tokenized = tokenized.slice(closeIdx + 1);
    }
  }

  const parts = tokenized.split(TPL_TOKEN_RE);
  for (let idx = 0; idx < parts.length; idx += 1) {
    const part = parts[idx];
    if (!part) continue;
    const colonPos = part.indexOf(':');
    let noPort = part;
    if (colonPos >= 0) {
      const afterColon = part.slice(colonPos + 1);
      if (hasPortSuffixLeak(afterColon, false)) {
        const afterPortRest = afterColon.replace(/^(?:\d+|\uE000\d+\uE001)+/, '');
        const leftHost = part.slice(0, colonPos);
        noPort = leftHost ? `${leftHost}.${afterPortRest.replace(/^\.+/, '')}` : afterPortRest;
      } else {
        noPort = part.slice(0, colonPos);
      }
    }
    if (!noPort) continue;
    const hasLeadingDot = noPort.startsWith('.');
    const trimmedDots = noPort.replace(/^\.+|\.+$/g, '');
    if (!trimmedDots) continue;

    // 完整 4 段 IPv4
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(trimmedDots)) {
      segments.push(trimmedDots);
      continue;
    }
    // 2~3 段纯数字部分 IPv4（如 127.0.0. / 192.168. / 45.67.89.）协同校验，禁止误当作多段域名
    if (/^\d{1,3}(?:\.\d{1,3}){1,2}$/.test(trimmedDots)) {
      if (hasLeadingDot) {
        const segLen = trimmedDots.split('.').length;
        const prevPart = idx > 0 ? parts[idx - 1] : '';
        const isCommonLocalTail =
          trimmedDots === '0.0.1' ||
          trimmedDots === '0.0.0' ||
          (segLen === 2 && (isReservedIpv4PrefixChunk(prevPart) || !prevPart || prevPart === '.'));
        if (isCommonLocalTail) {
          // 保留 IPv4 前缀后的本地常见尾段（如 127.${b}.0.1 切出的 .0.1 或 ${a}.0.0.1）跳过放行
          continue;
        }
        if (segLen === 3) {
          // 3 段公网数字尾段（如 ${a}.45.67.89 或 sub.${a}.45.67.89）补前导 0. 送审拦截
          segments.push(`0.${trimmedDots}`);
        } else if (segLen === 2) {
          // 非保留前缀后的 2 段公网数字尾段（如 45.${b}.67.89、45.${b}.0.1、172.${b}.0.1、8.${b}.0.1）协同补全送审
          const prevClean = prevPart.replace(/^\.+|\.+$/g, '');
          if (/^\d{1,3}$/.test(prevClean)) {
            segments.push(`${prevClean}.0.${trimmedDots}`);
          } else {
            segments.push(`0.0.${trimmedDots}`);
          }
        }
        continue;
      }
      if (isAllowedPartialIpv4Prefix(trimmedDots)) {
        continue;
      }
      const paddedIp = trimmedDots.split('.').length === 2 ? `${trimmedDots}.0.0` : `${trimmedDots}.0`;
      segments.push(paddedIp);
      continue;
    }
    // 从包含尾部非域名字符（如 %20/%00/,bad/[1]）的片段中提取所有多段域名/IPv4 子串
    const domainCandidates = trimmedDots.match(/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+/g);
    if (domainCandidates) {
      for (const candidate of domainCandidates) {
        segments.push(candidate);
      }
    }
  }
  return segments;
}

function sanitizeCtrlPrefix(host) {
  if (host.startsWith('[')) {
    const close = host.indexOf(']');
    const inner = close >= 0 ? host.slice(1, close) : host.slice(1);
    const cleanedInner = inner.replace(CTRL_PREFIX_STRIP_RE, '');
    return cleanedInner ? `[${cleanedInner}]` : '';
  }
  return host
    .replace(CTRL_PREFIX_STRIP_RE, '')
    .replace(/[^A-Za-z0-9._-]+$/, '');
}

function stripAllCtrlTokens(host) {
  return host
    .replace(CTRL_STRIP_ALL_RE, '')
    .replace(/[^A-Za-z0-9._:[\]-]+$/, '');
}

function stripTrailingProxyHostDelimiters(hostAndTail) {
  const hostPortPart = hostAndTail.split(/[/?#;]/)[0];
  if (hostPortPart.startsWith('[')) {
    const closeIdx = hostPortPart.indexOf(']');
    if (closeIdx > 0) {
      const afterBracket = hostPortPart.slice(closeIdx + 1);
      if (!afterBracket) {
        return hostPortPart.slice(1, closeIdx);
      }
      if (afterBracket.startsWith(':')) {
        return hasPortSuffixLeak(afterBracket.slice(1), false)
          ? hostPortPart
          : hostPortPart.slice(1, closeIdx);
      }
      // ']' 后存在复合域名后缀（如 [${a}].evil.airport.vip:443），保留完整主机部分供提取校验
      const afterColonIdx = afterBracket.indexOf(':');
      if (afterColonIdx >= 0 && !hasPortSuffixLeak(afterBracket.slice(afterColonIdx + 1), false)) {
        return hostPortPart.slice(0, closeIdx + 1 + afterColonIdx);
      }
      return hostPortPart;
    }
    return hostPortPart.slice(1);
  }
  const tplIdx = hostPortPart.indexOf('${');
  const colonIdx = hostPortPart.indexOf(':');
  if (
    colonIdx >= 0 &&
    (tplIdx === -1 || colonIdx < tplIdx) &&
    !hasPortSuffixLeak(hostPortPart.slice(colonIdx + 1), false)
  ) {
    return hostPortPart.slice(0, colonIdx);
  }
  return hostPortPart;
}

function isAllowedTestMalformedCtrlHost(rawHost, singleChecker, allowSingleLabelNoDot = false) {
  const hostNoBr = rawHost.replace(/^\[|\]$/g, '');
  const prefixHost = sanitizeCtrlPrefix(rawHost);
  const collapsedHost = stripAllCtrlTokens(rawHost);

  // 专门的控制字符测试夹具放行（如 evil.com\x00.good.com / evil.com%00.good.com）：
  // 仅当控制符前段本身属于测试白名单，且第一个控制符之后剥离控制符严格等于 .good.com 时放行
  const ctrlMatch = CTRL_IN_HOST_RE.exec(hostNoBr);
  if (ctrlMatch) {
    const beforeCtrl = hostNoBr.slice(0, ctrlMatch.index);
    const afterCtrlCollapsed = stripAllCtrlTokens(hostNoBr.slice(ctrlMatch.index));
    if (beforeCtrl && singleChecker(beforeCtrl) && afterCtrlCollapsed.toLowerCase() === '.good.com') {
      return true;
    }
  }

  // 测试文件中不含点号与冒号的无域名单标签畸形词（如 bad\x00host）
  if (
    allowSingleLabelNoDot &&
    prefixHost &&
    !prefixHost.includes('.') &&
    !prefixHost.includes(':') &&
    (!collapsedHost || (!collapsedHost.includes('.') && !collapsedHost.includes(':')))
  ) {
    return true;
  }

  // 通用双端校验：控制字符前缀必须合法，且剥离所有控制字符/转义后的整体主机也必须合法
  if (prefixHost) {
    if (!singleChecker(prefixHost)) return false;
    return !collapsedHost || singleChecker(collapsedHost);
  }
  return !collapsedHost || singleChecker(collapsedHost);
}

function stripJsCommentsOnLine(line) {
  let out = '';
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const next = line[i + 1];
    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < line.length) {
        out += next;
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/' && (i === 0 || line[i - 1] !== '\\')) {
      break;
    }
    if (ch === '/' && next === '*') {
      const endIdx = line.indexOf('*/', i + 2);
      if (endIdx >= 0) {
        out += ' ';
        i = endIdx + 1;
        continue;
      }
      break;
    }
    out += ch;
  }
  return out;
}

function isAllowedHostname(hostname, inTest = false) {
  const rawNoBrackets = hostname.replace(/^\[|\]$/g, '');
  const zoneInfo = stripValidIpv6Zone(rawNoBrackets);
  if (zoneInfo.hasZone && !zoneInfo.validZone) {
    if (CTRL_IN_HOST_RE.test(hostname)) {
      if (!inTest) return false;
    } else {
      return false;
    }
  } else if (!zoneInfo.hasZone && CTRL_IN_HOST_RE.test(hostname)) {
    if (!inTest) return false;
  }
  // 禁止含空白字符（含 %20/\x20/\u0020 解码空格）、@ 或反斜杠的主机名命中后缀白名单
  if (/[\s@\\\uE002]/.test(rawNoBrackets)) {
    return false;
  }
  const effectiveRaw =
    zoneInfo.hasZone && zoneInfo.validZone
      ? hostname.startsWith('[') && hostname.endsWith(']')
        ? `[${zoneInfo.baseHost}]`
        : zoneInfo.baseHost
      : hostname;
  const rawLower = effectiveRaw.toLowerCase();
  const host = normalizeTrailingDnsDot(rawLower);
  if (
    host === 'localhost' ||
    host === 'gateway' ||
    host === '::1' ||
    host === '[::1]' ||
    /^127\.0\.0\.\d+$/.test(host) ||
    host.endsWith('.localhost')
  ) {
    return true;
  }
  if (inTest && (host === 'evil.com' || host === 'myhost')) {
    return true;
  }
  if (
    host === 'example.com' ||
    host.endsWith('.example.com') ||
    host === 'example.org' ||
    host.endsWith('.example') ||
    host.endsWith('.invalid') ||
    host.endsWith('.test') ||
    host === '1.2.3.4.nip.io' ||
    /^198\.51\.100\.\d+$/.test(host) ||
    /^203\.0\.113\.\d+$/.test(host) ||
    /^192\.0\.2\.\d+$/.test(host) ||
    host === '1.2.3.4' ||
    host === '2001:db8::1' ||
    host === '[2001:db8::1]'
  ) {
    return true;
  }
  const noBr = host.replace(/^\[|\]$/g, '');
  if (noBr.startsWith('fe80:') && isValidIpv6Literal(noBr)) {
    if (noBr.includes('.')) {
      const v4Tail = noBr.slice(noBr.lastIndexOf(':') + 1);
      return isAllowedIpv4(v4Tail);
    }
    return true;
  }
  return ALLOWED_EXTERNAL_HOSTNAMES.has(host);
}

function isAllowedIpv4(ip) {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 127 || a === 10 || (a === 0 && b === 0 && parts[2] === 0)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 198 && b === 51 && parts[2] === 100) return true;
  if (a === 203 && b === 0 && parts[2] === 113) return true;
  if (a === 192 && b === 0 && parts[2] === 2) return true;
  if (a === 1 && b === 2 && parts[2] === 3) return true;
  if (
    ip === '2.3.4.5' ||
    ip === '3.4.5.6' ||
    ip === '1.1.1.1' ||
    ip === '1.1.1.2' ||
    ip === '1.1.1.3' ||
    ip === '2.2.2.2' ||
    ip === '8.8.8.8' ||
    ip === '8.8.4.4' ||
    ip === '255.255.255.0' ||
    ip === '255.255.255.255'
  ) {
    return true;
  }
  return false;
}

function isAllowedProxyHost(rawHost, inTest = false, options = {}) {
  const allowTestMalformed =
    typeof options.allowTestMalformed === 'boolean' ? options.allowTestMalformed : inTest;
  const hostNoBrackets = rawHost.replace(/^\[|\]$/g, '');
  // 先校验合法 IPv6 %zone（如 fe80::1%12 / fe80::1%eth0），豁免正整数网卡索引被误判为控制字符
  // 同时拒绝夹带域名（如 ::1%20.evil.airport.vip、fe80::1%eth0.evil.airport.vip）的非法 %zone
  const zoneInfo = stripValidIpv6Zone(hostNoBrackets);
  if (zoneInfo.hasZone && !zoneInfo.validZone && !CTRL_IN_HOST_RE.test(hostNoBrackets)) {
    return false;
  }
  // 必须先于 %zone 剥离与后缀白名单检查控制字符，防止任意白名单前缀夹带控制字符/%00 拼接外域域名逃逸
  if (!(zoneInfo.hasZone && zoneInfo.validZone) && CTRL_IN_HOST_RE.test(hostNoBrackets)) {
    if (!allowTestMalformed) return false;
    return isAllowedTestMalformedCtrlHost(
      rawHost,
      (candidate) => isAllowedProxyHost(candidate, inTest, { allowTestMalformed: false }),
      true,
    );
  }
  // 禁止含空白字符（含 %20/\x20/\u0020 解码空格）、@ 或反斜杠的主机名命中后缀白名单（如 .localhost）
  if (/[\s@\\\uE002]/.test(hostNoBrackets)) {
    return false;
  }
  const baseHost = zoneInfo.hasZone && zoneInfo.validZone ? zoneInfo.baseHost : hostNoBrackets;
  const host = normalizeTrailingDnsDot(baseHost.toLowerCase());
  if (!host) return true;
  if (ALLOWED_TEST_PROXY_HOSTS.has(host)) return true;
  if (inTest && (host === 'myhost' || host === 'cloudflare.com')) return true;
  if (
    host === '1.2.3.4.nip.io' ||
    /^example\.(?:com|org|net|edu)$/.test(host) ||
    host.endsWith('.example') ||
    host.endsWith('.example.com') ||
    host.endsWith('.example.org') ||
    host.endsWith('.example.net') ||
    host.endsWith('.invalid') ||
    host.endsWith('.test') ||
    host.endsWith('.local') ||
    host.endsWith('.localhost')
  ) {
    return true;
  }
  // 仅在测试文件中放行畸形输入占位符
  if (allowTestMalformed && (/[!]|bad[-_]/i.test(host) || host === '1.2.3')) {
    return true;
  }
  // 无效 4 段数字 IPv4（如 999.999.999.999、256.1.1.1）仅在测试文件中放行
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    const parts = host.split('.').map((n) => Number.parseInt(n, 10));
    if (parts.some((n) => n > 255)) return allowTestMalformed;
    return isAllowedIpv4(host);
  }
  if (host === '::1' || host === '2001:db8::1') {
    return true;
  }
  if (host.startsWith('fe80:') && isValidIpv6Literal(host)) {
    if (host.includes('.')) {
      const v4Tail = host.slice(host.lastIndexOf(':') + 1);
      return isAllowedIpv4(v4Tail);
    }
    return true;
  }
  if (host.startsWith('::ffff:')) {
    const mappedV4 = host.slice('::ffff:'.length);
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(mappedV4) && isValidIpv6Literal(host)) {
      return isAllowedIpv4(mappedV4);
    }
  }
  return false;
}

const PROXY_AUTH_STRONG_HOST_SRC =
  '(?:\\[[^\\]\\s]+\\]|(?:\\d{1,3}\\.){3}\\d{1,3}\\.?|[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]+)+\\.?|(?:localhost|gateway)\\.?)';
const PROXY_AUTH_TPL_HOST_SRC = `(?:\\[[^\\]\\s]+\\](?:${TPL_TOKEN_SRC})*|(?:[A-Za-z0-9_.-]|${TPL_TOKEN_SRC})+)`;
const PROXY_AUTH_SINGLE_HOST_SRC = '[A-Za-z0-9_-]+';
const PROXY_AUTH_SUFFIX_SRC = `(?::(?:\\d+|${TPL_TOKEN_SRC}))?(?:${TPL_TOKEN_SRC})*(?=$|[/?#;])`;
// tpl 档仅在存在 :port 时才允许尾随模板令牌，消除无端口分支与主机部分的三层重叠量词回溯（严格 O(N)）
const PROXY_AUTH_TPL_SUFFIX_SRC = `(?::(?:\\d+|${TPL_TOKEN_SRC})(?:${TPL_TOKEN_SRC})*)?(?=$|[/?#;])`;

const PROXY_STRONG_PREFIX_RE = new RegExp(`^(${PROXY_AUTH_STRONG_HOST_SRC})${PROXY_AUTH_SUFFIX_SRC}`, 'i');
const PROXY_TPL_PREFIX_RE = new RegExp(`^(${PROXY_AUTH_TPL_HOST_SRC})${PROXY_AUTH_TPL_SUFFIX_SRC}`, 'i');
const PROXY_SINGLE_PREFIX_RE = new RegExp(`^(${PROXY_AUTH_SINGLE_HOST_SRC})${PROXY_AUTH_SUFFIX_SRC}`, 'i');
const PROXY_FOLLOWING_STRONG_AT_PORT_RE = new RegExp(
  `@(${PROXY_AUTH_STRONG_HOST_SRC}):(?:\\d+|${TPL_TOKEN_SRC})(?=$|[/?#;])`,
  'i',
);

function matchProxyAuthorityPrefix(str) {
  for (const [tier, re] of [
    ['strong', PROXY_STRONG_PREFIX_RE],
    ['tpl', PROXY_TPL_PREFIX_RE],
    ['single', PROXY_SINGLE_PREFIX_RE],
  ]) {
    if (tier === 'tpl' && !str.includes('\uE000')) continue;
    const m = re.exec(str);
    if (!m) continue;
    const matchedAll = m[0];
    const hostPart = m[1];
    if (tier === 'tpl' && !hostPart.includes('\uE000')) {
      continue;
    }
    const portSuffix = matchedAll.slice(hostPart.length);
    // 若尾随 '.' 后紧接模板令牌（如 127.0.0.${slot} 或 sub.evil-airport.${tld}），应由 tpl 档完整接管而非视作 DNS 尾部点
    if (tier === 'strong' && hostPart.endsWith('.') && portSuffix.startsWith('\uE000')) {
      continue;
    }
    const tail = str.slice(matchedAll.length);
    const hasPort = portSuffix.startsWith(':');
    const hasExplicitSep = tail.startsWith('/') || tail.startsWith('?') || tail.startsWith(';');
    const effectiveTier = tier === 'strong' && /\uE000\d+\uE001/.test(hostPart) ? 'tpl' : tier;
    return { tier: effectiveTier, hostPart, hasPort, hasExplicitSep, tail };
  }
  return null;
}

function decodeSafePctForHostAudit(str) {
  return str.replace(/%([0-9a-f]{2})/gi, (_, hex) => {
    const code = Number.parseInt(hex, 16);
    if (code >= 0x21 && code <= 0x7e) {
      return String.fromCharCode(code);
    }
    return '';
  });
}

function checkTemplateHostAllowed(hostToken, inTest, singleHostChecker) {
  const { tokenized } = hostToken.includes('${')
    ? tokenizeTemplateExpressions(hostToken)
    : { tokenized: hostToken };

  // 对占位令牌之外的残片做控制字符/非法百分号编码拦截（豁免合法 IPv6 网卡 zone）
  let residualForCtrlCheck = tokenized.replace(TPL_TOKEN_RE, '');
  if (tokenized.startsWith('[')) {
    const closeIdx = tokenized.indexOf(']');
    if (closeIdx > 0) {
      const inner = tokenized.slice(1, closeIdx);
      const afterBracket = tokenized.slice(closeIdx + 1);
      if (
        (!afterBracket || /^:(?:\d+|\uE000\d+\uE001)$/.test(afterBracket)) &&
        !inner.includes('\uE000')
      ) {
        const zoneInfo = stripValidIpv6Zone(inner);
        if (zoneInfo.hasZone && zoneInfo.validZone) {
          residualForCtrlCheck = `[${zoneInfo.baseHost}]${afterBracket.replace(TPL_TOKEN_RE, '')}`;
        }
      }
    }
  }

  const hasCtrlOrPct =
    CTRL_IN_HOST_RE.test(residualForCtrlCheck) || /%[0-9a-f]{2}/i.test(residualForCtrlCheck);
  if (hasCtrlOrPct && !inTest) {
    const extractedBad = extractHardcodedHostSegments(tokenized).find(
      (seg) => !singleHostChecker(seg, false),
    );
    return { allowed: false, offendingSegment: extractedBad || hostToken };
  }

  const segments = extractHardcodedHostSegments(tokenized);
  const badSeg = segments.find((seg) => !singleHostChecker(seg, inTest));
  if (badSeg) {
    return { allowed: false, offendingSegment: badSeg };
  }

  if (hasCtrlOrPct && inTest) {
    const normalizedTokenized = tokenized
      .split(/(\uE000\d+\uE001)/)
      .map((chunk) =>
        /^\uE000\d+\uE001$/.test(chunk)
          ? chunk
          : decodeSafePctForHostAudit(chunk.replace(CTRL_STRIP_NO_PCT_RE, '')),
      )
      .join('');
    const normSegments = extractHardcodedHostSegments(normalizedTokenized);
    const normBadSeg = normSegments.find((seg) => !singleHostChecker(seg, inTest));
    if (normBadSeg) {
      return { allowed: false, offendingSegment: normBadSeg };
    }
  }

  return { allowed: true, offendingSegment: '' };
}

function isProxyHostTokenAllowed(hostToken, inTest) {
  if (/\uE000\d+\uE001/.test(hostToken) || hostToken.includes('${')) {
    return checkTemplateHostAllowed(
      hostToken,
      inTest,
      (seg, testFlag) => isAllowedProxyHost(seg, testFlag, { allowTestMalformed: testFlag }),
    ).allowed;
  }
  return isAllowedProxyHost(hostToken, inTest, { allowTestMalformed: inTest });
}

function extractProxyHostFromBody(rawBody, inTest, scheme = '') {
  const { tokenized: rawTokenized } = tokenizeTemplateExpressions(rawBody);
  const tokenized = decodeJsPrintableEscapes(rawTokenized);
  const requirePort = PORT_REQUIRED_PROXY_SCHEMES.has(scheme.toLowerCase());

  // 第一步：无 userinfo 直连端点闭合校验
  const headless = matchProxyAuthorityPrefix(tokenized);
  if (headless && (headless.tier === 'strong' || headless.tier === 'tpl')) {
    const hostAllowed = isProxyHostTokenAllowed(headless.hostPart, inTest);
    const hasFollowingStrongAtPort =
      headless.tail.startsWith('#') &&
      PROXY_FOLLOWING_STRONG_AT_PORT_RE.test(headless.tail.slice(1));
    if (!hostAllowed || !hasFollowingStrongAtPort) {
      return headless.hostPart;
    }
  }

  // 第一步半：封堵 '#' 前畸形/控制字符/百分号编码/非数字端口/转义分隔符与反斜杠权威段被 '#note@localhost' 或 '@localhost' 劫持
  const firstHash = tokenized.indexOf('#');
  const beforeHash = firstHash === -1 ? tokenized : tokenized.slice(0, firstHash);
  const firstBackslashInBeforeHash = beforeHash.search(PROXY_BEFORE_HASH_SEP_RE);
  if (firstBackslashInBeforeHash >= 0) {
    const authBeforeSlash = beforeHash.slice(0, firstBackslashInBeforeHash);
    const targetBeforeSlash = authBeforeSlash.includes('@')
      ? authBeforeSlash.slice(authBeforeSlash.lastIndexOf('@') + 1)
      : authBeforeSlash;
    const rawHostBeforeSlash = stripTrailingProxyHostDelimiters(targetBeforeSlash.split(/[/?;]/)[0]);
    if (
      rawHostBeforeSlash &&
      (CTRL_IN_HOST_RE.test(rawHostBeforeSlash) ||
        /%[0-9a-f]{2}/i.test(rawHostBeforeSlash) ||
        !isProxyHostTokenAllowed(rawHostBeforeSlash, inTest))
    ) {
      return rawHostBeforeSlash;
    }
  }
  const lastAtBeforeHashCheck = beforeHash.lastIndexOf('@');
  if (lastAtBeforeHashCheck > 0) {
    const beforeLastAt = beforeHash.slice(0, lastAtBeforeHashCheck);
    const ctrlInBeforeAt = CTRL_OR_WS_IN_HOST_RE.exec(beforeLastAt);
    if (ctrlInBeforeAt) {
      const beforeCtrl = beforeLastAt.slice(0, ctrlInBeforeAt.index);
      const segStart = beforeCtrl.includes('@') ? beforeCtrl.lastIndexOf('@') + 1 : 0;
      const candidateWithCtrl = beforeLastAt.slice(segStart);
      const cleanTarget = stripTrailingProxyHostDelimiters(candidateWithCtrl.split(/[/?;]/)[0]);
      if (!inTest) {
        return (cleanTarget || candidateWithCtrl).replace(/\uE002/g, '\\');
      }
      if (cleanTarget && !isProxyHostTokenAllowed(cleanTarget, true)) {
        return cleanTarget.replace(/\uE002/g, '\\');
      }
    }
  }
  if (!beforeHash.includes('@')) {
    const rawAuthority = beforeHash.split(/[/?;]/)[0];
    const hasCtrlOrPct = CTRL_IN_HOST_RE.test(rawAuthority) || /%[0-9a-f]{2}/i.test(rawAuthority);
    if (!headless || hasCtrlOrPct) {
      const rawHost = stripTrailingProxyHostDelimiters(rawAuthority);
      const isSimpleCredentialPrefix = new RegExp(
        `^(?:[A-Za-z0-9_-]|${TPL_TOKEN_SRC})+(?::[A-Za-z0-9_-]+)?$`,
      ).test(rawAuthority);
      if (
        hasCtrlOrPct ||
        rawHost.includes('.') ||
        rawAuthority.startsWith('[') ||
        !isSimpleCredentialPrefix
      ) {
        return rawHost;
      }
    }
  } else {
    const lastAtBeforeHash = beforeHash.lastIndexOf('@');
    const afterAtBeforeHash = beforeHash.slice(lastAtBeforeHash + 1);
    if (!matchProxyAuthorityPrefix(afterAtBeforeHash)) {
      const rawAuthority = afterAtBeforeHash.split(/[/?;]/)[0];
      const rawHost = stripTrailingProxyHostDelimiters(rawAuthority);
      if (
        CTRL_IN_HOST_RE.test(rawHost) ||
        /%[0-9a-f]{2}/i.test(rawHost) ||
        !isProxyHostTokenAllowed(rawHost, inTest)
      ) {
        return rawHost;
      }
    }
  }

  // 第二步：全局收集 '@' 候选并按单向仲裁规则锁定真实权威
  const candidates = [];
  for (let i = 0; i < tokenized.length; i += 1) {
    if (tokenized[i] !== '@') continue;
    const m = matchProxyAuthorityPrefix(tokenized.slice(i + 1));
    if (m) candidates.push({ atIdx: i, ...m });
  }

  if (candidates.length === 0) {
    const lastAt = beforeHash.lastIndexOf('@');
    const fallbackTarget = lastAt >= 0 ? beforeHash.slice(lastAt + 1) : beforeHash;
    return stripTrailingProxyHostDelimiters(fallbackTarget);
  }

  for (let idx = 0; idx < candidates.length; idx += 1) {
    const c = candidates[idx];
    // 1. 本身已是非白名单强主机或含非白名单模板片段 -> 立即锁定拦截
    if (c.tier !== 'single' && !isProxyHostTokenAllowed(c.hostPart, inTest)) {
      return c.hostPart;
    }

    const laterCandidates = candidates.slice(idx + 1);
    const hasLaterStrongOrTplWithPort = laterCandidates.some(
      (next) => next.tier !== 'single' && next.hasPort,
    );
    const hasLaterDisallowedAfterHash =
      !c.hasPort &&
      laterCandidates.some(
        (next) =>
          next.tier !== 'single' &&
          tokenized.slice(c.atIdx, next.atIdx).includes('#') &&
          !isProxyHostTokenAllowed(next.hostPart, inTest),
      );

    // 2. 必须端口协议中当前候选无端口，且后续存在带端口强/模板候选 -> 退让（无需末尾带 '#'）
    if (requirePort && !c.hasPort && hasLaterStrongOrTplWithPort) {
      continue;
    }
    // 3. 无端口且无 '/' '?' ';' 分隔符直连 '#' 后存在带端口强/模板候选 -> 退让
    if (!c.hasPort && !c.hasExplicitSep && c.tail.startsWith('#') && hasLaterStrongOrTplWithPort) {
      continue;
    }
    // 4. 非必须端口协议中当前候选无端口，且后续 '#' 之后存在非白名单强/模板候选（含无端口与 ?// 凭据掩盖）-> 退让
    if (hasLaterDisallowedAfterHash) {
      continue;
    }
    // 5. 单标签候选（如密码段 'ss'）遇到后续带端口强/模板候选 -> 在须端口协议或直连 '#' 时退让
    if (c.tier === 'single' && hasLaterStrongOrTplWithPort && (requirePort || c.tail.startsWith('#'))) {
      continue;
    }

    return c.hostPart;
  }

  return candidates[candidates.length - 1].hostPart;
}

function decodeQuerySegmentPreservingTpl(seg) {
  return seg
    .split(/(\uE000\d+\uE001)/)
    .map((chunk) => {
      if (/^\uE000\d+\uE001$/.test(chunk)) return chunk;
      try {
        return decodeURIComponent(chunk);
      } catch {
        return chunk;
      }
    })
    .join('');
}

function isSsPluginHostAllowed(pluginHost, inTest) {
  if (isProxyHostTokenAllowed(pluginHost, inTest)) {
    return true;
  }
  // 测试文件中放行形如 host=a@evil.com:80 的防 @ 劫持回归夹具，但要求仅单个 @、无空白/控制符/百分号编码，且左右两端均为合法测试白名单（左端允许无点单标签词）
  if (
    inTest &&
    pluginHost.includes('@') &&
    !CTRL_OR_WS_IN_HOST_RE.test(pluginHost) &&
    !/%[0-9a-f]{2}/i.test(pluginHost) &&
    !pluginHost.includes('\\') &&
    !pluginHost.includes('\uE002')
  ) {
    const parts = pluginHost.split('@');
    if (parts.length === 2) {
      const [leftPart, rightPart] = parts;
      const leftAllowed =
        /^[A-Za-z0-9_-]+$/.test(leftPart) || isProxyHostTokenAllowed(leftPart, true);
      const rightAllowed = isProxyHostTokenAllowed(rightPart, true);
      if (leftAllowed && rightAllowed) {
        return true;
      }
    }
  }
  return false;
}

function extractSsPluginHosts(rawBody) {
  const { tokenized: rawBodyTokenized } = rawBody.includes('${')
    ? tokenizeTemplateExpressions(rawBody)
    : { tokenized: rawBody };
  const decodedBody = decodeJsPrintableEscapes(rawBodyTokenized);
  const beforeHash = decodedBody.split('#')[0];
  const qIdx = beforeHash.indexOf('?');
  if (qIdx === -1) return [];
  const tokenized = beforeHash.slice(qIdx + 1);
  const hosts = [];
  for (const pair of tokenized.split('&')) {
    if (!pair) continue;
    const eqIdx = pair.indexOf('=');
    const rawKey = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
    const key = decodeQuerySegmentPreservingTpl(rawKey).trim().toLowerCase();
    if (key !== 'plugin' || eqIdx === -1) continue;
    const pluginVal = decodeQuerySegmentPreservingTpl(pair.slice(eqIdx + 1));
    for (const item of pluginVal.split(';').slice(1)) {
      if (!item) continue;
      const subEq = item.indexOf('=');
      if (subEq === -1) continue;
      const subKey = item.slice(0, subEq).trim().toLowerCase();
      if (subKey !== 'host' && subKey !== 'obfs-host') continue;
      const subVal = item.slice(subEq + 1).trim();
      for (const part of subVal.split(',')) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        // 与 src/main/vpn-parser.ts 保持一致：SIP003 host/obfs-host 无 @ 凭据语义，保留完整值直接校验
        const hostOnly = stripTrailingProxyHostDelimiters(trimmed);
        if (hostOnly) hosts.push(hostOnly);
      }
    }
  }
  return hosts;
}

function extractBalancedUriMatchesOnLine(line, schemes) {
  const schemeRe = new RegExp(`\\b(?:${schemes.join('|')}):\\/\\/`, 'gi');
  const matches = [];
  let m;
  while ((m = schemeRe.exec(line)) !== null) {
    const scheme = m[0].slice(0, -3).toLowerCase();
    const start = m.index;
    const bodyStart = start + m[0].length;
    let i = bodyStart;
    let parenDepth = 0;

    while (i < line.length) {
      const ch = line[i];
      if (ch === '$' && line[i + 1] === '{') {
        let depth = 1;
        let j = i + 2;
        let quote = null;
        let firstCommentIdx = -1;
        while (j < line.length && depth > 0) {
          const c = line[j];
          if (quote) {
            if (c === '\\' && j + 1 < line.length) {
              j += 2;
              continue;
            }
            if (c === quote) quote = null;
          } else if (c === "'" || c === '"' || c === '`') {
            quote = c;
          } else if (c === '/' && line[j + 1] === '/' && firstCommentIdx === -1) {
            firstCommentIdx = j;
          } else if (c === '{') {
            depth += 1;
          } else if (c === '}') {
            depth -= 1;
            if (depth === 0) break;
          }
          j += 1;
        }
        if (depth === 0) {
          i = j + 1;
          continue;
        }
        // 未闭合 ${ 在引号之外若出现 // 行尾注释，在 // 前截断消费，防止吞入 // @localhost
        i = firstCommentIdx >= 0 ? firstCommentIdx : line.length;
        break;
      }

      if (/[\s'"`<>]/.test(ch)) break;
      if (ch === '(') {
        parenDepth += 1;
      } else if (ch === ')') {
        if (parenDepth === 0) break;
        parenDepth -= 1;
      }
      i += 1;
    }

    const rawMatch = line.slice(start, i);
    let cleaned = rawMatch.replace(/[,.;:!?、"'`）)]+$/, '');
    while (cleaned.endsWith(']')) {
      let openCount = 0;
      let closeCount = 0;
      for (let k = 0; k < cleaned.length; k += 1) {
        if (cleaned[k] === '[') openCount += 1;
        else if (cleaned[k] === ']') closeCount += 1;
      }
      if (closeCount > openCount) {
        cleaned = cleaned.slice(0, -1).replace(/[,.;:!?、"'`）)]+$/, '');
      } else {
        break;
      }
    }

    const body = cleaned.slice(m[0].length);
    matches.push({ scheme, raw: rawMatch, cleaned, body });
  }
  return matches;
}

function walkFiles(rootDir, currentDir, residualRelSet, fileList, violations) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT') {
      return;
    }
    throw err;
  }
  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    const relPath = toPosixRel(rootDir, fullPath);

    if (entry.isDirectory()) {
      if (EXCLUDE_DIRS.has(entry.name)) {
        continue;
      }
      if (residualRelSet.has(relPath)) {
        continue;
      }
      walkFiles(rootDir, fullPath, residualRelSet, fileList, violations);
      continue;
    }

    if (!entry.isFile()) continue;

    // 残留敏感文件名检查
    const fileName = entry.name;
    const isEnvExample = /^\.env\.example$/i.test(fileName);
    if (!isEnvExample && RESIDUAL_FILE_PATTERNS.some((re) => re.test(fileName))) {
      violations.push({
        ruleId: 'R-RESIDUAL-FILE',
        file: relPath,
        line: 1,
        message: `检测到残留敏感文件或临时文件：${fileName}`,
        snippet: relPath,
      });
    }

    const ext = path.extname(fileName).toLowerCase();
    if (EXCLUDE_CONTENT_FILES.has(relPath) || BINARY_EXTS.has(ext)) {
      continue;
    }

    fileList.push({ fullPath, relPath });
  }
}

function evaluateExternalUrlAfterScheme(schemePrefix, tokenizedAfterScheme, inTest, inDoc) {
  let urlToParse = schemePrefix + tokenizedAfterScheme;
  let hostnamePart = '';
  let portPart = '';
  if (
    inTest &&
    /^[^./?#\s]+#[^./?\s]*@(?:127\.0\.0\.1|1\.2\.3\.4)(?:[:/?#]|$)/.test(tokenizedAfterScheme)
  ) {
    const atIdx = tokenizedAfterScheme.lastIndexOf(
      '@',
      tokenizedAfterScheme.search(/@(?:127\.0\.0\.1|1\.2\.3\.4)(?:[:/?#]|$)/),
    );
    const hostPortAndRest = tokenizedAfterScheme.slice(atIdx + 1);
    urlToParse = schemePrefix + hostPortAndRest;
    const hp = hostPortAndRest.split(/[/?#]/)[0];
    const colonIdx = hp.indexOf(':');
    hostnamePart = colonIdx >= 0 ? hp.slice(0, colonIdx) : hp;
    portPart = colonIdx >= 0 ? hp.slice(colonIdx + 1) : '';
  } else {
    // 仅按真实分隔符与字面反斜杠截断权威段；绝不把 \x09-\x0d/\x20/\u0009-\u000d/\u0020/\t/\n 等视作 URL 边界
    const firstSlash = tokenizedAfterScheme.search(URI_ESCAPE_SEP_RE);
    const authorityCandidate =
      firstSlash >= 0 ? tokenizedAfterScheme.slice(0, firstSlash) : tokenizedAfterScheme;
    const lastAtInAuth = authorityCandidate.lastIndexOf('@');
    if (lastAtInAuth >= 0) {
      const beforeAtInAuth = authorityCandidate.slice(0, lastAtInAuth);
      const ctrlInBeforeAt = CTRL_OR_WS_IN_HOST_RE.exec(beforeAtInAuth);
      if (ctrlInBeforeAt) {
        const beforeCtrl = beforeAtInAuth.slice(0, ctrlInBeforeAt.index);
        const segStart = beforeCtrl.includes('@') ? beforeCtrl.lastIndexOf('@') + 1 : 0;
        const candidateWithCtrl = beforeAtInAuth.slice(segStart);
        const cleanTarget = stripTrailingProxyHostDelimiters(candidateWithCtrl.split(/[/?;]/)[0]);
        const displayTarget = (cleanTarget || beforeAtInAuth).replace(/\uE002/g, '\\');
        if (!inTest) {
          return `非测试文件禁止 URL 权威段包含控制或空白转义混淆：${displayTarget}`;
        }
        const leftAllowed =
          /\uE000\d+\uE001/.test(cleanTarget) || cleanTarget.includes('${')
            ? checkTemplateHostAllowed(cleanTarget, true, isAllowedHostname).allowed
            : isAllowedTestMalformedCtrlHost(cleanTarget, (h) => isAllowedHostname(h, true), true);
        if (!leftAllowed) {
          return `检测到含控制字符或空白混淆的外部域名：${displayTarget}`;
        }
      }
    }
    let hostPortPart = authorityCandidate;
    if (lastAtInAuth >= 0) {
      hostPortPart = authorityCandidate.slice(lastAtInAuth + 1);
      const hostPortAndRest = tokenizedAfterScheme.slice(lastAtInAuth + 1);
      urlToParse = schemePrefix + hostPortAndRest;
    } else {
      urlToParse = schemePrefix + tokenizedAfterScheme;
    }
    if (hostPortPart.startsWith('[')) {
      const closeBracket = hostPortPart.indexOf(']');
      if (closeBracket >= 0) {
        const afterBracket = hostPortPart.slice(closeBracket + 1);
        if (!afterBracket) {
          hostnamePart = hostPortPart.slice(0, closeBracket + 1);
        } else if (afterBracket.startsWith(':')) {
          const rawPort = afterBracket.slice(1);
          if (hasPortSuffixLeak(rawPort, inDoc)) {
            hostnamePart = hostPortPart;
          } else {
            hostnamePart = hostPortPart.slice(0, closeBracket + 1);
            portPart = rawPort;
          }
        } else {
          // ']' 后紧跟非 ':' 的复合后缀（如 [${a}].evil.airport.vip），保留完整主机段
          const afterColonIdx = afterBracket.indexOf(':');
          if (afterColonIdx >= 0 && !hasPortSuffixLeak(afterBracket.slice(afterColonIdx + 1), inDoc)) {
            hostnamePart = hostPortPart.slice(0, closeBracket + 1 + afterColonIdx);
            portPart = afterBracket.slice(afterColonIdx + 1);
          } else {
            hostnamePart = hostPortPart;
          }
        }
      } else {
        hostnamePart = hostPortPart;
      }
    } else {
      const colonIdx = hostPortPart.indexOf(':');
      if (colonIdx >= 0) {
        const rawPort = hostPortPart.slice(colonIdx + 1);
        if (hasPortSuffixLeak(rawPort, inDoc)) {
          hostnamePart = hostPortPart;
        } else {
          hostnamePart = hostPortPart.slice(0, colonIdx);
          portPart = rawPort;
        }
      } else {
        hostnamePart = hostPortPart;
      }
    }
  }

  const hostZoneInfo =
    hostnamePart.startsWith('[') && hostnamePart.endsWith(']')
      ? stripValidIpv6Zone(hostnamePart.slice(1, -1))
      : null;
  const hasExemptIpv6Zone = Boolean(hostZoneInfo && hostZoneInfo.hasZone && hostZoneInfo.validZone);

  // 仅针对 authority/hostname 段检查控制字符，绝不对 query/path/fragment 整串放行（豁免合法 IPv6 zone）
  if (!hasExemptIpv6Zone && CTRL_IN_HOST_RE.test(hostnamePart)) {
    const prefixHost = sanitizeCtrlPrefix(hostnamePart);
    const collapsedHost = stripAllCtrlTokens(hostnamePart);
    if (inTest) {
      if (isAllowedTestMalformedCtrlHost(hostnamePart, (h) => isAllowedHostname(h, true), true)) {
        return null;
      }
      return `检测到含控制字符或混淆后缀的未登记外部域名：${(collapsedHost || prefixHost || hostnamePart).replace(/\uE002/g, '\\')}`;
    }
    const offendingHost =
      !prefixHost || !isAllowedHostname(prefixHost, false)
        ? prefixHost || hostnamePart
        : collapsedHost && !isAllowedHostname(collapsedHost, false)
          ? collapsedHost
          : hostnamePart;
    return `非测试文件禁止 URL 主机名包含控制字符：${offendingHost.replace(/\uE002/g, '\\')}`;
  }

  // 若主机名含模板插值 ${...}：逐段检查硬编码多段域名、非保留 IPv4 前缀及占位外残片控制字符/百分号编码
  if (/\uE000\d+\uE001/.test(hostnamePart) || hostnamePart.includes('${')) {
    const tplCheck = checkTemplateHostAllowed(hostnamePart, inTest, isAllowedHostname);
    if (!tplCheck.allowed) {
      return `检测到模板插值前包含未在白名单内的外部域名：${tplCheck.offendingSegment.replace(/\uE002/g, '\\')}`;
    }
    return null;
  }

  let hostnameToCheck = '';
  try {
    const parsed = new URL(urlToParse.replace(/\uE002/g, '\\'));
    hostnameToCheck = parsed.hostname;
  } catch {
    // 放行文档专用回环占位地址（如 README 中的 http://127.0.0.x:1789x）
    if (
      inDoc &&
      /^127\.0\.0\.x$/i.test(hostnamePart) &&
      (!portPart || /^(?:\d+|\d+x)$/i.test(portPart))
    ) {
      return null;
    }
    if (hasExemptIpv6Zone && hostZoneInfo) {
      hostnameToCheck = `[${hostZoneInfo.baseHost}]`;
    } else if (hostnamePart) {
      const cleanFallback = stripAllCtrlTokens(hostnamePart).replace(/[^A-Za-z0-9._:[\]-]+$/, '');
      if (inTest && /^[A-Za-z0-9_-]+$/.test(cleanFallback) && !isAllowedHostname(cleanFallback, true)) {
        return null;
      }
      hostnameToCheck = cleanFallback || hostnamePart;
    } else {
      return null;
    }
  }
  if (!isAllowedHostname(hostnameToCheck, inTest)) {
    return `检测到未在白名单内的外部域名：${hostnameToCheck.replace(/\uE002/g, '\\')}`;
  }
  return null;
}

function scanFileContent(relPath, content, violations) {
  const lines = content.split(/\r?\n/);
  const inTest = isTestFile(relPath);
  const inDoc = isDocFile(relPath);

  const pushViolation = (ruleId, lineNo, message, rawLine) => {
    violations.push({
      ruleId,
      file: relPath,
      line: lineNo,
      message,
      snippet: rawLine.trim().slice(0, 160),
    });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;

    // 1. R-ABS-USER-PATH：个人用户名 / 主目录 / 历史个人路径
    if (line.includes(FORBIDDEN_USER_ID)) {
      pushViolation('R-ABS-USER-PATH', lineNo, '禁止硬编码个人用户名目录片段', line);
    }
    const userHomeRe =
      /(?:[A-Za-z]:[\\/]+Users[\\/]+|\/Users\/|\/home\/)([^\s'"`|;*,)\\/]+)/gi;
    for (const m of line.matchAll(userHomeRe)) {
      const sliceFromHome = line.slice(m.index);
      const isAllowedPlaceholder = inDoc
        ? isGenericUserHomePlaceholder(sliceFromHome, false)
        : /^(?:<user>|<username>|<your-name>|your-name|%username%)$/i.test(m[1]) &&
          !/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(sliceFromHome.split(/[\s'"`|;*,)]/)[0]);
      if (!isAllowedPlaceholder) {
        pushViolation('R-ABS-USER-PATH', lineNo, `禁止包含具体用户主目录路径：${m[0]}`, line);
      }
    }
    const legacyPersonalDirRe = new RegExp(
      `(?:D:[\\\\/]+${'ai'}(?:\\b|[\\\\/'"\`\\s,;.)]|$)|D:[\\\\/]+${'软件'}(?:[\\\\/'"\`\\s,;.)]|$))`,
      'gi',
    );
    if (legacyPersonalDirRe.test(line)) {
      pushViolation('R-ABS-USER-PATH', lineNo, '禁止包含历史个人绝对路径', line);
    }

    // 2. R-DRIVE-ABS-PATH：Windows 盘符绝对路径
    const drivePathRe = /(?:^|[^A-Za-z0-9_:])([A-Za-z]:(?:\\|\/){1,2}[^\s'"`<>|;*,)]*)/g;
    for (const m of line.matchAll(drivePathRe)) {
      const matchedPath = m[1];
      const driveOffset = m.index + m[0].indexOf(matchedPath);
      const sliceFromDrive = line.slice(driveOffset);
      const isAllowedInTest = inTest && isAllowedTestDrivePath(sliceFromDrive);
      const isAllowedInDoc = inDoc && isDocGenericUserPlaceholderPath(sliceFromDrive);
      if (!isAllowedInTest && !isAllowedInDoc) {
        pushViolation(
          'R-DRIVE-ABS-PATH',
          lineNo,
          `禁止非测试白名单盘符绝对路径：${matchedPath}`,
          line,
        );
      }
    }

    // 3. R-LOOPBACK-FLAG：禁止 <-loopback> 注入
    if (line.toLowerCase().includes(FORBIDDEN_LOOPBACK_TOKEN)) {
      let flagged = true;
      if (inTest) {
        const codeOnly = stripJsCommentsOnLine(line);
        if (codeOnly.toLowerCase().includes(FORBIDDEN_LOOPBACK_TOKEN)) {
          const negToContainRe = new RegExp(
            `\\.not\\.toContain\\(\\s*['"\`]${FORBIDDEN_LOOPBACK_TOKEN}['"\`]\\s*\\)`,
            'gi',
          );
          const negToMatchRe = new RegExp(
            `\\.not\\.toMatch\\(\\s*\\/[^/]*${FORBIDDEN_LOOPBACK_TOKEN}[^/]*\\/[gimsuy]*\\s*\\)`,
            'gi',
          );
          const withoutValidAssertions = codeOnly
            .replace(negToContainRe, '')
            .replace(negToMatchRe, '');
          if (!withoutValidAssertions.toLowerCase().includes(FORBIDDEN_LOOPBACK_TOKEN)) {
            flagged = false;
          }
        }
      }
      if (flagged) {
        pushViolation('R-LOOPBACK-FLAG', lineNo, '禁止出现或注入反向排除回环参数', line);
      }
    }

    // 4. R-API-KEY-SECRET：真实 API Key / 私钥 / 凭证
    const highRiskSecretRe =
      /\b(?:sk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16})\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
    if (highRiskSecretRe.test(line)) {
      pushViolation('R-API-KEY-SECRET', lineNo, '检测到疑似真实凭证、Token 或私钥头部', line);
    }

    const safeSkPrefixRe =
      /^sk-(?:test|mock|sandbox|dummy|fake|example|very-secret|real-secret|placeholder|unsaved|provider-alpha)(?:-|$)/i;
    if (!inTest) {
      const nonTestSkRe = /\bsk-[A-Za-z0-9_-]{12,}\b/g;
      for (const m of line.matchAll(nonTestSkRe)) {
        if (inDoc && safeSkPrefixRe.test(m[0])) {
          continue;
        }
        pushViolation('R-API-KEY-SECRET', lineNo, '非测试文件禁止出现疑似 API Key 字符串', line);
      }
    } else {
      const denseSkRe = /\bsk-[A-Za-z0-9]{16,}\b/g;
      if (denseSkRe.test(line)) {
        pushViolation('R-API-KEY-SECRET', lineNo, '测试文件禁止使用高密无分隔疑似真实 Key', line);
      }
      const hyphenSkRe = /\bsk-[A-Za-z0-9_-]{16,}\b/g;
      for (const m of line.matchAll(hyphenSkRe)) {
        if (!safeSkPrefixRe.test(m[0])) {
          pushViolation(
            'R-API-KEY-SECRET',
            lineNo,
            `测试长 Key 缺少安全占位前缀词段：${m[0]}`,
            line,
          );
        }
      }
    }

    // 5. R-LEGACY-NAME：遗留原型名
    FORBIDDEN_LEGACY_RE.lastIndex = 0;
    if (FORBIDDEN_LEGACY_RE.test(line)) {
      pushViolation('R-LEGACY-NAME', lineNo, '禁止残留前序原型项目名称', line);
    }

    // 6. R-DANGEROUS-TEMP：系统临时目录脚本与隐藏命令行探测红线
    const tempDirRe = /\$env:(?:TEMP|TMP)|%(?:TEMP|TMP)%|AppData[\\/]+Local[\\/]+Temp/gi;
    if (tempDirRe.test(line)) {
      const isForbiddenCommentInTest =
        inTest && /^\s*(?:\/\/|\*)/.test(line) && /(?:严禁|禁止|绝不)/.test(line);
      if (!isForbiddenCommentInTest) {
        pushViolation('R-DANGEROUS-TEMP', lineNo, '禁止引用或向系统临时目录写入脚本', line);
      }
    }
    if (/-WindowStyle\s+Hidden\b|-w\s+hidden\b/i.test(line)) {
      pushViolation('R-DANGEROUS-TEMP', lineNo, '禁止使用隐藏窗口参数启动脚本', line);
    }
    if (/\bwmic(?:\.exe)?\b/i.test(line)) {
      const isDocProhibition =
        inDoc && /(?:严禁|禁止|绝不|avoiding|never|prohibit|forbid)/i.test(line);
      if (!isDocProhibition) {
        pushViolation('R-DANGEROUS-TEMP', lineNo, '禁止调用已弃用且易触发防护拦截的 wmic', line);
      }
    }
    if (/\bpowershell(?:\.exe)?\b/i.test(line)) {
      const contextWindow = lines.slice(Math.max(0, i - 4), Math.min(lines.length, i + 4)).join('\n');
      const isMarkdownFence = inDoc && /^\s*(?:>\s*)?```powershell\b/i.test(line);
      const isPolicyExplain = /(?:严禁|禁止|零调用|避免高频|不调用|avoiding|never|prohibit)/i.test(line);
      const isNegativeTestAssert =
        inTest &&
        (/\/powershell\/i\.test/i.test(line) || /\.toBe\(false\)/.test(line));
      const isAllowedOnDemandDshQuery =
        relPath === 'src/main/dsh-manager.ts' &&
        contextWindow.includes('Get-CimInstance Win32_Process') &&
        !/-WindowStyle\s+Hidden/i.test(contextWindow) &&
        !/-EncodedCommand/i.test(contextWindow) &&
        !/\$env:(?:TEMP|TMP)/i.test(contextWindow);
      if (!isMarkdownFence && !isPolicyExplain && !isNegativeTestAssert && !isAllowedOnDemandDshQuery) {
        pushViolation(
          'R-DANGEROUS-TEMP',
          lineNo,
          '禁止非受控调用 powershell，避免触发安全软件拦截或高频轮询',
          line,
        );
      }
    }

    // 7. R-DSH-REAL-HOME：真实 .dsh 目录硬编码
    const dshHomeRe = /[A-Za-z]:[\\/][^'"`\s,;]*\.dsh\b|~[\\/]\.dsh\b/gi;
    for (const m of line.matchAll(dshHomeRe)) {
      const matched = m[0];
      const isProhibitComment = /^\s*(?:\/\/|\*).*?(?:严禁|禁止|绝不)/.test(line);
      const isGenericDocTilde = inDoc && /^~[\\/]\.dsh$/i.test(matched);
      const isGenericDocUserPath = inDoc && isDocGenericUserPlaceholderPath(matched);
      if (!isProhibitComment && !isGenericDocTilde && !isGenericDocUserPath) {
        pushViolation('R-DSH-REAL-HOME', lineNo, `禁止硬编码具体 .dsh 用户目录：${matched}`, line);
      }
    }

    // 8. R-EXTERNAL-URL：未登记外部域名
    for (const m of extractBalancedUriMatchesOnLine(line, ['http', 'https'])) {
      const cleaned = m.cleaned;
      if (cleaned === 'http://' || cleaned === 'https://') continue;
      // 跳过省略号占位 URL（如 http://... 或 https://...）与顿号连接描述
      if (/^https?:\/\/(?:\.\.\.|[、，,])/i.test(m.raw)) continue;

      const schemeEnd = cleaned.indexOf('://') + 3;
      const schemePrefix = cleaned.slice(0, schemeEnd);
      const afterScheme = cleaned.slice(schemeEnd);
      const { tokenized: rawTokenizedAfterScheme } = tokenizeTemplateExpressions(afterScheme);
      const decodedAfterScheme = decodeJsPrintableEscapes(rawTokenizedAfterScheme);
      let extUrlError = evaluateExternalUrlAfterScheme(
        schemePrefix,
        decodedAfterScheme,
        inTest,
        inDoc,
      );
      if (!extUrlError && /\\(?![xutnrvfb0])/.test(decodedAfterScheme)) {
        // 同步核查 JS 恒等转义（如 \@、\.、\a 等），避免普通字符串中 \<char> 借反斜杠截断逃逸
        extUrlError = evaluateExternalUrlAfterScheme(
          schemePrefix,
          decodedAfterScheme.replace(/\\(?![xutnrvfb0])/g, ''),
          inTest,
          inDoc,
        );
      }
      if (extUrlError) {
        pushViolation('R-EXTERNAL-URL', lineNo, extUrlError, line);
      }
    }

    // 9. R-REAL-PROXY-SERVER：真实代理节点分享链接与非测试公网 IPv4
    for (const m of extractBalancedUriMatchesOnLine(line, [
      'vless',
      'vmess',
      'trojan',
      'ss',
      'hysteria2',
      'hy2',
      'anytls',
      'tuic',
    ])) {
      let body = m.body;
      if (!body) continue;
      // 跳过中文顿号分隔列表、省略号或纯标点
      if (/^[、，,]|^\.\.\./.test(body)) continue;
      const scheme = m.scheme;
      if (scheme === 'vmess') {
        try {
          const vmessPayload = body.split(/[?#]/)[0].replace(/\/+$/, '');
          const normalizedB64 = vmessPayload.replace(/-/g, '+').replace(/_/g, '/');
          const padLen = (4 - (normalizedB64.length % 4)) % 4;
          const decoded = Buffer.from(normalizedB64 + '='.repeat(padLen), 'base64').toString('utf8');
          const obj = JSON.parse(decoded);
          if (obj && typeof obj === 'object') {
            const fieldsToCheck = [];
            if (typeof obj.add === 'string' && obj.add.trim().length > 0) {
              fieldsToCheck.push(obj.add.trim());
            }
            if (typeof obj.host === 'string' && obj.host.trim().length > 0) {
              const { tokenized: hostListTokenized } = obj.host.includes('${')
                ? tokenizeTemplateExpressions(obj.host)
                : { tokenized: obj.host };
              for (const rawHostItem of hostListTokenized.split(',')) {
                const trimmedHost = rawHostItem.trim();
                if (trimmedHost) fieldsToCheck.push(trimmedHost);
              }
            }
            if (typeof obj.sni === 'string' && obj.sni.trim().length > 0) {
              fieldsToCheck.push(obj.sni.trim());
            }
            for (const candidateHost of fieldsToCheck) {
              const { tokenized: hostTokenized } = candidateHost.includes('${')
                ? tokenizeTemplateExpressions(candidateHost)
                : { tokenized: candidateHost };
              if (!isProxyHostTokenAllowed(hostTokenized, inTest)) {
                const displayHost =
                  /\uE000\d+\uE001/.test(hostTokenized) || hostTokenized.includes('${')
                    ? checkTemplateHostAllowed(
                        hostTokenized,
                        inTest,
                        (seg, t) => isAllowedProxyHost(seg, t, { allowTestMalformed: t }),
                      ).offendingSegment || candidateHost
                    : candidateHost;
                pushViolation(
                  'R-REAL-PROXY-SERVER',
                  lineNo,
                  `vmess 链接包含非测试节点地址：${displayHost}`,
                  line,
                );
                break;
              }
            }
          }
          continue;
        } catch {
          // 非 JSON Base64 时回退 URI 主机提取
        }
      }
      const rawBodyForPlugin = body;
      if (scheme === 'ss') {
        const beforeQueryOrTag = body.split(/[?#]/)[0].replace(/\/+$/, '');
        if (!beforeQueryOrTag.includes('@')) {
          try {
            const normalizedB64 = beforeQueryOrTag.replace(/-/g, '+').replace(/_/g, '/');
            const padLen = (4 - (normalizedB64.length % 4)) % 4;
            const decoded = Buffer.from(normalizedB64 + '='.repeat(padLen), 'base64').toString('utf8');
            if (decoded.includes('@')) {
              body = decoded;
            }
          } catch {
            // 忽略非 base64 ss
          }
        }
      }
      const hostToken = extractProxyHostFromBody(body, inTest, scheme);
      if (hostToken && !isProxyHostTokenAllowed(hostToken, inTest)) {
        const displayHost =
          /\uE000\d+\uE001/.test(hostToken) || hostToken.includes('${')
            ? checkTemplateHostAllowed(
                hostToken,
                inTest,
                (seg, t) => isAllowedProxyHost(seg, t, { allowTestMalformed: t }),
              ).offendingSegment || hostToken
            : hostToken;
        pushViolation(
          'R-REAL-PROXY-SERVER',
          lineNo,
          `代理分享链接包含非测试白名单地址：${displayHost.replace(/\uE002/g, '\\')}`,
          line,
        );
        continue;
      }
      if (scheme === 'ss') {
        const pluginHosts = extractSsPluginHosts(rawBodyForPlugin);
        for (const pluginHost of pluginHosts) {
          if (!isSsPluginHostAllowed(pluginHost, inTest)) {
            const displayPluginHost =
              /\uE000\d+\uE001/.test(pluginHost) || pluginHost.includes('${')
                ? checkTemplateHostAllowed(
                    pluginHost,
                    inTest,
                    (seg, t) => isAllowedProxyHost(seg, t, { allowTestMalformed: t }),
                  ).offendingSegment || pluginHost
                : pluginHost;
            pushViolation(
              'R-REAL-PROXY-SERVER',
              lineNo,
              `ss 插件参数包含非测试白名单地址：${displayPluginHost.replace(/\uE002/g, '\\')}`,
              line,
            );
            break;
          }
        }
      }
    }

    // 检查非测试公网 IPv4 字面量（排除版本号如 v4.0.30319 或带前导 v/x 的数字串）
    const ipv4Re = /(^|[^A-Za-z0-9_.])(\d{1,3}(?:\.\d{1,3}){3})(?![.\d])/g;
    for (const m of line.matchAll(ipv4Re)) {
      const prefixChar = m[1];
      const ip = m[2];
      if (prefixChar === 'v' || prefixChar === 'V') continue;
      const octets = ip.split('.').map((n) => Number.parseInt(n, 10));
      if (octets.some((n) => n < 0 || n > 255)) continue;
      if (!isAllowedIpv4(ip)) {
        pushViolation('R-REAL-PROXY-SERVER', lineNo, `检测到非测试白名单 IPv4 地址：${ip}`, line);
      }
    }
  }
}

/**
 * 执行静态敏感信息与红线审计
 * @param {{ rootDir?: string, strictResidualDirs?: boolean }} [options]
 */
export function runPrivacyAudit(options = {}) {
  const rootDir = path.resolve(options.rootDir || DEFAULT_ROOT_DIR);
  const strictResidualDirs = options.strictResidualDirs !== false;
  const isDefaultRepoRoot = rootDir === DEFAULT_ROOT_DIR;
  const violations = [];
  const fileList = [];
  const residualRelSet = new Set(RESIDUAL_CHECK_DIRS);

  if (strictResidualDirs) {
    const inVitest = Boolean(process.env.VITEST);
    for (const relDir of RESIDUAL_CHECK_DIRS) {
      // Vitest 在默认仓库根目录并行运行单测时，其他测试会短暂使用 .tmp-unit-tests / .tmp-int-tests，跳过竞态检查
      if (
        inVitest &&
        isDefaultRepoRoot &&
        (relDir === '.tmp-unit-tests' || relDir === '.tmp-int-tests')
      ) {
        continue;
      }
      const fullDir = path.join(rootDir, ...relDir.split('/'));
      if (fs.existsSync(fullDir)) {
        const stat = fs.statSync(fullDir);
        if (stat.isDirectory()) {
          const entries = fs.readdirSync(fullDir);
          if (entries.length > 0) {
            violations.push({
              ruleId: 'R-RESIDUAL-DIR',
              file: relDir,
              line: 1,
              message: `运行时隔离目录非空（包含 ${entries.length} 个条目），提交或打包前请清空`,
              snippet: entries.slice(0, 5).join(', '),
            });
          }
        }
      }
    }
  }

  walkFiles(rootDir, rootDir, residualRelSet, fileList, violations);

  let scannedFiles = 0;
  for (const { fullPath, relPath } of fileList) {
    if (SELF_AUDIT_EXEMPT_FILES.has(relPath)) {
      continue;
    }
    let content;
    try {
      content = fs.readFileSync(fullPath, 'utf8');
    } catch (err) {
      if (err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT') {
        continue;
      }
      throw err;
    }
    scannedFiles += 1;
    scanFileContent(relPath, content, violations);
  }

  return {
    ok: violations.length === 0,
    scannedFiles,
    violations,
  };
}

const isDirectCli =
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectCli) {
  const result = runPrivacyAudit();
  console.log(`[隐私与红线审计] 已扫描文本文件数：${result.scannedFiles}`);
  if (result.ok) {
    console.log('[隐私与红线审计] 全部检查通过，0 项违规。');
    process.exit(0);
  } else {
    console.error(`[隐私与红线审计] 发现 ${result.violations.length} 项违规：`);
    for (const v of result.violations) {
      console.error(`  [${v.ruleId}] ${v.file}:${v.line} - ${v.message}`);
      if (v.snippet) {
        console.error(`    片段：${v.snippet}`);
      }
    }
    process.exit(1);
  }
}
