/**
 * E2E 伪造二进制可执行桩（Fake Mihomo 内核 + Fake DSH 客户端）
 *
 * 严格红线：
 * 1. 所有可运行产物（.exe / .cmd / .mjs）均生成在 sandbox.binDir 内，绝不使用 $env:TEMP。
 * 2. 在 Windows 下优先通过系统自带 csc.exe 编译轻量标准 .NET 控制台启动器（.exe），
 *    使得业务代码可直接以 spawn(exePath, args)（无需 shell: true）启动带空格路径与含分号参数；
 *    并在 .mjs 子进程内置父进程(ppid)存活守卫，防止孤儿进程残留。
 * 3. FakeMihomo 解析真实 mihomo.yaml、校验结构、暴露兼容 REST Controller，
 *    并为 listeners 提供真实的单跳与 dialer-proxy 链式多跳转发能力。
 * 4. FakeDsh 立即落盘记录启动参数（argv）、环境变量（env）与 cwd 并保持驻留，
 *    支撑防回环参数、环境变量清空与纯内核 process.kill(pid, 0) 探活验证。
 */
import { type ChildProcess, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  buildIsolatedEnv,
  delayMs,
  type E2ESandbox,
  isPidAlive,
  killProcessTree,
} from './sandbox';
import { resolveElectronExecutable } from './electron-driver';

const require = createRequire(import.meta.url);

function resolveJsYamlModuleUrl(): string {
  const resolved = require.resolve('js-yaml');
  return pathToFileURL(resolved).href;
}

const WIN_CSC_PATH = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';

/**
 * 在沙箱 binDir 生成可直接被 Node spawn(exePath, args)（不带 shell: true）执行的桩入口：
 * - Windows 且存在 csc.exe 时生成真实原生 .exe 启动器，透传全部参数与 stdio 至 node <scriptPath>
 * - 回退生成 .cmd 包装脚本
 */
function buildNativeNodeLauncher(
  sandbox: E2ESandbox,
  targetExePath: string,
  scriptPath: string,
): { launchedViaWrapper: boolean } {
  const launcherConfigPath = `${targetExePath}.launcher.txt`;
  fs.writeFileSync(launcherConfigPath, `${process.execPath}\n${scriptPath}\n`, 'utf8');

  if (process.platform === 'win32' && targetExePath.toLowerCase().endsWith('.exe') && fs.existsSync(WIN_CSC_PATH)) {
    const cachedTemplate = path.join(sandbox.binDir, '_node_stub_launcher.exe');
    if (!fs.existsSync(cachedTemplate)) {
      const csPath = path.join(sandbox.binDir, '_node_stub_launcher.cs');
      const csSource = `
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

class NodeStubLauncher {
  static string QuoteArg(string arg) {
    if (arg == null) return "\\"\\"";
    if (arg.Length == 0) return "\\"\\"";
    bool needsQuotes = false;
    foreach (char c in arg) {
      if (char.IsWhiteSpace(c) || c == '"') {
        needsQuotes = true;
        break;
      }
    }
    if (!needsQuotes) return arg;
    StringBuilder sb = new StringBuilder();
    sb.Append('"');
    int backslashes = 0;
    foreach (char c in arg) {
      if (c == '\\\\') {
        backslashes++;
      } else if (c == '"') {
        sb.Append('\\\\', backslashes * 2 + 1);
        sb.Append('"');
        backslashes = 0;
      } else {
        sb.Append('\\\\', backslashes);
        sb.Append(c);
        backslashes = 0;
      }
    }
    sb.Append('\\\\', backslashes * 2);
    sb.Append('"');
    return sb.ToString();
  }

  static int Main(string[] args) {
    string exePath = Assembly.GetExecutingAssembly().Location;
    string cfgPath = exePath + ".launcher.txt";
    string[] lines = File.ReadAllLines(cfgPath, Encoding.UTF8);
    string nodeExe = lines[0].Trim();
    string scriptPath = lines[1].Trim();

    StringBuilder argLine = new StringBuilder();
    argLine.Append(QuoteArg(scriptPath));
    foreach (string a in args) {
      argLine.Append(' ');
      argLine.Append(QuoteArg(a));
    }

    ProcessStartInfo psi = new ProcessStartInfo();
    psi.FileName = nodeExe;
    psi.Arguments = argLine.ToString();
    psi.UseShellExecute = false;
    // 必须为 false：若设为 true，Windows CREATE_NO_WINDOW 会截断子进程对父管道 stdout/stderr 句柄的继承
    psi.CreateNoWindow = false;

    using (Process child = Process.Start(psi)) {
      child.WaitForExit();
      return child.ExitCode;
    }
  }
}
`;
      fs.writeFileSync(csPath, csSource, 'utf8');
      execFileSync(
        WIN_CSC_PATH,
        ['/nologo', '/optimize+', `/out:${cachedTemplate}`, csPath],
        {
          env: buildIsolatedEnv(sandbox),
          stdio: 'pipe',
        },
      );
      fs.rmSync(csPath, { force: true });
    }
    fs.copyFileSync(cachedTemplate, targetExePath);
    return { launchedViaWrapper: true };
  }

  // 非 Windows 或缺失 csc.exe 时回退 .cmd/.sh
  const cmdContent =
    process.platform === 'win32'
      ? `@echo off\r\n"${process.execPath}" "${scriptPath}" %*\r\n`
      : `#!/usr/bin/env sh\nexec "${process.execPath}" "${scriptPath}" "$@"\n`;
  fs.writeFileSync(targetExePath, cmdContent, 'utf8');
  if (process.platform !== 'win32') {
    fs.chmodSync(targetExePath, 0o755);
  }
  return { launchedViaWrapper: false };
}

// ==================== Fake Mihomo 内核桩 ====================

export interface FakeMihomoForwardRecord {
  listenerName: string;
  proxyGroup: string;
  chain: string[];
  target: string;
  timestamp: number;
}

export interface FakeMihomoSnapshot {
  pid: number;
  workDir: string;
  configPath: string;
  rawYaml: string;
  config: Record<string, unknown>;
  selectedNodes: Record<string, string>;
  listeners: Array<{ name: string; type: string; listen: string; port?: number; proxy: string }>;
  forwards: FakeMihomoForwardRecord[];
  updatedAt: number;
}

export interface FakeMihomoOptions {
  /** 可执行文件名（默认 mihomo.exe，Windows 下生成原生启动器） */
  exeFileName?: string;
  /** 输出版本号（默认 v1.19.0-fake） */
  version?: string;
  /** 初始节点延迟覆盖表（null 表示测速超时） */
  initialDelays?: Record<string, number | null>;
}

export interface FakeMihomoHandle {
  readonly exePath: string;
  readonly scriptPath: string;
  readonly snapshotPath: string;
  readonly delaysPath: string;
  readSnapshot(): FakeMihomoSnapshot | null;
  setNodeDelays(delays: Record<string, number | null>): void;
  clearForwards(): void;
}

export function createFakeMihomoBinary(
  sandbox: E2ESandbox,
  opts?: FakeMihomoOptions,
): FakeMihomoHandle {
  const version = opts?.version ?? 'v1.19.0-fake';
  const defaultName = process.platform === 'win32' ? 'mihomo.exe' : 'mihomo';
  const exeFileName = opts?.exeFileName ?? defaultName;
  const exePath = path.join(sandbox.binDir, exeFileName);
  const scriptPath = path.join(sandbox.binDir, 'fake-mihomo.mjs');
  const snapshotPath = path.join(sandbox.logsDir, 'fake-mihomo-snapshot.json');
  const delaysPath = path.join(sandbox.logsDir, 'fake-mihomo-delays.json');
  const jsYamlUrl = resolveJsYamlModuleUrl();

  fs.writeFileSync(delaysPath, JSON.stringify(opts?.initialDelays ?? {}, null, 2), 'utf8');

  const scriptSource = `
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import yaml from ${JSON.stringify(jsYamlUrl)};

const VERSION = ${JSON.stringify(version)};
const SNAPSHOT_PATH = ${JSON.stringify(snapshotPath)};
const DELAYS_PATH = ${JSON.stringify(delaysPath)};
const INITIAL_PPID = process.ppid;

function writeFdSyncAll(fd, text) {
  const buf = Buffer.from(String(text), 'utf8');
  let offset = 0;
  while (offset < buf.length) {
    try {
      const written = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) break;
      offset += written;
    } catch (err) {
      if (err && (err.code === 'EAGAIN' || err.code === 'EWOULDBLOCK' || err.code === 'EINTR')) {
        continue;
      }
      throw err;
    }
  }
}

async function writeSyncOrFlushAndExit(fd, stream, text, code) {
  try {
    writeFdSyncAll(fd, text);
  } catch {
    await new Promise((resolve) => {
      stream.write(Buffer.from(String(text), 'utf8'), () => resolve());
    });
  }
  process.exit(code);
}

const rawArgs = process.argv.slice(2);
if (rawArgs.includes('-v') || rawArgs.includes('--version')) {
  await writeSyncOrFlushAndExit(1, process.stdout, \`Mihomo Meta \${VERSION} windows amd64\\n\`, 0);
}

let workDir = process.cwd();
let configPath = '';
let testOnly = false;

for (let i = 0; i < rawArgs.length; i += 1) {
  const arg = rawArgs[i];
  if (arg === '-d' && rawArgs[i + 1]) {
    workDir = path.resolve(rawArgs[++i]);
  } else if (arg === '-f' && rawArgs[i + 1]) {
    configPath = path.resolve(rawArgs[++i]);
  } else if (arg === '-t') {
    testOnly = true;
  }
}

if (!configPath) {
  const mihomoYaml = path.join(workDir, 'mihomo.yaml');
  const defaultYaml = path.join(workDir, 'config.yaml');
  configPath = fs.existsSync(mihomoYaml) ? mihomoYaml : defaultYaml;
}

function readDelaysMap() {
  try {
    if (fs.existsSync(DELAYS_PATH)) {
      return JSON.parse(fs.readFileSync(DELAYS_PATH, 'utf8'));
    }
  } catch {
    // 忽略瞬时读取冲突
  }
  return {};
}

function parseConfigText(rawYaml) {
  const parsed = yaml.load(rawYaml);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('YAML 配置解析为空或非对象');
  }
  return { rawYaml, config: parsed };
}

function parseConfigFile(targetPath) {
  const rawYaml = fs.readFileSync(targetPath, 'utf8');
  return parseConfigText(rawYaml);
}

let currentRawYaml = '';
let currentConfig = {};
const proxyByName = new Map();
const groupByName = new Map();
const selectedNodes = new Map();
const listenerServers = [];
const activeSockets = new Set();
const forwardRecords = [];

function writeSnapshot() {
  const listeners = Array.isArray(currentConfig.listeners)
    ? currentConfig.listeners
        .filter((l) => l && typeof l === 'object' && (l.listen !== undefined || l.port !== undefined))
        .map((l) => {
          let normalizedListen = String(l.listen ?? '');
          let resolvedPort = typeof l.port === 'number' ? l.port : undefined;
          try {
            const ep = resolveListenerEndpoint(l);
            normalizedListen = ep.normalizedListen;
            resolvedPort = ep.port;
          } catch {
            // 保留原始字段
          }
          return {
            name: String(l.name ?? normalizedListen),
            type: String(l.type ?? 'mixed'),
            listen: normalizedListen,
            ...(resolvedPort !== undefined ? { port: resolvedPort } : {}),
            proxy: String(l.proxy ?? 'DIRECT'),
          };
        })
    : [];
  const snap = {
    pid: process.pid,
    workDir,
    configPath,
    rawYaml: currentRawYaml,
    config: currentConfig,
    selectedNodes: Object.fromEntries(selectedNodes.entries()),
    listeners,
    forwards: forwardRecords.slice(-200),
    updatedAt: Date.now(),
  };
  fs.mkdirSync(path.dirname(SNAPSHOT_PATH), { recursive: true });
  fs.writeFileSync(SNAPSHOT_PATH, JSON.stringify(snap, null, 2), 'utf8');
}

function resolveChain(entryName, visited = new Set()) {
  if (!entryName || entryName === 'DIRECT') {
    return [];
  }
  if (visited.has(entryName)) {
    throw new Error(\`检测到代理循环依赖: \${entryName}\`);
  }
  visited.add(entryName);

  const group = groupByName.get(entryName);
  if (group) {
    const selected = selectedNodes.get(entryName) ?? (Array.isArray(group.proxies) ? group.proxies[0] : 'DIRECT');
    return resolveChain(selected, visited);
  }

  const node = proxyByName.get(entryName);
  if (!node) {
    throw new Error(\`未找到代理节点或策略组: \${entryName}\`);
  }

  const dialer = node['dialer-proxy'];
  if (typeof dialer === 'string' && dialer.trim()) {
    const preChain = resolveChain(dialer.trim(), visited);
    return [...preChain, node];
  }
  return [node];
}

function connectSocket(host, port, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port });
    activeSockets.add(sock);
    sock.once('close', () => activeSockets.delete(sock));
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(\`连接代理 \${host}:\${port} 超时\`));
    }, timeoutMs);
    const onError = (err) => {
      clearTimeout(timer);
      reject(err);
    };
    sock.once('error', onError);
    sock.once('connect', () => {
      clearTimeout(timer);
      sock.removeListener('error', onError);
      // 挂载连接后兜底 error 监听，防止微任务切换间隙出现 Unhandled 'error' event
      const guard = (err) => {
        sock.__lastTunnelError = err;
      };
      sock.__tunnelGuardError = guard;
      sock.on('error', guard);
      resolve(sock);
    });
  });
}

function readExactOrLine(sock, initialBuf = Buffer.alloc(0)) {
  let pendingBuf = initialBuf && initialBuf.length > 0 ? Buffer.from(initialBuf) : Buffer.alloc(0);
  let sockClosed = sock.destroyed;
  let sockErr = sock.__lastTunnelError ?? null;
  let activeWaiter = null;

  const onData = (chunk) => {
    pendingBuf = Buffer.concat([pendingBuf, chunk]);
    if (activeWaiter) {
      activeWaiter.check();
    }
  };
  const onError = (err) => {
    sockErr = err;
    if (activeWaiter) {
      activeWaiter.fail(err);
    }
  };
  const onClose = () => {
    sockClosed = true;
    if (activeWaiter) {
      activeWaiter.fail(new Error('代理握手期间对端关闭连接'));
    }
  };

  sock.on('data', onData);
  sock.on('error', onError);
  sock.on('close', onClose);
  sock.resume();

  const detach = () => {
    sock.pause();
    sock.removeListener('data', onData);
    sock.removeListener('error', onError);
    sock.removeListener('close', onClose);
  };

  return {
    readBytes(exactBytes, timeoutMs = 5000) {
      if (exactBytes <= 0) {
        return Promise.resolve(Buffer.alloc(0));
      }
      if (pendingBuf.length >= exactBytes) {
        const out = pendingBuf.subarray(0, exactBytes);
        pendingBuf = pendingBuf.subarray(exactBytes);
        return Promise.resolve(out);
      }
      if (sockErr) return Promise.reject(sockErr);
      if (sockClosed) return Promise.reject(new Error('代理握手期间对端关闭连接'));

      return new Promise((resolve, reject) => {
        const cleanup = () => {
          clearTimeout(timer);
          if (activeWaiter === waiter) activeWaiter = null;
        };
        const timer = setTimeout(() => {
          cleanup();
          reject(new Error('读取代理握手响应超时'));
        }, timeoutMs);
        const waiter = {
          check() {
            if (pendingBuf.length >= exactBytes) {
              cleanup();
              const out = pendingBuf.subarray(0, exactBytes);
              pendingBuf = pendingBuf.subarray(exactBytes);
              resolve(out);
            }
          },
          fail(err) {
            cleanup();
            reject(err);
          },
        };
        activeWaiter = waiter;
      });
    },
    readHttpHeader(timeoutMs = 5000) {
      const tryMatch = () => {
        const idx = pendingBuf.indexOf('\\r\\n\\r\\n');
        if (idx !== -1) {
          const header = pendingBuf.subarray(0, idx).toString('utf8');
          pendingBuf = pendingBuf.subarray(idx + 4);
          return header;
        }
        return null;
      };

      const immediate = tryMatch();
      if (immediate !== null) {
        return Promise.resolve(immediate);
      }
      if (sockErr) return Promise.reject(sockErr);
      if (sockClosed) return Promise.reject(new Error('HTTP 握手期间对端关闭'));

      return new Promise((resolve, reject) => {
        const cleanup = () => {
          clearTimeout(timer);
          if (activeWaiter === waiter) activeWaiter = null;
        };
        const timer = setTimeout(() => {
          cleanup();
          reject(new Error('读取 HTTP 头部超时'));
        }, timeoutMs);
        const waiter = {
          check() {
            const matched = tryMatch();
            if (matched !== null) {
              cleanup();
              resolve(matched);
            }
          },
          fail(err) {
            cleanup();
            reject(err);
          },
        };
        activeWaiter = waiter;
      });
    },
    drainPending() {
      detach();
      const rest = pendingBuf;
      pendingBuf = Buffer.alloc(0);
      return rest;
    },
  };
}

function formatHostForAuthority(host) {
  return host.includes(':') && !host.startsWith('[') ? \`[\${host}]\` : host;
}

function parsePortToken(portText) {
  const trimmed = String(portText ?? '').trim();
  if (!/^\\d+$/.test(trimmed)) {
    return { port: NaN, valid: false };
  }
  const num = Number(trimmed);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    return { port: NaN, valid: false };
  }
  return { port: num, valid: true };
}

function parseAuthorityHostPort(authority, defaultPort) {
  const raw = String(authority ?? '').trim();
  if (!raw) {
    return { host: '', port: defaultPort, hasPort: false, invalidPort: false };
  }
  if (raw.startsWith('[')) {
    const endIdx = raw.indexOf(']');
    if (endIdx !== -1) {
      const host = raw.slice(1, endIdx);
      const rest = raw.slice(endIdx + 1);
      if (rest.startsWith(':')) {
        const parsedPort = parsePortToken(rest.slice(1));
        return {
          host,
          port: parsedPort.valid ? parsedPort.port : defaultPort,
          hasPort: true,
          invalidPort: !parsedPort.valid,
        };
      }
      if (rest === '') {
        return { host, port: defaultPort, hasPort: false, invalidPort: false };
      }
      return { host, port: defaultPort, hasPort: true, invalidPort: true };
    }
    return { host: raw, port: defaultPort, hasPort: true, invalidPort: true };
  }
  if (!raw.startsWith('[') && net.isIPv6(raw)) {
    return { host: raw, port: defaultPort, hasPort: false, invalidPort: false };
  }
  const idx = raw.lastIndexOf(':');
  if (idx > -1) {
    const parsedPort = parsePortToken(raw.slice(idx + 1));
    return {
      host: raw.slice(0, idx),
      port: parsedPort.valid ? parsedPort.port : defaultPort,
      hasPort: true,
      invalidPort: !parsedPort.valid,
    };
  }
  return { host: raw, port: defaultPort, hasPort: false, invalidPort: false };
}

async function handshakeThroughProxy(sock, node, targetHost, targetPort, initialBuf = Buffer.alloc(0)) {
  const reader = readExactOrLine(sock, initialBuf);
  const proto = String(node.type ?? 'socks5').toLowerCase();

  try {
    if (proto === 'http') {
      const authHeader = node.username
        ? \`Proxy-Authorization: Basic \${Buffer.from(\`\${node.username}:\${node.password ?? ''}\`, 'utf8').toString('base64')}\\r\\n\`
        : '';
      const authorityHost = formatHostForAuthority(targetHost);
      sock.write(
        \`CONNECT \${authorityHost}:\${targetPort} HTTP/1.1\\r\\nHost: \${authorityHost}:\${targetPort}\\r\\n\${authHeader}\\r\\n\`,
      );
      const header = await reader.readHttpHeader();
      if (!/HTTP\\/1\\.[01]\\s+200\\b/i.test(header)) {
        throw new Error(\`HTTP 代理 CONNECT 握手被拒: \${header.split('\\r\\n')[0]}\`);
      }
      return reader.drainPending();
    }

    // 默认按 SOCKS5 协议握手（含无认证与用户名密码认证）
    const hasAuth = Boolean(node.username);
    sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    const greetingResp = await reader.readBytes(2);
    if (greetingResp[0] !== 0x05 || greetingResp[1] === 0xff) {
      throw new Error(\`SOCKS5 认证方式协商失败: \${greetingResp[1]}\`);
    }
    if (greetingResp[1] === 0x02) {
      const uBuf = Buffer.from(String(node.username ?? ''), 'utf8');
      const pBuf = Buffer.from(String(node.password ?? ''), 'utf8');
      const authPkt = Buffer.concat([
        Buffer.from([0x01, uBuf.length]),
        uBuf,
        Buffer.from([pBuf.length]),
        pBuf,
      ]);
      sock.write(authPkt);
      const authResp = await reader.readBytes(2);
      if (authResp[1] !== 0x00) {
        throw new Error('SOCKS5 用户名或密码认证失败');
      }
    }

    const hostBuf = Buffer.from(targetHost, 'utf8');
    const reqPkt = Buffer.alloc(4 + 1 + hostBuf.length + 2);
    reqPkt[0] = 0x05;
    reqPkt[1] = 0x01;
    reqPkt[2] = 0x00;
    reqPkt[3] = 0x03;
    reqPkt[4] = hostBuf.length;
    hostBuf.copy(reqPkt, 5);
    reqPkt.writeUInt16BE(Number(targetPort), 5 + hostBuf.length);
    sock.write(reqPkt);

    const connHead = await reader.readBytes(4);
    if (connHead[1] !== 0x00) {
      throw new Error(\`SOCKS5 CONNECT 目标失败: code=\${connHead[1]}\`);
    }
    const respAtyp = connHead[3];
    if (respAtyp === 0x01) {
      await reader.readBytes(6);
    } else if (respAtyp === 0x03) {
      const lenBuf = await reader.readBytes(1);
      await reader.readBytes(lenBuf[0] + 2);
    } else if (respAtyp === 0x04) {
      await reader.readBytes(18);
    } else {
      throw new Error(\`SOCKS5 CONNECT 回复未知 ATYP: \${respAtyp}\`);
    }
    return reader.drainPending();
  } catch (err) {
    reader.drainPending();
    throw err;
  }
}

async function openChainTunnel(chain, targetHost, targetPort) {
  if (chain.length === 0) {
    const directSock = await connectSocket(targetHost, targetPort);
    return { sock: directSock, leftover: Buffer.alloc(0) };
  }

  const first = chain[0];
  const sock = await connectSocket(String(first.server), Number(first.port));
  let leftover = Buffer.alloc(0);

  try {
    for (let i = 0; i < chain.length; i += 1) {
      if (sock.__lastTunnelError || sock.destroyed) {
        throw sock.__lastTunnelError ?? new Error('上游代理连接已关闭');
      }
      const hop = chain[i];
      const nextTargetHost = i < chain.length - 1 ? String(chain[i + 1].server) : targetHost;
      const nextTargetPort = i < chain.length - 1 ? Number(chain[i + 1].port) : Number(targetPort);
      leftover = await handshakeThroughProxy(sock, hop, nextTargetHost, nextTargetPort, leftover);
    }
    return { sock, leftover };
  } catch (err) {
    sock.destroy();
    throw err;
  }
}

function parseListenAddress(listenStr) {
  return parseAuthorityHostPort(listenStr, 0);
}

function resolveListenerEndpoint(l) {
  const listenStr = l.listen !== undefined && l.listen !== null ? String(l.listen).trim() : '';
  const parsed = listenStr
    ? parseListenAddress(listenStr)
    : { host: '127.0.0.1', port: 0, hasPort: false, invalidPort: false };
  if (parsed.invalidPort) {
    throw new Error(
      \`listener \${String((l.name ?? listenStr) || '(unnamed)')} 的 listen 包含无效端口: \${listenStr}\`,
    );
  }
  const host = parsed.host || '127.0.0.1';
  const hasExplicitPort =
    l.port !== undefined && l.port !== null && String(l.port).trim() !== '';
  const explicitPort = hasExplicitPort ? Number(l.port) : NaN;
  const port = parsed.hasPort ? parsed.port : explicitPort;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      \`listener \${String((l.name ?? listenStr) || '(unnamed)')} 缺少有效监听端口\`,
    );
  }
  return {
    host,
    port,
    normalizedListen: \`\${formatHostForAuthority(host)}:\${port}\`,
  };
}

function createMixedHttpServer(listenerMeta) {
  const httpServer = http.createServer(async (req, res) => {
    req.pause();

    const hostHeader = String(req.headers.host ?? '');
    let parsed;
    try {
      const rawUrl = String(req.url ?? '/');
      if (/^https?:\\/\\//i.test(rawUrl)) {
        parsed = new URL(rawUrl);
      } else {
        parsed = new URL(rawUrl, \`http://\${hostHeader || '127.0.0.1'}\`);
      }
    } catch {
      res.statusCode = 400;
      res.end('Bad Request');
      return;
    }

    const rawHostname = parsed.hostname;
    const targetHost =
      rawHostname.startsWith('[') && rawHostname.endsWith(']')
        ? rawHostname.slice(1, -1)
        : rawHostname;
    const targetPort = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));

    let chain;
    try {
      chain = resolveChain(listenerMeta.proxy);
    } catch (err) {
      res.statusCode = 502;
      res.end(\`Bad Gateway: \${err instanceof Error ? err.message : String(err)}\`);
      return;
    }

    forwardRecords.push({
      listenerName: listenerMeta.name,
      proxyGroup: listenerMeta.proxy,
      chain: chain.map((n) => String(n.name)),
      target: \`\${targetHost}:\${targetPort}\`,
      timestamp: Date.now(),
    });
    writeSnapshot();

    let clientClosed = false;
    let upstreamSock = null;
    let oneShotAgent = null;
    let proxyReq = null;
    const cleanupUpstream = () => {
      if (oneShotAgent) {
        try {
          oneShotAgent.destroy();
        } catch {
          // 忽略重复销毁异常
        }
        oneShotAgent = null;
      }
      if (upstreamSock && !upstreamSock.destroyed) {
        upstreamSock.destroy();
      }
    };
    const onClientAbort = () => {
      clientClosed = true;
      if (proxyReq && !proxyReq.destroyed) {
        proxyReq.destroy();
      }
      cleanupUpstream();
    };
    req.on('aborted', onClientAbort);
    req.on('close', () => {
      if (!req.complete) {
        onClientAbort();
      }
    });
    res.on('error', onClientAbort);
    res.on('close', () => {
      if (!res.writableFinished) {
        onClientAbort();
      }
    });
    if ((req.destroyed && !req.complete) || res.destroyed) {
      clientClosed = true;
      return;
    }

    let tunnel;
    try {
      tunnel = await openChainTunnel(chain, targetHost, targetPort);
    } catch {
      cleanupUpstream();
      if (!clientClosed && !res.destroyed && !res.writableEnded) {
        if (req.socket && !req.socket.destroyed) {
          req.socket.destroy();
        }
        res.destroy();
      }
      return;
    }

    try {
      upstreamSock = tunnel.sock;
      const onUpstreamGuard = (err) => {
        if (proxyReq && !proxyReq.destroyed) {
          proxyReq.destroy(err);
        }
        cleanupUpstream();
      };
      upstreamSock.on('error', onUpstreamGuard);
      if (upstreamSock.__tunnelGuardError) {
        upstreamSock.removeListener('error', upstreamSock.__tunnelGuardError);
        delete upstreamSock.__tunnelGuardError;
      }
      if (upstreamSock.__lastTunnelError || upstreamSock.destroyed) {
        throw upstreamSock.__lastTunnelError ?? new Error('上游隧道连接已关闭');
      }
      if (clientClosed || res.destroyed || res.writableEnded) {
        cleanupUpstream();
        return;
      }

      upstreamSock.pause();
      if (tunnel.leftover && tunnel.leftover.length > 0) {
        upstreamSock.unshift(tunnel.leftover);
      }

      oneShotAgent = new http.Agent({ keepAlive: false });
      oneShotAgent.createConnection = () => upstreamSock;

      const forwardHeaders = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        const lk = k.toLowerCase();
        if (
          lk === 'proxy-connection' ||
          lk === 'proxy-authorization' ||
          lk === 'connection' ||
          lk === 'keep-alive'
        ) {
          continue;
        }
        forwardHeaders[k] = v;
      }
      forwardHeaders.connection = 'close';

      proxyReq = http.request(
        {
          agent: oneShotAgent,
          hostname: targetHost,
          port: targetPort,
          path: \`\${parsed.pathname}\${parsed.search}\`,
          method: req.method,
          headers: forwardHeaders,
        },
        (proxyRes) => {
          res.statusCode = proxyRes.statusCode ?? 200;
          if (proxyRes.statusMessage) {
            res.statusMessage = proxyRes.statusMessage;
          }
          for (const [k, v] of Object.entries(proxyRes.headers)) {
            if (v === undefined) continue;
            const lk = k.toLowerCase();
            if (lk === 'connection' || lk === 'keep-alive') continue;
            res.setHeader(k, v);
          }
          res.flushHeaders?.();
          proxyRes.on('end', () => {
            cleanupUpstream();
          });
          proxyRes.on('error', () => {
            cleanupUpstream();
            if (!res.destroyed) res.destroy();
          });
          proxyRes.pipe(res);
        },
      );

      proxyReq.on('error', (err) => {
        cleanupUpstream();
        if (!clientClosed && !res.destroyed && !res.writableEnded) {
          if (!res.headersSent) {
            res.statusCode = 502;
            res.end(\`Bad Gateway: \${err.message}\`);
          } else {
            res.destroy();
          }
        }
      });

      proxyReq.on('socket', (sock) => {
        sock.resume();
      });
      if (proxyReq.socket) {
        proxyReq.socket.resume();
      }
      req.pipe(proxyReq);
    } catch (err) {
      cleanupUpstream();
      if (!clientClosed && !res.destroyed && !res.writableEnded) {
        if (!res.headersSent) {
          res.statusCode = 502;
          res.end(\`Bad Gateway: \${err instanceof Error ? err.message : String(err)}\`);
        } else {
          res.destroy();
        }
      }
    }
  });

  httpServer.on('connect', async (req, clientSocket, head) => {
    activeSockets.add(clientSocket);
    let clientClosed = false;
    clientSocket.once('close', () => {
      clientClosed = true;
      activeSockets.delete(clientSocket);
    });
    if (clientSocket.destroyed) {
      return;
    }
    try {
      const { host: targetHost, port: targetPort } = parseAuthorityHostPort(String(req.url ?? ''), 443);
      const chain = resolveChain(listenerMeta.proxy);
      forwardRecords.push({
        listenerName: listenerMeta.name,
        proxyGroup: listenerMeta.proxy,
        chain: chain.map((n) => String(n.name)),
        target: \`\${targetHost}:\${targetPort}\`,
        timestamp: Date.now(),
      });
      writeSnapshot();

      const { sock: upstreamSock, leftover } = await openChainTunnel(chain, targetHost, targetPort);
      const cleanupBoth = () => {
        if (!clientSocket.destroyed) clientSocket.destroy();
        if (!upstreamSock.destroyed) upstreamSock.destroy();
      };
      upstreamSock.on('error', cleanupBoth);
      if (upstreamSock.__tunnelGuardError) {
        upstreamSock.removeListener('error', upstreamSock.__tunnelGuardError);
        delete upstreamSock.__tunnelGuardError;
      }
      if (upstreamSock.__lastTunnelError || upstreamSock.destroyed || clientClosed || clientSocket.destroyed) {
        cleanupBoth();
        return;
      }
      clientSocket.write('HTTP/1.1 200 Connection Established\\r\\n\\r\\n');
      if (head && head.length > 0) upstreamSock.write(head);
      if (leftover.length > 0) clientSocket.write(leftover);
      clientSocket.pipe(upstreamSock);
      upstreamSock.pipe(clientSocket);
      clientSocket.on('error', cleanupBoth);
      clientSocket.on('close', cleanupBoth);
      upstreamSock.on('close', (hadError) => {
        if (hadError || !upstreamSock.readableEnded) {
          cleanupBoth();
        } else if (!clientSocket.writableEnded) {
          clientSocket.end();
        }
      });
    } catch {
      clientSocket.destroy();
    }
  });

  httpServer.on('clientError', (_err, socket) => {
    if (socket.writable) {
      socket.end('HTTP/1.1 400 Bad Request\\r\\n\\r\\n');
    } else {
      socket.destroy();
    }
  });

  return httpServer;
}

function handleMixedConnection(clientSocket, listenerMeta, httpServer) {
  activeSockets.add(clientSocket);
  let clientClosed = false;
  clientSocket.once('close', () => {
    clientClosed = true;
    activeSockets.delete(clientSocket);
  });

  clientSocket.once('data', async (firstChunk) => {
    let reader = null;
    try {
      if (firstChunk[0] !== 0x05) {
        clientSocket.pause();
        clientSocket.unshift(firstChunk);
        httpServer.emit('connection', clientSocket);
        clientSocket.resume();
        return;
      }

      reader = readExactOrLine(clientSocket, firstChunk);
      const greetHead = await reader.readBytes(2);
      const nMethods = greetHead[1];
      const methods = await reader.readBytes(nMethods);
      if (nMethods === 0 || !methods.includes(0x00)) {
        clientSocket.write(Buffer.from([0x05, 0xff]));
        reader.drainPending();
        clientSocket.destroy();
        return;
      }
      clientSocket.write(Buffer.from([0x05, 0x00]));

      const reqHeader = await reader.readBytes(4);
      const cmd = reqHeader[1];
      const atyp = reqHeader[3];
      if (cmd !== 0x01) {
        clientSocket.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        reader.drainPending();
        clientSocket.destroy();
        return;
      }

      let targetHost = '';
      let targetPort = 0;

      if (atyp === 0x01) {
        const addrPort = await reader.readBytes(6);
        targetHost = \`\${addrPort[0]}.\${addrPort[1]}.\${addrPort[2]}.\${addrPort[3]}\`;
        targetPort = addrPort.readUInt16BE(4);
      } else if (atyp === 0x03) {
        const lenBuf = await reader.readBytes(1);
        const dLen = lenBuf[0];
        const addrPort = await reader.readBytes(dLen + 2);
        targetHost = addrPort.subarray(0, dLen).toString('utf8');
        targetPort = addrPort.readUInt16BE(dLen);
      } else if (atyp === 0x04) {
        const addrPort = await reader.readBytes(18);
        const groups = [];
        for (let i = 0; i < 16; i += 2) {
          groups.push(addrPort.readUInt16BE(i).toString(16));
        }
        targetHost = groups.join(':');
        targetPort = addrPort.readUInt16BE(16);
      } else {
        clientSocket.write(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        reader.drainPending();
        clientSocket.destroy();
        return;
      }

      const tail = reader.drainPending();
      reader = null;
      clientSocket.pause();

      if (clientClosed || clientSocket.destroyed) {
        return;
      }

      const chain = resolveChain(listenerMeta.proxy);
      forwardRecords.push({
        listenerName: listenerMeta.name,
        proxyGroup: listenerMeta.proxy,
        chain: chain.map((n) => String(n.name)),
        target: \`\${targetHost}:\${targetPort}\`,
        timestamp: Date.now(),
      });
      writeSnapshot();

      const { sock: upstreamSock, leftover } = await openChainTunnel(chain, targetHost, targetPort);
      const cleanupBoth = () => {
        if (!clientSocket.destroyed) clientSocket.destroy();
        if (!upstreamSock.destroyed) upstreamSock.destroy();
      };
      upstreamSock.on('error', cleanupBoth);
      if (upstreamSock.__tunnelGuardError) {
        upstreamSock.removeListener('error', upstreamSock.__tunnelGuardError);
        delete upstreamSock.__tunnelGuardError;
      }
      if (upstreamSock.__lastTunnelError || upstreamSock.destroyed || clientClosed || clientSocket.destroyed) {
        cleanupBoth();
        return;
      }
      clientSocket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      if (tail.length > 0) upstreamSock.write(tail);
      if (leftover.length > 0) clientSocket.write(leftover);
      clientSocket.pipe(upstreamSock);
      upstreamSock.pipe(clientSocket);
      clientSocket.resume();
      clientSocket.on('error', cleanupBoth);
      clientSocket.on('close', cleanupBoth);
      upstreamSock.on('close', (hadError) => {
        if (hadError || !upstreamSock.readableEnded) {
          cleanupBoth();
        } else if (!clientSocket.writableEnded) {
          clientSocket.end();
        }
      });
    } catch {
      if (reader) {
        reader.drainPending();
      }
      clientSocket.destroy();
    }
  });
  clientSocket.on('error', () => clientSocket.destroy());
}

async function closeServerList(servers) {
  await Promise.all(
    servers.map(
      ({ netServer, httpServer }) =>
        new Promise((resolve) => {
          try {
            httpServer.closeAllConnections?.();
          } catch {
            // 忽略连接关闭异常
          }
          httpServer.close(() => {
            netServer.close(() => resolve());
          });
        }),
    ),
  );
}

async function closeListeners() {
  for (const s of activeSockets) {
    s.destroy();
  }
  activeSockets.clear();
  await closeServerList(listenerServers);
  listenerServers.length = 0;
}

async function bindMixedListener(host, port, meta) {
  const httpServer = createMixedHttpServer(meta);
  const srv = net.createServer((sock) => handleMixedConnection(sock, meta, httpServer));
  try {
    await new Promise((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(port, host, () => {
        srv.removeListener('error', reject);
        resolve();
      });
    });
  } catch (err) {
    try {
      httpServer.close();
    } catch {
      // 忽略关闭异常
    }
    try {
      srv.close();
    } catch {
      // 忽略关闭异常
    }
    throw err;
  }
  return { netServer: srv, httpServer, host, port, meta };
}

async function applyParsedConfig(rawYaml, config) {
  const rawListeners = Array.isArray(config.listeners) ? config.listeners : [];
  const preparedListeners = [];
  const seenEndpoints = new Set();
  for (const l of rawListeners) {
    if (!l || typeof l !== 'object') continue;
    if (l.listen === undefined && l.port === undefined) continue;
    const { host, port, normalizedListen } = resolveListenerEndpoint(l);
    const endpointKey = \`\${host.toLowerCase()}|\${port}\`;
    if (seenEndpoints.has(endpointKey)) {
      throw new Error(\`存在重复的 listener 监听端点: \${normalizedListen}\`);
    }
    seenEndpoints.add(endpointKey);
    preparedListeners.push({
      host,
      port,
      meta: {
        name: String(l.name ?? normalizedListen),
        type: String(l.type ?? 'mixed'),
        listen: normalizedListen,
        port,
        proxy: String(l.proxy ?? 'DIRECT'),
      },
    });
  }

  // 保存热重载前的完整快照，以便新监听绑定失败时原子回滚恢复旧监听与状态
  const prevRawYaml = currentRawYaml;
  const prevConfig = currentConfig;
  const prevProxyByName = new Map(proxyByName);
  const prevGroupByName = new Map(groupByName);
  const prevSelectedNodes = new Map(selectedNodes);
  const prevListeners = listenerServers.map((s) => ({
    host: s.host,
    port: s.port,
    meta: s.meta,
  }));

  await closeListeners();

  const newlyBound = [];
  try {
    for (const item of preparedListeners) {
      const bound = await bindMixedListener(item.host, item.port, item.meta);
      newlyBound.push(bound);
    }
  } catch (err) {
    await closeServerList(newlyBound);
    currentRawYaml = prevRawYaml;
    currentConfig = prevConfig;
    proxyByName.clear();
    for (const [k, v] of prevProxyByName.entries()) proxyByName.set(k, v);
    groupByName.clear();
    for (const [k, v] of prevGroupByName.entries()) groupByName.set(k, v);
    selectedNodes.clear();
    for (const [k, v] of prevSelectedNodes.entries()) selectedNodes.set(k, v);

    const restored = [];
    try {
      for (const item of prevListeners) {
        const bound = await bindMixedListener(item.host, item.port, item.meta);
        restored.push(bound);
      }
      listenerServers.push(...restored);
      if (prevRawYaml || prevListeners.length > 0) {
        writeSnapshot();
      }
    } catch {
      await closeServerList(restored);
    }
    throw err;
  }

  listenerServers.push(...newlyBound);
  currentRawYaml = rawYaml;
  currentConfig = config;
  proxyByName.clear();
  groupByName.clear();

  const proxies = Array.isArray(config.proxies) ? config.proxies : [];
  for (const p of proxies) {
    if (p && typeof p === 'object' && p.name) {
      proxyByName.set(String(p.name), p);
    }
  }

  const groups = Array.isArray(config['proxy-groups']) ? config['proxy-groups'] : [];
  for (const g of groups) {
    if (g && typeof g === 'object' && g.name) {
      const gName = String(g.name);
      groupByName.set(gName, g);
      const prev = selectedNodes.get(gName);
      const all = Array.isArray(g.proxies) ? g.proxies.map(String) : [];
      if (!prev || (all.length > 0 && !all.includes(prev))) {
        selectedNodes.set(gName, all[0] ?? 'DIRECT');
      }
    }
  }

  writeSnapshot();
}

async function applyConfig(targetPath) {
  const { rawYaml, config } = parseConfigFile(targetPath);
  await applyParsedConfig(rawYaml, config);
}

async function applyConfigText(rawYaml) {
  const { rawYaml: text, config } = parseConfigText(rawYaml);
  await applyParsedConfig(text, config);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('error', reject);
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text.trim()) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new Error('请求体 JSON 必须为对象'));
          return;
        }
        resolve(parsed);
      } catch (err) {
        reject(new Error(\`非法 JSON 请求体: \${err instanceof Error ? err.message : String(err)}\`));
      }
    });
  });
}

async function main() {
  if (!fs.existsSync(configPath)) {
    throw new Error(\`未找到 Mihomo 配置文件: \${configPath}\`);
  }

  if (testOnly) {
    parseConfigFile(configPath);
    await writeSyncOrFlushAndExit(1, process.stdout, 'configuration file test is successful\\n', 0);
  }

  await applyConfig(configPath);

  const controllerAddr = String(currentConfig['external-controller'] ?? '127.0.0.1:9090');
  const { host: apiHost, port: apiPort } = parseListenAddress(controllerAddr);

  const apiServer = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url ?? '/', \`http://\${formatHostForAuthority(apiHost)}:\${apiPort}\`);
    const pathname = decodeURIComponent(urlObj.pathname);

    if (currentConfig.secret) {
      const auth = String(req.headers.authorization ?? '');
      if (auth !== \`Bearer \${currentConfig.secret}\`) {
        res.statusCode = 401;
        res.end(JSON.stringify({ message: 'Unauthorized' }));
        return;
      }
    }

    if (req.method === 'GET' && pathname === '/version') {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ version: VERSION, meta: true, premium: true }));
      return;
    }

    if (req.method === 'GET' && pathname === '/configs') {
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          mode: currentConfig.mode ?? 'rule',
          'allow-lan': false,
          'external-controller': controllerAddr,
        }),
      );
      return;
    }

    if (req.method === 'PUT' && pathname === '/configs') {
      try {
        const body = await readJsonBody(req);
        if (typeof body.payload === 'string' && body.payload.length > 0) {
          await applyConfigText(body.payload);
          if (typeof body.path === 'string' && body.path) {
            const resolved = path.resolve(body.path);
            if (resolved !== configPath) {
              configPath = resolved;
              writeSnapshot();
            }
          }
        } else {
          const nextPath =
            typeof body.path === 'string' && body.path ? path.resolve(body.path) : configPath;
          await applyConfig(nextPath);
          if (nextPath !== configPath) {
            configPath = nextPath;
            writeSnapshot();
          }
        }
        res.statusCode = 204;
        res.end();
      } catch (err) {
        res.statusCode = 400;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ message: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    if (req.method === 'PATCH' && pathname === '/configs') {
      try {
        const body = await readJsonBody(req);
        if (typeof body.payload === 'string' && body.payload.length > 0) {
          await applyConfigText(body.payload);
          if (typeof body.path === 'string' && body.path) {
            const resolved = path.resolve(body.path);
            if (resolved !== configPath) {
              configPath = resolved;
              writeSnapshot();
            }
          }
        } else if (typeof body.path === 'string' && body.path) {
          const nextPath = path.resolve(body.path);
          await applyConfig(nextPath);
          if (nextPath !== configPath) {
            configPath = nextPath;
            writeSnapshot();
          }
        } else if (body && typeof body === 'object') {
          Object.assign(currentConfig, body);
          writeSnapshot();
        }
        res.statusCode = 204;
        res.end();
      } catch (err) {
        res.statusCode = 400;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ message: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    if (req.method === 'GET' && pathname === '/proxies') {
      const proxiesObj = {};
      for (const [name, p] of proxyByName.entries()) {
        proxiesObj[name] = { name, type: p.type, udp: Boolean(p.udp), history: [] };
      }
      for (const [name, g] of groupByName.entries()) {
        proxiesObj[name] = {
          name,
          type: 'Selector',
          now: selectedNodes.get(name) ?? '',
          all: Array.isArray(g.proxies) ? g.proxies : [],
          history: [],
        };
      }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ proxies: proxiesObj }));
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/proxies/') && !pathname.endsWith('/delay')) {
      const targetName = pathname.slice('/proxies/'.length);
      if (groupByName.has(targetName)) {
        const g = groupByName.get(targetName);
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            name: targetName,
            type: 'Selector',
            now: selectedNodes.get(targetName) ?? '',
            all: Array.isArray(g.proxies) ? g.proxies : [],
            history: [],
          }),
        );
        return;
      }
      if (proxyByName.has(targetName)) {
        const p = proxyByName.get(targetName);
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            name: targetName,
            type: p.type,
            udp: Boolean(p.udp),
            history: [],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ message: 'Proxy not found' }));
      return;
    }

    if (req.method === 'PUT' && pathname.startsWith('/proxies/')) {
      const groupName = pathname.slice('/proxies/'.length);
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        res.statusCode = 400;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ message: err instanceof Error ? err.message : String(err) }));
        return;
      }
      const targetName = String(body.name ?? '');
      const group = groupByName.get(groupName);
      if (!group) {
        res.statusCode = 404;
        res.end(JSON.stringify({ message: 'Proxy group not found' }));
        return;
      }
      const all = Array.isArray(group.proxies) ? group.proxies.map(String) : [];
      if (all.length > 0 && !all.includes(targetName)) {
        res.statusCode = 400;
        res.end(JSON.stringify({ message: 'Target node not in group' }));
        return;
      }
      selectedNodes.set(groupName, targetName);
      writeSnapshot();
      res.statusCode = 204;
      res.end();
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/proxies/') && pathname.endsWith('/delay')) {
      const nodeName = pathname.slice('/proxies/'.length, -'/delay'.length);
      const delaysMap = readDelaysMap();
      if (Object.prototype.hasOwnProperty.call(delaysMap, nodeName)) {
        const val = delaysMap[nodeName];
        if (val === null || val === undefined || val < 0) {
          res.statusCode = 504;
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ message: 'An error occurred in the delay test' }));
          return;
        }
        await new Promise((r) => setTimeout(r, Math.min(Number(val), 200)));
        res.statusCode = 200;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ delay: Number(val) }));
        return;
      }

      const testUrl = urlObj.searchParams.get('url') || 'http://www.gstatic.com/generate_204';
      const timeoutMs = Number(urlObj.searchParams.get('timeout') || 5000);
      const startedAt = Date.now();
      try {
        const chain = resolveChain(nodeName);
        const parsedTest = new URL(testUrl);
        const tHost = parsedTest.hostname;
        const tPort = Number(parsedTest.port || (parsedTest.protocol === 'https:' ? 443 : 80));
        const { sock, leftover } = await openChainTunnel(chain, tHost, tPort);
        await new Promise((resolve, reject) => {
          let settled = false;
          const finish = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (err) reject(err);
            else resolve();
          };
          const timer = setTimeout(() => {
            sock.destroy();
            finish(new Error('Delay test timeout'));
          }, timeoutMs);
          sock.on('error', (err) => {
            finish(err);
          });
          if (sock.__tunnelGuardError) {
            sock.removeListener('error', sock.__tunnelGuardError);
            delete sock.__tunnelGuardError;
          }
          if (sock.__lastTunnelError || sock.destroyed) {
            finish(sock.__lastTunnelError ?? new Error('上游测速连接已关闭'));
            return;
          }
          if (leftover && leftover.length > 0) {
            sock.unshift(leftover);
          }
          sock.write(\`GET \${parsedTest.pathname}\${parsedTest.search} HTTP/1.1\\r\\nHost: \${parsedTest.host}\\r\\nConnection: close\\r\\n\\r\\n\`);
          sock.once('data', () => {
            sock.destroy();
            finish();
          });
          sock.resume();
        });
        const delay = Math.max(1, Date.now() - startedAt);
        res.statusCode = 200;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ delay }));
      } catch (err) {
        res.statusCode = 504;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ message: err instanceof Error ? err.message : 'Delay test error' }));
      }
      return;
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ message: 'Not Found' }));
  });

  await new Promise((resolve, reject) => {
    apiServer.once('error', reject);
    apiServer.listen(apiPort, apiHost, () => {
      apiServer.removeListener('error', reject);
      resolve();
    });
  });

  process.stdout.write(\`RESTful API listening at: \${formatHostForAuthority(apiHost)}:\${apiPort}\\n\`);

  const shutdown = async () => {
    await closeListeners();
    try {
      apiServer.closeAllConnections?.();
    } catch {
      // 忽略关闭异常
    }
    await new Promise((resolve) => apiServer.close(() => resolve()));
    process.exit(0);
  };
  process.on('SIGTERM', () => void shutdown());
  process.on('SIGINT', () => void shutdown());

  // 守护：若外层原生 .exe 启动器被直接杀掉，200ms 内自毁释放端口
  const ppidWatch = setInterval(() => {
    if (INITIAL_PPID > 1) {
      try {
        process.kill(INITIAL_PPID, 0);
      } catch {
        clearInterval(ppidWatch);
        void shutdown();
      }
    }
  }, 200);
  ppidWatch.unref();
}

main().catch(async (err) => {
  await writeSyncOrFlushAndExit(
    2,
    process.stderr,
    \`[fake-mihomo] \${err instanceof Error ? err.stack : String(err)}\\n\`,
    1,
  );
});
`;

  fs.writeFileSync(scriptPath, scriptSource, 'utf8');
  buildNativeNodeLauncher(sandbox, exePath, scriptPath);

  return {
    exePath,
    scriptPath,
    snapshotPath,
    delaysPath,
    readSnapshot(): FakeMihomoSnapshot | null {
      try {
        if (!fs.existsSync(snapshotPath)) return null;
        return JSON.parse(fs.readFileSync(snapshotPath, 'utf8')) as FakeMihomoSnapshot;
      } catch {
        return null;
      }
    },
    setNodeDelays(delays: Record<string, number | null>): void {
      fs.writeFileSync(delaysPath, JSON.stringify(delays, null, 2), 'utf8');
    },
    clearForwards(): void {
      const snap = this.readSnapshot();
      if (snap) {
        snap.forwards = [];
        fs.writeFileSync(snapshotPath, JSON.stringify(snap, null, 2), 'utf8');
      }
    },
  };
}

// ==================== Fake DSH 客户端桩 ====================

export interface FakeDshLaunchRecord {
  /** 外层进程 PID（即 DshManager spawn 获取的 PID） */
  pid: number;
  /** 内部 Node 工作进程 PID */
  workerPid: number;
  ppid: number;
  argv: string[];
  execPath: string;
  env: Record<string, string | undefined>;
  cwd: string;
  timestamp: number;
}

export interface FakeDshOptions {
  /** 可执行文件名（默认 DeepSeek Harness.exe，Windows 下生成原生启动器） */
  exeFileName?: string;
  /** 输出版本号（默认 1.0.0-fake-dsh） */
  version?: string;
}

export interface FakeDshHandle {
  readonly exePath: string;
  readonly scriptPath: string;
  readonly launchesDir: string;
  readonly launchesJsonlPath: string;
  getLaunches(): FakeDshLaunchRecord[];
  getLatestLaunch(): FakeDshLaunchRecord | null;
  clearLaunches(): void;
  isProcessAlive(pid: number): boolean;
  killProcess(pid: number): void;
}

export function createFakeDshBinary(
  sandbox: E2ESandbox,
  opts?: FakeDshOptions,
): FakeDshHandle {
  const version = opts?.version ?? '1.0.0-fake-dsh';
  const defaultName = process.platform === 'win32' ? 'DeepSeek Harness.exe' : 'DeepSeek Harness';
  const exeFileName = opts?.exeFileName ?? defaultName;
  const exePath = path.join(sandbox.binDir, exeFileName);
  const scriptPath = path.join(sandbox.binDir, 'fake-dsh.mjs');
  const launchesDir = path.join(sandbox.logsDir, 'dsh-launches');
  const launchesJsonlPath = path.join(launchesDir, 'launches.jsonl');

  fs.mkdirSync(launchesDir, { recursive: true });

  const { launchedViaWrapper } = buildNativeNodeLauncher(sandbox, exePath, scriptPath);

  const scriptSource = `
import fs from 'node:fs';
import path from 'node:path';

const VERSION = ${JSON.stringify(version)};
const LAUNCHES_DIR = ${JSON.stringify(launchesDir)};
const LAUNCHES_JSONL = ${JSON.stringify(launchesJsonlPath)};
const VIA_WRAPPER = ${JSON.stringify(launchedViaWrapper)};
const INITIAL_PPID = process.ppid;

function writeFdSyncAll(fd, text) {
  const buf = Buffer.from(String(text), 'utf8');
  let offset = 0;
  while (offset < buf.length) {
    try {
      const written = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) break;
      offset += written;
    } catch (err) {
      if (err && (err.code === 'EAGAIN' || err.code === 'EWOULDBLOCK' || err.code === 'EINTR')) {
        continue;
      }
      throw err;
    }
  }
}

async function writeSyncOrFlushAndExit(fd, stream, text, code) {
  try {
    writeFdSyncAll(fd, text);
  } catch {
    await new Promise((resolve) => {
      stream.write(Buffer.from(String(text), 'utf8'), () => resolve());
    });
  }
  process.exit(code);
}

const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-v')) {
  await writeSyncOrFlushAndExit(1, process.stdout, \`\${VERSION}\\n\`, 0);
}

const outerPid = VIA_WRAPPER && INITIAL_PPID > 1 ? INITIAL_PPID : process.pid;
const record = {
  pid: outerPid,
  workerPid: process.pid,
  ppid: INITIAL_PPID,
  argv: args,
  execPath: process.execPath,
  env: { ...process.env },
  cwd: process.cwd(),
  timestamp: Date.now(),
};

fs.mkdirSync(LAUNCHES_DIR, { recursive: true });
fs.writeFileSync(
  path.join(LAUNCHES_DIR, \`\${outerPid}.json\`),
  JSON.stringify(record, null, 2),
  'utf8',
);
fs.appendFileSync(LAUNCHES_JSONL, JSON.stringify(record) + '\\n', 'utf8');

const keepAlive = setInterval(() => {}, 60000);
const exitCleanly = () => {
  clearInterval(keepAlive);
  process.exit(0);
};
process.on('SIGTERM', exitCleanly);
process.on('SIGINT', exitCleanly);

if (VIA_WRAPPER && INITIAL_PPID > 1) {
  const ppidWatch = setInterval(() => {
    try {
      process.kill(INITIAL_PPID, 0);
    } catch {
      clearInterval(ppidWatch);
      exitCleanly();
    }
  }, 200);
  ppidWatch.unref();
}
`;

  fs.writeFileSync(scriptPath, scriptSource, 'utf8');

  const readLaunches = (): FakeDshLaunchRecord[] => {
    if (!fs.existsSync(launchesJsonlPath)) {
      return [];
    }
    const lines = fs
      .readFileSync(launchesJsonlPath, 'utf8')
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);
    const records: FakeDshLaunchRecord[] = [];
    for (const line of lines) {
      try {
        records.push(JSON.parse(line) as FakeDshLaunchRecord);
      } catch {
        // 忽略未写完的半行
      }
    }
    return records;
  };

  return {
    exePath,
    scriptPath,
    launchesDir,
    launchesJsonlPath,
    getLaunches: readLaunches,
    getLatestLaunch(): FakeDshLaunchRecord | null {
      const list = readLaunches();
      return list.length > 0 ? list[list.length - 1] : null;
    },
    clearLaunches(): void {
      if (fs.existsSync(launchesDir)) {
        for (const f of fs.readdirSync(launchesDir)) {
          fs.rmSync(path.join(launchesDir, f), { force: true });
        }
      }
    },
    isProcessAlive: isPidAlive,
    killProcess: killProcessTree,
  };
}

// ==================== 轻量真实窗口探针（用于 Win32 HWND 测试） ====================

export interface ProbeWindowHandle {
  readonly pid: number;
  close(): Promise<void>;
}

/**
 * 启动一个纯本地空白单窗 Electron 探针进程（不加载任何外部网络资源），
 * 仅用于在需要验证 Win32 原生 HWND 窗口置顶/恢复时提供真实可见窗口句柄。
 */
export async function launchProbeWindow(
  sandbox: E2ESandbox,
  title = 'DSH-Probe-Window',
): Promise<ProbeWindowHandle> {
  const electronExe = resolveElectronExecutable();
  const userDataDir = path.join(
    sandbox.rootDir,
    `probe-win-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
  );
  fs.mkdirSync(userDataDir, { recursive: true });
  const mainScriptPath = path.join(userDataDir, 'probe-window-main.cjs');

  const mainSource = `
const { app, BrowserWindow } = require('electron');
app.whenReady().then(() => {
  const win = new BrowserWindow({
    width: 320,
    height: 200,
    show: true,
    title: ${JSON.stringify(title)},
  });
  win.loadURL('data:text/html,<h1>Probe Window</h1>');
  process.stdout.write('PROBE_WINDOW_READY\\n');
});
app.on('window-all-closed', () => app.quit());
`;
  fs.writeFileSync(mainScriptPath, mainSource, 'utf8');

  const child: ChildProcess = spawn(
    electronExe,
    [mainScriptPath, `--user-data-dir=${userDataDir}`],
    {
      env: buildIsolatedEnv(sandbox),
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  if (!child.pid) {
    throw new Error('启动轻量探针窗口失败，未获取到 PID');
  }
  const pid = child.pid;
  sandbox.trackProcess(pid);

  await new Promise<void>((resolve, reject) => {
    let out = '';
    const timer = setTimeout(() => reject(new Error('等待轻量探针窗口就绪超时')), 15000);
    child.stdout?.on('data', (chunk: Buffer) => {
      out += chunk.toString('utf8');
      if (out.includes('PROBE_WINDOW_READY')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`轻量探针窗口提前退出: code=${String(code)}`));
    });
  });

  const close = async (): Promise<void> => {
    if (isPidAlive(pid)) {
      killProcessTree(pid);
      for (let i = 0; i < 20 && isPidAlive(pid); i += 1) {
        await delayMs(50);
      }
    }
    sandbox.untrackProcess(pid);
  };
  sandbox.trackCleanup(close);

  return { pid, close };
}
