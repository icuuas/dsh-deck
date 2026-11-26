/**
 * E2E 本地可控网络与协议服务桩集群
 *
 * 所有服务器均绑定 127.0.0.1:0 动态分配空闲端口，并在创建时自动注册到 sandbox.trackCleanup()，
 * 避免与本地常用端口冲突及杜绝测试后端口/句柄泄漏。
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http, { type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import net, { type Socket } from 'node:net';
import path from 'node:path';
import { buildIsolatedEnv, type E2ESandbox } from './sandbox';

// ==================== CRC32 与纯 JS 最小 ZIP 打包器 ====================

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function sha256Buffer(buffer: Buffer | string): string {
  return createHash('sha256').update(buffer).digest('hex');
}

export function sha256File(filePath: string): string {
  return sha256Buffer(fs.readFileSync(filePath));
}

export interface MiniZipEntry {
  name: string;
  content: Buffer | string;
}

/**
 * 纯 JS 构建标准 Store(0) 模式 ZIP 归档（含完整 CRC32 与 Central Directory），
 * 可被 adm-zip 与系统解压工具正常校验并解压。
 */
export function createMiniZip(entries: MiniZipEntry[]): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const fileNameBuf = Buffer.from(entry.name.replace(/\\/g, '/'), 'utf8');
    const dataBuf = Buffer.isBuffer(entry.content)
      ? entry.content
      : Buffer.from(entry.content, 'utf8');
    const crc = crc32(dataBuf);

    // Local File Header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // 签名
    localHeader.writeUInt16LE(20, 4); // 解压所需版本 2.0
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 文件名标志
    localHeader.writeUInt16LE(0, 8); // 压缩方式: 0 (Store)
    localHeader.writeUInt16LE(0, 10); // 修改时间
    localHeader.writeUInt16LE(0x5421, 12); // 修改日期
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(dataBuf.length, 18);
    localHeader.writeUInt32LE(dataBuf.length, 22);
    localHeader.writeUInt16LE(fileNameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra len

    localChunks.push(localHeader, fileNameBuf, dataBuf);

    // Central Directory File Header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x5421, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(dataBuf.length, 20);
    centralHeader.writeUInt32LE(dataBuf.length, 24);
    centralHeader.writeUInt16LE(fileNameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra len
    centralHeader.writeUInt16LE(0, 32); // comment len
    centralHeader.writeUInt16LE(0, 34); // disk number start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE(0, 38); // external attrs
    centralHeader.writeUInt32LE(offset, 42); // relative offset of local header

    centralChunks.push(centralHeader, fileNameBuf);
    offset += localHeader.length + fileNameBuf.length + dataBuf.length;
  }

  const centralDirBuf = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuf, eocd]);
}

// ==================== 公共 HTTP 辅助 ====================

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function listenHttpServer(
  sandbox: E2ESandbox,
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
): Promise<{ server: Server; port: number; baseUrl: string; close: () => Promise<void> }> {
  const activeSockets = new Set<Socket>();
  const server = http.createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((err) => {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      } else {
        res.destroy();
      }
    });
  });

  server.on('connection', (socket) => {
    activeSockets.add(socket);
    socket.once('close', () => activeSockets.delete(socket));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('HTTP Mock Server 未能获取有效监听端口');
  }
  const port = addr.port;
  const baseUrl = `http://127.0.0.1:${port}`;

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    for (const sock of activeSockets) {
      sock.destroy();
    }
    activeSockets.clear();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  };

  sandbox.trackCleanup(close);
  return { server, port, baseUrl, close };
}

// ==================== 1. MockSubscriptionServer ====================

export interface MockSubscriptionRouteConfig {
  body: string | Buffer;
  base64?: boolean;
  statusCode?: number;
  delayMs?: number;
  hang?: boolean;
  contentType?: string;
  userInfo?:
    | string
    | {
        upload: number;
        download: number;
        total: number;
        expire: number;
      };
  profileUpdateIntervalHours?: number;
  headers?: Record<string, string>;
}

export interface MockSubscriptionRequestRecord {
  method: string;
  path: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  userAgent: string;
  remoteAddress?: string;
  remotePort?: number;
  timestamp: number;
}

export interface MockSubscriptionServer {
  readonly port: number;
  readonly baseUrl: string;
  url(routePath: string): string;
  setRoute(routePath: string, config: MockSubscriptionRouteConfig): void;
  deleteRoute(routePath: string): void;
  getRequests(): MockSubscriptionRequestRecord[];
  clearRequests(): void;
  close(): Promise<void>;
}

export async function createMockSubscriptionServer(
  sandbox: E2ESandbox,
): Promise<MockSubscriptionServer> {
  const routes = new Map<string, MockSubscriptionRouteConfig>();
  const requests: MockSubscriptionRequestRecord[] = [];

  const normalizeRoutePath = (p: string): string => (p.startsWith('/') ? p : `/${p}`);

  const { port, baseUrl, close } = await listenHttpServer(sandbox, async (req, res) => {
    const parsedUrl = new URL(req.url ?? '/', baseUrl);
    const routePath = parsedUrl.pathname;

    requests.push({
      method: req.method ?? 'GET',
      path: routePath,
      url: req.url ?? '/',
      headers: { ...req.headers },
      userAgent: String(req.headers['user-agent'] ?? ''),
      remoteAddress: req.socket.remoteAddress,
      remotePort: req.socket.remotePort,
      timestamp: Date.now(),
    });

    const route = routes.get(routePath);
    if (!route) {
      res.statusCode = 404;
      res.setHeader('content-type', 'text/plain; charset=utf-8');
      res.end(`Route not configured: ${routePath}`);
      return;
    }

    if (route.hang) {
      // 保持请求挂起，直到客户端超时断连或服务端关闭
      return;
    }

    if (route.delayMs && route.delayMs > 0) {
      await new Promise((r) => setTimeout(r, route.delayMs));
      if (res.destroyed || res.writableEnded || res.socket?.destroyed) return;
    }

    res.statusCode = route.statusCode ?? 200;
    res.setHeader('content-type', route.contentType ?? 'text/plain; charset=utf-8');

    if (route.userInfo) {
      const val =
        typeof route.userInfo === 'string'
          ? route.userInfo
          : `upload=${route.userInfo.upload}; download=${route.userInfo.download}; total=${route.userInfo.total}; expire=${route.userInfo.expire}`;
      res.setHeader('subscription-userinfo', val);
    }

    if (route.profileUpdateIntervalHours !== undefined) {
      res.setHeader('profile-update-interval', String(route.profileUpdateIntervalHours));
    }

    if (route.headers) {
      for (const [k, v] of Object.entries(route.headers)) {
        res.setHeader(k, v);
      }
    }

    let payload: Buffer = Buffer.isBuffer(route.body)
      ? route.body
      : Buffer.from(route.body, 'utf8');
    if (route.base64) {
      payload = Buffer.from(payload.toString('base64'), 'utf8');
    }
    res.end(payload);
  });

  return {
    port,
    baseUrl,
    url: (routePath: string) => `${baseUrl}${normalizeRoutePath(routePath)}`,
    setRoute: (routePath, config) => {
      routes.set(normalizeRoutePath(routePath), config);
    },
    deleteRoute: (routePath) => {
      routes.delete(normalizeRoutePath(routePath));
    },
    getRequests: () => [...requests],
    clearRequests: () => {
      requests.length = 0;
    },
    close,
  };
}

// ==================== 2. MockGithubReleaseServer ====================

const WIN_CSC_PATH = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';

/**
 * 在沙箱临时目录构建完全自包含、无外部 .launcher.txt 依赖且响应 -v/--version 的轻量 Mihomo 桩可执行文件
 */
export function buildSelfContainedMihomoStubExe(
  sandbox: E2ESandbox,
  version = 'v1.19.11',
): Buffer {
  const safeVersion = version.replace(/[^A-Za-z0-9._-]/g, '') || 'v1.19.11';
  if (process.platform === 'win32' && fs.existsSync(WIN_CSC_PATH)) {
    const suffix = `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const csPath = path.join(sandbox.tmpDir, `mihomo_selfcontained_stub_${suffix}.cs`);
    const exePath = path.join(sandbox.tmpDir, `mihomo_selfcontained_stub_${suffix}.exe`);
    const csSource = `
using System;

class SelfContainedMihomoStub {
  static int Main(string[] args) {
    foreach (string a in args) {
      if (a == "-v" || a == "--version") {
        Console.WriteLine("Mihomo Meta ${safeVersion} windows amd64");
        return 0;
      }
    }
    Console.WriteLine("Mihomo Meta ${safeVersion} windows amd64");
    return 0;
  }
}
`;
    fs.mkdirSync(sandbox.tmpDir, { recursive: true });
    fs.writeFileSync(csPath, csSource, 'utf8');
    try {
      execFileSync(
        WIN_CSC_PATH,
        ['/nologo', '/optimize+', `/out:${exePath}`, csPath],
        {
          env: buildIsolatedEnv(sandbox),
          stdio: 'pipe',
        },
      );
      return fs.readFileSync(exePath);
    } finally {
      fs.rmSync(csPath, { force: true });
      fs.rmSync(exePath, { force: true });
    }
  }

  return Buffer.from(
    `#!/usr/bin/env sh\necho "Mihomo Meta ${safeVersion} linux amd64"\n`,
    'utf8',
  );
}

/** 从镜像代理路径（如 /mirror/http://... 或 /https://...）剥离外层前缀并还原目标路径 */
function unwrapMirrorPath(rawPath: string): string {
  const matched = /(?:^|\/)(https?:\/\/.+)$/i.exec(rawPath);
  if (!matched) {
    return rawPath;
  }
  try {
    return new URL(matched[1]).pathname;
  } catch {
    return rawPath;
  }
}

export interface MockGithubAssetSpec {
  name: string;
  zipEntries?: MiniZipEntry[];
  rawContent?: Buffer | string;
  /** 显式指定为该资产生成自包含 -v 可执行桩 ZIP（仅在未传 zipEntries/rawContent 时生效） */
  selfContainedStubVersion?: string;
}

export interface MockGithubReleaseConfig {
  owner?: string;
  repo?: string;
  tagName: string;
  assets: MockGithubAssetSpec[];
  /** 显式开关：当某资产未传 zipEntries/rawContent 时，使用自包含 -v 桩可执行文件打包为 ZIP */
  useSelfContainedStub?: boolean;
}

export interface MockGithubRequestRecord {
  method: string;
  path: string;
  headers: http.IncomingHttpHeaders;
  timestamp: number;
}

export interface MockGithubReleaseServer {
  readonly port: number;
  readonly baseUrl: string;
  readonly apiLatestUrl: string;
  readonly releaseLatestUrl: string;
  readonly expandedAssetsBaseUrl: string;
  setRelease(cfg: MockGithubReleaseConfig): void;
  setRateLimitApi(enabled: boolean): void;
  setUseDownloadRedirect(enabled: boolean): void;
  setTamperSha256(assetName: string, badHash: string | null): void;
  getAssetSha256(assetName: string): string | null;
  getRequests(): MockGithubRequestRecord[];
  clearRequests(): void;
  close(): Promise<void>;
}

export async function createMockGithubReleaseServer(
  sandbox: E2ESandbox,
  initialConfig?: MockGithubReleaseConfig,
): Promise<MockGithubReleaseServer> {
  const requests: MockGithubRequestRecord[] = [];
  let rateLimitApi = false;
  let useDownloadRedirect = false;
  const tamperedSha256 = new Map<string, string>();

  let currentOwner = initialConfig?.owner ?? 'MetaCubeX';
  let currentRepo = initialConfig?.repo ?? 'mihomo';
  let currentTag = initialConfig?.tagName ?? 'v1.19.0';
  const builtAssets = new Map<string, { buffer: Buffer; sha256: string }>();

  const rebuildAssets = (
    assets: MockGithubAssetSpec[],
    useSelfContainedStub = false,
  ): void => {
    builtAssets.clear();
    for (const spec of assets) {
      let buf: Buffer;
      if (spec.zipEntries) {
        buf = createMiniZip(spec.zipEntries);
      } else if (spec.rawContent !== undefined) {
        buf = Buffer.isBuffer(spec.rawContent)
          ? spec.rawContent
          : Buffer.from(spec.rawContent, 'utf8');
      } else if (spec.selfContainedStubVersion || useSelfContainedStub) {
        const stubVer = spec.selfContainedStubVersion ?? currentTag;
        const exeName = spec.name.toLowerCase().endsWith('.zip')
          ? `${spec.name.slice(0, -4)}.exe`
          : 'mihomo.exe';
        buf = createMiniZip([
          {
            name: exeName,
            content: buildSelfContainedMihomoStubExe(sandbox, stubVer),
          },
        ]);
      } else {
        buf = Buffer.alloc(0);
      }
      builtAssets.set(spec.name, {
        buffer: buf,
        sha256: sha256Buffer(buf),
      });
    }
  };

  rebuildAssets(
    initialConfig?.assets ?? [
      {
        name: `mihomo-windows-amd64-v3-${currentTag}.zip`,
        zipEntries: [
          {
            name: `mihomo-windows-amd64-v3-${currentTag}.exe`,
            content: 'MOCK_MIHOMO_BINARY_V3',
          },
        ],
      },
      {
        name: `mihomo-windows-amd64-compatible-${currentTag}.zip`,
        zipEntries: [
          {
            name: `mihomo-windows-amd64-compatible-${currentTag}.exe`,
            content: 'MOCK_MIHOMO_BINARY_COMPAT',
          },
        ],
      },
    ],
    initialConfig?.useSelfContainedStub ?? false,
  );

  const { port, baseUrl, close } = await listenHttpServer(sandbox, (req, res) => {
    const parsedUrl = new URL(req.url ?? '/', baseUrl);
    const reqPath = parsedUrl.pathname;
    const effectivePath = unwrapMirrorPath(reqPath);

    requests.push({
      method: req.method ?? 'GET',
      path: reqPath,
      headers: { ...req.headers },
      timestamp: Date.now(),
    });

    const apiPath = `/repos/${currentOwner}/${currentRepo}/releases/latest`;
    const releaseLatestPath = `/${currentOwner}/${currentRepo}/releases/latest`;
    const tagPagePath = `/${currentOwner}/${currentRepo}/releases/tag/${currentTag}`;
    const expandedAssetsPath = `/${currentOwner}/${currentRepo}/releases/expanded_assets/${currentTag}`;
    const downloadPrefix = `/${currentOwner}/${currentRepo}/releases/download/${currentTag}/`;
    const cdnPrefix = `/cdn/${currentTag}/`;

    // 1. GitHub Releases API JSON
    if (effectivePath === apiPath) {
      if (rateLimitApi) {
        res.statusCode = 403;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ message: 'API rate limit exceeded' }));
        return;
      }
      const checksumLines = Array.from(builtAssets.entries())
        .map(([n, d]) => `${tamperedSha256.get(n) ?? d.sha256}  ${n}`)
        .join('\n');
      const checksumText = `${checksumLines}\n`;

      const assetsPayload: Array<{
        name: string;
        size: number;
        digest: string;
        browser_download_url: string;
      }> = [];
      for (const [name, data] of builtAssets.entries()) {
        const effectiveSha256 = tamperedSha256.get(name) ?? data.sha256;
        const shaFileText = `${effectiveSha256}  ${name}\n`;
        assetsPayload.push({
          name,
          size: data.buffer.length,
          digest: `sha256:${effectiveSha256}`,
          browser_download_url: `${baseUrl}${downloadPrefix}${name}`,
        });
        assetsPayload.push({
          name: `${name}.sha256`,
          size: Buffer.byteLength(shaFileText, 'utf8'),
          digest: `sha256:${sha256Buffer(shaFileText)}`,
          browser_download_url: `${baseUrl}${downloadPrefix}${name}.sha256`,
        });
      }
      assetsPayload.push({
        name: 'checksums.txt',
        size: Buffer.byteLength(checksumText, 'utf8'),
        digest: `sha256:${sha256Buffer(checksumText)}`,
        browser_download_url: `${baseUrl}${downloadPrefix}checksums.txt`,
      });

      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          tag_name: currentTag,
          name: `Mihomo ${currentTag}`,
          assets: assetsPayload,
        }),
      );
      return;
    }

    // 2. 302 跳转至 tag 页面
    if (effectivePath === releaseLatestPath) {
      res.statusCode = 302;
      res.setHeader('location', `${baseUrl}${tagPagePath}`);
      res.end();
      return;
    }

    // 3. Tag 页面与 expanded_assets HTML 片段
    if (effectivePath === tagPagePath) {
      res.statusCode = 200;
      res.setHeader('content-type', 'text/html; charset=utf-8');
      res.end(
        `<html><body><h1>${currentTag}</h1><include-fragment src="${baseUrl}${expandedAssetsPath}"></include-fragment></body></html>`,
      );
      return;
    }

    if (effectivePath === expandedAssetsPath) {
      const links = Array.from(builtAssets.entries()).flatMap(([name, data]) => {
        const effectiveSha256 = tamperedSha256.get(name) ?? data.sha256;
        return [
          `<li><a href="${baseUrl}${downloadPrefix}${name}">${name}</a> <span>sha256:${effectiveSha256}</span></li>`,
          `<li><a href="${baseUrl}${downloadPrefix}${name}.sha256">${name}.sha256</a></li>`,
        ];
      });
      links.push(`<li><a href="${baseUrl}${downloadPrefix}checksums.txt">checksums.txt</a></li>`);
      res.statusCode = 200;
      res.setHeader('content-type', 'text/html; charset=utf-8');
      res.end(`<ul>${links.join('\n')}</ul>`);
      return;
    }

    // 4. 下载端点（支持 302 到 CDN 或直出）
    if (effectivePath.startsWith(downloadPrefix) || effectivePath.startsWith(cdnPrefix)) {
      const isDownloadRoute = effectivePath.startsWith(downloadPrefix);
      const fileName = decodeURIComponent(
        effectivePath.slice(isDownloadRoute ? downloadPrefix.length : cdnPrefix.length),
      );

      if (isDownloadRoute && useDownloadRedirect) {
        res.statusCode = 302;
        res.setHeader('location', `${baseUrl}${cdnPrefix}${encodeURIComponent(fileName)}`);
        res.end();
        return;
      }

      if (fileName === 'checksums.txt') {
        const lines = Array.from(builtAssets.entries())
          .map(([n, d]) => `${tamperedSha256.get(n) ?? d.sha256}  ${n}`)
          .join('\n');
        res.statusCode = 200;
        res.setHeader('content-type', 'text/plain; charset=utf-8');
        res.end(`${lines}\n`);
        return;
      }

      if (fileName.endsWith('.sha256')) {
        const targetAssetName = fileName.slice(0, -'.sha256'.length);
        const asset = builtAssets.get(targetAssetName);
        if (!asset) {
          res.statusCode = 404;
          res.end('Not found');
          return;
        }
        const hash = tamperedSha256.get(targetAssetName) ?? asset.sha256;
        res.statusCode = 200;
        res.setHeader('content-type', 'text/plain; charset=utf-8');
        res.end(`${hash}  ${targetAssetName}\n`);
        return;
      }

      const asset = builtAssets.get(fileName);
      if (!asset) {
        res.statusCode = 404;
        res.end('Asset not found');
        return;
      }
      res.statusCode = 200;
      res.setHeader('content-type', 'application/octet-stream');
      res.setHeader('content-length', String(asset.buffer.length));
      res.end(asset.buffer);
      return;
    }

    res.statusCode = 404;
    res.end('Not found');
  });

  return {
    port,
    baseUrl,
    get apiLatestUrl() {
      return `${baseUrl}/repos/${currentOwner}/${currentRepo}/releases/latest`;
    },
    get releaseLatestUrl() {
      return `${baseUrl}/${currentOwner}/${currentRepo}/releases/latest`;
    },
    get expandedAssetsBaseUrl() {
      return `${baseUrl}/${currentOwner}/${currentRepo}/releases/expanded_assets`;
    },
    setRelease: (cfg) => {
      if (cfg.owner) currentOwner = cfg.owner;
      if (cfg.repo) currentRepo = cfg.repo;
      currentTag = cfg.tagName;
      rebuildAssets(cfg.assets, cfg.useSelfContainedStub ?? false);
    },
    setRateLimitApi: (enabled) => {
      rateLimitApi = enabled;
    },
    setUseDownloadRedirect: (enabled) => {
      useDownloadRedirect = enabled;
    },
    setTamperSha256: (assetName, badHash) => {
      if (badHash === null) {
        tamperedSha256.delete(assetName);
      } else {
        tamperedSha256.set(assetName, badHash);
      }
    },
    getAssetSha256: (assetName) => builtAssets.get(assetName)?.sha256 ?? null,
    getRequests: () => [...requests],
    clearRequests: () => {
      requests.length = 0;
    },
    close,
  };
}

// ==================== 3. MockEgressServer (4 出口探测源) ====================

export type MockEgressSourceId = 'ip.sb' | 'ipwho.is' | 'ipapi.co' | 'ipify';

export interface MockEgressIdentity {
  ip: string;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  isp?: string;
}

export interface MockEgressSourceBehavior {
  failStatus?: number;
  malformed?: boolean;
  delayMs?: number;
  hang?: boolean;
}

export interface MockEgressRequestRecord {
  sourceId: MockEgressSourceId;
  path: string;
  viaKey: string;
  remotePort?: number;
  resolvedIp: string;
  timestamp: number;
}

export interface MockEgressServer {
  readonly port: number;
  readonly baseUrl: string;
  getUrls(): Record<MockEgressSourceId, string>;
  setDefaultIdentity(identity: MockEgressIdentity): void;
  setIdentity(viaKey: string, identity: MockEgressIdentity): void;
  registerPortIdentity(remotePort: number, identity: MockEgressIdentity): void;
  unregisterPortIdentity(remotePort: number): void;
  setSourceBehavior(sourceId: MockEgressSourceId, behavior: MockEgressSourceBehavior): void;
  getRequests(): MockEgressRequestRecord[];
  clearRequests(): void;
  close(): Promise<void>;
}

export async function createMockEgressServer(
  sandbox: E2ESandbox,
): Promise<MockEgressServer> {
  let defaultIdentity: MockEgressIdentity = {
    ip: '198.51.100.1',
    country: 'Japan',
    countryCode: 'JP',
    region: 'Tokyo',
    city: 'Tokyo',
    isp: 'Sandbox Direct ISP',
  };

  const identitiesByKey = new Map<string, MockEgressIdentity>();
  const identitiesByPort = new Map<number, MockEgressIdentity>();
  const sourceBehaviors = new Map<MockEgressSourceId, MockEgressSourceBehavior>();
  const requests: MockEgressRequestRecord[] = [];

  const detectSourceId = (pathname: string): MockEgressSourceId => {
    if (pathname.startsWith('/ip-sb')) return 'ip.sb';
    if (pathname.startsWith('/ipwho-is')) return 'ipwho.is';
    if (pathname.startsWith('/ipapi-co')) return 'ipapi.co';
    if (pathname.startsWith('/ipify')) return 'ipify';
    return 'ip.sb';
  };

  const { port, baseUrl, close } = await listenHttpServer(sandbox, async (req, res) => {
    const parsedUrl = new URL(req.url ?? '/', baseUrl);
    const sourceId = detectSourceId(parsedUrl.pathname);
    const viaHeader = String(req.headers['x-mock-egress-id'] ?? '').trim();
    const viaQuery = String(parsedUrl.searchParams.get('via') ?? '').trim();
    const viaKey = viaHeader || viaQuery;
    const remotePort = req.socket.remotePort;

    const identity =
      (viaKey ? identitiesByKey.get(viaKey) : undefined) ??
      (remotePort ? identitiesByPort.get(remotePort) : undefined) ??
      defaultIdentity;

    requests.push({
      sourceId,
      path: parsedUrl.pathname,
      viaKey,
      remotePort,
      resolvedIp: identity.ip,
      timestamp: Date.now(),
    });

    const behavior = sourceBehaviors.get(sourceId);
    if (behavior?.hang) {
      return;
    }
    if (behavior?.delayMs && behavior.delayMs > 0) {
      await new Promise((r) => setTimeout(r, behavior.delayMs));
      if (res.destroyed || res.writableEnded || res.socket?.destroyed) return;
    }
    if (behavior?.failStatus) {
      res.statusCode = behavior.failStatus;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: `Simulated failure on ${sourceId}` }));
      return;
    }
    if (behavior?.malformed) {
      res.statusCode = 200;
      res.setHeader('content-type', 'text/plain');
      res.end('{invalid-json-response');
      return;
    }

    res.statusCode = 200;
    res.setHeader('content-type', 'application/json; charset=utf-8');

    if (sourceId === 'ip.sb') {
      res.end(
        JSON.stringify({
          ip: identity.ip,
          country: identity.country ?? 'Unknown',
          country_code: identity.countryCode ?? 'XX',
          region: identity.region ?? '',
          city: identity.city ?? '',
          isp: identity.isp ?? 'MockISP',
          organization: identity.isp ?? 'MockISP',
        }),
      );
      return;
    }

    if (sourceId === 'ipwho.is') {
      res.end(
        JSON.stringify({
          success: true,
          ip: identity.ip,
          country: identity.country ?? 'Unknown',
          country_code: identity.countryCode ?? 'XX',
          region: identity.region ?? '',
          city: identity.city ?? '',
          connection: {
            isp: identity.isp ?? 'MockISP',
            org: identity.isp ?? 'MockISP',
          },
        }),
      );
      return;
    }

    if (sourceId === 'ipapi.co') {
      res.end(
        JSON.stringify({
          ip: identity.ip,
          country_name: identity.country ?? 'Unknown',
          country_code: identity.countryCode ?? 'XX',
          region: identity.region ?? '',
          city: identity.city ?? '',
          org: identity.isp ?? 'MockISP',
        }),
      );
      return;
    }

    // ipify
    res.end(JSON.stringify({ ip: identity.ip }));
  });

  return {
    port,
    baseUrl,
    getUrls: () => ({
      'ip.sb': `${baseUrl}/ip-sb/geoip`,
      'ipwho.is': `${baseUrl}/ipwho-is/`,
      'ipapi.co': `${baseUrl}/ipapi-co/json/`,
      ipify: `${baseUrl}/ipify?format=json`,
    }),
    setDefaultIdentity: (identity) => {
      defaultIdentity = identity;
    },
    setIdentity: (viaKey, identity) => {
      identitiesByKey.set(viaKey, identity);
    },
    registerPortIdentity: (remotePort, identity) => {
      identitiesByPort.set(remotePort, identity);
    },
    unregisterPortIdentity: (remotePort) => {
      identitiesByPort.delete(remotePort);
    },
    setSourceBehavior: (sourceId, behavior) => {
      sourceBehaviors.set(sourceId, behavior);
    },
    getRequests: () => [...requests],
    clearRequests: () => {
      requests.length = 0;
    },
    close,
  };
}

// ==================== 4. MockOpenAiServer ====================

export interface MockQuotaHeaders {
  limit?: number | string;
  used?: number | string;
  remaining?: number | string;
  reset?: string;
}

export interface MockOpenAiKeyBehavior {
  statusCode?: number;
  errorBody?: unknown;
  quotaHeaders?: MockQuotaHeaders | null;
  delayMs?: number;
  destroySocket?: boolean;
  models?: Array<{ id: string; object?: string }>;
  chatContent?: string;
  sseChunks?: string[];
  chunkDelayMs?: number;
  /** 若设置，发送前 N 个 chunk 后挂起响应流，用于测试流空闲超时 */
  hangAfterChunks?: number;
  /** 若为 true，SSE 结束时不发送 data: [DONE] */
  omitDone?: boolean;
}

export interface MockOpenAiRequestRecord {
  method: string;
  path: string;
  url: string;
  authorization: string;
  apiKey: string;
  userAgent: string;
  headers: http.IncomingHttpHeaders;
  bodyText: string;
  body: unknown;
  timestamp: number;
}

export interface MockOpenAiServer {
  readonly port: number;
  readonly baseUrl: string;
  readonly v1BaseUrl: string;
  setKeyBehavior(apiKey: string, behavior: MockOpenAiKeyBehavior): void;
  enqueueKeyBehavior(apiKey: string, behaviors: MockOpenAiKeyBehavior[]): void;
  clearKeyBehavior(apiKey: string): void;
  getRequests(): MockOpenAiRequestRecord[];
  clearRequests(): void;
  close(): Promise<void>;
}

export async function createMockOpenAiServer(
  sandbox: E2ESandbox,
): Promise<MockOpenAiServer> {
  const keyBehaviors = new Map<string, MockOpenAiKeyBehavior>();
  const keyQueues = new Map<string, MockOpenAiKeyBehavior[]>();
  const requests: MockOpenAiRequestRecord[] = [];

  const takeBehavior = (apiKey: string): MockOpenAiKeyBehavior => {
    const q = keyQueues.get(apiKey);
    if (q && q.length > 0) {
      const next = q.shift()!;
      if (q.length === 0) {
        keyQueues.delete(apiKey);
      }
      return next;
    }
    return keyBehaviors.get(apiKey) ?? keyBehaviors.get('default') ?? {};
  };

  const applyQuotaHeaders = (res: ServerResponse, quota?: MockQuotaHeaders | null): void => {
    if (!quota) return;
    if (quota.limit !== undefined) res.setHeader('x-quota-limit', String(quota.limit));
    if (quota.used !== undefined) res.setHeader('x-quota-used', String(quota.used));
    if (quota.remaining !== undefined) res.setHeader('x-quota-remaining', String(quota.remaining));
    if (quota.reset !== undefined) res.setHeader('x-quota-reset', String(quota.reset));
  };

  const { port, baseUrl, close } = await listenHttpServer(sandbox, async (req, res) => {
    const parsedUrl = new URL(req.url ?? '/', baseUrl);
    const bodyBuf = await readBody(req);
    const bodyText = bodyBuf.toString('utf8');
    let parsedBody: unknown = undefined;
    if (bodyText.trim()) {
      try {
        parsedBody = JSON.parse(bodyText);
      } catch {
        parsedBody = bodyText;
      }
    }

    const authHeader = String(req.headers.authorization ?? '');
    const apiKey = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : authHeader.trim();

    requests.push({
      method: req.method ?? 'GET',
      path: parsedUrl.pathname,
      url: req.url ?? '/',
      authorization: authHeader,
      apiKey,
      userAgent: String(req.headers['user-agent'] ?? ''),
      headers: { ...req.headers },
      bodyText,
      body: parsedBody,
      timestamp: Date.now(),
    });

    const behavior = takeBehavior(apiKey);

    if (behavior.destroySocket) {
      req.socket.destroy();
      return;
    }

    if (behavior.delayMs && behavior.delayMs > 0) {
      await new Promise((r) => setTimeout(r, behavior.delayMs));
      if (res.destroyed || res.writableEnded || res.socket?.destroyed) return;
    }

    applyQuotaHeaders(res, behavior.quotaHeaders);

    const statusCode = behavior.statusCode ?? 200;
    if (statusCode !== 200) {
      res.statusCode = statusCode;
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify(
          behavior.errorBody ?? {
            error: {
              message: `Upstream error ${statusCode}`,
              type: statusCode === 429 ? 'rate_limit_error' : 'invalid_request_error',
              code: String(statusCode),
            },
          },
        ),
      );
      return;
    }

    // GET /v1/models
    if (req.method === 'GET' && parsedUrl.pathname.endsWith('/models')) {
      res.statusCode = 200;
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          object: 'list',
          data: (behavior.models ?? [{ id: 'deepseek-chat' }, { id: 'deepseek-reasoner' }]).map(
            (m) => ({
              id: m.id,
              object: m.object ?? 'model',
              owned_by: 'sandbox-upstream',
            }),
          ),
        }),
      );
      return;
    }

    // POST /v1/chat/completions 或 /v1/responses
    const isStream =
      typeof parsedBody === 'object' &&
      parsedBody !== null &&
      (parsedBody as { stream?: unknown }).stream === true;

    if (isStream) {
      res.statusCode = 200;
      res.setHeader('content-type', 'text/event-stream; charset=utf-8');
      res.setHeader('cache-control', 'no-cache');
      const reqConn = String(req.headers.connection ?? '').toLowerCase();
      const wantsClose = reqConn
        .split(',')
        .map((s) => s.trim())
        .includes('close');
      if (!wantsClose) {
        res.setHeader('connection', 'keep-alive');
      }
      res.flushHeaders?.();

      const chunks = behavior.sseChunks ?? ['Hello', ' from', ' mock', ' SSE!'];
      const chunkDelay = behavior.chunkDelayMs ?? 15;
      const hangAt = behavior.hangAfterChunks;

      for (let i = 0; i < chunks.length; i += 1) {
        if (hangAt !== undefined && i >= hangAt) {
          // 刻意保持流打开挂起，测试流空闲超时
          return;
        }
        const deltaPayload = JSON.stringify({
          id: 'chatcmpl-mock-stream',
          object: 'chat.completion.chunk',
          choices: [
            {
              index: 0,
              delta: { content: chunks[i] },
              finish_reason: null,
            },
          ],
        });
        res.write(`data: ${deltaPayload}\n\n`);
        if (chunkDelay > 0 && i < chunks.length - 1) {
          await new Promise((r) => setTimeout(r, chunkDelay));
          if (res.destroyed || res.writableEnded || res.socket?.destroyed) return;
        }
      }

      if (hangAt !== undefined && hangAt >= chunks.length) {
        return;
      }

      if (!behavior.omitDone) {
        res.write('data: [DONE]\n\n');
      }
      res.end();
      return;
    }

    // 非流式 JSON 响应
    res.statusCode = 200;
    res.setHeader('content-type', 'application/json; charset=utf-8');
    res.end(
      JSON.stringify({
        id: 'chatcmpl-mock-nonstream',
        object: 'chat.completion',
        model:
          (typeof parsedBody === 'object' &&
            parsedBody !== null &&
            (parsedBody as { model?: string }).model) ||
          'deepseek-chat',
        choices: [
          {
            index: 0,
            message: {
              role: 'assistant',
              content: behavior.chatContent ?? `ok:${apiKey}`,
            },
            finish_reason: 'stop',
          },
        ],
      }),
    );
  });

  return {
    port,
    baseUrl,
    v1BaseUrl: `${baseUrl}/v1`,
    setKeyBehavior: (apiKey, behavior) => {
      keyBehaviors.set(apiKey, behavior);
    },
    enqueueKeyBehavior: (apiKey, behaviors) => {
      const existing = keyQueues.get(apiKey) ?? [];
      existing.push(...behaviors);
      keyQueues.set(apiKey, existing);
    },
    clearKeyBehavior: (apiKey) => {
      keyBehaviors.delete(apiKey);
      keyQueues.delete(apiKey);
    },
    getRequests: () => [...requests],
    clearRequests: () => {
      requests.length = 0;
    },
    close,
  };
}

// ==================== 5. MockProxyCluster (HTTP CONNECT & SOCKS5) ====================

export interface MockProxyNodeOptions {
  name?: string;
  username?: string;
  password?: string;
  delayMs?: number;
  dropConnections?: boolean;
  /** 仅对明文 HTTP 代理请求注入自定义请求头 */
  injectHeader?: { name: string; value: string };
  /** 关联 MockEgressServer 与出口身份：出站 TCP 连接自动映射源端口 */
  egressBinding?: {
    server: MockEgressServer;
    identity: MockEgressIdentity;
  };
}

export interface MockProxyStats {
  connections: number;
  connectTargets: string[];
  authFailures: number;
}

export interface MockProxyNodeHandle {
  readonly name: string;
  readonly protocol: 'http' | 'socks5';
  readonly host: string;
  readonly port: number;
  readonly url: string;
  setDropConnections(drop: boolean): void;
  setDelayMs(ms: number): void;
  setEgressBinding(binding: { server: MockEgressServer; identity: MockEgressIdentity } | null): void;
  getStats(): MockProxyStats;
  resetStats(): void;
  close(): Promise<void>;
}

export interface MockProxyCluster {
  createHttpProxy(opts?: MockProxyNodeOptions): Promise<MockProxyNodeHandle>;
  createSocks5Proxy(opts?: MockProxyNodeOptions): Promise<MockProxyNodeHandle>;
  closeAll(): Promise<void>;
}

function connectWithEgressTracking(
  host: string,
  port: number,
  getBinding: () => { server: MockEgressServer; identity: MockEgressIdentity } | null,
): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const targetSocket = net.connect({ host, port });
    const onError = (err: Error): void => {
      targetSocket.removeListener('connect', onConnect);
      reject(err);
    };
    const onConnect = (): void => {
      targetSocket.removeListener('error', onError);
      const binding = getBinding();
      const localPort = targetSocket.localPort;
      if (binding && localPort) {
        binding.server.registerPortIdentity(localPort, binding.identity);
        targetSocket.once('close', () => {
          binding.server.unregisterPortIdentity(localPort);
        });
      }
      resolve(targetSocket);
    };
    targetSocket.once('error', onError);
    targetSocket.once('connect', onConnect);
  });
}

function parseHostPort(authority: string, defaultPort: number): { host: string; port: number } {
  if (authority.startsWith('[')) {
    const endIdx = authority.indexOf(']');
    const host = authority.slice(1, endIdx);
    const rest = authority.slice(endIdx + 1);
    const port = rest.startsWith(':') ? Number(rest.slice(1)) : defaultPort;
    return { host, port };
  }
  const idx = authority.lastIndexOf(':');
  if (idx > -1) {
    return {
      host: authority.slice(0, idx),
      port: Number(authority.slice(idx + 1)) || defaultPort,
    };
  }
  return { host: authority, port: defaultPort };
}

export function createMockProxyCluster(sandbox: E2ESandbox): MockProxyCluster {
  const nodes: MockProxyNodeHandle[] = [];

  async function createHttpProxy(opts?: MockProxyNodeOptions): Promise<MockProxyNodeHandle> {
    const name = opts?.name ?? `mock-http-${nodes.length + 1}`;
    let dropConnections = opts?.dropConnections ?? false;
    let delayMs = opts?.delayMs ?? 0;
    let egressBinding = opts?.egressBinding ?? null;
    const stats: MockProxyStats = { connections: 0, connectTargets: [], authFailures: 0 };
    const activeSockets = new Set<Socket>();

    const checkProxyAuth = (headers: http.IncomingHttpHeaders): boolean => {
      if (!opts?.username) return true;
      const auth = String(headers['proxy-authorization'] ?? '');
      if (!auth.toLowerCase().startsWith('basic ')) {
        return false;
      }
      const decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
      const sep = decoded.indexOf(':');
      if (sep < 0) return false;
      const user = decoded.slice(0, sep);
      const pass = decoded.slice(sep + 1);
      return user === opts.username && pass === (opts.password ?? '');
    };

    const server = http.createServer(async (req, res) => {
      stats.connections += 1;
      if (dropConnections) {
        req.socket.destroy();
        return;
      }
      if (!checkProxyAuth(req.headers)) {
        stats.authFailures += 1;
        res.statusCode = 407;
        res.setHeader('proxy-authenticate', 'Basic realm="MockProxy"');
        res.end('Proxy Authentication Required');
        return;
      }
      if (delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }

      const targetUrl = req.url ?? '/';
      stats.connectTargets.push(targetUrl);
      const parsed = new URL(targetUrl);
      const targetPort = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
      const body = await readBody(req);

      const forwardHeaders: Record<string, string | string[] | undefined> = { ...req.headers };
      delete forwardHeaders['proxy-authorization'];
      delete forwardHeaders['proxy-connection'];
      forwardHeaders.connection = 'close';
      if (opts?.injectHeader) {
        forwardHeaders[opts.injectHeader.name.toLowerCase()] = opts.injectHeader.value;
      }

      try {
        const outboundSocket = await connectWithEgressTracking(
          parsed.hostname,
          targetPort,
          () => egressBinding,
        );
        activeSockets.add(outboundSocket);
        outboundSocket.once('close', () => activeSockets.delete(outboundSocket));

        // 注意：Node.js 中直接传 agent: false 会构造匿名 Agent 并静默忽略 options.createConnection，
        // 因此使用一次性无池化 Agent（keepAlive: false）并绑定其 createConnection 到已追踪源端口的 outboundSocket。
        const oneShotAgent = new http.Agent({ keepAlive: false });
        oneShotAgent.createConnection = () => outboundSocket;

        const proxyReq = http.request(
          {
            agent: oneShotAgent,
            hostname: parsed.hostname,
            port: targetPort,
            path: `${parsed.pathname}${parsed.search}`,
            method: req.method,
            headers: forwardHeaders,
          },
          (proxyRes) => {
            res.statusCode = proxyRes.statusCode ?? 200;
            for (const [k, v] of Object.entries(proxyRes.headers)) {
              if (v !== undefined) {
                res.setHeader(k, v);
              }
            }
            proxyRes.on('end', () => {
              oneShotAgent.destroy();
            });
            proxyRes.pipe(res);
          },
        );
        proxyReq.on('error', (err) => {
          outboundSocket.destroy();
          oneShotAgent.destroy();
          if (!res.headersSent) {
            res.statusCode = 502;
            res.end(`Bad Gateway: ${err.message}`);
          } else {
            res.destroy();
          }
        });
        res.on('error', () => {
          outboundSocket.destroy();
          oneShotAgent.destroy();
        });
        res.on('close', () => {
          if (!res.writableFinished) {
            outboundSocket.destroy();
            oneShotAgent.destroy();
          }
        });
        proxyReq.end(body);
      } catch (err) {
        res.statusCode = 502;
        res.end(`Bad Gateway: ${err instanceof Error ? err.message : String(err)}`);
      }
    });

    server.on('connection', (socket) => {
      activeSockets.add(socket);
      socket.once('close', () => activeSockets.delete(socket));
    });

    server.on('connect', async (req, clientSocket: Socket, head) => {
      stats.connections += 1;
      activeSockets.add(clientSocket);
      clientSocket.once('close', () => activeSockets.delete(clientSocket));

      if (dropConnections) {
        clientSocket.destroy();
        return;
      }
      if (!checkProxyAuth(req.headers)) {
        stats.authFailures += 1;
        clientSocket.write(
          'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="MockProxy"\r\n\r\n',
        );
        clientSocket.destroy();
        return;
      }
      if (delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
        if (clientSocket.destroyed) return;
      }

      const authority = req.url ?? '';
      stats.connectTargets.push(authority);
      const { host, port } = parseHostPort(authority, 443);

      try {
        const targetSocket = await connectWithEgressTracking(host, port, () => egressBinding);
        activeSockets.add(targetSocket);
        targetSocket.once('close', () => activeSockets.delete(targetSocket));

        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length > 0) {
          targetSocket.write(head);
        }
        clientSocket.pipe(targetSocket);
        targetSocket.pipe(clientSocket);

        const cleanupBoth = (): void => {
          clientSocket.destroy();
          targetSocket.destroy();
        };
        clientSocket.on('error', cleanupBoth);
        targetSocket.on('error', cleanupBoth);
      } catch {
        clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
        clientSocket.destroy();
      }
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', reject);
        resolve();
      });
    });

    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Mock HTTP Proxy 启动失败');
    }

    let closed = false;
    const close = async (): Promise<void> => {
      if (closed) return;
      closed = true;
      for (const s of activeSockets) {
        s.destroy();
      }
      activeSockets.clear();
      await new Promise<void>((r) => server.close(() => r()));
    };
    sandbox.trackCleanup(close);

    const handle: MockProxyNodeHandle = {
      name,
      protocol: 'http',
      host: '127.0.0.1',
      port: addr.port,
      url: `http://127.0.0.1:${addr.port}`,
      setDropConnections: (drop) => {
        dropConnections = drop;
      },
      setDelayMs: (ms) => {
        delayMs = ms;
      },
      setEgressBinding: (binding) => {
        egressBinding = binding;
      },
      getStats: () => ({
        connections: stats.connections,
        connectTargets: [...stats.connectTargets],
        authFailures: stats.authFailures,
      }),
      resetStats: () => {
        stats.connections = 0;
        stats.connectTargets.length = 0;
        stats.authFailures = 0;
      },
      close,
    };
    nodes.push(handle);
    return handle;
  }

  async function createSocks5Proxy(opts?: MockProxyNodeOptions): Promise<MockProxyNodeHandle> {
    const name = opts?.name ?? `mock-socks5-${nodes.length + 1}`;
    let dropConnections = opts?.dropConnections ?? false;
    let delayMs = opts?.delayMs ?? 0;
    let egressBinding = opts?.egressBinding ?? null;
    const stats: MockProxyStats = { connections: 0, connectTargets: [], authFailures: 0 };
    const activeSockets = new Set<Socket>();

    const server = net.createServer((clientSocket) => {
      stats.connections += 1;
      activeSockets.add(clientSocket);
      clientSocket.once('close', () => activeSockets.delete(clientSocket));

      if (dropConnections) {
        clientSocket.destroy();
        return;
      }

      let stage: 'greeting' | 'auth' | 'request' | 'tunnel' = 'greeting';
      let buf = Buffer.alloc(0);

      const processBuffer = async (): Promise<void> => {
        if (stage === 'greeting') {
          if (buf.length < 2) return;
          const nMethods = buf[1];
          if (buf.length < 2 + nMethods) return;
          const methods = buf.subarray(2, 2 + nMethods);
          buf = buf.subarray(2 + nMethods);

          const requireAuth = Boolean(opts?.username);
          const wantedMethod = requireAuth ? 0x02 : 0x00;
          if (!methods.includes(wantedMethod)) {
            clientSocket.write(Buffer.from([0x05, 0xff]));
            clientSocket.destroy();
            return;
          }

          clientSocket.write(Buffer.from([0x05, wantedMethod]));
          stage = requireAuth ? 'auth' : 'request';
        }

        if (stage === 'auth') {
          if (buf.length < 2) return;
          const uLen = buf[1];
          if (buf.length < 2 + uLen + 1) return;
          const uName = buf.subarray(2, 2 + uLen).toString('utf8');
          const pLen = buf[2 + uLen];
          if (buf.length < 2 + uLen + 1 + pLen) return;
          const pass = buf.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
          buf = buf.subarray(3 + uLen + pLen);

          if (uName !== opts?.username || pass !== (opts?.password ?? '')) {
            stats.authFailures += 1;
            clientSocket.write(Buffer.from([0x01, 0x01]));
            clientSocket.destroy();
            return;
          }
          clientSocket.write(Buffer.from([0x01, 0x00]));
          stage = 'request';
        }

        if (stage === 'request') {
          if (buf.length < 4) return;
          const cmd = buf[1];
          const atyp = buf[3];
          let host = '';
          let headerLen = 0;

          if (atyp === 0x01) {
            if (buf.length < 10) return;
            host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
            headerLen = 10;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            const dLen = buf[4];
            if (buf.length < 5 + dLen + 2) return;
            host = buf.subarray(5, 5 + dLen).toString('utf8');
            headerLen = 5 + dLen + 2;
          } else if (atyp === 0x04) {
            if (buf.length < 22) return;
            const groups: string[] = [];
            for (let i = 0; i < 16; i += 2) {
              groups.push(buf.readUInt16BE(4 + i).toString(16));
            }
            host = groups.join(':');
            headerLen = 22;
          } else {
            clientSocket.write(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            clientSocket.destroy();
            return;
          }

          if (cmd !== 0x01) {
            clientSocket.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            clientSocket.destroy();
            return;
          }

          const targetPort = buf.readUInt16BE(headerLen - 2);
          const leftover = buf.subarray(headerLen);
          buf = Buffer.alloc(0);
          stage = 'tunnel';
          clientSocket.pause();

          if (delayMs > 0) {
            await new Promise((r) => setTimeout(r, delayMs));
            if (clientSocket.destroyed) return;
          }

          stats.connectTargets.push(`${host}:${targetPort}`);

          try {
            const targetSocket = await connectWithEgressTracking(
              host,
              targetPort,
              () => egressBinding,
            );
            activeSockets.add(targetSocket);
            targetSocket.once('close', () => activeSockets.delete(targetSocket));

            clientSocket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            if (leftover.length > 0) {
              targetSocket.write(leftover);
            }
            clientSocket.pipe(targetSocket);
            targetSocket.pipe(clientSocket);
            clientSocket.resume();

            const cleanupBoth = (): void => {
              clientSocket.destroy();
              targetSocket.destroy();
            };
            clientSocket.on('error', cleanupBoth);
            targetSocket.on('error', cleanupBoth);
          } catch {
            clientSocket.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            clientSocket.destroy();
          }
        }
      };

      clientSocket.on('data', (chunk: Buffer) => {
        if (stage === 'tunnel') return;
        buf = Buffer.concat([buf, chunk]);
        void processBuffer().catch(() => clientSocket.destroy());
      });

      clientSocket.on('error', () => clientSocket.destroy());
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', reject);
        resolve();
      });
    });

    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Mock SOCKS5 Proxy 启动失败');
    }

    let closed = false;
    const close = async (): Promise<void> => {
      if (closed) return;
      closed = true;
      for (const s of activeSockets) {
        s.destroy();
      }
      activeSockets.clear();
      await new Promise<void>((r) => server.close(() => r()));
    };
    sandbox.trackCleanup(close);

    const handle: MockProxyNodeHandle = {
      name,
      protocol: 'socks5',
      host: '127.0.0.1',
      port: addr.port,
      url: `socks5://127.0.0.1:${addr.port}`,
      setDropConnections: (drop) => {
        dropConnections = drop;
      },
      setDelayMs: (ms) => {
        delayMs = ms;
      },
      setEgressBinding: (binding) => {
        egressBinding = binding;
      },
      getStats: () => ({
        connections: stats.connections,
        connectTargets: [...stats.connectTargets],
        authFailures: stats.authFailures,
      }),
      resetStats: () => {
        stats.connections = 0;
        stats.connectTargets.length = 0;
        stats.authFailures = 0;
      },
      close,
    };
    nodes.push(handle);
    return handle;
  }

  return {
    createHttpProxy,
    createSocks5Proxy,
    closeAll: async () => {
      for (const n of nodes) {
        await n.close();
      }
    },
  };
}
