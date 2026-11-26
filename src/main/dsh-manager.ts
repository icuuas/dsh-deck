/**
 * DSH 多开建库、主端接管还原、插件技能对比同步与纯内核探活引擎
 *
 * 核心安全与性能红线：
 * 1. 严禁修改、读取或复制 DSH_ISOLATED_ENTRIES（8 项账号、凭据、会话与缓存目录）；
 * 2. 代理参数必须使用 --proxy-bypass-list=127.0.0.0/8;localhost;::1，绝对禁止反向排除回环；
 *    直连模式传 --no-proxy-server 并清空全部 8 个大小写代理环境变量；
 * 3. 创建 Junction 必须使用 fs.symlinkSync(realSrc, dst, 'junction')；
 *    卸载或删除联接前必须先 lstatSync().isSymbolicLink() 并调用 fs.unlinkSync()，绝不递归删除源目录；
 * 4. 平时探活仅使用纯内核 process.kill(pid, 0)，仅在 PID 集合变化或显式/长间隔扫描时才执行单次归属；
 * 5. 仅使用 js-yaml，原子写复用 ConfigStore 的 atomicWriteTextSync，并通过桥接接口解耦 M2/M3。
 */
import { execFile as nodeExecFile, spawn as nodeSpawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import yaml from 'js-yaml';
import {
  DEFAULT_GATEWAY_HOST_START,
  DEFAULT_GATEWAY_PORT_START,
  DSH_BASE_BUNDLES,
  DSH_CLONABLE_ASSETS,
  DSH_DEFAULT_HOME_DIR_NAME,
  DSH_DEFAULT_NO_PROXY_ENV,
  DSH_DEFAULT_USER_DATA_SUBDIR,
  DSH_DIRECT_NO_PROXY_ARG,
  DSH_EXE_NAME,
  DSH_GATEWAY_CORDIS_IDS,
  DSH_GATEWAY_PROVIDER_ID,
  DSH_ISOLATED_ENTRIES,
  DSH_KEEP_CORDIS_PATCH_IDS,
  DSH_PLACEHOLDER_KEY_ENV,
  DSH_PRIMARY_BACKUP_SUFFIX,
  DSH_PROFILE_SUBPATH,
  DSH_PROXY_ENV_VARS_TO_CLEAR,
  DSH_RUNTIMES_DIR,
  DSH_SAFE_PROXY_BYPASS_LIST,
} from '../shared/constants';
import type { IpcErrorCode } from '../shared/ipc';
import type {
  CreateInstanceInput,
  DshDetectResult,
  DshInstance,
  DshInstanceRuntime,
  DshStorageStrategy,
  EgressProbeResult,
  InstanceProxyMode,
  PluginItemInfo,
  PluginSkillDiff,
  PresetAssetInfo,
  SkillItemInfo,
  SyncResult,
  SyncSelectionRequest,
  UpdateInstanceInput,
  UpstreamProvider,
} from '../shared/types';
import { atomicWriteTextSync, ConfigStore } from './config-store';
import { createWinNative, type FocusWindowResult, type WinNative } from './win-native';

const execFileAsync = promisify(nodeExecFile);

const NO_ORIGINAL_PATCH_SENTINEL = '# __DSH_DECK_NO_ORIGINAL_PATCH__\n';
const DEFAULT_PROCESS_SCAN_INTERVAL_MS = 60_000;
const ISOLATED_ENTRY_SET = new Set<string>(
  DSH_ISOLATED_ENTRIES.map((entry) => entry.toLowerCase()),
);
const BASE_BUNDLE_SET = new Set<string>(DSH_BASE_BUNDLES);
const KEEP_PATCH_ID_SET = new Set<string>(DSH_KEEP_CORDIS_PATCH_IDS);
const GATEWAY_PATCH_ID_SET = new Set<string>(DSH_GATEWAY_CORDIS_IDS);
const PROXY_ENV_CLEAR_SET = new Set<string>(
  DSH_PROXY_ENV_VARS_TO_CLEAR.map((envKey) => envKey.toLowerCase()),
);

export class DshManagerError extends Error {
  public readonly code: IpcErrorCode;
  public readonly details?: unknown;

  constructor(code: IpcErrorCode, message: string, details?: unknown) {
    super(message);
    this.name = 'DshManagerError';
    this.code = code;
    this.details = details;
  }
}

export interface DshGatewayBridge {
  ensureInstanceGateway(instanceId: string): Promise<{
    host: string;
    port: number;
    baseUrl: string;
  }>;
  stopInstanceGateway?(instanceId: string): Promise<void>;
  getListenerStatus?(instanceId: string): {
    listening: boolean;
    host: string;
    port: number;
    error?: string;
  };
}

export interface DshNetworkBridge {
  ensureStarted?(): Promise<{ running: boolean; reason?: string }>;
  getChannelProxyUrl(channelId: string): string | null;
  checkIpCollision?(
    channelId: string | undefined,
    proxyMode: InstanceProxyMode,
    customProxyUrl?: string,
  ): Promise<{
    hasConflict: boolean;
    conflicts: Array<{ ip: string; ownerNames: string[] }>;
  }>;
  probeInstanceEgress?(instance: DshInstance): Promise<EgressProbeResult | undefined>;
  probeChannelEgress?(channelId: string): Promise<EgressProbeResult>;
}

export type DshMihomoBridge = DshNetworkBridge;

export interface SpawnedProcessHandle {
  pid?: number;
  unref(): void;
}

export interface ProcessRecordInfo {
  pid: number;
  parentPid?: number;
  name?: string;
  commandLine?: string;
  executablePath?: string;
}

export interface DshProcessOps {
  isPidAlive?(pid: number): boolean;
  spawnProcess?(
    command: string,
    args: string[],
    options: {
      cwd: string;
      env: NodeJS.ProcessEnv;
      detached?: boolean;
      windowsHide?: boolean;
      stdio?: 'ignore';
    },
  ): SpawnedProcessHandle;
  execFile?(
    file: string,
    args: string[],
    options?: { timeout?: number; windowsHide?: boolean },
  ): Promise<{ stdout: string; stderr: string }>;
  listDshPids?(): Promise<number[]>;
  queryProcessDetails?(): Promise<ProcessRecordInfo[]>;
  killProcessTree?(pid: number): Promise<void>;
}

export interface DshDetectRoots {
  homeDir?: string;
  appDataDir?: string;
  localAppDataDir?: string;
  programFilesDirs?: string[];
  disableRegistryQuery?: boolean;
}

export interface DshManagerOptions {
  store: ConfigStore;
  winNative?: WinNative;
  gatewayBridge?: DshGatewayBridge;
  networkBridge?: DshNetworkBridge;
  mihomoBridge?: DshNetworkBridge;
  processOps?: DshProcessOps;
  detectRoots?: DshDetectRoots;
  deckExePath?: string;
  processScanIntervalMs?: number;
}

export interface BuildLaunchSpecOptions {
  exePath: string;
  gatewayBaseUrl: string;
  proxyUrl?: string | null;
  baseEnv?: NodeJS.ProcessEnv;
  placeholderKey?: string;
}

export interface LaunchSpec {
  command: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
}

interface ProfilePackageJson {
  name?: string;
  private?: boolean;
  dependencies?: Record<string, string>;
  dsh?: {
    profile?: {
      bundles?: string[];
      [k: string]: unknown;
    };
    [k: string]: unknown;
  };
  [k: string]: unknown;
}

interface CordisPatchEntry {
  id?: string;
  name?: string;
  config?: Record<string, unknown>;
  [k: string]: unknown;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isExistingFile(filePath: string): boolean {
  try {
    return fs.existsSync(filePath) && fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isExistingDir(dirPath: string): boolean {
  try {
    return fs.existsSync(dirPath) && fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function isSymlinkOrJunction(targetPath: string): boolean {
  try {
    return fs.lstatSync(targetPath).isSymbolicLink();
  } catch {
    return false;
  }
}

/**
 * 仅解除符号链接/Junction 本身，绝不递归清理目标目录内容
 */
function safeUnlinkIfSymlink(targetPath: string): boolean {
  if (!isSymlinkOrJunction(targetPath)) {
    return false;
  }
  fs.unlinkSync(targetPath);
  return true;
}

/**
 * 安全删除文件或目录树（遇到 Junction / 符号链接立即 unlink，绝不穿透删除源目录内容）
 */
export function safeRemoveTreeSync(targetPath: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return;
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    fs.unlinkSync(targetPath);
    return;
  }

  if (stat.isDirectory()) {
    const entries = fs.readdirSync(targetPath);
    for (const entry of entries) {
      safeRemoveTreeSync(path.join(targetPath, entry));
    }
    fs.rmdirSync(targetPath);
    return;
  }

  fs.unlinkSync(targetPath);
}

function createJunctionSafe(sourceDir: string, linkPath: string): void {
  const realSource = fs.realpathSync(sourceDir);
  fs.mkdirSync(path.dirname(linkPath), { recursive: true });
  // 若目标路径已存在失效或旧符号链接/Junction，先安全卸载避免 EEXIST
  safeUnlinkIfSymlink(linkPath);
  fs.symlinkSync(realSource, linkPath, 'junction');
}

function normalizePathForCompare(p: string): string {
  const resolved = path.resolve(p).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isPathInsideRoot(targetPath: string, rootPath: string): boolean {
  const normTarget = normalizePathForCompare(targetPath);
  const normRoot = normalizePathForCompare(rootPath);
  if (normTarget === normRoot) {
    return true;
  }
  const sep = process.platform === 'win32' ? '\\' : '/';
  return normTarget.startsWith(`${normRoot}${sep}`);
}

function isIsolatedTargetPath(targetPath: string, isolatedBaseDirs: string[] = []): boolean {
  const resolved = path.resolve(targetPath);
  const baseNameLower = path.basename(resolved).toLowerCase();
  if (ISOLATED_ENTRY_SET.has(baseNameLower)) {
    return true;
  }

  for (const baseDir of isolatedBaseDirs) {
    if (!baseDir) continue;
    for (const isolated of DSH_ISOLATED_ENTRIES) {
      const isolatedPath = path.join(baseDir, isolated);
      if (isPathInsideRoot(resolved, isolatedPath)) {
        return true;
      }
      try {
        const realIsolatedPath = fs.realpathSync(isolatedPath);
        if (isPathInsideRoot(resolved, realIsolatedPath)) {
          return true;
        }
      } catch {
        // 隔离条目不存在或不可解析时忽略
      }
    }
  }

  // 检查任何 .dsh* 目录之下的子路径段是否命中隔离项
  const segments = resolved.split(/[\\/]+/).filter(Boolean);
  for (let i = 0; i < segments.length - 1; i += 1) {
    if (/^\.dsh(?:$|-)/i.test(segments[i])) {
      for (let j = i + 1; j < segments.length; j += 1) {
        if (ISOLATED_ENTRY_SET.has(segments[j].toLowerCase())) {
          return true;
        }
      }
    }
  }

  return false;
}

interface SafeCopyDirOptions {
  allowedRoots: string[];
  isolatedBaseDirs?: string[];
  visitedRealPaths?: Set<string>;
}

function resolveRealRoots(roots: string[]): string[] {
  const resolved: string[] = [];
  for (const root of roots) {
    try {
      resolved.push(fs.realpathSync(root));
    } catch {
      resolved.push(path.resolve(root));
    }
  }
  return resolved;
}

/**
 * 安全递归复制目录树：
 * 绝不盲目 dereference 外部或指向 DSH_ISOLATED_ENTRIES 的符号链接/Junction，
 * 遇到悬空软链、隔离目标软链或逃逸出授权源根目录的软链一律安全跳过，同时防范目录环路。
 */
function safeCopyDirTreeSync(
  srcDir: string,
  dstDir: string,
  options: SafeCopyDirOptions,
): void {
  const allowedRealRoots = resolveRealRoots(options.allowedRoots);
  const isolatedBaseDirs = options.isolatedBaseDirs ?? [];
  const visitedRealPaths = options.visitedRealPaths ?? new Set<string>();

  let rootReal: string;
  try {
    rootReal = fs.realpathSync(srcDir);
  } catch {
    return;
  }

  if (isSymlinkOrJunction(srcDir)) {
    if (isIsolatedTargetPath(rootReal, isolatedBaseDirs)) {
      return;
    }
    if (
      allowedRealRoots.length > 0 &&
      !allowedRealRoots.some((root) => isPathInsideRoot(rootReal, root))
    ) {
      return;
    }
  }

  let rootStat: fs.Stats;
  try {
    rootStat = fs.statSync(rootReal);
  } catch {
    return;
  }
  if (!rootStat.isDirectory()) {
    return;
  }

  const normRootReal = normalizePathForCompare(rootReal);
  if (visitedRealPaths.has(normRootReal)) {
    return;
  }
  visitedRealPaths.add(normRootReal);

  try {
    fs.mkdirSync(dstDir, { recursive: true });
    const entryNames = fs.readdirSync(rootReal);

    for (const entryName of entryNames) {
      const srcEntry = path.join(rootReal, entryName);
      const dstEntry = path.join(dstDir, entryName);

      let lstat: fs.Stats;
      try {
        lstat = fs.lstatSync(srcEntry);
      } catch {
        continue;
      }

      if (lstat.isSymbolicLink()) {
        let realTarget: string;
        try {
          realTarget = fs.realpathSync(srcEntry);
        } catch {
          // 悬空符号链接/Junction 直接跳过
          continue;
        }

        if (isIsolatedTargetPath(realTarget, isolatedBaseDirs)) {
          continue;
        }
        if (
          allowedRealRoots.length > 0 &&
          !allowedRealRoots.some((root) => isPathInsideRoot(realTarget, root))
        ) {
          // 逃逸出授权源根目录的符号链接/Junction 安全跳过不复制
          continue;
        }

        let targetStat: fs.Stats;
        try {
          targetStat = fs.statSync(realTarget);
        } catch {
          continue;
        }

        if (targetStat.isDirectory()) {
          safeCopyDirTreeSync(realTarget, dstEntry, {
            allowedRoots: allowedRealRoots,
            isolatedBaseDirs,
            visitedRealPaths,
          });
        } else if (targetStat.isFile()) {
          fs.copyFileSync(realTarget, dstEntry);
        }
        continue;
      }

      if (lstat.isDirectory()) {
        safeCopyDirTreeSync(srcEntry, dstEntry, {
          allowedRoots: allowedRealRoots,
          isolatedBaseDirs,
          visitedRealPaths,
        });
      } else if (lstat.isFile()) {
        fs.copyFileSync(srcEntry, dstEntry);
      }
    }
  } finally {
    visitedRealPaths.delete(normRootReal);
  }
}

function isSafeSourceFile(
  filePath: string,
  allowedRoot: string,
  isolatedBaseDirs: string[],
): boolean {
  if (!isExistingFile(filePath)) {
    return false;
  }
  if (!isSymlinkOrJunction(filePath)) {
    return true;
  }
  try {
    const realTarget = fs.realpathSync(filePath);
    if (isIsolatedTargetPath(realTarget, isolatedBaseDirs)) {
      return false;
    }
    const realAllowed = fs.realpathSync(allowedRoot);
    return isPathInsideRoot(realTarget, realAllowed);
  } catch {
    return false;
  }
}

function containsPathWithBoundary(haystackRaw: string, needleRaw: string): boolean {
  const needle = normalizePathForCompare(needleRaw).replace(/\\/g, '/').toLowerCase();
  if (!needle) {
    return false;
  }
  const haystack = haystackRaw.replace(/\\/g, '/').toLowerCase();
  let startIndex = 0;
  while (startIndex <= haystack.length - needle.length) {
    const idx = haystack.indexOf(needle, startIndex);
    if (idx < 0) {
      return false;
    }
    const leftOk = idx === 0 || /[\s"'=;,()]/.test(haystack[idx - 1]);
    const endIdx = idx + needle.length;
    const rightOk = endIdx === haystack.length || /[\\/\s"';,()]/.test(haystack[endIdx]);
    if (leftOk && rightOk) {
      return true;
    }
    startIndex = idx + 1;
  }
  return false;
}

function getProfileDir(dshHome: string): string {
  return path.join(dshHome, ...DSH_PROFILE_SUBPATH);
}

function getPackageJsonPath(dshHome: string): string {
  return path.join(getProfileDir(dshHome), 'package.json');
}

function getCordisPatchPath(dshHome: string): string {
  return path.join(getProfileDir(dshHome), 'cordis.patch.yml');
}

function getNodeModulesPath(dshHome: string): string {
  return path.join(getProfileDir(dshHome), 'node_modules');
}

function getRuntimesPath(dshHome: string): string {
  return path.join(dshHome, DSH_RUNTIMES_DIR);
}

function getSkillsDir(dshHome: string): string {
  return path.join(dshHome, 'skills');
}

function readPackageJsonSafe(filePath: string): ProfilePackageJson {
  try {
    if (!isExistingFile(filePath)) {
      return {};
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? (parsed as ProfilePackageJson) : {};
  } catch {
    return {};
  }
}

function readInstalledPkgVersion(nodeModulesDir: string, pkgName: string): string | undefined {
  try {
    const segments = pkgName.split('/');
    const pkgJsonPath = path.join(nodeModulesDir, ...segments, 'package.json');
    if (!isExistingFile(pkgJsonPath)) {
      return undefined;
    }
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as { version?: unknown };
    return typeof parsed.version === 'string' && parsed.version.trim()
      ? parsed.version.trim()
      : undefined;
  } catch {
    return undefined;
  }
}

function parseCordisPatchArray(filePath: string): CordisPatchEntry[] {
  try {
    if (!isExistingFile(filePath)) {
      return [];
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = yaml.load(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter((item): item is CordisPatchEntry => isPlainObject(item));
  } catch {
    return [];
  }
}

function dumpCordisPatchArray(entries: CordisPatchEntry[]): string {
  return yaml.dump(entries, {
    noRefs: true,
    lineWidth: 120,
    quotingType: '"',
  });
}

function getPatchEntryId(entry: CordisPatchEntry): string {
  if (typeof entry.id === 'string' && entry.id.trim()) {
    return entry.id.trim();
  }
  if (typeof entry.name === 'string' && entry.name.trim()) {
    return entry.name.trim();
  }
  return '';
}

function isPatchTakenOver(patchFile: string): boolean {
  const entries = parseCordisPatchArray(patchFile);
  for (const entry of entries) {
    const id = getPatchEntryId(entry);
    if (id === 'agent-default-model' && isPlainObject(entry.config)) {
      if (entry.config.provider === DSH_GATEWAY_PROVIDER_ID) {
        return true;
      }
    }
    if (id === 'llm-pi-ai' && isPlainObject(entry.config)) {
      const providers = entry.config.providers;
      if (isPlainObject(providers) && DSH_GATEWAY_PROVIDER_ID in providers) {
        return true;
      }
    }
  }
  return false;
}

const SCOPED_PLUGIN_NAME_REGEX = /^@[a-z0-9._~-]+\/[a-z0-9._~-]+$/i;
const UNSCOPED_PLUGIN_NAME_REGEX = /^[a-z0-9._~-]+$/i;

function assertSafePluginName(name: string): void {
  const trimmed = name.trim();
  if (
    !trimmed ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('\0') ||
    trimmed.includes('\\') ||
    trimmed.includes('..') ||
    trimmed.includes(':') ||
    trimmed.startsWith('/') ||
    trimmed.endsWith('/') ||
    ISOLATED_ENTRY_SET.has(trimmed.toLowerCase())
  ) {
    throw new DshManagerError('VALIDATION_ERROR', `非法的插件名称（存在路径穿越或隔离项风险）: ${name}`);
  }

  if (trimmed.startsWith('@')) {
    if (!SCOPED_PLUGIN_NAME_REGEX.test(trimmed)) {
      throw new DshManagerError('VALIDATION_ERROR', `非法的 npm 作用域插件包名格式: ${name}`);
    }
    const [scopeSegment, pkgSegment] = trimmed.split('/');
    const scopeName = scopeSegment.slice(1);
    if (
      !scopeName ||
      !pkgSegment ||
      scopeName === '.' ||
      scopeName === '..' ||
      pkgSegment === '.' ||
      pkgSegment === '..' ||
      ISOLATED_ENTRY_SET.has(scopeName.toLowerCase()) ||
      ISOLATED_ENTRY_SET.has(pkgSegment.toLowerCase())
    ) {
      throw new DshManagerError('VALIDATION_ERROR', `非法的插件作用域或包名段（禁止路径段或隔离项）: ${name}`);
    }
    return;
  }

  if (!UNSCOPED_PLUGIN_NAME_REGEX.test(trimmed)) {
    throw new DshManagerError('VALIDATION_ERROR', `非法的 npm 插件包名格式: ${name}`);
  }
}

function assertSafeSkillName(name: string): void {
  const trimmed = name.trim();
  if (
    !trimmed ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('\0') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('..') ||
    trimmed.includes(':') ||
    ISOLATED_ENTRY_SET.has(trimmed.toLowerCase())
  ) {
    throw new DshManagerError('VALIDATION_ERROR', `非法的技能目录名称: ${name}`);
  }
}

interface DirSignature {
  maxMtimeMs: number;
  entries: Array<{ relPath: string; size: number; content: Buffer }>;
}

function listSkillDirNames(skillsRoot: string, homeDir: string): Set<string> {
  const names = new Set<string>();
  if (!isExistingDir(skillsRoot)) {
    return names;
  }
  const items = fs.readdirSync(skillsRoot, { withFileTypes: true });
  for (const d of items) {
    if (ISOLATED_ENTRY_SET.has(d.name.toLowerCase())) {
      continue;
    }
    const fullPath = path.join(skillsRoot, d.name);
    if (d.isDirectory()) {
      names.add(d.name);
      continue;
    }
    if ((d.isSymbolicLink() || isSymlinkOrJunction(fullPath)) && isExistingDir(fullPath)) {
      try {
        const realTarget = fs.realpathSync(fullPath);
        if (!isIsolatedTargetPath(realTarget, [homeDir])) {
          names.add(d.name);
        }
      } catch {
        // 悬空联接忽略
      }
    }
  }
  return names;
}

function readSkillSignature(skillDir: string, isolatedBaseDirs: string[] = []): DirSignature {
  const entries: Array<{ relPath: string; size: number; content: Buffer }> = [];
  let maxMtimeMs = 0;
  const visitedRealPaths = new Set<string>();

  const walk = (currentDir: string, prefix: string): void => {
    let realCurrentDir: string;
    try {
      realCurrentDir = fs.realpathSync(currentDir);
    } catch {
      return;
    }
    if (isIsolatedTargetPath(realCurrentDir, isolatedBaseDirs)) {
      return;
    }
    const normRealDir = normalizePathForCompare(realCurrentDir);
    if (visitedRealPaths.has(normRealDir)) {
      return;
    }
    visitedRealPaths.add(normRealDir);

    try {
      const items = fs.readdirSync(realCurrentDir, { withFileTypes: true });
      items.sort((a, b) => a.name.localeCompare(b.name));
      for (const item of items) {
        const fullPath = path.join(realCurrentDir, item.name);
        const relPath = prefix ? `${prefix}/${item.name}` : item.name;
        let lstat: fs.Stats;
        try {
          lstat = fs.lstatSync(fullPath);
        } catch {
          continue;
        }

        if (lstat.isSymbolicLink()) {
          let realTarget: string;
          try {
            realTarget = fs.realpathSync(fullPath);
          } catch {
            continue;
          }
          if (isIsolatedTargetPath(realTarget, isolatedBaseDirs)) {
            continue;
          }
        }

        let st: fs.Stats;
        try {
          st = fs.statSync(fullPath);
        } catch {
          continue;
        }
        if (st.mtimeMs > maxMtimeMs) {
          maxMtimeMs = st.mtimeMs;
        }
        if (st.isDirectory()) {
          walk(fullPath, relPath);
        } else if (st.isFile()) {
          const content = st.size <= 256 * 1024 ? fs.readFileSync(fullPath) : Buffer.alloc(0);
          entries.push({ relPath, size: st.size, content });
        }
      }
    } finally {
      visitedRealPaths.delete(normRealDir);
    }
  };

  if (isExistingDir(skillDir)) {
    try {
      const realRoot = fs.realpathSync(skillDir);
      if (!isIsolatedTargetPath(realRoot, isolatedBaseDirs)) {
        const rootStat = fs.statSync(realRoot);
        maxMtimeMs = rootStat.mtimeMs;
        walk(realRoot, '');
      }
    } catch {
      // 忽略无法解析的目录
    }
  }

  return { maxMtimeMs, entries };
}

function areDirSignaturesEqual(a: DirSignature, b: DirSignature): boolean {
  if (a.entries.length !== b.entries.length) {
    return false;
  }
  for (let i = 0; i < a.entries.length; i += 1) {
    const ea = a.entries[i];
    const eb = b.entries[i];
    if (ea.relPath !== eb.relPath || ea.size !== eb.size) {
      return false;
    }
    if (!ea.content.equals(eb.content)) {
      return false;
    }
  }
  return true;
}

function parseTasklistCsvPids(stdout: string): number[] {
  const pids = new Set<number>();
  const lines = stdout.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('INFO:') || trimmed.startsWith('信息:')) {
      continue;
    }
    // CSV 格式: "DeepSeek Harness.exe","12345","Console","1","120,000 K"
    const cols = trimmed.match(/"([^"]*)"/g);
    if (!cols || cols.length < 2) {
      continue;
    }
    const pidStr = cols[1].replace(/"/g, '').trim();
    const pid = Number.parseInt(pidStr, 10);
    if (Number.isInteger(pid) && pid > 0) {
      pids.add(pid);
    }
  }
  return Array.from(pids).sort((a, b) => a - b);
}

function extractUserDataDirFromCmd(cmdLine: string): string | null {
  const m = cmdLine.match(/--user-data-dir=(?:"([^"]+)"|'([^']+)'|(\S+))/i);
  if (!m) {
    return null;
  }
  return m[1] ?? m[2] ?? m[3] ?? null;
}

/**
 * 纯函数：构造 DSH 子进程启动规格（含防回环代理参数与 8 项代理环境变量隔离）
 */
export function buildLaunchSpec(
  inst: DshInstance,
  opts: BuildLaunchSpecOptions,
): LaunchSpec {
  const exePath = opts.exePath?.trim();
  if (!exePath) {
    throw new DshManagerError('DSH_ERROR', '未指定 DSH 可执行文件路径');
  }

  const args: string[] = [`--user-data-dir=${inst.userDataDir}`];
  const env: NodeJS.ProcessEnv = { ...(opts.baseEnv ?? process.env) };

  // 红线：启动前大小写不敏感彻底清理标准代理环境变量全变体（如 Http_Proxy/Https_Proxy/All_Proxy/No_Proxy）
  for (const envKey of Object.keys(env)) {
    if (PROXY_ENV_CLEAR_SET.has(envKey.toLowerCase())) {
      delete env[envKey];
    }
  }

  env.DSH_HOME = inst.dshHome;
  env[DSH_PLACEHOLDER_KEY_ENV] = opts.placeholderKey || 'dsh-deck-gateway-key';
  env.DSH_USER_AGENT_SUFFIX = '';
  env.DSH_GATEWAY_BASE_URL = opts.gatewayBaseUrl;

  if (inst.proxyMode === 'direct') {
    if (inst.autoBypassSystemProxy !== false) {
      args.push(DSH_DIRECT_NO_PROXY_ARG);
    }
    env.NO_PROXY = DSH_DEFAULT_NO_PROXY_ENV;
    env.no_proxy = DSH_DEFAULT_NO_PROXY_ENV;
  } else {
    const proxyUrl = opts.proxyUrl?.trim();
    if (!proxyUrl) {
      throw new DshManagerError(
        'DSH_ERROR',
        `实例 "${inst.name}" 配置为代理模式 (${inst.proxyMode})，但未提供有效代理地址`,
      );
    }
    args.push(`--proxy-server=${proxyUrl}`);
    // 红线：仅使用 127.0.0.0/8;localhost;::1，绝对禁止附加反向排除回环标记
    args.push(`--proxy-bypass-list=${DSH_SAFE_PROXY_BYPASS_LIST}`);

    env.HTTP_PROXY = proxyUrl;
    env.HTTPS_PROXY = proxyUrl;
    env.http_proxy = proxyUrl;
    env.https_proxy = proxyUrl;

    const allProxy =
      inst.proxyMode === 'vpn_channel'
        ? proxyUrl.replace(/^http:\/\//i, 'socks5://')
        : proxyUrl;
    env.ALL_PROXY = allProxy;
    env.all_proxy = allProxy;
    env.NO_PROXY = DSH_DEFAULT_NO_PROXY_ENV;
    env.no_proxy = DSH_DEFAULT_NO_PROXY_ENV;
  }

  let cwd = path.dirname(path.resolve(exePath));
  const preferredWorkDir = inst.defaultWorkDir?.trim();
  if (preferredWorkDir && isExistingDir(preferredWorkDir)) {
    cwd = path.resolve(preferredWorkDir);
  } else if (inst.dshHome?.trim() && isExistingDir(inst.dshHome)) {
    cwd = path.resolve(inst.dshHome);
  }

  return {
    command: path.resolve(exePath),
    args,
    cwd,
    env,
  };
}

export class DshManager extends EventEmitter {
  private readonly store: ConfigStore;
  private readonly winNative: WinNative;
  private readonly gatewayBridge?: DshGatewayBridge;
  private readonly networkBridge?: DshNetworkBridge;
  private readonly processOps: DshProcessOps;
  private readonly detectRoots?: DshDetectRoots;
  private readonly deckExePath?: string;
  private readonly processScanIntervalMs: number;

  private readonly runtimes = new Map<string, DshInstanceRuntime>();
  private lastPidSignature: string | null = null;
  private lastProcessScanAt = 0;

  constructor(
    optionsOrStore: DshManagerOptions | ConfigStore,
    legacyDeps?: Omit<DshManagerOptions, 'store'>,
  ) {
    super();
    const opts: DshManagerOptions =
      optionsOrStore instanceof ConfigStore
        ? { store: optionsOrStore, ...(legacyDeps ?? {}) }
        : optionsOrStore;

    if (!opts.store) {
      throw new DshManagerError('VALIDATION_ERROR', 'DshManager 必须提供 ConfigStore 实例');
    }

    this.store = opts.store;
    this.winNative = opts.winNative ?? createWinNative();
    this.gatewayBridge = opts.gatewayBridge;
    this.networkBridge = opts.networkBridge ?? opts.mihomoBridge;
    this.processOps = opts.processOps ?? {};
    this.detectRoots = opts.detectRoots;
    this.deckExePath = opts.deckExePath;
    this.processScanIntervalMs = opts.processScanIntervalMs ?? DEFAULT_PROCESS_SCAN_INTERVAL_MS;

    this.syncRuntimesWithConfig();
  }

  // ==================== 探测与主桌面端接管/还原 ====================

  public async detectDshInstallation(customExePath?: string): Promise<DshDetectResult> {
    const cfg = this.store.getConfig();
    const roots = this.resolveRoots();

    const primaryDshHome =
      cfg.paths.primaryDshHome.trim() ||
      (!this.detectRoots ? process.env.DSH_HOME?.trim() : '') ||
      path.join(roots.homeDir, DSH_DEFAULT_HOME_DIR_NAME);

    const primaryUserDataDir =
      cfg.paths.primaryUserDataDir.trim() ||
      path.join(roots.appDataDir, ...DSH_DEFAULT_USER_DATA_SUBDIR);

    let resolvedExePath = '';
    const hasExplicitCustomExe = Boolean(customExePath && customExePath.trim());

    if (hasExplicitCustomExe) {
      const explicit = path.resolve(customExePath!.trim());
      if (isExistingFile(explicit)) {
        resolvedExePath = explicit;
      }
    } else {
      const candidateExes: string[] = [];
      if (cfg.paths.dshExe.trim()) {
        candidateExes.push(path.resolve(cfg.paths.dshExe.trim()));
      }
      if (!this.detectRoots && process.env.DSH_EXE_PATH?.trim()) {
        candidateExes.push(path.resolve(process.env.DSH_EXE_PATH.trim()));
      }
      for (const candidate of candidateExes) {
        if (isExistingFile(candidate)) {
          resolvedExePath = candidate;
          break;
        }
      }
    }

    if (!hasExplicitCustomExe && !resolvedExePath && cfg.paths.autoDetectDsh !== false) {
      // 3. Windows 注册表 Uninstall 键单次按需探测
      if (process.platform === 'win32' && !roots.disableRegistryQuery) {
        const regExe = await this.queryDshExeFromRegistry();
        if (regExe && isExistingFile(regExe)) {
          resolvedExePath = regExe;
        }
      }

      // 4. 标准系统目录候选探测（零硬编码个人路径）
      if (!resolvedExePath) {
        const systemCandidates = [
          path.join(roots.localAppDataDir, 'Programs', 'deepseek-harness', DSH_EXE_NAME),
          path.join(roots.localAppDataDir, 'Programs', 'DeepSeek Harness', DSH_EXE_NAME),
          path.join(roots.localAppDataDir, 'DeepSeek Harness', DSH_EXE_NAME),
          ...roots.programFilesDirs.flatMap((pf) => [
            path.join(pf, 'DeepSeek Harness', DSH_EXE_NAME),
            path.join(pf, 'deepseek-harness', DSH_EXE_NAME),
          ]),
        ];
        for (const candidate of systemCandidates) {
          if (isExistingFile(candidate)) {
            resolvedExePath = path.resolve(candidate);
            break;
          }
        }
      }
    }

    let version: string | undefined;
    if (resolvedExePath) {
      const appPkgPath = path.join(path.dirname(resolvedExePath), 'resources', 'app', 'package.json');
      const appPkg = readPackageJsonSafe(appPkgPath) as { version?: unknown };
      if (typeof appPkg.version === 'string' && appPkg.version.trim()) {
        version = appPkg.version.trim();
      }
    }

    const patchFile = getCordisPatchPath(primaryDshHome);
    const backupFile = `${patchFile}${DSH_PRIMARY_BACKUP_SUFFIX}`;

    return {
      found: Boolean(resolvedExePath),
      exePath: resolvedExePath,
      primaryDshHome,
      primaryDshHomeExists: isExistingDir(primaryDshHome),
      primaryUserDataDir,
      primaryBackedUp: fs.existsSync(backupFile),
      primaryTakenOver: isPatchTakenOver(patchFile),
      version,
    };
  }

  public async takeoverPrimaryGateway(
    enable: boolean,
  ): Promise<{ backedUp: boolean; takenOver: boolean }> {
    const detect = await this.detectDshInstallation();
    const primaryHome = detect.primaryDshHome;
    if (!isExistingDir(primaryHome)) {
      throw new DshManagerError(
        'NOT_FOUND',
        `主桌面端目录不存在: ${primaryHome}，请先安装 DSH 或在设置中确认主端路径`,
      );
    }

    const profileDir = getProfileDir(primaryHome);
    const patchFile = getCordisPatchPath(primaryHome);
    const backupFile = `${patchFile}${DSH_PRIMARY_BACKUP_SUFFIX}`;

    if (enable) {
      fs.mkdirSync(profileDir, { recursive: true });

      // 绝不覆盖既有备份；若接管前原无 cordis.patch.yml，写入专用哨兵以便还原时精确删除
      if (!fs.existsSync(backupFile)) {
        if (fs.existsSync(patchFile)) {
          const original = fs.readFileSync(patchFile, 'utf8');
          atomicWriteTextSync(backupFile, original);
        } else {
          atomicWriteTextSync(backupFile, NO_ORIGINAL_PATCH_SENTINEL);
        }
      }

      const cfg = this.store.getConfig();
      const primaryInst = cfg.instances.find((item) => item.isPrimary);
      const gatewayHost = primaryInst?.gatewayHost || DEFAULT_GATEWAY_HOST_START;
      const gatewayPort = primaryInst?.gatewayPort || DEFAULT_GATEWAY_PORT_START;
      const providerId = primaryInst?.providerId || DSH_GATEWAY_PROVIDER_ID;

      const existingEntries = parseCordisPatchArray(patchFile);
      const mergedEntries = this.mergeGatewayEntriesIntoPatch(
        existingEntries,
        gatewayHost,
        gatewayPort,
        providerId,
      );
      atomicWriteTextSync(patchFile, dumpCordisPatchArray(mergedEntries));

      if (primaryInst) {
        await this.store.updateConfig((draft) => {
          const target = draft.instances.find((item) => item.id === primaryInst.id);
          if (target) {
            target.syncPrimaryProfile = true;
          }
        });
      }

      this.store.appendDiagnosticLog({
        level: 'info',
        source: 'dsh',
        instanceId: primaryInst?.id ?? 'primary',
        message: '已安全备份并接管主桌面端网关配置',
        detail: patchFile,
      });

      return { backedUp: true, takenOver: true };
    }

    // 还原流程
    if (!fs.existsSync(backupFile)) {
      throw new DshManagerError(
        'NOT_FOUND',
        '未找到主桌面端接管备份文件 (.bak-dsh-deck)，无法执行还原',
      );
    }

    const backupContent = fs.readFileSync(backupFile, 'utf8');
    if (backupContent.trim() === NO_ORIGINAL_PATCH_SENTINEL.trim()) {
      if (fs.existsSync(patchFile)) {
        fs.unlinkSync(patchFile);
      }
      if (fs.existsSync(patchFile)) {
        throw new DshManagerError('DSH_ERROR', '还原主桌面端配置失败：无法移除接管配置文件');
      }
    } else {
      atomicWriteTextSync(patchFile, backupContent);
      const restored = fs.readFileSync(patchFile, 'utf8');
      if (restored !== backupContent) {
        throw new DshManagerError('DSH_ERROR', '还原主桌面端配置校验失败：文件内容不一致');
      }
    }

    fs.unlinkSync(backupFile);

    const cfg = this.store.getConfig();
    const primaryInst = cfg.instances.find((item) => item.isPrimary);
    if (primaryInst) {
      await this.store.updateConfig((draft) => {
        const target = draft.instances.find((item) => item.id === primaryInst.id);
        if (target) {
          target.syncPrimaryProfile = false;
        }
      });
    }

    this.store.appendDiagnosticLog({
      level: 'info',
      source: 'dsh',
      instanceId: primaryInst?.id ?? 'primary',
      message: '已还原主桌面端原始配置并清理备份文件',
      detail: patchFile,
    });

    return { backedUp: false, takenOver: false };
  }

  // ==================== 双模建库与实例 CRUD ====================

  public async createInstance(input: CreateInstanceInput): Promise<DshInstance> {
    const trimmedName = input.name?.trim();
    if (!trimmedName) {
      throw new DshManagerError('VALIDATION_ERROR', '实例名称不能为空');
    }
    if (input.proxyMode === 'vpn_channel' && !input.vpnChannelId?.trim()) {
      throw new DshManagerError('VALIDATION_ERROR', 'VPN 通道代理模式必须指定有效的 vpnChannelId');
    }
    if (input.proxyMode === 'custom' && !input.customProxyUrl?.trim()) {
      throw new DshManagerError('VALIDATION_ERROR', '自定义代理模式必须提供代理地址');
    }

    const cfg = this.store.getConfig();
    if (cfg.instances.some((item) => item.name.trim() === trimmedName)) {
      throw new DshManagerError('CONFLICT', `已存在同名实例: ${trimmedName}`);
    }

    const detect = await this.detectDshInstallation();
    const roots = this.resolveRoots();

    const homeBase = this.detectRoots?.homeDir
      ? path.resolve(this.detectRoots.homeDir)
      : cfg.paths.primaryDshHome.trim()
        ? path.dirname(path.resolve(cfg.paths.primaryDshHome.trim()))
        : roots.homeDir;

    const appDataBase = roots.appDataDir;

    const maxIndex = cfg.instances.reduce((acc, item) => Math.max(acc, item.index), 0);
    const nextIndex = maxIndex + 1;
    const existingIds = new Set(cfg.instances.map((item) => item.id));
    let suffix = nextIndex;
    let candidateId = `inst-${suffix}`;
    while (
      existingIds.has(candidateId) ||
      candidateId === 'primary' ||
      fs.existsSync(path.join(homeBase, `.dsh-${candidateId}`)) ||
      isSymlinkOrJunction(path.join(homeBase, `.dsh-${candidateId}`)) ||
      fs.existsSync(path.join(appDataBase, '@deepseek-ai', `dsh-desktop-${candidateId}`)) ||
      isSymlinkOrJunction(path.join(appDataBase, '@deepseek-ai', `dsh-desktop-${candidateId}`))
    ) {
      suffix += 1;
      candidateId = `inst-${suffix}`;
    }

    const usedPorts = new Set(cfg.instances.map((item) => item.gatewayPort));
    // 若配置中尚未注册主端实例，预留默认起始端口给主端接管使用，防止与首个分身发生端口碰撞
    if (!cfg.instances.some((item) => item.isPrimary)) {
      usedPorts.add(DEFAULT_GATEWAY_PORT_START);
    }
    let gatewayPort = DEFAULT_GATEWAY_PORT_START;
    while (usedPorts.has(gatewayPort)) {
      gatewayPort += 1;
    }

    const dshHome = path.join(homeBase, `.dsh-${candidateId}`);
    const userDataDir = path.join(appDataBase, '@deepseek-ai', `dsh-desktop-${candidateId}`);

    const instance: DshInstance = {
      id: candidateId,
      index: nextIndex,
      name: trimmedName,
      isPrimary: false,
      dshHome,
      userDataDir,
      createMode: input.mode,
      storageStrategy: input.storageStrategy,
      shareRuntimes: Boolean(input.shareRuntimes),
      templateInstanceId: input.templateInstanceId?.trim() || undefined,
      gatewayHost: DEFAULT_GATEWAY_HOST_START,
      gatewayPort,
      proxyMode: input.proxyMode,
      vpnChannelId: input.vpnChannelId?.trim() || undefined,
      customProxyUrl: input.customProxyUrl?.trim() || undefined,
      autoBypassSystemProxy: input.autoBypassSystemProxy ?? true,
      providerId: input.providerId?.trim() || DSH_GATEWAY_PROVIDER_ID,
      keyScheduleMode: input.keyScheduleMode ?? 'round_robin',
      primaryKeyId: input.primaryKeyId?.trim() || undefined,
      keyPoolIds: Array.isArray(input.keyPoolIds) ? [...input.keyPoolIds] : [],
      syncPrimaryProfile: false,
      colorBadge: input.colorBadge?.trim() || '#3b82f6',
      note: input.note?.trim() || undefined,
      defaultWorkDir: input.defaultWorkDir?.trim() || undefined,
      createdAt: Date.now(),
    };

    const sourceHome = this.resolveTemplateHome(
      instance.templateInstanceId,
      cfg.instances,
      detect.primaryDshHome,
    );

    if (instance.createMode === 'clone') {
      if (!isExistingDir(sourceHome)) {
        throw new DshManagerError(
          'NOT_FOUND',
          `克隆源实例目录不存在: ${sourceHome}`,
        );
      }
      this.initializeCloneInstanceDir(instance, sourceHome);
    } else {
      this.initializeCleanInstanceDir(instance, isExistingDir(sourceHome) ? sourceHome : undefined);
    }

    await this.store.updateConfig((draft) => {
      draft.instances.push(instance);
    });

    this.runtimes.set(instance.id, this.createInitialRuntime(instance));

    this.store.appendDiagnosticLog({
      level: 'info',
      source: 'dsh',
      instanceId: instance.id,
      instanceName: instance.name,
      message: `创建 DSH 实例成功（模式=${instance.createMode}, 存储=${instance.storageStrategy}, 共享运行时=${instance.shareRuntimes}）`,
      detail: instance.dshHome,
    });

    this.emit('runtime-changed');
    return structuredClone(instance);
  }

  public async updateInstance(id: string, patch: UpdateInstanceInput): Promise<DshInstance> {
    const cfg = this.store.getConfig();
    const current = cfg.instances.find((item) => item.id === id);
    if (!current) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
    }

    const sanitizedPatch = { ...(patch as Record<string, unknown>) };
    delete sanitizedPatch.id;
    delete sanitizedPatch.index;
    delete sanitizedPatch.isPrimary;
    delete sanitizedPatch.createdAt;
    const safePatch = sanitizedPatch as UpdateInstanceInput;

    if (safePatch.name !== undefined) {
      const nextName = safePatch.name.trim();
      if (!nextName) {
        throw new DshManagerError('VALIDATION_ERROR', '实例名称不能为空');
      }
      if (cfg.instances.some((item) => item.id !== id && item.name.trim() === nextName)) {
        throw new DshManagerError('CONFLICT', `已存在同名实例: ${nextName}`);
      }
      safePatch.name = nextName;
    }

    const nextProxyMode = safePatch.proxyMode ?? current.proxyMode;
    const nextVpnChannelId =
      safePatch.vpnChannelId !== undefined ? safePatch.vpnChannelId : current.vpnChannelId;
    const nextCustomProxyUrl =
      safePatch.customProxyUrl !== undefined ? safePatch.customProxyUrl : current.customProxyUrl;
    if (nextProxyMode === 'vpn_channel' && !nextVpnChannelId?.trim()) {
      throw new DshManagerError('VALIDATION_ERROR', 'VPN 通道代理模式必须指定有效的 vpnChannelId');
    }
    if (nextProxyMode === 'custom' && !nextCustomProxyUrl?.trim()) {
      throw new DshManagerError('VALIDATION_ERROR', '自定义代理模式必须提供代理地址');
    }
    if (safePatch.vpnChannelId !== undefined) {
      safePatch.vpnChannelId = safePatch.vpnChannelId.trim() || undefined;
    }
    if (safePatch.customProxyUrl !== undefined) {
      safePatch.customProxyUrl = safePatch.customProxyUrl.trim() || undefined;
    }

    const willChangeShareRuntimes =
      typeof safePatch.shareRuntimes === 'boolean' &&
      safePatch.shareRuntimes !== current.shareRuntimes &&
      !current.isPrimary;
    const willChangeStorageStrategy =
      Boolean(safePatch.storageStrategy) &&
      safePatch.storageStrategy !== current.storageStrategy &&
      !current.isPrimary;

    if ((willChangeShareRuntimes || willChangeStorageStrategy) && this.runtimes.get(id)?.running) {
      throw new DshManagerError(
        'CONFLICT',
        `实例 "${current.name}" 正在运行中，禁止热切换存储策略或共享运行时，请先停止实例后再试`,
      );
    }

    const detect = await this.detectDshInstallation();
    const sourceHome = this.resolveTemplateHome(
      safePatch.templateInstanceId ?? current.templateInstanceId,
      cfg.instances,
      detect.primaryDshHome,
    );

    // 切换只读 dsh-runtimes 联接
    if (willChangeShareRuntimes) {
      const targetRuntimes = getRuntimesPath(current.dshHome);
      if (safePatch.shareRuntimes) {
        const sourceRuntimes = getRuntimesPath(sourceHome);
        if (isExistingDir(sourceRuntimes)) {
          // 清理可能残留的失效（悬空）符号链接/Junction，防止重建抛 EEXIST
          safeUnlinkIfSymlink(targetRuntimes);
          if (!isSymlinkOrJunction(targetRuntimes) && !fs.existsSync(targetRuntimes)) {
            createJunctionSafe(sourceRuntimes, targetRuntimes);
          }
        }
      } else {
        // 严格安全卸载：仅 unlink 符号链接/Junction，绝不触及源目录
        safeUnlinkIfSymlink(targetRuntimes);
      }
    }

    // 切换 node_modules 存储策略（junction <-> copy）
    if (willChangeStorageStrategy) {
      const targetNm = getNodeModulesPath(current.dshHome);
      const sourceNm = getNodeModulesPath(sourceHome);

      if (safePatch.storageStrategy === 'copy') {
        if (isSymlinkOrJunction(targetNm)) {
          let realSource: string | null = null;
          try {
            realSource = fs.realpathSync(targetNm);
          } catch {
            realSource = isExistingDir(sourceNm) ? sourceNm : null;
          }
          fs.unlinkSync(targetNm);
          if (realSource && isExistingDir(realSource)) {
            safeCopyDirTreeSync(realSource, targetNm, {
              allowedRoots: [realSource],
              isolatedBaseDirs: [sourceHome, current.dshHome],
            });
          } else {
            fs.mkdirSync(targetNm, { recursive: true });
          }
        }
      } else if (safePatch.storageStrategy === 'junction') {
        if (isExistingDir(sourceNm)) {
          safeRemoveTreeSync(targetNm);
          createJunctionSafe(sourceNm, targetNm);
        }
      }
    }

    let updatedInstance: DshInstance | null = null;
    await this.store.updateConfig((draft) => {
      const target = draft.instances.find((item) => item.id === id);
      if (!target) {
        throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
      }
      Object.assign(target, safePatch);
      updatedInstance = structuredClone(target);
    });

    if (!updatedInstance) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
    }

    const rt = this.runtimes.get(id);
    if (rt) {
      rt.gatewayBaseUrl = `http://${(updatedInstance as DshInstance).gatewayHost}:${(updatedInstance as DshInstance).gatewayPort}/v1`;
    }

    this.emit('runtime-changed');
    return updatedInstance;
  }

  public async deleteInstance(
    id: string,
    removeFiles = false,
  ): Promise<{ deleted: boolean }> {
    const cfg = this.store.getConfig();
    const target = cfg.instances.find((item) => item.id === id);
    if (!target) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
    }
    if (target.isPrimary) {
      throw new DshManagerError('VALIDATION_ERROR', '禁止删除主桌面端实例');
    }

    const rt = this.runtimes.get(id);
    if (rt?.running || (rt?.pids.length ?? 0) > 0) {
      await this.stopInstance(id);
    }

    await this.store.updateConfig((draft) => {
      draft.instances = draft.instances.filter((item) => item.id !== id);
    });
    this.runtimes.delete(id);

    if (removeFiles) {
      // safeRemoveTreeSync 会先对 Junction 执行 unlinkSync，绝不损坏源目录
      if (target.dshHome?.trim()) {
        safeRemoveTreeSync(target.dshHome);
      }
      if (target.userDataDir?.trim()) {
        safeRemoveTreeSync(target.userDataDir);
      }
    }

    this.store.appendDiagnosticLog({
      level: 'info',
      source: 'dsh',
      instanceId: id,
      instanceName: target.name,
      message: `已删除实例 ${target.name}${removeFiles ? '（并安全清理实例目录）' : ''}`,
    });

    this.emit('runtime-changed');
    return { deleted: true };
  }

  // ==================== 插件与技能可视化对比及按项同步 ====================

  public async comparePluginsAndSkills(
    sourceInstanceId: string,
    targetInstanceId: string,
  ): Promise<PluginSkillDiff> {
    const sourceHome = await this.resolveInstanceHome(sourceInstanceId);
    const targetHome = await this.resolveInstanceHome(targetInstanceId);

    const srcPkg = readPackageJsonSafe(getPackageJsonPath(sourceHome));
    const dstPkg = readPackageJsonSafe(getPackageJsonPath(targetHome));
    const srcNm = getNodeModulesPath(sourceHome);
    const dstNm = getNodeModulesPath(targetHome);

    const srcDeps = isPlainObject(srcPkg.dependencies)
      ? (srcPkg.dependencies as Record<string, string>)
      : {};
    const dstDeps = isPlainObject(dstPkg.dependencies)
      ? (dstPkg.dependencies as Record<string, string>)
      : {};

    const srcBundles = new Set<string>(
      Array.isArray(srcPkg.dsh?.profile?.bundles)
        ? srcPkg.dsh.profile.bundles.filter((b): b is string => typeof b === 'string')
        : [],
    );
    const dstBundles = new Set<string>(
      Array.isArray(dstPkg.dsh?.profile?.bundles)
        ? dstPkg.dsh.profile.bundles.filter((b): b is string => typeof b === 'string')
        : [],
    );

    const allPluginNames = new Set<string>([
      ...Object.keys(srcDeps),
      ...Object.keys(dstDeps),
      ...srcBundles,
      ...dstBundles,
    ]);

    const plugins: PluginItemInfo[] = Array.from(allPluginNames)
      .sort((a, b) => a.localeCompare(b))
      .map((name) => {
        const inSource = name in srcDeps || srcBundles.has(name);
        const inTarget = name in dstDeps || dstBundles.has(name);
        const sourceVersion = inSource
          ? readInstalledPkgVersion(srcNm, name) ??
            (typeof srcDeps[name] === 'string' ? srcDeps[name] : undefined)
          : undefined;
        const targetVersion = inTarget
          ? readInstalledPkgVersion(dstNm, name) ??
            (typeof dstDeps[name] === 'string' ? dstDeps[name] : undefined)
          : undefined;

        let status: PluginItemInfo['status'] = 'same';
        if (inSource && !inTarget) {
          status = 'source_only';
        } else if (!inSource && inTarget) {
          status = 'target_only';
        } else if (sourceVersion !== targetVersion) {
          status = 'version_diff';
        }

        return {
          name,
          version: sourceVersion ?? targetVersion,
          isBundle: srcBundles.has(name) || dstBundles.has(name),
          isBaseBundle: BASE_BUNDLE_SET.has(name),
          inSource,
          inTarget,
          sourceVersion,
          targetVersion,
          status,
        };
      });

    // 扫描 skills 目录（兼容以 Junction / 符号链接挂载的技能目录，并严格过滤隔离目标）
    const srcSkillsRoot = getSkillsDir(sourceHome);
    const dstSkillsRoot = getSkillsDir(targetHome);
    const srcSkillNames = listSkillDirNames(srcSkillsRoot, sourceHome);
    const dstSkillNames = listSkillDirNames(dstSkillsRoot, targetHome);

    const allSkillNames = new Set<string>([...srcSkillNames, ...dstSkillNames]);
    const skills: SkillItemInfo[] = Array.from(allSkillNames)
      .sort((a, b) => a.localeCompare(b))
      .map((name) => {
        const inSource = srcSkillNames.has(name);
        const inTarget = dstSkillNames.has(name);
        const srcSig = inSource
          ? readSkillSignature(path.join(srcSkillsRoot, name), [sourceHome])
          : null;
        const dstSig = inTarget
          ? readSkillSignature(path.join(dstSkillsRoot, name), [targetHome])
          : null;

        let status: SkillItemInfo['status'] = 'same';
        if (inSource && !inTarget) {
          status = 'source_only';
        } else if (!inSource && inTarget) {
          status = 'target_only';
        } else if (srcSig && dstSig && !areDirSignaturesEqual(srcSig, dstSig)) {
          status = 'modified';
        }

        return {
          name,
          inSource,
          inTarget,
          sourceModifiedAt: srcSig ? Math.round(srcSig.maxMtimeMs) : undefined,
          targetModifiedAt: dstSig ? Math.round(dstSig.maxMtimeMs) : undefined,
          status,
        };
      });

    const assets: PresetAssetInfo[] = [
      {
        kind: 'agent-presets',
        label: '智能体预设 (.agent-presets)',
        inSource: fs.existsSync(path.join(sourceHome, '.agent-presets')),
        inTarget: fs.existsSync(path.join(targetHome, '.agent-presets')),
      },
      {
        kind: 'prompt-inject',
        label: '全局提示词注入 (prompt-inject.md)',
        inSource: isExistingFile(path.join(sourceHome, 'prompt-inject.md')),
        inTarget: isExistingFile(path.join(targetHome, 'prompt-inject.md')),
      },
      {
        kind: 'cordis-patch-prefs',
        label: '非敏感界面与策略配置 (cordis.patch.yml)',
        inSource: parseCordisPatchArray(getCordisPatchPath(sourceHome)).some((e) =>
          KEEP_PATCH_ID_SET.has(getPatchEntryId(e)),
        ),
        inTarget: parseCordisPatchArray(getCordisPatchPath(targetHome)).some((e) =>
          KEEP_PATCH_ID_SET.has(getPatchEntryId(e)),
        ),
      },
    ];

    return {
      sourceInstanceId,
      targetInstanceId,
      plugins,
      skills,
      assets,
      scannedAt: Date.now(),
    };
  }

  public async syncPluginsAndSkills(req: SyncSelectionRequest): Promise<SyncResult> {
    if (req.sourceInstanceId === req.targetInstanceId) {
      throw new DshManagerError('VALIDATION_ERROR', '源实例与目标实例不能相同');
    }

    for (const pluginName of req.pluginNames) {
      assertSafePluginName(pluginName);
    }
    for (const skillName of req.skillNames) {
      assertSafeSkillName(skillName);
    }

    const sourceHome = await this.resolveInstanceHome(req.sourceInstanceId);
    const targetHome = await this.resolveInstanceHome(req.targetInstanceId);
    const cfg = this.store.getConfig();
    const targetInst = cfg.instances.find((item) => item.id === req.targetInstanceId);

    const strategy: DshStorageStrategy =
      req.storageStrategy ?? targetInst?.storageStrategy ?? 'copy';
    const overwriteExisting = req.overwriteExisting ?? true;

    const syncedPlugins: string[] = [];
    const syncedSkills: string[] = [];
    const syncedAssets: string[] = [];
    const skipped: string[] = [];
    const errors: string[] = [];

    // 1. 同步勾选插件
    if (req.pluginNames.length > 0) {
      const srcPkgPath = getPackageJsonPath(sourceHome);
      const dstPkgPath = getPackageJsonPath(targetHome);
      const srcPkg = readPackageJsonSafe(srcPkgPath);
      const dstPkg = readPackageJsonSafe(dstPkgPath);

      const srcDeps = isPlainObject(srcPkg.dependencies)
        ? (srcPkg.dependencies as Record<string, string>)
        : {};
      const dstDeps: Record<string, string> = isPlainObject(dstPkg.dependencies)
        ? { ...(dstPkg.dependencies as Record<string, string>) }
        : {};

      const srcBundles = new Set<string>(
        Array.isArray(srcPkg.dsh?.profile?.bundles)
          ? srcPkg.dsh.profile.bundles.filter((b): b is string => typeof b === 'string')
          : [],
      );
      const dstBundles: string[] = Array.isArray(dstPkg.dsh?.profile?.bundles)
        ? dstPkg.dsh.profile.bundles.filter((b): b is string => typeof b === 'string')
        : [...DSH_BASE_BUNDLES];
      const dstBundleSet = new Set<string>(dstBundles);

      const srcNm = getNodeModulesPath(sourceHome);
      const dstNm = getNodeModulesPath(targetHome);

      let sharedNodeModulesJunction = false;
      if (isSymlinkOrJunction(dstNm)) {
        if (isExistingDir(srcNm)) {
          try {
            sharedNodeModulesJunction =
              normalizePathForCompare(fs.realpathSync(dstNm)) ===
              normalizePathForCompare(fs.realpathSync(srcNm));
          } catch {
            sharedNodeModulesJunction = false;
          }
        }
        if (!sharedNodeModulesJunction) {
          throw new DshManagerError(
            'CONFLICT',
            '目标实例当前使用整目录 Junction 共享 node_modules，禁止从其他源直接写入插件，请先将目标实例存储策略切换为独立副本（copy）后再按项同步',
          );
        }
      } else {
        fs.mkdirSync(dstNm, { recursive: true });
      }

      const srcPatch = parseCordisPatchArray(getCordisPatchPath(sourceHome));
      const dstPatch = parseCordisPatchArray(getCordisPatchPath(targetHome));

      let pkgDirty = false;
      let patchDirty = false;

      for (const rawName of req.pluginNames) {
        const pluginName = rawName.trim();
        try {
          const srcPkgDir = path.join(srcNm, ...pluginName.split('/'));
          const dstPkgDir = path.join(dstNm, ...pluginName.split('/'));
          const existsInSource =
            pluginName in srcDeps || srcBundles.has(pluginName) || isExistingDir(srcPkgDir);

          if (!existsInSource) {
            skipped.push(`plugin:${pluginName}`);
            continue;
          }

          const existsInTarget = pluginName in dstDeps || dstBundleSet.has(pluginName);
          if (existsInTarget && !overwriteExisting) {
            skipped.push(`plugin:${pluginName}`);
            continue;
          }

          if (pluginName in srcDeps) {
            dstDeps[pluginName] = srcDeps[pluginName];
            pkgDirty = true;
          }
          if (srcBundles.has(pluginName) && !dstBundleSet.has(pluginName)) {
            dstBundleSet.add(pluginName);
            dstBundles.push(pluginName);
            pkgDirty = true;
          }

          if (!sharedNodeModulesJunction && isExistingDir(srcPkgDir)) {
            if (isSymlinkOrJunction(srcPkgDir)) {
              const realSrcPkg = fs.realpathSync(srcPkgDir);
              const realSrcNm = fs.realpathSync(srcNm);
              if (
                isIsolatedTargetPath(realSrcPkg, [sourceHome, targetHome]) ||
                !isPathInsideRoot(realSrcPkg, realSrcNm)
              ) {
                throw new DshManagerError(
                  'VALIDATION_ERROR',
                  `插件 ${pluginName} 目录联接指向受限或越界位置，已拒绝同步`,
                );
              }
            }
            safeRemoveTreeSync(dstPkgDir);
            fs.mkdirSync(path.dirname(dstPkgDir), { recursive: true });
            if (strategy === 'junction') {
              createJunctionSafe(srcPkgDir, dstPkgDir);
            } else {
              safeCopyDirTreeSync(srcPkgDir, dstPkgDir, {
                allowedRoots: [srcNm],
                isolatedBaseDirs: [sourceHome, targetHome],
              });
            }
          }

          // 同步关联的非网关 cordis.patch.yml 条目
          const shortName = pluginName.includes('/')
            ? pluginName.slice(pluginName.indexOf('/') + 1)
            : pluginName;
          for (const entry of srcPatch) {
            const entryId = getPatchEntryId(entry);
            if (!entryId || GATEWAY_PATCH_ID_SET.has(entryId)) {
              continue;
            }
            if (entryId === pluginName || entryId === shortName) {
              const existingIdx = dstPatch.findIndex((e) => getPatchEntryId(e) === entryId);
              if (existingIdx >= 0) {
                dstPatch[existingIdx] = structuredClone(entry);
              } else {
                dstPatch.push(structuredClone(entry));
              }
              patchDirty = true;
            }
          }

          syncedPlugins.push(pluginName);
        } catch (err) {
          errors.push(
            `同步插件 ${pluginName} 失败: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }

      if (pkgDirty) {
        const nextPkg: ProfilePackageJson = {
          ...dstPkg,
          name: dstPkg.name ?? 'dsh-desktop-profile',
          private: dstPkg.private ?? true,
          dependencies: dstDeps,
          dsh: {
            ...(dstPkg.dsh ?? {}),
            profile: {
              ...(dstPkg.dsh?.profile ?? {}),
              bundles: dstBundles,
            },
          },
        };
        atomicWriteTextSync(dstPkgPath, JSON.stringify(nextPkg, null, 2));
      }

      if (patchDirty) {
        atomicWriteTextSync(getCordisPatchPath(targetHome), dumpCordisPatchArray(dstPatch));
      }
    }

    // 2. 同步勾选技能
    if (req.skillNames.length > 0) {
      const srcSkillsRoot = getSkillsDir(sourceHome);
      const dstSkillsRoot = getSkillsDir(targetHome);
      fs.mkdirSync(dstSkillsRoot, { recursive: true });

      for (const rawSkill of req.skillNames) {
        const skillName = rawSkill.trim();
        try {
          const srcSkillDir = path.join(srcSkillsRoot, skillName);
          const dstSkillDir = path.join(dstSkillsRoot, skillName);
          if (!isExistingDir(srcSkillDir)) {
            skipped.push(`skill:${skillName}`);
            continue;
          }
          let skillCopyRoot = srcSkillDir;
          let skillAllowedRoots = [srcSkillsRoot];
          if (isSymlinkOrJunction(srcSkillDir)) {
            const realSkill = fs.realpathSync(srcSkillDir);
            if (isIsolatedTargetPath(realSkill, [sourceHome, targetHome])) {
              throw new DshManagerError(
                'VALIDATION_ERROR',
                `技能 "${skillName}" 联接指向受保护的隔离目录，禁止同步`,
              );
            }
            skillCopyRoot = realSkill;
            skillAllowedRoots = [realSkill];
          }
          if ((fs.existsSync(dstSkillDir) || isSymlinkOrJunction(dstSkillDir)) && !overwriteExisting) {
            skipped.push(`skill:${skillName}`);
            continue;
          }
          safeRemoveTreeSync(dstSkillDir);
          safeCopyDirTreeSync(skillCopyRoot, dstSkillDir, {
            allowedRoots: skillAllowedRoots,
            isolatedBaseDirs: [sourceHome, targetHome],
          });
          syncedSkills.push(skillName);
        } catch (err) {
          errors.push(
            `同步技能 ${skillName} 失败: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }

    // 3. 同步勾选预设与非敏感配置资产（严格排除 DSH_ISOLATED_ENTRIES）
    for (const assetKind of req.syncAssets ?? []) {
      try {
        if (assetKind === 'agent-presets') {
          const srcDir = path.join(sourceHome, '.agent-presets');
          const dstDir = path.join(targetHome, '.agent-presets');
          if (!isExistingDir(srcDir)) {
            skipped.push('asset:agent-presets');
            continue;
          }
          if (isSymlinkOrJunction(srcDir)) {
            const realPresets = fs.realpathSync(srcDir);
            if (
              isIsolatedTargetPath(realPresets, [sourceHome, targetHome]) ||
              !isPathInsideRoot(realPresets, fs.realpathSync(sourceHome))
            ) {
              skipped.push('asset:agent-presets');
              continue;
            }
          }
          if ((fs.existsSync(dstDir) || isSymlinkOrJunction(dstDir)) && !overwriteExisting) {
            skipped.push('asset:agent-presets');
            continue;
          }
          safeRemoveTreeSync(dstDir);
          safeCopyDirTreeSync(srcDir, dstDir, {
            allowedRoots: [srcDir],
            isolatedBaseDirs: [sourceHome, targetHome],
          });
          syncedAssets.push('agent-presets');
        } else if (assetKind === 'prompt-inject') {
          const srcFile = path.join(sourceHome, 'prompt-inject.md');
          const dstFile = path.join(targetHome, 'prompt-inject.md');
          if (!isSafeSourceFile(srcFile, sourceHome, [sourceHome, targetHome])) {
            skipped.push('asset:prompt-inject');
            continue;
          }
          if ((fs.existsSync(dstFile) || isSymlinkOrJunction(dstFile)) && !overwriteExisting) {
            skipped.push('asset:prompt-inject');
            continue;
          }
          atomicWriteTextSync(dstFile, fs.readFileSync(srcFile, 'utf8'));
          syncedAssets.push('prompt-inject');
        } else if (assetKind === 'cordis-patch-prefs') {
          const srcEntries = parseCordisPatchArray(getCordisPatchPath(sourceHome)).filter((e) =>
            KEEP_PATCH_ID_SET.has(getPatchEntryId(e)),
          );
          if (srcEntries.length === 0) {
            skipped.push('asset:cordis-patch-prefs');
            continue;
          }
          const dstPatchPath = getCordisPatchPath(targetHome);
          const dstEntries = parseCordisPatchArray(dstPatchPath);
          for (const srcEntry of srcEntries) {
            const entryId = getPatchEntryId(srcEntry);
            const idx = dstEntries.findIndex((e) => getPatchEntryId(e) === entryId);
            if (idx >= 0) {
              if (overwriteExisting) {
                dstEntries[idx] = structuredClone(srcEntry);
              }
            } else {
              dstEntries.push(structuredClone(srcEntry));
            }
          }
          atomicWriteTextSync(dstPatchPath, dumpCordisPatchArray(dstEntries));
          syncedAssets.push('cordis-patch-prefs');
        }
      } catch (err) {
        errors.push(
          `同步资产 ${assetKind} 失败: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    return {
      ok: errors.length === 0,
      syncedPlugins,
      syncedSkills,
      syncedAssets,
      skipped,
      errors,
    };
  }

  // ==================== 生命周期控制与纯内核探活 ====================

  public getInstanceRuntimes(): Record<string, DshInstanceRuntime> {
    this.syncRuntimesWithConfig();
    const out: Record<string, DshInstanceRuntime> = {};
    for (const [id, rt] of this.runtimes.entries()) {
      out[id] = structuredClone(rt);
    }
    return out;
  }

  public getInstanceRuntime(id: string): DshInstanceRuntime {
    this.syncRuntimesWithConfig();
    const rt = this.runtimes.get(id);
    if (!rt) {
      throw new DshManagerError('NOT_FOUND', `未找到实例运行态: ${id}`);
    }
    return structuredClone(rt);
  }

  public isPidAlive(pid: number): boolean {
    if (this.processOps.isPidAlive) {
      return this.processOps.isPidAlive(pid);
    }
    if (!Number.isInteger(pid) || pid <= 0) {
      return false;
    }
    try {
      process.kill(pid, 0);
      return true;
    } catch (err) {
      return (err as NodeJS.ErrnoException)?.code === 'EPERM';
    }
  }

  /**
   * 轻量探活 + PID 签名缓存 + 按需单次归属
   * 仅当已知运行中进程消失、强制请求或超出长扫描间隔且签名变化时，才按需触发外部查询
   */
  public async refreshInstanceProcesses(forceTasklist = false): Promise<void> {
    this.syncRuntimesWithConfig();

    let needsScan = forceTasklist;
    const now = Date.now();

    for (const rt of this.runtimes.values()) {
      const prevRunning = rt.running;
      const alivePids = rt.pids.filter((pid) => this.isPidAlive(pid));
      rt.pids = alivePids;
      if (rt.mainPid && !this.isPidAlive(rt.mainPid)) {
        rt.mainPid = alivePids[0];
        needsScan = true;
      }
      if (rt.hostPid && !this.isPidAlive(rt.hostPid)) {
        rt.hostPid = undefined;
      }
      rt.running = alivePids.length > 0;
      if (prevRunning && !rt.running) {
        needsScan = true;
      }
    }

    if (!needsScan && this.lastProcessScanAt > 0 && now - this.lastProcessScanAt < this.processScanIntervalMs) {
      return;
    }

    // 若既非强制扫描，又没有任何实例且尚未扫描过，在无实例时无需调外部命令
    if (!forceTasklist && this.runtimes.size === 0) {
      return;
    }

    await this.scanRunningProcesses(forceTasklist);
  }

  public async startInstance(
    id: string,
    opts?: { ignoreCollisionOnce?: boolean },
  ): Promise<DshInstanceRuntime> {
    this.syncRuntimesWithConfig();
    const cfg = this.store.getConfig();
    const inst = cfg.instances.find((item) => item.id === id);
    if (!inst) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
    }

    const rt = this.runtimes.get(id) ?? this.createInitialRuntime(inst);
    this.runtimes.set(id, rt);

    // 若已知主进程仍存活则幂等返回
    if (rt.mainPid && this.isPidAlive(rt.mainPid)) {
      rt.running = true;
      return structuredClone(rt);
    }

    const detect = await this.detectDshInstallation();
    const exePath = cfg.paths.dshExe.trim() || detect.exePath;
    if (!exePath || !isExistingFile(exePath)) {
      throw new DshManagerError(
        'DSH_ERROR',
        '未找到 DeepSeek Harness.exe，请先在设置中配置路径或自动探测',
      );
    }

    // 1. 先校验代理通道并执行防撞 IP 护栏检查（阻断时绝不残留未关闭的网关监听）
    let proxyUrl: string | null = null;
    if (inst.proxyMode === 'vpn_channel') {
      if (!inst.vpnChannelId?.trim()) {
        throw new DshManagerError('VALIDATION_ERROR', `实例 "${inst.name}" 未绑定 VPN 通道`);
      }
      if (this.networkBridge?.ensureStarted) {
        const mihomoState = await this.networkBridge.ensureStarted();
        if (!mihomoState.running) {
          throw new DshManagerError(
            'MIHOMO_ERROR',
            mihomoState.reason || 'Mihomo 副核未启动，无法为实例提供代理通道',
          );
        }
      }
      proxyUrl = this.networkBridge?.getChannelProxyUrl(inst.vpnChannelId) ?? null;
      if (!proxyUrl) {
        throw new DshManagerError(
          'MIHOMO_ERROR',
          `未能获取 VPN 通道 ${inst.vpnChannelId} 的本地代理端口`,
        );
      }
    } else if (inst.proxyMode === 'custom') {
      proxyUrl = inst.customProxyUrl?.trim() || null;
      if (!proxyUrl) {
        throw new DshManagerError('VALIDATION_ERROR', `实例 "${inst.name}" 的自定义代理地址为空`);
      }
    }

    if (this.networkBridge?.checkIpCollision && !opts?.ignoreCollisionOnce) {
      const collision = await this.networkBridge.checkIpCollision(
        inst.vpnChannelId,
        inst.proxyMode,
        inst.customProxyUrl,
      );
      const conflictNames = collision.conflicts.flatMap((c) => c.ownerNames);
      rt.ipDuplicate = collision.hasConflict;
      rt.ipDuplicateWith = conflictNames;

      if (collision.hasConflict && cfg.network.ipCollisionGuard === 'strict') {
        this.store.appendDiagnosticLog({
          level: 'error',
          source: 'dsh',
          instanceId: inst.id,
          instanceName: inst.name,
          channelId: inst.vpnChannelId,
          message: `防撞 IP 护栏（严格模式）阻止启动实例 "${inst.name}"`,
          detail: `冲突实例：${conflictNames.join('、')}`,
        });
        throw new DshManagerError(
          'IP_COLLISION',
          `检测到出口 IP 碰撞（冲突实例：${conflictNames.join('、') || '其他实例'}），严格护栏已阻止启动`,
          collision,
        );
      }
    }

    // 2. 串联网关监听（若后续建目录或拉起子进程失败，立即回滚关闭本次开启的网关）
    let gatewayBaseUrl = `http://${inst.gatewayHost}:${inst.gatewayPort}/v1`;
    const wasGatewayListening = Boolean(
      this.gatewayBridge?.getListenerStatus?.(id)?.listening ?? rt.gatewayListening,
    );
    let gatewayStartedHere = false;
    if (this.gatewayBridge) {
      const gw = await this.gatewayBridge.ensureInstanceGateway(id);
      gatewayBaseUrl = gw.baseUrl;
      rt.gatewayListening = true;
      rt.gatewayBaseUrl = gw.baseUrl;
      rt.gatewayError = undefined;
      gatewayStartedHere = true;
    }

    let pid: number | undefined;
    try {
      // 3. 写入/同步实例专属目录与网关 cordis.patch.yml
      this.ensureInstanceDirsAndGatewayPatch(inst);

      // 4. 构造防回环启动规格并拉起进程
      const spec = buildLaunchSpec(inst, {
        exePath,
        gatewayBaseUrl,
        proxyUrl,
      });

      const child = this.spawnDetached(spec);
      pid = child.pid;
      child.unref();
    } catch (err) {
      if (gatewayStartedHere && !wasGatewayListening && this.gatewayBridge?.stopInstanceGateway) {
        try {
          await this.gatewayBridge.stopInstanceGateway(id);
        } catch {
          // 忽略回滚停止网关时的辅助异常
        }
        rt.gatewayListening = false;
      }
      throw err;
    }

    rt.running = Boolean(pid && pid > 0);
    rt.mainPid = pid && pid > 0 ? pid : undefined;
    rt.pids = pid && pid > 0 ? [pid] : [];
    rt.lastStartedAt = Date.now();
    this.lastPidSignature = null;
    this.lastProcessScanAt = Date.now();

    if (this.networkBridge?.probeInstanceEgress && cfg.network.autoProbeEgressOnStart) {
      try {
        rt.effectiveEgress = await this.networkBridge.probeInstanceEgress(inst);
      } catch {
        // 出口探测失败不阻断实例启动
      }
    }

    this.store.appendDiagnosticLog({
      level: 'info',
      source: 'dsh',
      instanceId: inst.id,
      instanceName: inst.name,
      channelId: inst.vpnChannelId,
      message: `实例 "${inst.name}" 已启动（PID=${pid ?? 'unknown'}, 模式=${inst.proxyMode}）`,
    });

    this.emit('runtime-changed');
    return structuredClone(rt);
  }

  public async stopInstance(id: string): Promise<DshInstanceRuntime> {
    this.syncRuntimesWithConfig();
    const cfg = this.store.getConfig();
    const inst = cfg.instances.find((item) => item.id === id);
    if (!inst) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
    }

    const rt = this.runtimes.get(id) ?? this.createInitialRuntime(inst);
    this.runtimes.set(id, rt);

    const orderedPids: number[] = [];
    if (rt.mainPid && this.isPidAlive(rt.mainPid)) {
      orderedPids.push(rt.mainPid);
    }
    for (const pid of rt.pids) {
      if (!orderedPids.includes(pid) && this.isPidAlive(pid)) {
        orderedPids.push(pid);
      }
    }

    for (const pid of orderedPids) {
      if (!this.isPidAlive(pid)) {
        continue;
      }
      await this.killProcessTree(pid);
    }

    rt.running = false;
    rt.pids = [];
    rt.mainPid = undefined;
    rt.hostPid = undefined;
    this.lastPidSignature = null;

    if (this.gatewayBridge?.stopInstanceGateway) {
      try {
        await this.gatewayBridge.stopInstanceGateway(id);
        rt.gatewayListening = false;
      } catch {
        // 忽略网关关闭辅助错误
      }
    }

    this.store.appendDiagnosticLog({
      level: 'info',
      source: 'dsh',
      instanceId: inst.id,
      instanceName: inst.name,
      message: `实例 "${inst.name}" 已停止`,
    });

    this.emit('runtime-changed');
    return structuredClone(rt);
  }

  public async startAllInstances(): Promise<
    Array<{ id: string; ok: boolean; error?: string }>
  > {
    const cfg = this.store.getConfig();
    const results: Array<{ id: string; ok: boolean; error?: string }> = [];

    for (const inst of cfg.instances) {
      try {
        await this.startInstance(inst.id);
        results.push({ id: inst.id, ok: true });
      } catch (err) {
        results.push({
          id: inst.id,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return results;
  }

  public async stopAllInstances(): Promise<
    Array<{ id: string; ok: boolean; error?: string }>
  > {
    const cfg = this.store.getConfig();
    const results: Array<{ id: string; ok: boolean; error?: string }> = [];

    for (const inst of cfg.instances) {
      try {
        await this.stopInstance(inst.id);
        results.push({ id: inst.id, ok: true });
      } catch (err) {
        results.push({
          id: inst.id,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return results;
  }

  public async focusInstanceWindow(id: string): Promise<FocusWindowResult> {
    const cfg = this.store.getConfig();
    const inst = cfg.instances.find((item) => item.id === id);
    if (!inst) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
    }

    await this.refreshInstanceProcesses(false);
    const rt = this.runtimes.get(id);
    if (!rt || !rt.running || rt.pids.length === 0) {
      return { ok: false, reason: '目标实例当前未运行' };
    }

    const orderedPids: number[] = [];
    if (rt.mainPid) {
      orderedPids.push(rt.mainPid);
    }
    for (const pid of rt.pids) {
      if (!orderedPids.includes(pid)) {
        orderedPids.push(pid);
      }
    }

    return this.winNative.focusProcessWindow(orderedPids, rt.mainPid);
  }

  public async createInstanceDesktopShortcut(
    id: string,
  ): Promise<{ ok: boolean; path: string }> {
    const cfg = this.store.getConfig();
    const inst = cfg.instances.find((item) => item.id === id);
    if (!inst) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${id}`);
    }

    const detect = await this.detectDshInstallation();
    const dshExePath = cfg.paths.dshExe.trim() || detect.exePath || undefined;

    const result = await this.winNative.createDesktopShortcut({
      instanceId: inst.id,
      instanceName: inst.name,
      dshHome: inst.dshHome,
      dshExePath,
      defaultWorkDir: inst.defaultWorkDir,
      target: this.deckExePath,
    });

    if (!result.ok) {
      throw new DshManagerError('DSH_ERROR', result.reason || '创建桌面快捷方式失败');
    }

    return { ok: true, path: result.path };
  }

  public async dispose(): Promise<void> {
    this.removeAllListeners();
  }

  // ==================== 内部辅助方法 ====================

  private resolveRoots(): {
    homeDir: string;
    appDataDir: string;
    localAppDataDir: string;
    programFilesDirs: string[];
    disableRegistryQuery: boolean;
  } {
    const homeDir = this.detectRoots?.homeDir || os.homedir();
    const appDataDir =
      this.detectRoots?.appDataDir ||
      process.env.APPDATA ||
      path.join(homeDir, 'AppData', 'Roaming');
    const localAppDataDir =
      this.detectRoots?.localAppDataDir ||
      process.env.LOCALAPPDATA ||
      path.join(homeDir, 'AppData', 'Local');

    const defaultProgramFiles = [
      process.env.ProgramFiles,
      process.env['ProgramFiles(x86)'],
    ].filter((v): v is string => Boolean(v && v.trim()));

    const programFilesDirs = this.detectRoots?.programFilesDirs ?? defaultProgramFiles;

    return {
      homeDir,
      appDataDir,
      localAppDataDir,
      programFilesDirs,
      disableRegistryQuery: Boolean(this.detectRoots?.disableRegistryQuery),
    };
  }

  private async execFileSafe(
    file: string,
    args: string[],
    timeout = 5000,
  ): Promise<{ stdout: string; stderr: string }> {
    if (this.processOps.execFile) {
      return this.processOps.execFile(file, args, { timeout, windowsHide: true });
    }
    const res = await execFileAsync(file, args, {
      timeout,
      windowsHide: true,
      encoding: 'utf8',
      maxBuffer: 4 * 1024 * 1024,
    });
    return {
      stdout: String(res.stdout ?? ''),
      stderr: String(res.stderr ?? ''),
    };
  }

  private async queryDshExeFromRegistry(): Promise<string | null> {
    const uninstallKeys = [
      'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
      'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
      'HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
    ];

    for (const rootKey of uninstallKeys) {
      try {
        const searchRes = await this.execFileSafe(
          'reg.exe',
          ['query', rootKey, '/s', '/f', 'DeepSeek Harness', '/d'],
          3500,
        );
        const subkeys = searchRes.stdout
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => /^HKEY_/i.test(line))
          .slice(0, 5);

        for (const subkey of subkeys) {
          try {
            const detailRes = await this.execFileSafe('reg.exe', ['query', subkey], 3500);
            const lines = detailRes.stdout.split(/\r?\n/);
            for (const line of lines) {
              const match = line.match(
                /^\s*(InstallLocation|DisplayIcon|UninstallString)\s+REG_\w+\s+(.+)$/i,
              );
              if (!match) continue;
              const field = match[1].toLowerCase();
              const value = match[2].trim();
              if (field === 'installlocation') {
                const candidate = path.join(value.replace(/^"|"$/g, ''), DSH_EXE_NAME);
                if (isExistingFile(candidate)) {
                  return candidate;
                }
              } else {
                const quoted = value.match(/"([^"]+\.exe)"/i);
                const plain = value.match(/([^\s"]+\.exe)/i);
                const exeCandidate = quoted?.[1] ?? plain?.[1];
                if (
                  exeCandidate &&
                  path.basename(exeCandidate).toLowerCase() === DSH_EXE_NAME.toLowerCase() &&
                  isExistingFile(exeCandidate)
                ) {
                  return exeCandidate;
                }
              }
            }
          } catch {
            // 忽略单个子键查询失败
          }
        }
      } catch {
        // 未命中或无权查询当前根键时静默降级
      }
    }

    return null;
  }

  private resolveTemplateHome(
    templateInstanceId: string | undefined,
    instances: DshInstance[],
    primaryDshHome: string,
  ): string {
    if (!templateInstanceId || templateInstanceId === 'primary') {
      return primaryDshHome;
    }
    const found = instances.find((item) => item.id === templateInstanceId);
    if (!found) {
      throw new DshManagerError('NOT_FOUND', `未找到指定的模板实例: ${templateInstanceId}`);
    }
    return found.dshHome;
  }

  private async resolveInstanceHome(instanceId: string): Promise<string> {
    const cfg = this.store.getConfig();
    if (instanceId === 'primary') {
      const primaryInst = cfg.instances.find((item) => item.isPrimary);
      if (primaryInst) {
        return primaryInst.dshHome;
      }
      const detect = await this.detectDshInstallation();
      return detect.primaryDshHome;
    }

    const found = cfg.instances.find((item) => item.id === instanceId);
    if (!found) {
      throw new DshManagerError('NOT_FOUND', `未找到实例: ${instanceId}`);
    }
    return found.dshHome;
  }

  private buildGatewayPatchEntries(
    gatewayHost: string,
    gatewayPort: number,
    providerId: string,
  ): CordisPatchEntry[] {
    const cfg = this.store.getConfig();
    const provider: UpstreamProvider | undefined =
      cfg.providers.find((p) => p.id === providerId) ?? cfg.providers[0];

    const defaultModel =
      provider?.defaultModel?.trim() || provider?.models?.[0]?.id || 'deepseek-chat';
    const models = (
      provider?.models?.length
        ? provider.models
        : [{ id: defaultModel, name: defaultModel }]
    ).map((m) => ({
      id: m.id,
      name: m.name || m.id,
      ...(m.contextWindow ? { contextWindow: m.contextWindow } : {}),
      ...(m.maxTokens ? { maxTokens: m.maxTokens } : {}),
    }));

    const baseURL = `http://${gatewayHost}:${gatewayPort}/v1`;
    const net = cfg.network;
    const dshMaxRetries = Math.min(100, Math.max(0, Math.floor(net.dshRetryMaxRetries ?? 30)));
    const dshInitialDelayMs = Math.min(10_000, Math.max(50, Math.floor(net.dshRetryInitialDelayMs ?? 300)));
    const dshMaxDelayMs = Math.min(
      60_000,
      Math.max(dshInitialDelayMs, Math.floor(net.dshRetryMaxDelayMs ?? 2500)),
    );
    const retryableCodes = [
      'EMPTY_RESPONSE',
      'RATE_LIMIT',
      'SERVER',
      'TIMEOUT',
      'TRANSPORT',
      ...(net.dshRetryIncludePiAiError !== false ? ['PI_AI_ERROR'] : []),
    ];

    return [
      {
        id: 'agent-default-model',
        name: '@deepseek-ai/dsh-agent-default-model',
        config: {
          provider: DSH_GATEWAY_PROVIDER_ID,
          model: defaultModel,
        },
      },
      {
        id: 'llm-pi-ai',
        name: '@deepseek-ai/dsh-llm-pi-ai',
        config: {
          providers: {
            [DSH_GATEWAY_PROVIDER_ID]: {
              apiKeyEnv: DSH_PLACEHOLDER_KEY_ENV,
              api: 'openai-completions',
              baseURL,
              timeoutMs: provider?.timeoutMs ?? 900_000,
              streamIdleTimeoutMs: provider?.streamIdleTimeoutMs ?? 180_000,
              retryPolicy: {
                mode: 'normal',
                maxRetries: dshMaxRetries,
                retryableCodes,
                backoff: {
                  initialDelayMs: dshInitialDelayMs,
                  maxDelayMs: dshMaxDelayMs,
                  jitterRatio: 0.15,
                },
              },
              models,
            },
          },
        },
      },
    ];
  }

  /**
   * 同步更新所有受管实例（及已显式接管的主桌面端）cordis.patch.yml 中的网关与重连策略。
   * 依赖 DSH 内置 dsh-hmr 热重载，修改重连参数后无需重启正在运行的桌面端即可立即生效。
   */
  public syncAllManagedInstancePatches(): number {
    const cfg = this.store.getConfig();
    let updatedCount = 0;

    for (const inst of cfg.instances) {
      if (inst.isPrimary && !inst.syncPrimaryProfile) {
        continue;
      }
      if (!inst.dshHome || !isExistingDir(getProfileDir(inst.dshHome))) {
        continue;
      }
      const patchFile = getCordisPatchPath(inst.dshHome);
      if (!isExistingFile(patchFile)) {
        continue;
      }
      try {
        const existing = parseCordisPatchArray(patchFile);
        const merged = this.mergeGatewayEntriesIntoPatch(
          existing,
          inst.gatewayHost,
          inst.gatewayPort,
          inst.providerId,
        );
        atomicWriteTextSync(patchFile, dumpCordisPatchArray(merged));
        updatedCount += 1;
      } catch (err) {
        this.store.appendDiagnosticLog({
          level: 'warn',
          source: 'dsh',
          instanceId: inst.id,
          instanceName: inst.name,
          message: `热同步实例重连配置失败：${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    return updatedCount;
  }

  private ensureClientHmrGuard(entries: CordisPatchEntry[]): CordisPatchEntry[] {
    const filtered = entries.filter((entry) => getPatchEntryId(entry) !== 'client-hmr');
    return [
      ...filtered,
      {
        id: 'client-hmr',
        name: '@deepseek-ai/dsh-client-hmr',
        disabled: true,
      },
    ];
  }

  private mergeGatewayEntriesIntoPatch(
    existingEntries: CordisPatchEntry[],
    gatewayHost: string,
    gatewayPort: number,
    providerId: string,
  ): CordisPatchEntry[] {
    const gatewayEntries = this.buildGatewayPatchEntries(gatewayHost, gatewayPort, providerId);
    const existingLlm = existingEntries.find((e) => getPatchEntryId(e) === 'llm-pi-ai');

    if (existingLlm && isPlainObject(existingLlm.config)) {
      const llmPatch = gatewayEntries.find((e) => getPatchEntryId(e) === 'llm-pi-ai');
      if (llmPatch && isPlainObject(llmPatch.config)) {
        const existingConfig = existingLlm.config as Record<string, unknown>;
        const mergedProviders = isPlainObject(existingConfig.providers)
          ? {
              ...(existingConfig.providers as Record<string, unknown>),
              ...(isPlainObject(llmPatch.config.providers)
                ? (llmPatch.config.providers as Record<string, unknown>)
                : {}),
            }
          : llmPatch.config.providers;

        // 保留既有 llm-pi-ai.config 的所有非 providers 顶层配置字段（如 timeoutMs 等）
        llmPatch.config = {
          ...structuredClone(existingConfig),
          providers: mergedProviders,
        };
      }
    }

    const remaining = existingEntries.filter(
      (entry) => !GATEWAY_PATCH_ID_SET.has(getPatchEntryId(entry)),
    );
    return this.ensureClientHmrGuard([...gatewayEntries, ...remaining]);
  }

  private initializeCleanInstanceDir(inst: DshInstance, runtimeSourceHome?: string): void {
    fs.mkdirSync(inst.dshHome, { recursive: true });
    fs.mkdirSync(inst.userDataDir, { recursive: true });
    fs.mkdirSync(getProfileDir(inst.dshHome), { recursive: true });
    fs.mkdirSync(getNodeModulesPath(inst.dshHome), { recursive: true });
    fs.mkdirSync(getSkillsDir(inst.dshHome), { recursive: true });

    atomicWriteTextSync(
      path.join(getProfileDir(inst.dshHome), 'cordis.yml'),
      '# dsh profile root\n[]\n',
    );

    const cleanPkg: ProfilePackageJson = {
      name: 'dsh-desktop-profile',
      private: true,
      dependencies: {},
      dsh: {
        profile: {
          bundles: [...DSH_BASE_BUNDLES],
        },
      },
    };
    atomicWriteTextSync(getPackageJsonPath(inst.dshHome), JSON.stringify(cleanPkg, null, 2));

    // 注意：DSH 的 cordis.patch.yml 对 config 是整块替换而非浅合并，
    // 严禁写入空 config: {} 覆盖官方默认配置（否则会破坏界面初始化或压缩策略）。
    // 同时关闭开发态 client-hmr，避免多开共享程序目录时前端脚本 mtime 波动触发热卸载导致输入框消失。
    const cleanPatch: CordisPatchEntry[] = this.ensureClientHmrGuard([
      ...this.buildGatewayPatchEntries(inst.gatewayHost, inst.gatewayPort, inst.providerId),
      {
        id: 'ui-settings-account',
        name: '@deepseek-ai/dsh-client-ui-settings-account',
        config: {
          version: 1,
          step: 'done',
          purpose: 'both',
          process: 'detailed',
          completion: 'completed',
          usage: 'detailed',
          developerTools: true,
        },
      },
    ]);
    atomicWriteTextSync(getCordisPatchPath(inst.dshHome), dumpCordisPatchArray(cleanPatch));

    if (inst.shareRuntimes && runtimeSourceHome) {
      const srcRuntimes = getRuntimesPath(runtimeSourceHome);
      const dstRuntimes = getRuntimesPath(inst.dshHome);
      if (isExistingDir(srcRuntimes)) {
        safeUnlinkIfSymlink(dstRuntimes);
        if (!isSymlinkOrJunction(dstRuntimes) && !fs.existsSync(dstRuntimes)) {
          createJunctionSafe(srcRuntimes, dstRuntimes);
        }
      }
    }
  }

  private initializeCloneInstanceDir(inst: DshInstance, sourceHome: string): void {
    fs.mkdirSync(inst.dshHome, { recursive: true });
    fs.mkdirSync(inst.userDataDir, { recursive: true });
    const srcProfileDir = getProfileDir(sourceHome);
    const dstProfileDir = getProfileDir(inst.dshHome);
    fs.mkdirSync(dstProfileDir, { recursive: true });

    // 白名单复制 profile 元数据文件（严禁枚举复制可能包含敏感项的根目录，并防软链越界）
    const profileMetaFiles = ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'cordis.yml'];
    for (const fileName of profileMetaFiles) {
      const srcFile = path.join(srcProfileDir, fileName);
      const dstFile = path.join(dstProfileDir, fileName);
      if (isSafeSourceFile(srcFile, srcProfileDir, [sourceHome, inst.dshHome])) {
        fs.copyFileSync(srcFile, dstFile);
      }
    }

    if (!isExistingFile(getPackageJsonPath(inst.dshHome))) {
      const fallbackPkg: ProfilePackageJson = {
        name: 'dsh-desktop-profile',
        private: true,
        dependencies: {},
        dsh: { profile: { bundles: [...DSH_BASE_BUNDLES] } },
      };
      atomicWriteTextSync(getPackageJsonPath(inst.dshHome), JSON.stringify(fallbackPkg, null, 2));
    }

    // 过滤敏感/旧网关条目后重写 cordis.patch.yml；
    // 同时对克隆出的第三方热补丁插件自动关闭 autoApplyOnStart，
    // 防止多个共享安装目录的 DSH 实例在启动时竞写 lib/client.js 触发 client-hmr 404 导致输入框消失。
    const srcPatch = parseCordisPatchArray(getCordisPatchPath(sourceHome));
    const safePatchEntries = srcPatch
      .filter((entry) => {
        const entryId = getPatchEntryId(entry);
        if (!entryId || GATEWAY_PATCH_ID_SET.has(entryId)) {
          return false;
        }
        return !ISOLATED_ENTRY_SET.has(entryId.toLowerCase());
      })
      .map((entry) => {
        const cloned = structuredClone(entry);
        if (isPlainObject(cloned.config) && cloned.config.autoApplyOnStart === true) {
          (cloned.config as Record<string, unknown>).autoApplyOnStart = false;
        }
        return cloned;
      });

    const mergedPatch = this.ensureClientHmrGuard([
      ...this.buildGatewayPatchEntries(inst.gatewayHost, inst.gatewayPort, inst.providerId),
      ...safePatchEntries,
    ]);
    atomicWriteTextSync(getCordisPatchPath(inst.dshHome), dumpCordisPatchArray(mergedPatch));

    // node_modules 按存储策略创建联接或独立副本
    const srcNm = getNodeModulesPath(sourceHome);
    const dstNm = getNodeModulesPath(inst.dshHome);
    if (isExistingDir(srcNm)) {
      if (inst.storageStrategy === 'junction') {
        safeUnlinkIfSymlink(dstNm);
        if (isExistingDir(dstNm)) {
          safeRemoveTreeSync(dstNm);
        }
        createJunctionSafe(srcNm, dstNm);
      } else {
        safeCopyDirTreeSync(srcNm, dstNm, {
          allowedRoots: [srcNm],
          isolatedBaseDirs: [sourceHome, inst.dshHome],
        });
      }
    } else {
      fs.mkdirSync(dstNm, { recursive: true });
    }

    // 仅复制白名单资产（skills、.agent-presets、prompt-inject.md）
    // 严格隔离 DSH_ISOLATED_ENTRIES 全部 8 项，绝不解引用外部/敏感目录软链
    for (const assetName of DSH_CLONABLE_ASSETS) {
      if (ISOLATED_ENTRY_SET.has(assetName.toLowerCase())) {
        continue;
      }
      const srcAsset = path.join(sourceHome, assetName);
      const dstAsset = path.join(inst.dshHome, assetName);
      if (isExistingDir(srcAsset)) {
        if (isSymlinkOrJunction(srcAsset)) {
          try {
            const realAsset = fs.realpathSync(srcAsset);
            if (
              isIsolatedTargetPath(realAsset, [sourceHome, inst.dshHome]) ||
              !isPathInsideRoot(realAsset, fs.realpathSync(sourceHome))
            ) {
              continue;
            }
          } catch {
            continue;
          }
        }
        safeCopyDirTreeSync(srcAsset, dstAsset, {
          allowedRoots: [srcAsset],
          isolatedBaseDirs: [sourceHome, inst.dshHome],
        });
      } else if (isSafeSourceFile(srcAsset, sourceHome, [sourceHome, inst.dshHome])) {
        fs.copyFileSync(srcAsset, dstAsset);
      }
    }
    fs.mkdirSync(getSkillsDir(inst.dshHome), { recursive: true });

    // 只读 dsh-runtimes 目录联接开关
    if (inst.shareRuntimes) {
      const srcRuntimes = getRuntimesPath(sourceHome);
      const dstRuntimes = getRuntimesPath(inst.dshHome);
      if (isExistingDir(srcRuntimes)) {
        safeUnlinkIfSymlink(dstRuntimes);
        if (!isSymlinkOrJunction(dstRuntimes) && !fs.existsSync(dstRuntimes)) {
          createJunctionSafe(srcRuntimes, dstRuntimes);
        }
      }
    }
  }

  private ensureInstanceDirsAndGatewayPatch(inst: DshInstance): void {
    fs.mkdirSync(inst.dshHome, { recursive: true });
    fs.mkdirSync(inst.userDataDir, { recursive: true });
    fs.mkdirSync(getProfileDir(inst.dshHome), { recursive: true });

    if (inst.isPrimary && !inst.syncPrimaryProfile) {
      return;
    }

    const patchFile = getCordisPatchPath(inst.dshHome);
    const existing = parseCordisPatchArray(patchFile);
    const merged = this.mergeGatewayEntriesIntoPatch(
      existing,
      inst.gatewayHost,
      inst.gatewayPort,
      inst.providerId,
    );
    atomicWriteTextSync(patchFile, dumpCordisPatchArray(merged));
  }

  private spawnDetached(spec: LaunchSpec): SpawnedProcessHandle {
    if (this.processOps.spawnProcess) {
      return this.processOps.spawnProcess(spec.command, spec.args, {
        cwd: spec.cwd,
        env: spec.env,
        detached: true,
        windowsHide: false,
        stdio: 'ignore',
      });
    }
    return nodeSpawn(spec.command, spec.args, {
      cwd: spec.cwd,
      env: spec.env,
      detached: true,
      windowsHide: false,
      stdio: 'ignore',
    });
  }

  private async killProcessTree(pid: number): Promise<void> {
    if (this.processOps.killProcessTree) {
      await this.processOps.killProcessTree(pid);
      return;
    }

    if (process.platform === 'win32') {
      try {
        await this.execFileSafe('taskkill.exe', ['/PID', String(pid), '/T', '/F'], 5000);
        return;
      } catch {
        // 若 taskkill 失败但进程仍存活则降级 process.kill
      }
    }

    if (this.isPidAlive(pid)) {
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        // 忽略已退出进程
      }
    }
  }

  private async listDshPidsWithStatus(): Promise<{ ok: boolean; pids: number[] }> {
    if (this.processOps.listDshPids) {
      try {
        const pids = await this.processOps.listDshPids();
        return {
          ok: true,
          pids: Array.from(new Set(pids.filter((p) => Number.isInteger(p) && p > 0))).sort(
            (a, b) => a - b,
          ),
        };
      } catch {
        return { ok: false, pids: [] };
      }
    }

    if (process.platform !== 'win32') {
      return { ok: false, pids: [] };
    }

    try {
      const res = await this.execFileSafe(
        'tasklist.exe',
        ['/FI', `IMAGENAME eq ${DSH_EXE_NAME}`, '/FO', 'CSV', '/NH'],
        4000,
      );
      return { ok: true, pids: parseTasklistCsvPids(res.stdout) };
    } catch {
      return { ok: false, pids: [] };
    }
  }

  private async listDshPids(): Promise<number[]> {
    return (await this.listDshPidsWithStatus()).pids;
  }

  private async queryProcessDetails(): Promise<ProcessRecordInfo[]> {
    if (this.processOps.queryProcessDetails) {
      return this.processOps.queryProcessDetails();
    }

    if (process.platform !== 'win32') {
      return [];
    }

    try {
      const cmd =
        "Get-CimInstance Win32_Process -Filter \"Name='DeepSeek Harness.exe' OR Name='dsh-desktop-host.exe'\" | " +
        'Select-Object ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath | ConvertTo-Json -Compress';
      const res = await this.execFileSafe(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', cmd],
        6000,
      );
      const rawText = res.stdout.trim();
      if (!rawText) {
        return [];
      }
      const parsed = JSON.parse(rawText) as unknown;
      const rows = Array.isArray(parsed) ? parsed : [parsed];
      return rows
        .filter((r): r is Record<string, unknown> => isPlainObject(r))
        .map((r) => ({
          pid: Number(r.ProcessId),
          parentPid: r.ParentProcessId !== undefined ? Number(r.ParentProcessId) : undefined,
          name: typeof r.Name === 'string' ? r.Name : undefined,
          commandLine: typeof r.CommandLine === 'string' ? r.CommandLine : undefined,
          executablePath: typeof r.ExecutablePath === 'string' ? r.ExecutablePath : undefined,
        }))
        .filter((r) => Number.isInteger(r.pid) && r.pid > 0);
    } catch {
      return [];
    }
  }

  private async scanRunningProcesses(force: boolean): Promise<void> {
    this.lastProcessScanAt = Date.now();
    const pidRes = await this.listDshPidsWithStatus();
    const pidList = pidRes.pids;
    const signature = pidList.join(',');

    if (pidRes.ok && !force && this.lastPidSignature !== null && signature === this.lastPidSignature) {
      return;
    }

    if (pidRes.ok && pidList.length === 0) {
      for (const rt of this.runtimes.values()) {
        rt.running = false;
        rt.pids = [];
        rt.mainPid = undefined;
        rt.hostPid = undefined;
      }
      this.lastPidSignature = signature;
      return;
    }

    const records = await this.queryProcessDetails();
    if (records.length === 0) {
      // 降级保护：详情查询被拦截、超时或返回空时，不缓存签名以便下次非强制轮询可自动恢复，并保留既有纯内核存活归属（若 tasklist 有效则交叉校验 PID 仍为 DSH 进程，防止 PID 复用误判）
      this.lastPidSignature = null;
      const aliveDshPidSet = pidRes.ok ? new Set(pidList) : null;
      for (const rt of this.runtimes.values()) {
        const keptPids = rt.pids.filter(
          (pid) => this.isPidAlive(pid) && (aliveDshPidSet === null || aliveDshPidSet.has(pid)),
        );
        if (keptPids.length === 0) {
          rt.running = false;
          rt.pids = [];
          rt.mainPid = undefined;
          rt.hostPid = undefined;
        } else {
          rt.running = true;
          rt.pids = keptPids;
          if (!rt.mainPid || !keptPids.includes(rt.mainPid)) {
            rt.mainPid = keptPids[0];
          }
          if (rt.hostPid && !keptPids.includes(rt.hostPid)) {
            rt.hostPid = undefined;
          }
        }
      }
      return;
    }

    const recordMap = new Map<number, ProcessRecordInfo>();
    for (const rec of records) {
      recordMap.set(rec.pid, rec);
    }

    const cfg = this.store.getConfig();
    const instances = cfg.instances;
    const instancesByHomeLenDesc = [...instances].sort(
      (a, b) => normalizePathForCompare(b.dshHome).length - normalizePathForCompare(a.dshHome).length,
    );
    const primaryInst = instances.find((item) => item.isPrimary);

    const pidOwner = new Map<number, string>();

    // 第一轮：按 --user-data-dir 与 dshHome 路径直接归属（按路径长度降序且校验分隔符边界，避免 .dsh 与 .dsh-inst-1 前缀碰撞）
    for (const rec of records) {
      const cmd = rec.commandLine ?? '';
      const userDataArg = extractUserDataDirFromCmd(cmd);
      if (userDataArg) {
        const normArg = normalizePathForCompare(userDataArg);
        const matched = instances.find(
          (inst) => normalizePathForCompare(inst.userDataDir) === normArg,
        );
        if (matched) {
          pidOwner.set(rec.pid, matched.id);
          continue;
        }
      }

      const exePathStr = rec.executablePath ?? '';
      const matchedHome = instancesByHomeLenDesc.find(
        (inst) =>
          containsPathWithBoundary(cmd, inst.dshHome) ||
          containsPathWithBoundary(exePathStr, inst.dshHome),
      );
      if (matchedHome) {
        pidOwner.set(rec.pid, matchedHome.id);
      }
    }

    // 第二轮：向上追溯最多 6 层 ParentProcessId
    for (const rec of records) {
      if (pidOwner.has(rec.pid)) continue;
      let cursorPid = rec.parentPid;
      for (let depth = 0; depth < 6 && cursorPid; depth += 1) {
        const owner = pidOwner.get(cursorPid);
        if (owner) {
          pidOwner.set(rec.pid, owner);
          break;
        }
        cursorPid = recordMap.get(cursorPid)?.parentPid;
      }
    }

    // 第三轮：主端兜底（仅对无 --user-data-dir 的主端进程归属给 primary）
    if (primaryInst) {
      for (const rec of records) {
        if (!pidOwner.has(rec.pid) && !extractUserDataDirFromCmd(rec.commandLine ?? '')) {
          pidOwner.set(rec.pid, primaryInst.id);
        }
      }
    }

    // 重建各实例运行态 PID 列表
    const grouped = new Map<string, ProcessRecordInfo[]>();
    for (const rec of records) {
      const ownerId = pidOwner.get(rec.pid);
      if (!ownerId) continue;
      const list = grouped.get(ownerId) ?? [];
      list.push(rec);
      grouped.set(ownerId, list);
    }

    for (const inst of instances) {
      const rt = this.runtimes.get(inst.id) ?? this.createInitialRuntime(inst);
      const recs = grouped.get(inst.id) ?? [];
      if (recs.length === 0) {
        rt.running = false;
        rt.pids = [];
        rt.mainPid = undefined;
        rt.hostPid = undefined;
      } else {
        rt.running = true;
        rt.pids = recs.map((r) => r.pid);
        const mainCandidate = recs.find(
          (r) =>
            !(r.commandLine ?? '').includes('--type=') &&
            !(r.name ?? '').toLowerCase().includes('host'),
        );
        const hostCandidate = recs.find((r) =>
          (r.name ?? '').toLowerCase().includes('host'),
        );
        rt.mainPid = mainCandidate?.pid ?? recs[0].pid;
        rt.hostPid = hostCandidate?.pid;
      }
      this.runtimes.set(inst.id, rt);
    }

    this.lastPidSignature = pidRes.ok ? signature : null;
  }

  private syncRuntimesWithConfig(): void {
    const cfg = this.store.getConfig();
    const validIds = new Set<string>();
    for (const inst of cfg.instances) {
      validIds.add(inst.id);
      if (!this.runtimes.has(inst.id)) {
        this.runtimes.set(inst.id, this.createInitialRuntime(inst));
      }
    }
    for (const existingId of Array.from(this.runtimes.keys())) {
      if (!validIds.has(existingId)) {
        this.runtimes.delete(existingId);
      }
    }
  }

  private createInitialRuntime(inst: DshInstance): DshInstanceRuntime {
    const gwStatus = this.gatewayBridge?.getListenerStatus?.(inst.id);
    return {
      instanceId: inst.id,
      running: false,
      pids: [],
      gatewayListening: gwStatus?.listening ?? false,
      gatewayBaseUrl:
        gwStatus ? `http://${gwStatus.host}:${gwStatus.port}/v1` : `http://${inst.gatewayHost}:${inst.gatewayPort}/v1`,
      gatewayError: gwStatus?.error,
      ipDuplicate: false,
      ipDuplicateWith: [],
    };
  }
}
