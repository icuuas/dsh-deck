import { useEffect, useState } from 'react';
import type { IpcInvokeReturn } from '@shared/ipc';
import type {
  FullOverviewPayload,
  IpCollisionGuardMode,
  MihomoIsolationMode,
  ThemeMode,
} from '@shared/types';
import { copyWithFeedback, invokeIpc, type ToastKind } from '../lib/ipc-client';

export interface SettingsTabProps {
  overview: FullOverviewPayload;
  onRefresh: () => Promise<void>;
  notify: (kind: ToastKind, message: string) => void;
}

type AppInfo = IpcInvokeReturn<'app:getAppInfo'>;

export function SettingsTab({ overview, onRefresh, notify }: SettingsTabProps) {
  const [busy, setBusy] = useState(false);
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);

  // 路径设置
  const [dshExe, setDshExe] = useState(overview.paths.dshExe);
  const [primaryDshHome, setPrimaryDshHome] = useState(overview.paths.primaryDshHome);
  const [primaryUserDataDir, setPrimaryUserDataDir] = useState(overview.paths.primaryUserDataDir);
  const [mihomoExe, setMihomoExe] = useState(overview.paths.mihomoExe);
  const [autoDetectDsh, setAutoDetectDsh] = useState(overview.paths.autoDetectDsh);
  const [autoDetectMihomo, setAutoDetectMihomo] = useState(overview.paths.autoDetectMihomo);

  // 网络与防撞设置
  const [mihomoApiHost, setMihomoApiHost] = useState(overview.network.mihomoApiHost);
  const [mihomoApiPort, setMihomoApiPort] = useState(overview.network.mihomoApiPort);
  const [isolationMode, setIsolationMode] = useState<MihomoIsolationMode>(
    overview.network.mihomoIsolationMode,
  );
  const [ipGuard, setIpGuard] = useState<IpCollisionGuardMode>(overview.network.ipCollisionGuard);
  const [allowSharedDirectIp, setAllowSharedDirectIp] = useState(
    overview.network.allowSharedDirectIp,
  );
  const [autoProbeOnStart, setAutoProbeOnStart] = useState(
    overview.network.autoProbeEgressOnStart,
  );
  const [periodicProbeSec, setPeriodicProbeSec] = useState(
    overview.network.periodicEgressProbeSec,
  );
  const [delayTestUrl, setDelayTestUrl] = useState(overview.network.delayTestUrl);
  const [delayTestTimeoutMs, setDelayTestTimeoutMs] = useState(
    overview.network.delayTestTimeoutMs,
  );
  const [githubMirrorPrefix, setGithubMirrorPrefix] = useState(
    overview.network.githubMirrorPrefix,
  );
  const [subProxyChannelId, setSubProxyChannelId] = useState(
    overview.network.subscriptionProxyChannelId,
  );

  // 高频重连策略
  const [gatewayRetryOnBusySse, setGatewayRetryOnBusySse] = useState(
    overview.network.gatewayRetryOnBusySse,
  );
  const [gatewayRetryOnHttpTransient, setGatewayRetryOnHttpTransient] = useState(
    overview.network.gatewayRetryOnHttpTransient,
  );
  const [gatewayRetryMaxAttempts, setGatewayRetryMaxAttempts] = useState(
    overview.network.gatewayRetryMaxAttempts,
  );
  const [gatewayRetryInitialDelayMs, setGatewayRetryInitialDelayMs] = useState(
    overview.network.gatewayRetryInitialDelayMs,
  );
  const [gatewayRetryMaxDelayMs, setGatewayRetryMaxDelayMs] = useState(
    overview.network.gatewayRetryMaxDelayMs,
  );
  const [dshRetryMaxRetries, setDshRetryMaxRetries] = useState(
    overview.network.dshRetryMaxRetries,
  );
  const [dshRetryInitialDelayMs, setDshRetryInitialDelayMs] = useState(
    overview.network.dshRetryInitialDelayMs,
  );
  const [dshRetryMaxDelayMs, setDshRetryMaxDelayMs] = useState(
    overview.network.dshRetryMaxDelayMs,
  );
  const [dshRetryIncludePiAiError, setDshRetryIncludePiAiError] = useState(
    overview.network.dshRetryIncludePiAiError,
  );

  // 常规设置
  const [theme, setTheme] = useState<ThemeMode>(overview.general.theme);
  const [closeToTray, setCloseToTray] = useState(overview.general.closeToTray);
  const [launchAtStartup, setLaunchAtStartup] = useState(overview.general.launchAtStartup);
  const [autoStartInstances, setAutoStartInstances] = useState(
    overview.general.autoStartInstancesOnLaunch,
  );
  const [maxLogEntries, setMaxLogEntries] = useState(overview.general.maxLogEntries);

  useEffect(() => {
    void invokeIpc('app:getAppInfo')
      .then(setAppInfo)
      .catch(() => undefined);
  }, []);

  // 同步顶栏主题切换与外部探测更新的路径配置，避免点击保存时意外回滚
  useEffect(() => {
    setTheme(overview.general.theme);
  }, [overview.general.theme]);

  useEffect(() => {
    setDshExe(overview.paths.dshExe);
    setPrimaryDshHome(overview.paths.primaryDshHome);
    setPrimaryUserDataDir(overview.paths.primaryUserDataDir);
    setMihomoExe(overview.paths.mihomoExe);
    setAutoDetectDsh(overview.paths.autoDetectDsh);
    setAutoDetectMihomo(overview.paths.autoDetectMihomo);
  }, [
    overview.paths.dshExe,
    overview.paths.primaryDshHome,
    overview.paths.primaryUserDataDir,
    overview.paths.mihomoExe,
    overview.paths.autoDetectDsh,
    overview.paths.autoDetectMihomo,
  ]);

  const browsePath = async (
    mode: 'openFile' | 'openDirectory',
    title: string,
    setter: (p: string) => void,
    current?: string,
  ): Promise<void> => {
    try {
      const res = await invokeIpc('app:selectFileOrDirectory', {
        mode,
        title,
        defaultPath: current || undefined,
      });
      if (!res.canceled && res.paths[0]) {
        setter(res.paths[0]);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  const handleDetectDsh = async (): Promise<void> => {
    setBusy(true);
    try {
      const res = await invokeIpc('dsh:detect', dshExe.trim() || undefined);
      if (res.exePath) setDshExe(res.exePath);
      if (res.primaryDshHome) setPrimaryDshHome(res.primaryDshHome);
      if (res.primaryUserDataDir) setPrimaryUserDataDir(res.primaryUserDataDir);
      notify(res.found ? 'ok' : 'warn', res.found ? `已探测到 DSH：${res.exePath}` : '未找到 DeepSeek Harness.exe');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDetectMihomo = async (): Promise<void> => {
    setBusy(true);
    try {
      const res = await invokeIpc('mihomo:detect', mihomoExe.trim() || undefined);
      if (res.exePath) setMihomoExe(res.exePath);
      notify(res.found ? 'ok' : 'warn', res.found ? `已探测到 Mihomo：${res.exePath}` : '未找到 Mihomo 内核');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const applyRetryPreset = (preset: 'frequent' | 'aggressive' | 'standard'): void => {
    if (preset === 'frequent') {
      setGatewayRetryOnBusySse(true);
      setGatewayRetryOnHttpTransient(false);
      setGatewayRetryMaxAttempts(15);
      setGatewayRetryInitialDelayMs(300);
      setGatewayRetryMaxDelayMs(2000);
      setDshRetryMaxRetries(30);
      setDshRetryInitialDelayMs(300);
      setDshRetryMaxDelayMs(2500);
      setDshRetryIncludePiAiError(true);
      return;
    }
    if (preset === 'aggressive') {
      setGatewayRetryOnBusySse(true);
      setGatewayRetryOnHttpTransient(true);
      setGatewayRetryMaxAttempts(25);
      setGatewayRetryInitialDelayMs(200);
      setGatewayRetryMaxDelayMs(1500);
      setDshRetryMaxRetries(50);
      setDshRetryInitialDelayMs(250);
      setDshRetryMaxDelayMs(2000);
      setDshRetryIncludePiAiError(true);
      return;
    }
    setGatewayRetryOnBusySse(true);
    setGatewayRetryOnHttpTransient(false);
    setGatewayRetryMaxAttempts(6);
    setGatewayRetryInitialDelayMs(500);
    setGatewayRetryMaxDelayMs(5000);
    setDshRetryMaxRetries(10);
    setDshRetryInitialDelayMs(500);
    setDshRetryMaxDelayMs(8000);
    setDshRetryIncludePiAiError(true);
  };

  const handleSaveAll = async (): Promise<void> => {
    if (periodicProbeSec !== 0 && periodicProbeSec < 10) {
      notify('warn', '定期出口探测间隔必须为 0（关闭）或不少于 10 秒');
      return;
    }
    if (Number(gatewayRetryInitialDelayMs) > Number(gatewayRetryMaxDelayMs)) {
      notify('warn', '网关重连初始间隔不能大于最大间隔');
      return;
    }
    if (Number(dshRetryInitialDelayMs) > Number(dshRetryMaxDelayMs)) {
      notify('warn', 'DSH 原生重试初始间隔不能大于最大间隔');
      return;
    }
    setBusy(true);
    try {
      await invokeIpc('app:updateSettings', {
        paths: {
          dshExe: dshExe.trim(),
          primaryDshHome: primaryDshHome.trim(),
          primaryUserDataDir: primaryUserDataDir.trim(),
          mihomoExe: mihomoExe.trim(),
          autoDetectDsh,
          autoDetectMihomo,
        },
        network: {
          mihomoApiHost: mihomoApiHost.trim(),
          mihomoApiPort: Number(mihomoApiPort),
          mihomoIsolationMode: isolationMode,
          ipCollisionGuard: ipGuard,
          allowSharedDirectIp,
          autoProbeEgressOnStart: autoProbeOnStart,
          periodicEgressProbeSec: Number(periodicProbeSec),
          delayTestUrl: delayTestUrl.trim(),
          delayTestTimeoutMs: Number(delayTestTimeoutMs),
          githubMirrorPrefix: githubMirrorPrefix.trim(),
          subscriptionProxyChannelId: subProxyChannelId,
          gatewayRetryOnBusySse,
          gatewayRetryOnHttpTransient,
          gatewayRetryMaxAttempts: Number(gatewayRetryMaxAttempts),
          gatewayRetryInitialDelayMs: Number(gatewayRetryInitialDelayMs),
          gatewayRetryMaxDelayMs: Number(gatewayRetryMaxDelayMs),
          dshRetryMaxRetries: Number(dshRetryMaxRetries),
          dshRetryInitialDelayMs: Number(dshRetryInitialDelayMs),
          dshRetryMaxDelayMs: Number(dshRetryMaxDelayMs),
          dshRetryIncludePiAiError,
        },
        general: {
          theme,
          closeToTray,
          launchAtStartup,
          autoStartInstancesOnLaunch: autoStartInstances,
          maxLogEntries: Number(maxLogEntries),
        },
      });
      await onRefresh();
      notify('ok', '系统设置已保存，重连策略已同步至受管实例');
    } catch (err) {
      notify('danger', `保存设置失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="tab-page">
      <div className="tab-header">
        <div>
          <h2 className="tab-title">系统设置与环境信息</h2>
          <p className="tab-subtitle">配置 DeepSeek Harness 与 Mihomo 路径、防撞 IP 护栏策略及托盘常驻行为</p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy}
          onClick={() => void handleSaveAll()}
        >
          {busy ? '保存中...' : '保存全部设置'}
        </button>
      </div>

      {/* 1. 核心程序与路径 */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">程序与目录路径</h3>
        </div>
        <div className="form-grid">
          <div className="form-field full">
            <label className="form-label">DeepSeek Harness.exe 路径</label>
            <div className="input-row">
              <input
                className="input mono-num"
                value={dshExe}
                onChange={(e) => setDshExe(e.target.value)}
                placeholder="留空则自动探测系统安装位置"
              />
              <button
                type="button"
                className="btn"
                onClick={() => void browsePath('openFile', '选择 DeepSeek Harness.exe', setDshExe, dshExe)}
              >
                浏览
              </button>
              <button type="button" className="btn" disabled={busy} onClick={() => void handleDetectDsh()}>
                自动探测
              </button>
            </div>
          </div>

          <div className="form-field">
            <label className="form-label">主桌面端配置目录 (.dsh)</label>
            <div className="input-row">
              <input
                className="input mono-num"
                value={primaryDshHome}
                onChange={(e) => setPrimaryDshHome(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                onClick={() =>
                  void browsePath('openDirectory', '选择主桌面端 .dsh 目录', setPrimaryDshHome, primaryDshHome)
                }
              >
                浏览
              </button>
            </div>
          </div>

          <div className="form-field">
            <label className="form-label">主桌面端用户数据目录</label>
            <div className="input-row">
              <input
                className="input mono-num"
                value={primaryUserDataDir}
                onChange={(e) => setPrimaryUserDataDir(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                onClick={() =>
                  void browsePath(
                    'openDirectory',
                    '选择主桌面端 userData 目录',
                    setPrimaryUserDataDir,
                    primaryUserDataDir,
                  )
                }
              >
                浏览
              </button>
            </div>
          </div>

          <div className="form-field full">
            <label className="form-label">Mihomo 内核路径</label>
            <div className="input-row">
              <input
                className="input mono-num"
                value={mihomoExe}
                onChange={(e) => setMihomoExe(e.target.value)}
                placeholder="留空则自动探测或使用内置下载目录"
              />
              <button
                type="button"
                className="btn"
                onClick={() => void browsePath('openFile', '选择 Mihomo 内核', setMihomoExe, mihomoExe)}
              >
                浏览
              </button>
              <button type="button" className="btn" disabled={busy} onClick={() => void handleDetectMihomo()}>
                自动探测
              </button>
            </div>
          </div>

          <div className="form-field full">
            <div className="action-row" style={{ gap: 18 }}>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={autoDetectDsh}
                  onChange={(e) => setAutoDetectDsh(e.target.checked)}
                />
                自动探测 DSH 安装路径
              </label>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={autoDetectMihomo}
                  onChange={(e) => setAutoDetectMihomo(e.target.checked)}
                />
                自动探测本地 Mihomo 内核
              </label>
            </div>
          </div>
        </div>
      </div>

      {/* 2. 网络与防撞 IP 护栏 */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">网络代理与防撞 IP 护栏</h3>
        </div>
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">Mihomo 控制 API 主机</label>
            <input
              className="input mono-num"
              value={mihomoApiHost}
              onChange={(e) => setMihomoApiHost(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label">Mihomo 控制 API 端口 (1024-65535)</label>
            <input
              type="number"
              min={1024}
              max={65535}
              className="input mono-num"
              value={mihomoApiPort}
              onChange={(e) => setMihomoApiPort(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">防撞 IP 护栏策略</label>
            <select
              className="select"
              value={ipGuard}
              onChange={(e) => setIpGuard(e.target.value as IpCollisionGuardMode)}
            >
              <option value="warn">警告模式（高亮提醒但允许继续）</option>
              <option value="strict">严格模式（撞 IP 直接阻断启动与切点）</option>
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">内核隔离模式</label>
            <select
              className="select"
              value={isolationMode}
              onChange={(e) => setIsolationMode(e.target.value as MihomoIsolationMode)}
            >
              <option value="single_core">单 Mihomo 副核多端口（推荐低内存）</option>
              <option value="per_channel">按通道独立隔离</option>
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">测速目标 URL</label>
            <input
              className="input mono-num"
              value={delayTestUrl}
              onChange={(e) => setDelayTestUrl(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label">测速超时 (ms)</label>
            <input
              type="number"
              min={500}
              max={60000}
              className="input mono-num"
              value={delayTestTimeoutMs}
              onChange={(e) => setDelayTestTimeoutMs(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">定期出口探测间隔（秒，0 为关闭）</label>
            <input
              type="number"
              min={0}
              max={86400}
              className="input mono-num"
              value={periodicProbeSec}
              onChange={(e) => setPeriodicProbeSec(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">订阅拉取默认通道</label>
            <select
              className="select"
              value={subProxyChannelId}
              onChange={(e) => setSubProxyChannelId(e.target.value)}
            >
              <option value="">直连拉取</option>
              {overview.vpnChannels.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field full">
            <label className="form-label">GitHub Release 下载镜像前缀（可选）</label>
            <input
              className="input mono-num"
              value={githubMirrorPrefix}
              onChange={(e) => setGithubMirrorPrefix(e.target.value)}
              placeholder="留空则直连 GitHub"
            />
          </div>
          <div className="form-field full">
            <div className="action-row" style={{ gap: 18 }}>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={allowSharedDirectIp}
                  onChange={(e) => setAllowSharedDirectIp(e.target.checked)}
                />
                允许多个直连实例共享本地公网 IP 不报碰撞
              </label>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={autoProbeOnStart}
                  onChange={(e) => setAutoProbeOnStart(e.target.checked)}
                />
                启动实例时自动探测实测出口 IP
              </label>
            </div>
          </div>
        </div>
      </div>

      {/* 2.5 双层高频重连策略 */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">请求高频重连与抗繁忙策略</h3>
            <p className="text-secondary" style={{ margin: '4px 0 0', fontSize: 12 }}>
              第一道由本地网关拦截伪 200 SSE 繁忙事件秒级重发，第二道写入 DSH 原生重试策略并热更新，保存后无需重启 DSH 即可生效。
            </p>
          </div>
          <div className="action-row" style={{ gap: 8 }}>
            <button type="button" className="btn btn-sm" onClick={() => applyRetryPreset('frequent')}>
              高频多次（推荐）
            </button>
            <button type="button" className="btn btn-sm" onClick={() => applyRetryPreset('aggressive')}>
              超强抗繁忙
            </button>
            <button type="button" className="btn btn-sm" onClick={() => applyRetryPreset('standard')}>
              保守标准
            </button>
          </div>
        </div>
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">本地网关最大重连次数 (0-100)</label>
            <input
              type="number"
              min={0}
              max={100}
              className="input mono-num"
              value={gatewayRetryMaxAttempts}
              onChange={(e) => setGatewayRetryMaxAttempts(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">网关初始退避间隔 (ms)</label>
            <input
              type="number"
              min={50}
              max={10000}
              className="input mono-num"
              value={gatewayRetryInitialDelayMs}
              onChange={(e) => setGatewayRetryInitialDelayMs(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">网关最大退避间隔 (ms)</label>
            <input
              type="number"
              min={100}
              max={30000}
              className="input mono-num"
              value={gatewayRetryMaxDelayMs}
              onChange={(e) => setGatewayRetryMaxDelayMs(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">DSH 原生最大重试次数 (0-100)</label>
            <input
              type="number"
              min={0}
              max={100}
              className="input mono-num"
              value={dshRetryMaxRetries}
              onChange={(e) => setDshRetryMaxRetries(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">DSH 原生初始退避间隔 (ms)</label>
            <input
              type="number"
              min={50}
              max={10000}
              className="input mono-num"
              value={dshRetryInitialDelayMs}
              onChange={(e) => setDshRetryInitialDelayMs(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">DSH 原生最大退避间隔 (ms)</label>
            <input
              type="number"
              min={100}
              max={60000}
              className="input mono-num"
              value={dshRetryMaxDelayMs}
              onChange={(e) => setDshRetryMaxDelayMs(Number(e.target.value))}
            />
          </div>
          <div className="form-field full">
            <div className="action-row" style={{ gap: 18, flexWrap: 'wrap' }}>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={gatewayRetryOnBusySse}
                  onChange={(e) => setGatewayRetryOnBusySse(e.target.checked)}
                />
                网关拦截 HTTP 200 流内繁忙/错误首包并自动重连
              </label>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={dshRetryIncludePiAiError}
                  onChange={(e) => setDshRetryIncludePiAiError(e.target.checked)}
                />
                将 PI_AI_ERROR 纳入 DSH 原生可重试错误码
              </label>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={gatewayRetryOnHttpTransient}
                  onChange={(e) => setGatewayRetryOnHttpTransient(e.target.checked)}
                />
                单 Key 模式下对瞬时 429/5xx 额外执行网关原地重连
              </label>
            </div>
          </div>
        </div>
      </div>

      {/* 3. 窗口与常规设置 */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">界面、托盘与常规偏好</h3>
        </div>
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">界面主题</label>
            <select
              className="select"
              value={theme}
              onChange={(e) => setTheme(e.target.value as ThemeMode)}
            >
              <option value="dark">深海石板（暗色）</option>
              <option value="light">工程图纸（亮色）</option>
              <option value="system">跟随系统</option>
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">诊断日志最大保留条数</label>
            <input
              type="number"
              min={10}
              max={10000}
              className="input mono-num"
              value={maxLogEntries}
              onChange={(e) => setMaxLogEntries(Number(e.target.value))}
            />
          </div>
          <div className="form-field full">
            <div className="action-row" style={{ gap: 18 }}>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={closeToTray}
                  onChange={(e) => setCloseToTray(e.target.checked)}
                />
                关闭主窗口时销毁渲染进程并常驻系统托盘（零渲染内存开销）
              </label>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={launchAtStartup}
                  onChange={(e) => setLaunchAtStartup(e.target.checked)}
                />
                开机自动启动 DSH Deck
              </label>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={autoStartInstances}
                  onChange={(e) => setAutoStartInstances(e.target.checked)}
                />
                启动软件时自动拉起已配置实例
              </label>
            </div>
          </div>
        </div>
      </div>

      {/* 4. 运行环境只读信息 */}
      {appInfo && (
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">运行环境信息</h3>
          </div>
          <div className="form-grid">
            <div className="form-field">
              <span className="form-label">应用版本</span>
              <span className="mono-num">v{appInfo.version}</span>
            </div>
            <div className="form-field">
              <span className="form-label">桌面内核 / Node</span>
              <span className="mono-num">
                Electron {appInfo.electron} · Node {appInfo.node}
              </span>
            </div>
            <div className="form-field full">
              <span className="form-label">数据存储目录</span>
              <div className="input-row">
                <span className="mono-num text-secondary">{appInfo.dataDir}</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void copyWithFeedback(appInfo.dataDir, '数据目录路径', notify)}
                >
                  复制路径
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
