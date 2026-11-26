import { useMemo, useState } from 'react';
import type {
  CreateInstanceInput,
  DshInstance,
  DshInstanceCreateMode,
  DshStorageStrategy,
  FullOverviewPayload,
  InstanceProxyMode,
  KeyScheduleMode,
  UpdateInstanceInput,
} from '@shared/types';
import { copyWithFeedback, invokeIpc, IpcInvokeError, type ToastKind } from '../lib/ipc-client';
import { ModalDialog } from './ModalDialog';

export interface InstancesTabProps {
  overview: FullOverviewPayload;
  onRefresh: () => Promise<void>;
  onNavigateTab: (tab: 'settings' | 'vpn' | 'providers') => void;
  notify: (kind: ToastKind, message: string) => void;
}

const COLOR_PRESETS = ['#2EA8E6', '#27C485', '#E8A23B', '#E85454', '#8B5CF6', '#EC4899', '#14B8A6'];

const SCHEDULE_LABELS: Record<KeyScheduleMode, string> = {
  exclusive: '严格独占',
  failover: '主备接管',
  round_robin: '共享轮换',
};

export function InstancesTab({ overview, onRefresh, onNavigateTab, notify }: InstancesTabProps) {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<DshInstance | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DshInstance | null>(null);
  const [deleteFiles, setDeleteFiles] = useState(false);
  const [collisionPrompt, setCollisionPrompt] = useState<{
    instance: DshInstance;
    message: string;
  } | null>(null);

  // 新建表单状态
  const [cName, setCName] = useState('');
  const [cMode, setCMode] = useState<DshInstanceCreateMode>('clone');
  const [cTemplateId, setCTemplateId] = useState('');
  const [cStrategy, setCStrategy] = useState<DshStorageStrategy>('copy');
  const [cShareRuntimes, setCShareRuntimes] = useState(true);
  const [cProxyMode, setCProxyMode] = useState<InstanceProxyMode>('direct');
  const [cChannelId, setCChannelId] = useState('');
  const [cCustomProxyUrl, setCCustomProxyUrl] = useState('');
  const [cBypassProxy, setCBypassProxy] = useState(true);
  const [cProviderId, setCProviderId] = useState('');
  const [cScheduleMode, setCScheduleMode] = useState<KeyScheduleMode>('failover');
  const [cPrimaryKeyId, setCPrimaryKeyId] = useState('');
  const [cKeyPoolIds, setCKeyPoolIds] = useState<string[]>([]);
  const [cColorBadge, setCColorBadge] = useState('#2EA8E6');
  const [cNote, setCNote] = useState('');
  const [cWorkDir, setCWorkDir] = useState('');

  // 编辑表单状态
  const [eName, setEName] = useState('');
  const [eStrategy, setEStrategy] = useState<DshStorageStrategy>('copy');
  const [eShareRuntimes, setEShareRuntimes] = useState(true);
  const [eProxyMode, setEProxyMode] = useState<InstanceProxyMode>('direct');
  const [eChannelId, setEChannelId] = useState('');
  const [eCustomProxyUrl, setECustomProxyUrl] = useState('');
  const [eBypassProxy, setEBypassProxy] = useState(true);
  const [eProviderId, setEProviderId] = useState('');
  const [eScheduleMode, setEScheduleMode] = useState<KeyScheduleMode>('failover');
  const [ePrimaryKeyId, setEPrimaryKeyId] = useState('');
  const [eKeyPoolIds, setEKeyPoolIds] = useState<string[]>([]);
  const [eColorBadge, setEColorBadge] = useState('#2EA8E6');
  const [eNote, setENote] = useState('');
  const [eWorkDir, setEWorkDir] = useState('');

  const keyMap = useMemo(() => new Map(overview.keys.map((k) => [k.id, k])), [overview.keys]);
  const providerMap = useMemo(
    () => new Map(overview.providers.map((p) => [p.id, p])),
    [overview.providers],
  );
  const channelMap = useMemo(
    () => new Map(overview.vpnChannels.map((c) => [c.id, c])),
    [overview.vpnChannels],
  );

  const openCreateModal = (): void => {
    const defaultProvider = overview.providers.find((p) => p.enabled)?.id ?? overview.providers[0]?.id ?? '';
    const providerKeys = overview.keys.filter((k) => k.providerId === defaultProvider);
    setCName('');
    setCMode('clone');
    setCTemplateId('');
    setCStrategy('copy');
    setCShareRuntimes(true);
    setCProxyMode('direct');
    setCChannelId(overview.vpnChannels[0]?.id ?? '');
    setCCustomProxyUrl('');
    setCBypassProxy(true);
    setCProviderId(defaultProvider);
    setCScheduleMode('failover');
    setCPrimaryKeyId(providerKeys[0]?.id ?? '');
    setCKeyPoolIds(providerKeys.map((k) => k.id));
    setCColorBadge(COLOR_PRESETS[overview.instances.length % COLOR_PRESETS.length]);
    setCNote('');
    setCWorkDir('');
    setCreateOpen(true);
  };

  const openEditModal = (inst: DshInstance): void => {
    setEditTarget(inst);
    setEName(inst.name);
    setEStrategy(inst.storageStrategy);
    setEShareRuntimes(inst.shareRuntimes);
    setEProxyMode(inst.proxyMode);
    setEChannelId(inst.vpnChannelId ?? '');
    setECustomProxyUrl(inst.customProxyUrl ?? '');
    setEBypassProxy(inst.autoBypassSystemProxy);
    setEProviderId(inst.providerId);
    setEScheduleMode(inst.keyScheduleMode);
    setEPrimaryKeyId(inst.primaryKeyId ?? '');
    setEKeyPoolIds(inst.keyPoolIds);
    setEColorBadge(inst.colorBadge || '#2EA8E6');
    setENote(inst.note ?? '');
    setEWorkDir(inst.defaultWorkDir ?? '');
  };

  const handleBrowseDir = async (setter: (path: string) => void, current?: string): Promise<void> => {
    try {
      const res = await invokeIpc('app:selectFileOrDirectory', {
        mode: 'openDirectory',
        title: '选择实例默认工作目录',
        defaultPath: current || undefined,
      });
      if (!res.canceled && res.paths[0]) {
        setter(res.paths[0]);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  const handleTakeoverPrimary = async (enable: boolean): Promise<void> => {
    setBusyKey('takeover');
    try {
      await invokeIpc('dsh:takeoverPrimary', enable);
      await onRefresh();
      notify('ok', enable ? '已安全备份并接管主桌面端网关配置' : '已还原主桌面端原始配置');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleStartInstance = async (inst: DshInstance, ignoreCollisionOnce = false): Promise<void> => {
    setBusyKey(`start:${inst.id}`);
    try {
      await invokeIpc('instance:start', { id: inst.id, ignoreCollisionOnce });
      setCollisionPrompt(null);
      await onRefresh();
      notify('ok', `实例「${inst.name}」已启动`);
    } catch (err) {
      if (err instanceof IpcInvokeError && err.code === 'IP_COLLISION' && !ignoreCollisionOnce) {
        setCollisionPrompt({ instance: inst, message: err.message });
      } else {
        notify('danger', `启动失败：${err instanceof Error ? err.message : String(err)}`);
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleStopInstance = async (inst: DshInstance): Promise<void> => {
    setBusyKey(`stop:${inst.id}`);
    try {
      await invokeIpc('instance:stop', inst.id);
      await onRefresh();
      notify('ok', `实例「${inst.name}」已停止`);
    } catch (err) {
      notify('danger', `停止失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleStartAll = async (): Promise<void> => {
    setBusyKey('startAll');
    try {
      const results = await invokeIpc('instance:startAll');
      await onRefresh();
      const failed = results.filter((r) => !r.ok);
      if (failed.length === 0) {
        notify('ok', `已启动全部 ${results.length} 个实例`);
      } else {
        notify('warn', `批量启动完成：${results.length - failed.length} 成功，${failed.length} 失败`);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleStopAll = async (): Promise<void> => {
    setBusyKey('stopAll');
    try {
      const results = await invokeIpc('instance:stopAll');
      await onRefresh();
      const failed = results.filter((r) => !r.ok);
      if (failed.length === 0) {
        notify('ok', `已停止全部 ${results.length} 个实例`);
      } else {
        notify('warn', `批量停止完成：${results.length - failed.length} 成功，${failed.length} 失败`);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleFocusWindow = async (inst: DshInstance): Promise<void> => {
    setBusyKey(`focus:${inst.id}`);
    try {
      const res = await invokeIpc('instance:focusWindow', inst.id);
      if (res.ok) {
        notify('ok', `已前置聚焦实例「${inst.name}」窗口`);
      } else {
        notify('warn', res.reason || '未能找到可置顶的可见窗口');
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleCreateShortcut = async (inst: DshInstance): Promise<void> => {
    setBusyKey(`lnk:${inst.id}`);
    try {
      const res = await invokeIpc('instance:createDesktopShortcut', inst.id);
      notify('ok', `已生成桌面快捷方式：${res.path}`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleProbeAllEgress = async (): Promise<void> => {
    setBusyKey('probeAll');
    try {
      await invokeIpc('vpn:probeAllEgress');
      await onRefresh();
      notify('ok', '已完成全部实例及通道出口 IP 探测');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleSubmitCreate = async (): Promise<void> => {
    const trimmed = cName.trim();
    if (!trimmed) {
      notify('warn', '请输入实例名称');
      return;
    }
    if (overview.instances.some((i) => i.name.trim() === trimmed)) {
      notify('warn', '已存在同名实例，请更换名称');
      return;
    }
    if (cProxyMode === 'vpn_channel' && !cChannelId) {
      notify('warn', '请选择要绑定的 VPN 通道');
      return;
    }
    if (cProxyMode === 'custom' && !/^(https?|socks5?):\/\//i.test(cCustomProxyUrl.trim())) {
      notify('warn', '自定义代理地址必须以 http://、https:// 或 socks5:// 开头');
      return;
    }

    const input: CreateInstanceInput = {
      name: trimmed,
      mode: cMode,
      storageStrategy: cStrategy,
      shareRuntimes: cShareRuntimes,
      templateInstanceId: cMode === 'clone' && cTemplateId ? cTemplateId : undefined,
      proxyMode: cProxyMode,
      vpnChannelId: cProxyMode === 'vpn_channel' ? cChannelId : undefined,
      customProxyUrl: cProxyMode === 'custom' ? cCustomProxyUrl.trim() : undefined,
      autoBypassSystemProxy: cBypassProxy,
      providerId: cProviderId || undefined,
      keyScheduleMode: cScheduleMode,
      primaryKeyId: cPrimaryKeyId || undefined,
      keyPoolIds: cKeyPoolIds,
      colorBadge: cColorBadge,
      note: cNote.trim() || undefined,
      defaultWorkDir: cWorkDir.trim() || undefined,
    };

    setBusyKey('create');
    try {
      await invokeIpc('instance:create', input);
      setCreateOpen(false);
      await onRefresh();
      notify('ok', `已创建实例「${trimmed}」`);
    } catch (err) {
      notify('danger', `创建实例失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleSubmitEdit = async (): Promise<void> => {
    if (!editTarget) return;
    const trimmed = eName.trim();
    if (!trimmed) {
      notify('warn', '实例名称不能为空');
      return;
    }
    if (eProxyMode === 'vpn_channel' && !eChannelId) {
      notify('warn', '请选择要绑定的 VPN 通道');
      return;
    }
    if (eProxyMode === 'custom' && !/^(https?|socks5?):\/\//i.test(eCustomProxyUrl.trim())) {
      notify('warn', '自定义代理地址必须以 http://、https:// 或 socks5:// 开头');
      return;
    }

    const runtime = overview.instanceRuntimes[editTarget.id];
    const patch: UpdateInstanceInput = {
      name: trimmed,
      proxyMode: eProxyMode,
      vpnChannelId: eProxyMode === 'vpn_channel' ? eChannelId : '',
      customProxyUrl: eProxyMode === 'custom' ? eCustomProxyUrl.trim() : '',
      autoBypassSystemProxy: eBypassProxy,
      providerId: eProviderId,
      keyScheduleMode: eScheduleMode,
      primaryKeyId: ePrimaryKeyId || '',
      keyPoolIds: eKeyPoolIds,
      colorBadge: eColorBadge,
      note: eNote.trim(),
      defaultWorkDir: eWorkDir.trim(),
    };

    if (!runtime?.running) {
      patch.storageStrategy = eStrategy;
      patch.shareRuntimes = eShareRuntimes;
    }

    setBusyKey('edit');
    try {
      await invokeIpc('instance:update', { id: editTarget.id, patch });
      setEditTarget(null);
      await onRefresh();
      notify('ok', `已保存实例「${trimmed}」设置`);
    } catch (err) {
      notify('danger', `保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleConfirmDelete = async (): Promise<void> => {
    if (!deleteTarget) return;
    setBusyKey('delete');
    try {
      await invokeIpc('instance:delete', { id: deleteTarget.id, removeFiles: deleteFiles });
      notify('ok', `已删除实例「${deleteTarget.name}」`);
      setDeleteTarget(null);
      setDeleteFiles(false);
      await onRefresh();
    } catch (err) {
      notify('danger', `删除失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const { dshDetect } = overview;
  const editRunning = Boolean(editTarget && overview.instanceRuntimes[editTarget.id]?.running);
  const cProviderKeys = overview.keys.filter((k) => !cProviderId || k.providerId === cProviderId);
  const eProviderKeys = overview.keys.filter((k) => !eProviderId || k.providerId === eProviderId);

  return (
    <div className="tab-page">
      <div className="tab-header">
        <div>
          <h2 className="tab-title">实例总控台</h2>
          <p className="tab-subtitle">管理主桌面端接管、多开隔离实例建库、独立网关入口与一键置顶唤醒</p>
        </div>
        <div className="action-row">
          <button
            type="button"
            className="btn"
            disabled={busyKey !== null}
            onClick={() => void handleProbeAllEgress()}
          >
            {busyKey === 'probeAll' ? '探测中...' : '探测全部出口 IP'}
          </button>
          <button
            type="button"
            className="btn"
            disabled={busyKey !== null}
            onClick={() => void handleStartAll()}
          >
            一键全部启动
          </button>
          <button
            type="button"
            className="btn"
            disabled={busyKey !== null}
            onClick={() => void handleStopAll()}
          >
            一键全部停止
          </button>
          <button type="button" className="btn btn-primary" onClick={openCreateModal}>
            新建实例
          </button>
        </div>
      </div>

      {/* 主桌面端状态条 */}
      <div className={`banner ${dshDetect.found ? (dshDetect.primaryTakenOver ? 'ok' : '') : 'warn'}`}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <strong>主桌面端检测</strong>
            {dshDetect.found ? (
              <span className="badge ok">
                已找到 {dshDetect.version ? `v${dshDetect.version}` : ''}
              </span>
            ) : (
              <span className="badge warn">未检测到 DeepSeek Harness.exe</span>
            )}
            {dshDetect.primaryTakenOver ? (
              <span className="badge info">网关已接管</span>
            ) : (
              <span className="badge">未接管主端网关</span>
            )}
            {dshDetect.primaryBackedUp && <span className="badge ok">已留安全备份</span>}
          </div>
          <div className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
            主端配置目录：{dshDetect.primaryDshHome}
            {dshDetect.exePath ? ` · 程序路径：${dshDetect.exePath}` : ''}
          </div>
        </div>
        <div className="action-row">
          {!dshDetect.found && (
            <button type="button" className="btn btn-sm" onClick={() => onNavigateTab('settings')}>
              前往设置路径
            </button>
          )}
          {!dshDetect.primaryTakenOver ? (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={!dshDetect.primaryDshHomeExists || busyKey !== null}
              onClick={() => void handleTakeoverPrimary(true)}
            >
              备份并接管主端网关
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-sm"
              disabled={!dshDetect.primaryBackedUp || busyKey !== null}
              onClick={() => void handleTakeoverPrimary(false)}
            >
              一键还原主端原配置
            </button>
          )}
        </div>
      </div>

      {/* 实例列表 */}
      {overview.instances.length === 0 ? (
        <div className="empty-state">
          <p style={{ margin: '0 0 10px' }}>尚未添加任何 DSH 实例。点击右上角「新建实例」创建克隆版或全新干净分身。</p>
          <button type="button" className="btn btn-primary" onClick={openCreateModal}>
            创建首个实例
          </button>
        </div>
      ) : (
        <div className="terminal-list">
          {overview.instances.map((inst) => {
            const rt = overview.instanceRuntimes[inst.id];
            const running = Boolean(rt?.running);
            const gwUrl =
              rt?.gatewayBaseUrl || `http://${inst.gatewayHost}:${inst.gatewayPort}/v1`;
            const activeKey = rt?.activeKeyId ? keyMap.get(rt.activeKeyId) : undefined;
            const provider = providerMap.get(inst.providerId);
            const channel = inst.vpnChannelId ? channelMap.get(inst.vpnChannelId) : undefined;
            const egress = rt?.effectiveEgress;

            return (
              <div key={inst.id} className="terminal-row">
                <div
                  className="terminal-rail"
                  style={{ backgroundColor: inst.colorBadge || '#2EA8E6' }}
                />

                {/* 第1列：实例标识与建库模式 */}
                <div className="terminal-col">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <span className={`status-dot ${running ? 'ok' : 'neutral'}`} />
                    <strong style={{ fontSize: 13.5 }}>{inst.name}</strong>
                    {inst.isPrimary ? (
                      <span className="badge info">主桌面端</span>
                    ) : (
                      <span className="badge">{inst.createMode === 'clone' ? '克隆版' : '全新版'}</span>
                    )}
                    <span className="badge">
                      {inst.storageStrategy === 'junction' ? 'Junction' : '独立副本'}
                    </span>
                    {inst.shareRuntimes && <span className="badge">共享 runtimes</span>}
                  </div>
                  <div className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
                    {running
                      ? `运行中 · PID: ${rt?.pids.join(', ') || rt?.mainPid || '-'}`
                      : '已停止'}
                    {inst.note ? ` · ${inst.note}` : ''}
                  </div>
                </div>

                {/* 第2列：本地网关与 Key 调度 */}
                <div className="terminal-col">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span className={`status-dot ${rt?.gatewayListening ? 'ok' : 'neutral'}`} />
                    <span className="mono-num" style={{ fontSize: 12 }}>
                      {gwUrl}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void copyWithFeedback(gwUrl, '网关入口地址', notify)}
                    >
                      复制
                    </button>
                  </div>
                  <div className="text-secondary" style={{ fontSize: 11.5 }}>
                    {provider ? provider.name : '未指定供应商'} ·{' '}
                    {SCHEDULE_LABELS[inst.keyScheduleMode]}
                    {activeKey ? ` · 活跃 Key: ${activeKey.name}` : ''}
                  </div>
                </div>

                {/* 第3列：代理通道与实测出口 IP */}
                <div className="terminal-col">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <span className="badge">
                      {inst.proxyMode === 'direct'
                        ? '本地直连'
                        : inst.proxyMode === 'vpn_channel'
                          ? `通道：${channel?.name || inst.vpnChannelId || '未绑定'}`
                          : `自定义代理`}
                    </span>
                    {rt?.ipDuplicate && (
                      <span className="badge danger">
                        撞 IP：{rt.ipDuplicateWith.join(', ') || '检测到重复出口'}
                      </span>
                    )}
                  </div>
                  <div className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
                    {egress?.ok
                      ? `出口 ${egress.ip} (${[egress.country, egress.city, egress.isp].filter(Boolean).join(' ') || egress.source})`
                      : inst.proxyMode === 'custom'
                        ? inst.customProxyUrl || '-'
                        : '暂未探测出口 IP'}
                  </div>
                </div>

                {/* 第4列：实例操作组 */}
                <div className="action-row" style={{ justifyContent: 'flex-end' }}>
                  {running ? (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyKey !== null}
                        onClick={() => void handleFocusWindow(inst)}
                      >
                        置顶唤醒
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        disabled={busyKey !== null}
                        onClick={() => void handleStopInstance(inst)}
                      >
                        停止
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      disabled={busyKey !== null}
                      onClick={() => void handleStartInstance(inst)}
                    >
                      启动
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyKey !== null}
                    onClick={() => void handleCreateShortcut(inst)}
                  >
                    桌面快捷方式
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => openEditModal(inst)}>
                    编辑
                  </button>
                  {!inst.isPrimary && (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => {
                        setDeleteTarget(inst);
                        setDeleteFiles(false);
                      }}
                    >
                      删除
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* 新建实例弹窗 */}
      <ModalDialog
        open={createOpen}
        title="新建 DSH 多开实例"
        width="lg"
        busy={busyKey === 'create'}
        onClose={() => setCreateOpen(false)}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={busyKey === 'create'}
              onClick={() => setCreateOpen(false)}
            >
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'create'}
              onClick={() => void handleSubmitCreate()}
            >
              {busyKey === 'create' ? '正在建库...' : '创建实例'}
            </button>
          </>
        }
      >
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">实例名称</label>
            <input
              className="input"
              value={cName}
              onChange={(e) => setCName(e.target.value)}
              placeholder="例如：工作分身 2"
            />
          </div>
          <div className="form-field">
            <label className="form-label">颜色角标</label>
            <div className="input-row">
              {COLOR_PRESETS.map((hex) => (
                <button
                  key={hex}
                  type="button"
                  onClick={() => setCColorBadge(hex)}
                  aria-label={`选择颜色 ${hex}`}
                  style={{
                    width: 22,
                    height: 22,
                    borderRadius: 3,
                    border: cColorBadge === hex ? '2px solid var(--text-primary)' : '1px solid var(--border-strong)',
                    backgroundColor: hex,
                    cursor: 'pointer',
                  }}
                />
              ))}
              <input
                className="input input-sm mono-num"
                style={{ width: 88 }}
                value={cColorBadge}
                onChange={(e) => setCColorBadge(e.target.value)}
              />
            </div>
          </div>

          <div className="form-field">
            <label className="form-label">建库模式</label>
            <select
              className="select"
              value={cMode}
              onChange={(e) => setCMode(e.target.value as DshInstanceCreateMode)}
            >
              <option value="clone">克隆原版模式（复用插件/技能/预设，严格隔离账号会话）</option>
              <option value="clean">全新干净新版（仅初始化官方基础核心包）</option>
            </select>
          </div>

          {cMode === 'clone' ? (
            <div className="form-field">
              <label className="form-label">克隆模板来源</label>
              <select
                className="select"
                value={cTemplateId}
                onChange={(e) => setCTemplateId(e.target.value)}
              >
                <option value="">默认主桌面端</option>
                {overview.instances.map((inst) => (
                  <option key={inst.id} value={inst.id}>
                    {inst.name}
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <div className="form-field">
              <label className="form-label">核心包说明</label>
              <div className="text-secondary" style={{ fontSize: 12, paddingTop: 6 }}>
                仅初始化 @deepseek-ai/dsh-base 与 @deepseek-ai/dsh-web-app
              </div>
            </div>
          )}

          <div className="form-field">
            <label className="form-label">存储策略</label>
            <select
              className="select"
              value={cStrategy}
              onChange={(e) => setCStrategy(e.target.value as DshStorageStrategy)}
            >
              <option value="copy">完全独立副本（插件增删互不影响）</option>
              <option value="junction">目录联接 Junction（零空间秒同步）</option>
            </select>
          </div>
          <div className="form-field" style={{ justifyContent: 'flex-end' }}>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={cShareRuntimes}
                onChange={(e) => setCShareRuntimes(e.target.checked)}
              />
              只读共享 dsh-runtimes（节省数百 MB 空间并减少杀软扫描）
            </label>
          </div>

          <div className="form-field">
            <label className="form-label">网络代理模式</label>
            <select
              className="select"
              value={cProxyMode}
              onChange={(e) => setCProxyMode(e.target.value as InstanceProxyMode)}
            >
              <option value="direct">本地直连</option>
              <option value="vpn_channel">独立 VPN 通道</option>
              <option value="custom">自定义代理地址</option>
            </select>
          </div>

          {cProxyMode === 'vpn_channel' && (
            <div className="form-field">
              <label className="form-label">绑定 VPN 通道</label>
              <select
                className="select"
                value={cChannelId}
                onChange={(e) => setCChannelId(e.target.value)}
              >
                <option value="">请选择通道</option>
                {overview.vpnChannels.map((ch) => (
                  <option key={ch.id} value={ch.id}>
                    {ch.name} ({ch.listenHost}:{ch.listenPort})
                  </option>
                ))}
              </select>
            </div>
          )}

          {cProxyMode === 'custom' && (
            <div className="form-field">
              <label className="form-label">自定义代理地址</label>
              <input
                className="input mono-num"
                value={cCustomProxyUrl}
                onChange={(e) => setCCustomProxyUrl(e.target.value)}
                placeholder="http://127.0.0.1:7890"
              />
            </div>
          )}

          {cProxyMode === 'direct' && (
            <div className="form-field" style={{ justifyContent: 'flex-end' }}>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={cBypassProxy}
                  onChange={(e) => setCBypassProxy(e.target.checked)}
                />
                启动时清空系统代理环境变量并禁用代理
              </label>
            </div>
          )}

          <div className="form-field">
            <label className="form-label">上游供应商</label>
            <select
              className="select"
              value={cProviderId}
              onChange={(e) => {
                const pid = e.target.value;
                setCProviderId(pid);
                const list = overview.keys.filter((k) => !pid || k.providerId === pid);
                setCPrimaryKeyId(list[0]?.id ?? '');
                setCKeyPoolIds(list.map((k) => k.id));
              }}
            >
              <option value="">自动选择默认启用供应商</option>
              {overview.providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div className="form-field">
            <label className="form-label">Key 调度模式</label>
            <select
              className="select"
              value={cScheduleMode}
              onChange={(e) => setCScheduleMode(e.target.value as KeyScheduleMode)}
            >
              <option value="exclusive">严格独占（仅使用主 Key）</option>
              <option value="failover">主备自动接管（429/401 自动切换）</option>
              <option value="round_robin">共享轮换池（按并发/RPM 平滑分配）</option>
            </select>
          </div>

          {cScheduleMode !== 'round_robin' && (
            <div className="form-field">
              <label className="form-label">主 API Key</label>
              <select
                className="select"
                value={cPrimaryKeyId}
                onChange={(e) => setCPrimaryKeyId(e.target.value)}
              >
                <option value="">自动选择</option>
                {cProviderKeys.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.name} ({k.maskedKey})
                  </option>
                ))}
              </select>
            </div>
          )}

          {cScheduleMode !== 'exclusive' && (
            <div className="form-field">
              <label className="form-label">备用 / 轮换 Key 池</label>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {cProviderKeys.map((k) => (
                  <label key={k.id} className="checkbox-label">
                    <input
                      type="checkbox"
                      checked={cKeyPoolIds.includes(k.id)}
                      onChange={(e) =>
                        setCKeyPoolIds((prev) =>
                          e.target.checked ? [...prev, k.id] : prev.filter((id) => id !== k.id),
                        )
                      }
                    />
                    {k.name}
                  </label>
                ))}
                {cProviderKeys.length === 0 && <span className="text-muted">该供应商暂无 Key</span>}
              </div>
            </div>
          )}

          <div className="form-field full">
            <label className="form-label">默认工作目录（可选）</label>
            <div className="input-row">
              <input
                className="input mono-num"
                value={cWorkDir}
                onChange={(e) => setCWorkDir(e.target.value)}
                placeholder="启动该实例时默认打开的工作区路径"
              />
              <button
                type="button"
                className="btn"
                onClick={() => void handleBrowseDir(setCWorkDir, cWorkDir)}
              >
                浏览目录
              </button>
            </div>
          </div>

          <div className="form-field full">
            <label className="form-label">备注</label>
            <input
              className="input"
              value={cNote}
              onChange={(e) => setCNote(e.target.value)}
              placeholder="可选用途说明"
            />
          </div>
        </div>
      </ModalDialog>

      {/* 编辑实例弹窗 */}
      <ModalDialog
        open={editTarget !== null}
        title={editTarget ? `编辑实例：${editTarget.name}` : '编辑实例'}
        width="lg"
        busy={busyKey === 'edit'}
        onClose={() => setEditTarget(null)}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={busyKey === 'edit'}
              onClick={() => setEditTarget(null)}
            >
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'edit'}
              onClick={() => void handleSubmitEdit()}
            >
              {busyKey === 'edit' ? '保存中...' : '保存配置'}
            </button>
          </>
        }
      >
        <div className="form-grid">
          {editRunning && (
            <div className="banner warn form-field full">
              实例当前正在运行中：已锁定存储策略与共享运行时选项，如需变更请先停止实例。
            </div>
          )}
          <div className="form-field">
            <label className="form-label">实例名称</label>
            <input className="input" value={eName} onChange={(e) => setEName(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label">颜色角标</label>
            <div className="input-row">
              {COLOR_PRESETS.map((hex) => (
                <button
                  key={hex}
                  type="button"
                  onClick={() => setEColorBadge(hex)}
                  aria-label={`选择颜色 ${hex}`}
                  style={{
                    width: 22,
                    height: 22,
                    borderRadius: 3,
                    border: eColorBadge === hex ? '2px solid var(--text-primary)' : '1px solid var(--border-strong)',
                    backgroundColor: hex,
                    cursor: 'pointer',
                  }}
                />
              ))}
              <input
                className="input input-sm mono-num"
                style={{ width: 88 }}
                value={eColorBadge}
                onChange={(e) => setEColorBadge(e.target.value)}
              />
            </div>
          </div>

          <div className="form-field">
            <label className="form-label">存储策略</label>
            <select
              className="select"
              disabled={editRunning}
              value={eStrategy}
              onChange={(e) => setEStrategy(e.target.value as DshStorageStrategy)}
            >
              <option value="copy">完全独立副本</option>
              <option value="junction">目录联接 Junction</option>
            </select>
          </div>
          <div className="form-field" style={{ justifyContent: 'flex-end' }}>
            <label className="checkbox-label">
              <input
                type="checkbox"
                disabled={editRunning}
                checked={eShareRuntimes}
                onChange={(e) => setEShareRuntimes(e.target.checked)}
              />
              只读共享 dsh-runtimes
            </label>
          </div>

          <div className="form-field">
            <label className="form-label">代理模式</label>
            <select
              className="select"
              value={eProxyMode}
              onChange={(e) => setEProxyMode(e.target.value as InstanceProxyMode)}
            >
              <option value="direct">本地直连</option>
              <option value="vpn_channel">独立 VPN 通道</option>
              <option value="custom">自定义代理地址</option>
            </select>
          </div>

          {eProxyMode === 'vpn_channel' && (
            <div className="form-field">
              <label className="form-label">绑定 VPN 通道</label>
              <select
                className="select"
                value={eChannelId}
                onChange={(e) => setEChannelId(e.target.value)}
              >
                <option value="">请选择通道</option>
                {overview.vpnChannels.map((ch) => (
                  <option key={ch.id} value={ch.id}>
                    {ch.name} ({ch.listenHost}:{ch.listenPort})
                  </option>
                ))}
              </select>
            </div>
          )}

          {eProxyMode === 'custom' && (
            <div className="form-field">
              <label className="form-label">自定义代理地址</label>
              <input
                className="input mono-num"
                value={eCustomProxyUrl}
                onChange={(e) => setECustomProxyUrl(e.target.value)}
              />
            </div>
          )}

          {eProxyMode === 'direct' && (
            <div className="form-field" style={{ justifyContent: 'flex-end' }}>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={eBypassProxy}
                  onChange={(e) => setEBypassProxy(e.target.checked)}
                />
                启动时清空代理环境变量
              </label>
            </div>
          )}

          <div className="form-field">
            <label className="form-label">上游供应商</label>
            <select
              className="select"
              value={eProviderId}
              onChange={(e) => {
                const pid = e.target.value;
                setEProviderId(pid);
                const list = overview.keys.filter((k) => !pid || k.providerId === pid);
                setEPrimaryKeyId(list[0]?.id ?? '');
                setEKeyPoolIds(list.map((k) => k.id));
              }}
            >
              <option value="">未绑定</option>
              {overview.providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div className="form-field">
            <label className="form-label">Key 调度模式</label>
            <select
              className="select"
              value={eScheduleMode}
              onChange={(e) => setEScheduleMode(e.target.value as KeyScheduleMode)}
            >
              <option value="exclusive">严格独占</option>
              <option value="failover">主备自动接管</option>
              <option value="round_robin">共享轮换池</option>
            </select>
          </div>

          {eScheduleMode !== 'round_robin' && (
            <div className="form-field">
              <label className="form-label">主 API Key</label>
              <select
                className="select"
                value={ePrimaryKeyId}
                onChange={(e) => setEPrimaryKeyId(e.target.value)}
              >
                <option value="">未指定</option>
                {eProviderKeys.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.name} ({k.maskedKey})
                  </option>
                ))}
              </select>
            </div>
          )}

          {eScheduleMode !== 'exclusive' && (
            <div className="form-field">
              <label className="form-label">备用 / 轮换 Key 池</label>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {eProviderKeys.map((k) => (
                  <label key={k.id} className="checkbox-label">
                    <input
                      type="checkbox"
                      checked={eKeyPoolIds.includes(k.id)}
                      onChange={(e) =>
                        setEKeyPoolIds((prev) =>
                          e.target.checked ? [...prev, k.id] : prev.filter((id) => id !== k.id),
                        )
                      }
                    />
                    {k.name}
                  </label>
                ))}
              </div>
            </div>
          )}

          <div className="form-field full">
            <label className="form-label">默认工作目录</label>
            <div className="input-row">
              <input
                className="input mono-num"
                value={eWorkDir}
                onChange={(e) => setEWorkDir(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                onClick={() => void handleBrowseDir(setEWorkDir, eWorkDir)}
              >
                浏览目录
              </button>
            </div>
          </div>

          <div className="form-field full">
            <label className="form-label">备注</label>
            <input className="input" value={eNote} onChange={(e) => setENote(e.target.value)} />
          </div>
        </div>
      </ModalDialog>

      {/* 删除确认弹窗 */}
      <ModalDialog
        open={deleteTarget !== null}
        title="确认删除实例"
        width="sm"
        busy={busyKey === 'delete'}
        onClose={() => setDeleteTarget(null)}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={busyKey === 'delete'}
              onClick={() => setDeleteTarget(null)}
            >
              取消
            </button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={busyKey === 'delete'}
              onClick={() => void handleConfirmDelete()}
            >
              {busyKey === 'delete' ? '删除中...' : '确认删除'}
            </button>
          </>
        }
      >
        <p style={{ marginTop: 0 }}>
          确定要删除实例「<strong>{deleteTarget?.name}</strong>」吗？
        </p>
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={deleteFiles}
            onChange={(e) => setDeleteFiles(e.target.checked)}
          />
          同时删除该实例的隔离目录与配置文件夹（不可恢复）
        </label>
      </ModalDialog>

      {/* 严格防撞 IP 二阶段强行启动确认弹窗 */}
      <ModalDialog
        open={collisionPrompt !== null}
        title="出口 IP 碰撞拦截提示"
        width="sm"
        busy={busyKey !== null}
        onClose={() => setCollisionPrompt(null)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setCollisionPrompt(null)}>
              取消启动
            </button>
            <button
              type="button"
              className="btn btn-danger"
              onClick={() =>
                collisionPrompt && void handleStartInstance(collisionPrompt.instance, true)
              }
            >
              仅本次忽略碰撞并强行启动
            </button>
          </>
        }
      >
        <p style={{ marginTop: 0 }}>{collisionPrompt?.message}</p>
        <p className="text-secondary" style={{ marginBottom: 0 }}>
          建议先切换其他不撞车的节点或备用线路。如确需并行运行，可选择本次强行启动。
        </p>
      </ModalDialog>
    </div>
  );
}
