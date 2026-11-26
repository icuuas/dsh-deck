import { useMemo, useState } from 'react';
import type {
  DshStorageStrategy,
  FullOverviewPayload,
  PluginSkillDiff,
  SyncResult,
} from '@shared/types';
import { formatDateTime, invokeIpc, type ToastKind } from '../lib/ipc-client';

export interface PluginsSyncTabProps {
  overview: FullOverviewPayload;
  notify: (kind: ToastKind, message: string) => void;
}

const PLUGIN_STATUS_META: Record<string, { label: string; badge: string }> = {
  same: { label: '一致', badge: 'ok' },
  source_only: { label: '仅源端存在', badge: 'info' },
  target_only: { label: '仅目标存在', badge: 'warn' },
  version_diff: { label: '版本差异', badge: 'warn' },
  modified: { label: '有修改', badge: 'warn' },
};

export function PluginsSyncTab({ overview, notify }: PluginsSyncTabProps) {
  const instanceOptions = useMemo(() => {
    const list: Array<{ id: string; label: string; strategy?: DshStorageStrategy }> = [];
    const hasPrimaryInst = overview.instances.some((i) => i.isPrimary);
    if (!hasPrimaryInst) {
      list.push({ id: 'primary', label: '主桌面端 (.dsh)' });
    }
    for (const inst of overview.instances) {
      list.push({
        id: inst.id,
        label: inst.isPrimary ? `${inst.name}（主桌面端）` : inst.name,
        strategy: inst.storageStrategy,
      });
    }
    return list;
  }, [overview.instances]);

  const [sourceId, setSourceId] = useState<string>(instanceOptions[0]?.id ?? 'primary');
  const [targetId, setTargetId] = useState<string>(instanceOptions[1]?.id ?? '');
  const [diff, setDiff] = useState<PluginSkillDiff | null>(null);
  const [selectedPlugins, setSelectedPlugins] = useState<string[]>([]);
  const [selectedSkills, setSelectedSkills] = useState<string[]>([]);
  const [selectedAssets, setSelectedAssets] = useState<
    Array<'agent-presets' | 'prompt-inject' | 'cordis-patch-prefs'>
  >([]);
  const [overwriteExisting, setOverwriteExisting] = useState(true);
  const [storageStrategy, setStorageStrategy] = useState<DshStorageStrategy>('copy');
  const [busy, setBusy] = useState(false);
  const [lastResult, setLastResult] = useState<SyncResult | null>(null);

  const targetMeta = instanceOptions.find((i) => i.id === targetId);
  const targetIsJunction = targetMeta?.strategy === 'junction';

  const handleCompare = async (): Promise<void> => {
    if (!sourceId || !targetId) {
      notify('warn', '请选择源实例与目标实例');
      return;
    }
    if (sourceId === targetId) {
      notify('warn', '源实例与目标实例不能相同');
      return;
    }
    setBusy(true);
    setLastResult(null);
    try {
      const res = await invokeIpc('plugin:compare', {
        sourceInstanceId: sourceId,
        targetInstanceId: targetId,
      });
      setDiff(res);
      setSelectedPlugins(
        res.plugins
          .filter((p) => p.inSource && (p.status === 'source_only' || p.status === 'version_diff'))
          .map((p) => p.name),
      );
      setSelectedSkills(
        res.skills
          .filter((s) => s.inSource && (s.status === 'source_only' || s.status === 'modified'))
          .map((s) => s.name),
      );
      setSelectedAssets(res.assets.filter((a) => a.inSource && !a.inTarget).map((a) => a.kind));
      notify('ok', '扫描对比完成');
    } catch (err) {
      notify('danger', `扫描对比失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSelectAllDiffs = (): void => {
    if (!diff) return;
    setSelectedPlugins(
      diff.plugins
        .filter((p) => p.inSource && p.status !== 'same')
        .map((p) => p.name),
    );
    setSelectedSkills(
      diff.skills.filter((s) => s.inSource && s.status !== 'same').map((s) => s.name),
    );
    setSelectedAssets(diff.assets.filter((a) => a.inSource).map((a) => a.kind));
  };

  const handleClearSelections = (): void => {
    setSelectedPlugins([]);
    setSelectedSkills([]);
    setSelectedAssets([]);
  };

  const handleSync = async (): Promise<void> => {
    if (!diff) return;
    if (
      selectedPlugins.length === 0 &&
      selectedSkills.length === 0 &&
      selectedAssets.length === 0
    ) {
      notify('warn', '请至少勾选一项要同步的插件、技能或预设资产');
      return;
    }
    setBusy(true);
    try {
      const res = await invokeIpc('plugin:sync', {
        sourceInstanceId: sourceId,
        targetInstanceId: targetId,
        pluginNames: selectedPlugins,
        skillNames: selectedSkills,
        syncAssets: selectedAssets,
        storageStrategy,
        overwriteExisting,
      });
      setLastResult(res);
      if (res.ok) {
        notify('ok', '所选项目同步完成');
      } else {
        notify('warn', `同步完成但存在 ${res.errors.length} 项错误`);
      }
      // 同步后刷新对比状态
      const refreshed = await invokeIpc('plugin:compare', {
        sourceInstanceId: sourceId,
        targetInstanceId: targetId,
      });
      setDiff(refreshed);
    } catch (err) {
      notify('danger', `同步失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="tab-page">
      <div className="tab-header">
        <div>
          <h2 className="tab-title">插件与技能按项同步</h2>
          <p className="tab-subtitle">可视化对比各实例依赖插件、技能目录与全局预设，自由勾选跨实例精准同步（账号与会话目录自动隔离）</p>
        </div>
      </div>

      {/* 顶部对比控制条 */}
      <div className="panel">
        <div className="action-row" style={{ justifyContent: 'space-between' }}>
          <div className="action-row">
            <span className="form-label">源实例</span>
            <select
              className="select"
              style={{ width: 220 }}
              value={sourceId}
              onChange={(e) => setSourceId(e.target.value)}
            >
              <option value="">-- 选择源实例 --</option>
              {instanceOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn"
              disabled={!sourceId || !targetId}
              onClick={() => {
                const prevSource = sourceId;
                setSourceId(targetId);
                setTargetId(prevSource);
              }}
            >
              对调
            </button>
            <span className="form-label">目标实例</span>
            <select
              className="select"
              style={{ width: 220 }}
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
            >
              <option value="">-- 选择目标实例 --</option>
              {instanceOptions.map((opt) => (
                <option key={opt.id} value={opt.id} disabled={opt.id === sourceId}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || !sourceId || !targetId || sourceId === targetId}
            onClick={() => void handleCompare()}
          >
            {busy ? '扫描中...' : '开始扫描对比'}
          </button>
        </div>
      </div>

      {targetIsJunction && (
        <div className="banner warn">
          目标实例当前使用整目录 Junction 共享 node_modules：跨源同步插件前请在「实例总控台」将其存储策略切换为独立副本（copy），技能与预设资产仍可独立同步。
        </div>
      )}

      {diff && (
        <>
          <div className="panel">
            <div className="action-row" style={{ justifyContent: 'space-between' }}>
              <div className="action-row">
                <button type="button" className="btn btn-sm" onClick={handleSelectAllDiffs}>
                  全选差异项
                </button>
                <button type="button" className="btn btn-sm" onClick={handleClearSelections}>
                  清空勾选
                </button>
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={overwriteExisting}
                    onChange={(e) => setOverwriteExisting(e.target.checked)}
                  />
                  覆盖目标已有项
                </label>
                <select
                  className="select select-sm"
                  style={{ width: 170 }}
                  value={storageStrategy}
                  onChange={(e) => setStorageStrategy(e.target.value as DshStorageStrategy)}
                >
                  <option value="copy">同步插件策略：独立副本</option>
                  <option value="junction">同步插件策略：Junction 联接</option>
                </select>
              </div>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handleSync()}
              >
                同步所选项目 ({selectedPlugins.length + selectedSkills.length + selectedAssets.length})
              </button>
            </div>
          </div>

          {/* 1. 插件对比 */}
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">插件包对比 ({diff.plugins.length})</h3>
            </div>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: 32 }}>选</th>
                    <th>插件名称</th>
                    <th>源端版本</th>
                    <th>目标版本</th>
                    <th>差异状态</th>
                  </tr>
                </thead>
                <tbody>
                  {diff.plugins.map((item) => {
                    const meta = PLUGIN_STATUS_META[item.status] || { label: item.status, badge: '' };
                    return (
                      <tr key={item.name}>
                        <td>
                          <input
                            type="checkbox"
                            disabled={!item.inSource}
                            checked={selectedPlugins.includes(item.name)}
                            onChange={(e) =>
                              setSelectedPlugins((prev) =>
                                e.target.checked
                                  ? [...prev, item.name]
                                  : prev.filter((x) => x !== item.name),
                              )
                            }
                          />
                        </td>
                        <td className="mono-num">
                          {item.name}
                          {item.isBaseBundle && (
                            <span className="badge info" style={{ marginLeft: 6 }}>
                              核心包
                            </span>
                          )}
                        </td>
                        <td className="mono-num">{item.sourceVersion || (item.inSource ? '已安装' : '-')}</td>
                        <td className="mono-num">{item.targetVersion || (item.inTarget ? '已安装' : '-')}</td>
                        <td>
                          <span className={`badge ${meta.badge}`}>{meta.label}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* 2. 技能对比 */}
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">技能目录对比 ({diff.skills.length})</h3>
            </div>
            {diff.skills.length === 0 ? (
              <div className="text-muted">源端与目标端均暂无自定义技能。</div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th style={{ width: 32 }}>选</th>
                      <th>技能名</th>
                      <th>源端修改时间</th>
                      <th>目标修改时间</th>
                      <th>状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {diff.skills.map((sk) => {
                      const meta = PLUGIN_STATUS_META[sk.status] || { label: sk.status, badge: '' };
                      return (
                        <tr key={sk.name}>
                          <td>
                            <input
                              type="checkbox"
                              disabled={!sk.inSource}
                              checked={selectedSkills.includes(sk.name)}
                              onChange={(e) =>
                                setSelectedSkills((prev) =>
                                  e.target.checked
                                    ? [...prev, sk.name]
                                    : prev.filter((x) => x !== sk.name),
                                )
                              }
                            />
                          </td>
                          <td className="mono-num">{sk.name}</td>
                          <td className="mono-num">{formatDateTime(sk.sourceModifiedAt)}</td>
                          <td className="mono-num">{formatDateTime(sk.targetModifiedAt)}</td>
                          <td>
                            <span className={`badge ${meta.badge}`}>{meta.label}</span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* 3. 预设资产对比 */}
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">预设与全局配置资产</h3>
            </div>
            <div className="action-row" style={{ gap: 16 }}>
              {diff.assets.map((asset) => (
                <label key={asset.kind} className="checkbox-label">
                  <input
                    type="checkbox"
                    disabled={!asset.inSource}
                    checked={selectedAssets.includes(asset.kind)}
                    onChange={(e) =>
                      setSelectedAssets((prev) =>
                        e.target.checked
                          ? [...prev, asset.kind]
                          : prev.filter((x) => x !== asset.kind),
                      )
                    }
                  />
                  <span>{asset.label}</span>
                  <span className="badge">
                    源:{asset.inSource ? '有' : '无'} / 目标:{asset.inTarget ? '有' : '无'}
                  </span>
                </label>
              ))}
            </div>
          </div>
        </>
      )}

      {lastResult && (
        <div className={`banner ${lastResult.ok ? 'ok' : 'warn'}`}>
          <div>
            <strong>同步结果报告</strong>
            <div className="mono-num" style={{ fontSize: 12, marginTop: 4 }}>
              已同步插件 {lastResult.syncedPlugins.length} 项 · 技能 {lastResult.syncedSkills.length} 项 ·
              资产 {lastResult.syncedAssets.length} 项 · 跳过 {lastResult.skipped.length} 项
            </div>
            {lastResult.errors.length > 0 && (
              <div className="text-danger" style={{ fontSize: 12, marginTop: 4 }}>
                错误：{lastResult.errors.join('；')}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
