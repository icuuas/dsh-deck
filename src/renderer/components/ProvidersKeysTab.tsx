import { useMemo, useState } from 'react';
import type {
  ApiKeyView,
  FullOverviewPayload,
  KeyScheduleMode,
  KeyStatus,
  ModelDefinition,
  UpstreamProvider,
} from '@shared/types';
import { copyWithFeedback, invokeIpc, type ToastKind } from '../lib/ipc-client';
import { ModalDialog } from './ModalDialog';

export interface ProvidersKeysTabProps {
  overview: FullOverviewPayload;
  onRefresh: () => Promise<void>;
  notify: (kind: ToastKind, message: string) => void;
}

const KEY_STATUS_META: Record<KeyStatus, { label: string; badge: string }> = {
  ready: { label: '就绪', badge: 'ok' },
  cooling: { label: '冷却中', badge: 'warn' },
  exhausted: { label: '配额耗尽', badge: 'danger' },
  dead: { label: '失效 (401)', badge: 'danger' },
  disabled: { label: '已停用', badge: '' },
};

const VALID_HEADER_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function ProvidersKeysTab({ overview, onRefresh, notify }: ProvidersKeysTabProps) {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [filterProviderId, setFilterProviderId] = useState('');
  const [probeMode, setProbeMode] = useState<'models' | 'auto'>('models');
  const [revealedKeys, setRevealedKeys] = useState<Record<string, string>>({});

  // 供应商弹窗状态
  const [pModalOpen, setPModalOpen] = useState(false);
  const [pEditTarget, setPEditTarget] = useState<UpstreamProvider | null>(null);
  const [pName, setPName] = useState('');
  const [pBaseUrl, setPBaseUrl] = useState('');
  const [pUserAgent, setPUserAgent] = useState('');
  const [pDefaultModel, setPDefaultModel] = useState('');
  const [pModelsText, setPModelsText] = useState('');
  const [pHeaders, setPHeaders] = useState<Array<{ key: string; value: string }>>([]);
  const [pTimeoutMs, setPTimeoutMs] = useState(120000);
  const [pIdleTimeoutMs, setPIdleTimeoutMs] = useState(120000);
  const [pEnabled, setPEnabled] = useState(true);

  // Key 弹窗状态
  const [kModalOpen, setKModalOpen] = useState(false);
  const [kEditTarget, setKEditTarget] = useState<ApiKeyView | null>(null);
  const [kProviderId, setKProviderId] = useState('');
  const [kName, setKName] = useState('');
  const [kSecret, setKSecret] = useState('');
  const [kRpm, setKRpm] = useState(0);
  const [kConcurrency, setKConcurrency] = useState(0);
  const [kPriority, setKPriority] = useState(100);
  const [kDisabled, setKDisabled] = useState(false);
  const [kNote, setKNote] = useState('');

  const providerMap = useMemo(
    () => new Map(overview.providers.map((p) => [p.id, p])),
    [overview.providers],
  );

  const visibleKeys = useMemo(
    () =>
      overview.keys.filter((k) => !filterProviderId || k.providerId === filterProviderId),
    [overview.keys, filterProviderId],
  );

  const openProviderModal = (provider?: UpstreamProvider): void => {
    if (provider) {
      setPEditTarget(provider);
      setPName(provider.name);
      setPBaseUrl(provider.baseUrl);
      setPUserAgent(provider.userAgent ?? '');
      setPDefaultModel(provider.defaultModel ?? '');
      setPModelsText(provider.models.map((m) => m.id).join('\n'));
      setPHeaders(
        provider.customHeaders
          ? Object.entries(provider.customHeaders).map(([key, value]) => ({ key, value }))
          : [],
      );
      setPTimeoutMs(provider.timeoutMs ?? 120000);
      setPIdleTimeoutMs(provider.streamIdleTimeoutMs ?? 120000);
      setPEnabled(provider.enabled);
    } else {
      setPEditTarget(null);
      setPName('');
      setPBaseUrl('');
      setPUserAgent('');
      setPDefaultModel('');
      setPModelsText('');
      setPHeaders([]);
      setPTimeoutMs(120000);
      setPIdleTimeoutMs(120000);
      setPEnabled(true);
    }
    setPModalOpen(true);
  };

  const handleSaveProvider = async (): Promise<void> => {
    if (!pName.trim()) {
      notify('warn', '请输入供应商名称');
      return;
    }
    if (!/^https?:\/\//i.test(pBaseUrl.trim())) {
      notify('warn', 'Base URL 必须以 http:// 或 https:// 开头');
      return;
    }

    const customHeaders: Record<string, string> = {};
    for (const pair of pHeaders) {
      const k = pair.key.trim();
      if (!k) continue;
      if (!VALID_HEADER_RE.test(k)) {
        notify('warn', `自定义请求头名称非法：${k}`);
        return;
      }
      customHeaders[k] = pair.value;
    }

    const models: ModelDefinition[] = pModelsText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((id) => ({ id, name: id }));

    setBusyKey('provider:save');
    try {
      await invokeIpc('provider:upsert', {
        ...(pEditTarget ? { id: pEditTarget.id } : {}),
        name: pName.trim(),
        baseUrl: pBaseUrl.trim(),
        userAgent: pUserAgent.trim(),
        defaultModel: pDefaultModel.trim(),
        models,
        customHeaders: Object.keys(customHeaders).length > 0 ? customHeaders : undefined,
        timeoutMs: Number(pTimeoutMs) || 120000,
        streamIdleTimeoutMs: Number(pIdleTimeoutMs) || 0,
        enabled: pEnabled,
      });
      setPModalOpen(false);
      await onRefresh();
      notify('ok', `已保存供应商「${pName.trim()}」`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteProvider = async (provider: UpstreamProvider): Promise<void> => {
    setBusyKey(`provider:del:${provider.id}`);
    try {
      await invokeIpc('provider:delete', provider.id);
      await onRefresh();
      notify('ok', `已删除供应商「${provider.name}」`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const openKeyModal = (keyItem?: ApiKeyView): void => {
    if (keyItem) {
      setKEditTarget(keyItem);
      setKProviderId(keyItem.providerId);
      setKName(keyItem.name);
      setKSecret('');
      setKRpm(keyItem.rpm);
      setKConcurrency(keyItem.concurrency);
      setKPriority(keyItem.priority);
      setKDisabled(keyItem.disabled);
      setKNote(keyItem.note ?? '');
    } else {
      setKEditTarget(null);
      setKProviderId(filterProviderId || overview.providers[0]?.id || '');
      setKName('');
      setKSecret('');
      setKRpm(0);
      setKConcurrency(0);
      setKPriority(100);
      setKDisabled(false);
      setKNote('');
    }
    setKModalOpen(true);
  };

  const handleSaveKey = async (): Promise<void> => {
    if (!kProviderId) {
      notify('warn', '请先选择所属供应商');
      return;
    }
    if (!kName.trim()) {
      notify('warn', '请输入 Key 名称');
      return;
    }
    if (!kEditTarget && !kSecret.trim()) {
      notify('warn', '请输入 API Key 密钥内容');
      return;
    }

    setBusyKey('key:save');
    try {
      await invokeIpc('key:upsert', {
        ...(kEditTarget ? { id: kEditTarget.id } : {}),
        providerId: kProviderId,
        name: kName.trim(),
        key: kSecret.trim(),
        rpm: Number(kRpm) || 0,
        concurrency: Number(kConcurrency) || 0,
        priority: Number(kPriority) || 100,
        disabled: kDisabled,
        note: kNote.trim(),
      });
      setKModalOpen(false);
      await onRefresh();
      notify('ok', `已保存 API Key「${kName.trim()}」`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleKey = async (item: ApiKeyView): Promise<void> => {
    setBusyKey(`key:toggle:${item.id}`);
    try {
      await invokeIpc('key:toggleDisabled', { id: item.id, disabled: !item.disabled });
      await onRefresh();
      notify('ok', item.disabled ? `已启用 ${item.name}` : `已停用 ${item.name}`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleResetKey = async (item: ApiKeyView): Promise<void> => {
    setBusyKey(`key:reset:${item.id}`);
    try {
      await invokeIpc('key:resetRuntime', item.id);
      await onRefresh();
      notify('ok', `已重置 ${item.name} 运行态`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevealKey = async (item: ApiKeyView): Promise<void> => {
    if (revealedKeys[item.id] !== undefined) {
      setRevealedKeys((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
      return;
    }
    try {
      const res = await invokeIpc('key:reveal', item.id);
      setRevealedKeys((prev) => ({ ...prev, [item.id]: res.key }));
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  const handleCopyKey = async (item: ApiKeyView): Promise<void> => {
    try {
      const res = await invokeIpc('key:reveal', item.id);
      await copyWithFeedback(res.key, `Key「${item.name}」`, notify);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  const handleProbeQuota = async (item: ApiKeyView, mode: 'models' | 'auto' = 'models'): Promise<void> => {
    setBusyKey(`key:probe:${item.id}`);
    try {
      const res = await invokeIpc('key:probeQuota', {
        providerId: item.providerId,
        keyId: item.id,
        mode,
      });
      await onRefresh();
      if (res.ok && !res.quotaSupported) {
        notify('info', `「${item.name}」连通正常（${res.latencyMs}ms，上游未提供 x-quota-* 额度头）`);
      } else if (res.ok) {
        notify('ok', `「${item.name}」查额度完成（${res.latencyMs}ms）`);
      } else {
        notify('danger', `「${item.name}」探测失败：${res.error || `HTTP ${res.status}`}`);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleProbeAll = async (): Promise<void> => {
    setBusyKey('key:probeAll');
    try {
      const results = await invokeIpc('key:probeAll', filterProviderId || undefined);
      await onRefresh();
      const okCount = results.filter((r) => r.ok).length;
      notify('ok', `全部查额度完成：${okCount}/${results.length} 把 Key 连通正常`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteKey = async (item: ApiKeyView): Promise<void> => {
    setBusyKey(`key:del:${item.id}`);
    try {
      await invokeIpc('key:delete', item.id);
      await onRefresh();
      notify('ok', `已删除 API Key「${item.name}」`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleUpdateInstanceSchedule = async (
    instanceId: string,
    patch: {
      providerId?: string;
      keyScheduleMode?: KeyScheduleMode;
      primaryKeyId?: string;
      keyPoolIds?: string[];
    },
  ): Promise<void> => {
    setBusyKey(`inst-sched:${instanceId}`);
    try {
      await invokeIpc('instance:update', { id: instanceId, patch });
      await onRefresh();
      notify('ok', '已更新实例调度策略');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="tab-page">
      <div className="tab-header">
        <div>
          <h2 className="tab-title">上游供应商与全能 Key 池</h2>
          <p className="tab-subtitle">配置 OpenAI 兼容上游站点、实时监控 Key 状态与配额进度，以及为每台实例指定调度策略</p>
        </div>
      </div>

      {/* 供应商管理区 */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">上游供应商 ({overview.providers.length})</h3>
          <button type="button" className="btn btn-sm btn-primary" onClick={() => openProviderModal()}>
            新增供应商
          </button>
        </div>
        {overview.providers.length === 0 ? (
          <div className="empty-state">尚未配置任何上游供应商，请点击「新增供应商」。</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>名称</th>
                  <th>Base URL</th>
                  <th>默认模型 / 模型数</th>
                  <th>状态</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {overview.providers.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <strong>{p.name}</strong>
                    </td>
                    <td className="mono-num">{p.baseUrl}</td>
                    <td className="mono-num">
                      {p.defaultModel || '-'} ({p.models.length})
                    </td>
                    <td>
                      <span className={`badge ${p.enabled ? 'ok' : ''}`}>
                        {p.enabled ? '已启用' : '已停用'}
                      </span>
                    </td>
                    <td>
                      <div className="action-row">
                        <button type="button" className="btn btn-sm" onClick={() => openProviderModal(p)}>
                          编辑
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busyKey !== null}
                          onClick={() => void handleDeleteProvider(p)}
                        >
                          删除
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Key 池监控区 */}
      <div className="panel">
        <div className="panel-header">
          <div className="action-row">
            <h3 className="panel-title">API Key 池 ({visibleKeys.length})</h3>
            <select
              className="select select-sm"
              style={{ width: 180 }}
              value={filterProviderId}
              onChange={(e) => setFilterProviderId(e.target.value)}
            >
              <option value="">全部供应商</option>
              {overview.providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div className="action-row">
            <select
              className="select select-sm"
              style={{ width: 170 }}
              value={probeMode}
              onChange={(e) => setProbeMode(e.target.value as 'models' | 'auto')}
              title="查额度探测模式"
            >
              <option value="models">仅查模型头 (models)</option>
              <option value="auto">自动回退探测 (auto)</option>
            </select>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busyKey !== null || visibleKeys.length === 0}
              onClick={() => void handleProbeAll()}
            >
              一键全部闪电查额度
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={overview.providers.length === 0}
              onClick={() => openKeyModal()}
            >
              添加 Key
            </button>
          </div>
        </div>

        {visibleKeys.length === 0 ? (
          <div className="empty-state">暂无 API Key。请先添加上游供应商并创建 Key。</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>名称与掩码</th>
                  <th>所属供应商</th>
                  <th>状态</th>
                  <th>配额进度</th>
                  <th>并发 / RPM / 统计</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {visibleKeys.map((k) => {
                  const st = k.runtime;
                  const meta = KEY_STATUS_META[st.status];
                  const coolingSec =
                    st.status === 'cooling' && st.exhaustedUntil > Date.now()
                      ? Math.ceil((st.exhaustedUntil - Date.now()) / 1000)
                      : 0;
                  const pct = st.limit > 0 ? Math.min(100, (st.used / st.limit) * 100) : 0;

                  return (
                    <tr key={k.id}>
                      <td>
                        <div>
                          <strong>{k.name}</strong>
                          <span className="badge mono-num" style={{ marginLeft: 6 }}>
                            P{k.priority}
                          </span>
                        </div>
                        <div className="action-row" style={{ marginTop: 3 }}>
                          <span className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
                            {revealedKeys[k.id] ?? k.maskedKey}
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => void handleRevealKey(k)}
                          >
                            {revealedKeys[k.id] !== undefined ? '隐藏' : '查看'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => void handleCopyKey(k)}
                          >
                            复制
                          </button>
                        </div>
                      </td>
                      <td>{providerMap.get(k.providerId)?.name || k.providerId}</td>
                      <td>
                        <span className={`badge ${meta.badge}`}>
                          {meta.label}
                          {coolingSec > 0 ? ` ${coolingSec}s` : ''}
                        </span>
                        {st.lastError && (
                          <div className="text-danger" style={{ fontSize: 11, maxWidth: 180 }}>
                            {st.lastError}
                          </div>
                        )}
                      </td>
                      <td>
                        {st.limit > 0 ? (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                            <div className="quota-track">
                              <div
                                className={`quota-fill ${pct > 85 ? 'danger' : pct > 65 ? 'warn' : ''}`}
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                            <span className="mono-num text-secondary" style={{ fontSize: 11 }}>
                              余 {st.remaining ?? Math.max(0, st.limit - st.used)} / {st.limit}
                            </span>
                          </div>
                        ) : (
                          <span className="text-muted">未上报配额</span>
                        )}
                      </td>
                      <td className="mono-num" style={{ fontSize: 11.5 }}>
                        <div>
                          并发 {st.inflight}/{k.concurrency || '∞'} · RPM {st.rpmUsed}/{k.rpm || '∞'}
                        </div>
                        <div className="text-secondary">
                          请求 {st.totalRequests}（错 {st.errorRequests}）· {Math.round(st.avgLatencyMs)}ms
                        </div>
                      </td>
                      <td>
                        <div className="action-row">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyKey !== null}
                            onClick={() => void handleProbeQuota(k, probeMode)}
                          >
                            查额度
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyKey !== null}
                            onClick={() => void handleToggleKey(k)}
                          >
                            {k.disabled ? '启用' : '停用'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyKey !== null}
                            onClick={() => void handleResetKey(k)}
                          >
                            重置
                          </button>
                          <button type="button" className="btn btn-sm" onClick={() => openKeyModal(k)}>
                            编辑
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={busyKey !== null}
                            onClick={() => void handleDeleteKey(k)}
                          >
                            删除
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 实例级 Key 调度模式矩阵 */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">实例 Key 调度策略矩阵</h3>
        </div>
        {overview.instances.length === 0 ? (
          <div className="empty-state">暂无实例可配置调度策略。</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>实例</th>
                  <th>上游供应商</th>
                  <th>调度模式</th>
                  <th>主 Key / 备用与轮换 Key 池</th>
                </tr>
              </thead>
              <tbody>
                {overview.instances.map((inst) => {
                  const pKeys = overview.keys.filter(
                    (k) => !inst.providerId || k.providerId === inst.providerId,
                  );
                  return (
                    <tr key={inst.id}>
                      <td>
                        <strong>{inst.name}</strong>
                      </td>
                      <td>
                        <select
                          className="select select-sm"
                          value={inst.providerId}
                          disabled={busyKey !== null}
                          onChange={(e) => {
                            const nextPid = e.target.value;
                            const nextKeys = nextPid
                              ? overview.keys.filter((k) => k.providerId === nextPid)
                              : overview.keys;
                            const keepPrimary =
                              nextKeys.some((k) => k.id === inst.primaryKeyId)
                                ? inst.primaryKeyId ?? ''
                                : nextKeys[0]?.id ?? '';
                            const validPool = inst.keyPoolIds.filter((id) =>
                              nextKeys.some((k) => k.id === id),
                            );
                            void handleUpdateInstanceSchedule(inst.id, {
                              providerId: nextPid,
                              primaryKeyId: keepPrimary,
                              keyPoolIds:
                                nextKeys.length === 0
                                  ? []
                                  : validPool.length > 0
                                    ? validPool
                                    : nextKeys.map((k) => k.id),
                            });
                          }}
                        >
                          <option value="">自动选择</option>
                          {overview.providers.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <select
                          className="select select-sm"
                          value={inst.keyScheduleMode}
                          disabled={busyKey !== null}
                          onChange={(e) =>
                            void handleUpdateInstanceSchedule(inst.id, {
                              keyScheduleMode: e.target.value as KeyScheduleMode,
                            })
                          }
                        >
                          <option value="exclusive">严格独占</option>
                          <option value="failover">主备自动接管</option>
                          <option value="round_robin">共享轮换池</option>
                        </select>
                      </td>
                      <td>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                          {inst.keyScheduleMode !== 'round_robin' && (
                            <select
                              className="select select-sm"
                              style={{ maxWidth: 240 }}
                              value={inst.primaryKeyId ?? ''}
                              disabled={busyKey !== null}
                              onChange={(e) =>
                                void handleUpdateInstanceSchedule(inst.id, {
                                  primaryKeyId: e.target.value,
                                })
                              }
                            >
                              <option value="">-- 选择主 Key --</option>
                              {pKeys.map((k) => (
                                <option key={k.id} value={k.id}>
                                  {k.name}
                                </option>
                              ))}
                            </select>
                          )}
                          {inst.keyScheduleMode !== 'exclusive' && (
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                              {pKeys.map((k) => (
                                <label key={k.id} className="checkbox-label" style={{ fontSize: 12 }}>
                                  <input
                                    type="checkbox"
                                    checked={inst.keyPoolIds.includes(k.id)}
                                    disabled={busyKey !== null}
                                    onChange={(e) => {
                                      const nextPool = e.target.checked
                                        ? [...inst.keyPoolIds, k.id]
                                        : inst.keyPoolIds.filter((x) => x !== k.id);
                                      void handleUpdateInstanceSchedule(inst.id, {
                                        keyPoolIds: nextPool,
                                      });
                                    }}
                                  />
                                  {k.name}
                                </label>
                              ))}
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 供应商弹窗 */}
      <ModalDialog
        open={pModalOpen}
        title={pEditTarget ? `编辑供应商：${pEditTarget.name}` : '新增上游供应商'}
        width="lg"
        busy={busyKey === 'provider:save'}
        onClose={() => setPModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setPModalOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'provider:save'}
              onClick={() => void handleSaveProvider()}
            >
              保存供应商
            </button>
          </>
        }
      >
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">供应商名称</label>
            <input className="input" value={pName} onChange={(e) => setPName(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label">Base URL</label>
            <input
              className="input mono-num"
              value={pBaseUrl}
              onChange={(e) => setPBaseUrl(e.target.value)}
              placeholder="https://api.example.com/v1"
            />
          </div>
          <div className="form-field">
            <label className="form-label">默认模型</label>
            <input
              className="input mono-num"
              value={pDefaultModel}
              onChange={(e) => setPDefaultModel(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label">自定义 User-Agent（可选）</label>
            <input
              className="input mono-num"
              value={pUserAgent}
              onChange={(e) => setPUserAgent(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label">请求超时 (ms)</label>
            <input
              type="number"
              className="input mono-num"
              value={pTimeoutMs}
              onChange={(e) => setPTimeoutMs(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">流式空闲超时 (ms)</label>
            <input
              type="number"
              className="input mono-num"
              value={pIdleTimeoutMs}
              onChange={(e) => setPIdleTimeoutMs(Number(e.target.value))}
            />
          </div>
          <div className="form-field full">
            <label className="form-label">模型列表（每行一个模型 ID）</label>
            <textarea
              className="textarea"
              rows={4}
              value={pModelsText}
              onChange={(e) => setPModelsText(e.target.value)}
            />
          </div>
          <div className="form-field full">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <label className="form-label">自定义请求头</label>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setPHeaders((prev) => [...prev, { key: '', value: '' }])}
              >
                添加请求头
              </button>
            </div>
            {pHeaders.map((pair, idx) => (
              <div key={idx} className="input-row" style={{ marginTop: 4 }}>
                <input
                  className="input input-sm mono-num"
                  placeholder="Header 名称"
                  value={pair.key}
                  onChange={(e) =>
                    setPHeaders((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, key: e.target.value } : item)),
                    )
                  }
                />
                <input
                  className="input input-sm mono-num"
                  placeholder="Header 值"
                  value={pair.value}
                  onChange={(e) =>
                    setPHeaders((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item)),
                    )
                  }
                />
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  onClick={() => setPHeaders((prev) => prev.filter((_, i) => i !== idx))}
                >
                  移除
                </button>
              </div>
            ))}
          </div>
          <div className="form-field full">
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={pEnabled}
                onChange={(e) => setPEnabled(e.target.checked)}
              />
              启用该供应商
            </label>
          </div>
        </div>
      </ModalDialog>

      {/* Key 弹窗 */}
      <ModalDialog
        open={kModalOpen}
        title={kEditTarget ? `编辑 API Key：${kEditTarget.name}` : '添加 API Key'}
        width="md"
        busy={busyKey === 'key:save'}
        onClose={() => setKModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setKModalOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'key:save'}
              onClick={() => void handleSaveKey()}
            >
              保存 Key
            </button>
          </>
        }
      >
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">所属供应商</label>
            <select
              className="select"
              value={kProviderId}
              onChange={(e) => setKProviderId(e.target.value)}
            >
              <option value="">请选择</option>
              {overview.providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">Key 名称</label>
            <input className="input" value={kName} onChange={(e) => setKName(e.target.value)} />
          </div>
          <div className="form-field full">
            <label className="form-label">
              {kEditTarget ? 'API Key 内容（留空保留原密钥）' : 'API Key 内容'}
            </label>
            <input
              type="password"
              className="input mono-num"
              value={kSecret}
              onChange={(e) => setKSecret(e.target.value)}
              placeholder={kEditTarget ? '留空不修改原 Key' : 'sk-...'}
            />
          </div>
          <div className="form-field">
            <label className="form-label">RPM 限制（0 不限）</label>
            <input
              type="number"
              min={0}
              className="input mono-num"
              value={kRpm}
              onChange={(e) => setKRpm(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">最大并发（0 不限）</label>
            <input
              type="number"
              min={0}
              className="input mono-num"
              value={kConcurrency}
              onChange={(e) => setKConcurrency(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">调度优先级（越小越优先）</label>
            <input
              type="number"
              min={0}
              className="input mono-num"
              value={kPriority}
              onChange={(e) => setKPriority(Number(e.target.value))}
            />
          </div>
          <div className="form-field" style={{ justifyContent: 'flex-end' }}>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={kDisabled}
                onChange={(e) => setKDisabled(e.target.checked)}
              />
              停用该 Key
            </label>
          </div>
          <div className="form-field full">
            <label className="form-label">备注</label>
            <input className="input" value={kNote} onChange={(e) => setKNote(e.target.value)} />
          </div>
        </div>
      </ModalDialog>
    </div>
  );
}
