import { useCallback, useEffect, useMemo, useState } from 'react';
import type {
  DiagnosticLogEntry,
  FullOverviewPayload,
  LogLevel,
  LogSource,
  UsageSeriesBucket,
  UsageTimeRange,
} from '@shared/types';
import { copyWithFeedback, formatTime, invokeIpc, type ToastKind } from '../lib/ipc-client';
import { UsageChart, type UsageMetric } from './UsageChart';

export interface DiagnosticsTabProps {
  overview: FullOverviewPayload;
  liveLogs: DiagnosticLogEntry[];
  onClearLiveLogs?: () => void;
  notify: (kind: ToastKind, message: string) => void;
}

const LEVEL_BADGE: Record<LogLevel, string> = {
  debug: '',
  info: 'info',
  warn: 'warn',
  error: 'danger',
};

const LEVEL_LABELS: Record<LogLevel, string> = {
  debug: '调试',
  info: '信息',
  warn: '警告',
  error: '错误',
};

const SOURCE_LABELS: Record<LogSource, string> = {
  gateway: '网关',
  mihomo: 'Mihomo',
  vpn: 'VPN',
  dsh: 'DSH',
  probe: '探测',
  system: '系统',
  ipc: 'IPC',
};

export function DiagnosticsTab({ overview, liveLogs, onClearLiveLogs, notify }: DiagnosticsTabProps) {
  const [range, setRange] = useState<UsageTimeRange>('24h');
  const [metric, setMetric] = useState<UsageMetric>('requests');
  const [seriesInstanceId, setSeriesInstanceId] = useState('');
  const [seriesProviderId, setSeriesProviderId] = useState('');
  const [seriesKeyId, setSeriesKeyId] = useState('');
  const [buckets, setBuckets] = useState<UsageSeriesBucket[]>([]);
  const [seriesLoading, setSeriesLoading] = useState(false);

  // 日志筛选状态
  const [level, setLevel] = useState<LogLevel | 'all'>('all');
  const [source, setSource] = useState<LogSource | 'all'>('all');
  const [logInstanceId, setLogInstanceId] = useState('');
  const [logChannelId, setLogChannelId] = useState('');
  const [logKeyId, setLogKeyId] = useState('');
  const [onlyErrors, setOnlyErrors] = useState(false);
  const [slowOnly, setSlowOnly] = useState(false);
  const [search, setSearch] = useState('');
  const [followLive, setFollowLive] = useState(true);
  const [offset, setOffset] = useState(0);
  const [totalLogs, setTotalLogs] = useState(0);
  const [queriedLogs, setQueriedLogs] = useState<DiagnosticLogEntry[]>(overview.recentLogs);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const loadSeries = useCallback(async () => {
    setSeriesLoading(true);
    try {
      const data = await invokeIpc('diagnostics:getUsageSeries', {
        range,
        instanceId: seriesInstanceId || undefined,
        providerId: seriesProviderId || undefined,
        keyId: seriesKeyId || undefined,
      });
      setBuckets(data);
    } catch (err) {
      notify('danger', `加载用量趋势失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSeriesLoading(false);
    }
  }, [range, seriesInstanceId, seriesProviderId, seriesKeyId, notify]);

  const loadLogs = useCallback(async () => {
    try {
      const res = await invokeIpc('diagnostics:queryLogs', {
        level,
        source,
        instanceId: logInstanceId || undefined,
        channelId: logChannelId || undefined,
        keyId: logKeyId || undefined,
        onlyErrors,
        slowOnly,
        search: search.trim() || undefined,
        limit: 100,
        offset,
      });
      setQueriedLogs(res.items);
      setTotalLogs(res.total);
    } catch (err) {
      notify('danger', `查询诊断日志失败：${err instanceof Error ? err.message : String(err)}`);
    }
  }, [level, source, logInstanceId, logChannelId, logKeyId, onlyErrors, slowOnly, search, offset, notify]);

  useEffect(() => {
    void loadSeries();
  }, [loadSeries]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const displayedLogs = useMemo(() => {
    if (!followLive || offset > 0) {
      return queriedLogs;
    }
    const q = search.trim().toLowerCase();
    const matchedLive = liveLogs.filter((entry) => {
      if (level !== 'all' && entry.level !== level) return false;
      if (source !== 'all' && entry.source !== source) return false;
      if (logInstanceId && entry.instanceId !== logInstanceId) return false;
      if (logChannelId && entry.channelId !== logChannelId) return false;
      if (logKeyId && entry.keyId !== logKeyId) return false;
      if (onlyErrors && entry.level !== 'error' && (!entry.statusCode || entry.statusCode < 400)) {
        return false;
      }
      if (slowOnly && !entry.slow) return false;
      if (
        q &&
        !entry.message.toLowerCase().includes(q) &&
        !(entry.detail || '').toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });

    const merged = [...matchedLive.slice().reverse(), ...queriedLogs];
    const seen = new Set<string>();
    const deduped: DiagnosticLogEntry[] = [];
    for (const item of merged) {
      if (seen.has(item.id)) continue;
      seen.add(item.id);
      deduped.push(item);
      if (deduped.length >= 100) break;
    }
    return deduped;
  }, [
    followLive,
    offset,
    queriedLogs,
    liveLogs,
    level,
    source,
    logInstanceId,
    logChannelId,
    logKeyId,
    onlyErrors,
    slowOnly,
    search,
  ]);

  const summary = useMemo(() => {
    let reqs = 0;
    let succ = 0;
    let weightedLatency = 0;
    let quota = 0;
    for (const b of buckets) {
      reqs += b.requests;
      succ += b.successes;
      weightedLatency += b.avgLatencyMs * b.requests;
      quota += b.quotaConsumed;
    }
    return {
      requests: reqs,
      successRate: reqs > 0 ? (succ / reqs) * 100 : 0,
      avgLatencyMs: reqs > 0 ? weightedLatency / reqs : 0,
      quotaConsumed: quota,
    };
  }, [buckets]);

  const handleClearLogs = async (): Promise<void> => {
    try {
      await invokeIpc('diagnostics:clearLogs');
      setQueriedLogs([]);
      setTotalLogs(0);
      onClearLiveLogs?.();
      notify('ok', '已清空诊断日志');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="tab-page">
      <div className="tab-header">
        <div>
          <h2 className="tab-title">用量趋势与诊断日志</h2>
          <p className="tab-subtitle">按实例、供应商与 Key 统计请求趋势与耗时分布，并实时追踪网关与代理网络日志</p>
        </div>
      </div>

      {/* 上半区：趋势 KPI + SVG 图表 */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">总请求数</div>
          <div className="kpi-value mono-num">{summary.requests}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">综合成功率</div>
          <div className="kpi-value mono-num">{summary.successRate.toFixed(1)}%</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">加权平均耗时</div>
          <div className="kpi-value mono-num">{Math.round(summary.avgLatencyMs)} ms</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">累计配额消耗</div>
          <div className="kpi-value mono-num">{summary.quotaConsumed.toFixed(2)}</div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header" style={{ flexWrap: 'wrap' }}>
          <div className="action-row">
            <div className="subtabs">
              {(['1h', '24h', '7d'] as UsageTimeRange[]).map((r) => (
                <button
                  key={r}
                  type="button"
                  className={`subtab-btn ${range === r ? 'active' : ''}`}
                  onClick={() => setRange(r)}
                >
                  {r}
                </button>
              ))}
            </div>
            <select
              className="select select-sm"
              style={{ width: 130 }}
              value={metric}
              onChange={(e) => setMetric(e.target.value as UsageMetric)}
            >
              <option value="requests">请求次数</option>
              <option value="successRate">成功率 (%)</option>
              <option value="avgLatencyMs">平均耗时 (ms)</option>
              <option value="quotaConsumed">配额消耗</option>
            </select>
            <select
              className="select select-sm"
              style={{ width: 140 }}
              value={seriesInstanceId}
              onChange={(e) => setSeriesInstanceId(e.target.value)}
            >
              <option value="">全部实例</option>
              {overview.instances.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.name}
                </option>
              ))}
            </select>
            <select
              className="select select-sm"
              style={{ width: 140 }}
              value={seriesProviderId}
              onChange={(e) => setSeriesProviderId(e.target.value)}
            >
              <option value="">全部供应商</option>
              {overview.providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <select
              className="select select-sm"
              style={{ width: 140 }}
              value={seriesKeyId}
              onChange={(e) => setSeriesKeyId(e.target.value)}
            >
              <option value="">全部 Key</option>
              {overview.keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.name}
                </option>
              ))}
            </select>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => void loadSeries()}>
            刷新趋势
          </button>
        </div>

        <UsageChart buckets={buckets} metric={metric} range={range} loading={seriesLoading} />
      </div>

      {/* 下半区：诊断日志 */}
      <div className="panel">
        <div className="panel-header" style={{ flexWrap: 'wrap' }}>
          <div className="action-row">
            <h3 className="panel-title">诊断日志 ({totalLogs})</h3>
            <select
              className="select select-sm"
              style={{ width: 100 }}
              value={level}
              onChange={(e) => {
                setOffset(0);
                setLevel(e.target.value as LogLevel | 'all');
              }}
            >
              <option value="all">全部级别</option>
              <option value="info">信息</option>
              <option value="warn">警告</option>
              <option value="error">错误</option>
              <option value="debug">调试</option>
            </select>
            <select
              className="select select-sm"
              style={{ width: 110 }}
              value={source}
              onChange={(e) => {
                setOffset(0);
                setSource(e.target.value as LogSource | 'all');
              }}
            >
              <option value="all">全部来源</option>
              <option value="gateway">网关</option>
              <option value="mihomo">Mihomo</option>
              <option value="vpn">VPN</option>
              <option value="dsh">DSH</option>
              <option value="probe">探测</option>
              <option value="system">系统</option>
            </select>
            <select
              className="select select-sm"
              style={{ width: 120 }}
              value={logInstanceId}
              onChange={(e) => {
                setOffset(0);
                setLogInstanceId(e.target.value);
              }}
            >
              <option value="">全部实例</option>
              {overview.instances.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.name}
                </option>
              ))}
            </select>
            <select
              className="select select-sm"
              style={{ width: 120 }}
              value={logChannelId}
              onChange={(e) => {
                setOffset(0);
                setLogChannelId(e.target.value);
              }}
            >
              <option value="">全部通道</option>
              {overview.vpnChannels.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
            <select
              className="select select-sm"
              style={{ width: 120 }}
              value={logKeyId}
              onChange={(e) => {
                setOffset(0);
                setLogKeyId(e.target.value);
              }}
            >
              <option value="">全部 Key</option>
              {overview.keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.name}
                </option>
              ))}
            </select>
            <input
              className="input input-sm"
              style={{ width: 160 }}
              value={search}
              onChange={(e) => {
                setOffset(0);
                setSearch(e.target.value);
              }}
              placeholder="搜索日志关键词..."
            />
            <label className="checkbox-label" style={{ fontSize: 12 }}>
              <input
                type="checkbox"
                checked={onlyErrors}
                onChange={(e) => {
                  setOffset(0);
                  setOnlyErrors(e.target.checked);
                }}
              />
              仅错误
            </label>
            <label className="checkbox-label" style={{ fontSize: 12 }}>
              <input
                type="checkbox"
                checked={slowOnly}
                onChange={(e) => {
                  setOffset(0);
                  setSlowOnly(e.target.checked);
                }}
              />
              仅慢请求
            </label>
            <label className="checkbox-label" style={{ fontSize: 12 }}>
              <input
                type="checkbox"
                checked={followLive}
                onChange={(e) => setFollowLive(e.target.checked)}
              />
              实时追随
            </label>
          </div>
          <div className="action-row">
            <button type="button" className="btn btn-sm" onClick={() => void loadLogs()}>
              查询
            </button>
            <button type="button" className="btn btn-sm btn-danger" onClick={() => void handleClearLogs()}>
              清空日志
            </button>
          </div>
        </div>

        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>级别</th>
                <th>来源</th>
                <th>实例 / 通道</th>
                <th>状态码</th>
                <th>耗时</th>
                <th>消息</th>
              </tr>
            </thead>
            <tbody>
              {displayedLogs.map((entry) => {
                const expanded = expandedId === entry.id;
                return (
                  <tr
                    key={entry.id}
                    style={{ cursor: entry.detail ? 'pointer' : 'default' }}
                    onClick={() => setExpandedId(expanded ? null : entry.id)}
                  >
                    <td className="mono-num">{formatTime(entry.timestamp)}</td>
                    <td>
                      <span className={`badge ${LEVEL_BADGE[entry.level]}`}>
                        {LEVEL_LABELS[entry.level] ?? entry.level}
                      </span>
                    </td>
                    <td>
                      <span className="badge">{SOURCE_LABELS[entry.source] ?? entry.source}</span>
                    </td>
                    <td className="mono-num">
                      {entry.instanceName || entry.instanceId || entry.channelId || '-'}
                    </td>
                    <td className="mono-num">{entry.statusCode ?? '-'}</td>
                    <td className={`mono-num ${entry.slow ? 'text-warn' : ''}`}>
                      {entry.latencyMs != null ? `${entry.latencyMs} ms` : '-'}
                    </td>
                    <td>
                      <div>{entry.message}</div>
                      {expanded && entry.detail && (
                        <div
                          className="mono-num"
                          style={{
                            marginTop: 6,
                            padding: 8,
                            borderRadius: 4,
                            backgroundColor: 'var(--bg-elevated)',
                            border: '1px solid var(--border-subtle)',
                            whiteSpace: 'pre-wrap',
                            wordBreak: 'break-all',
                            fontSize: 11.5,
                          }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div style={{ marginBottom: 4 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() =>
                                void copyWithFeedback(entry.detail || '', '日志详情', notify)
                              }
                            >
                              复制详情
                            </button>
                          </div>
                          {entry.detail}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
              {displayedLogs.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: 24 }}>
                    暂无符合条件的诊断日志
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="action-row" style={{ justifyContent: 'space-between', marginTop: 8 }}>
          <span className="mono-num text-secondary" style={{ fontSize: 12 }}>
            当前偏移 {offset} / 共 {totalLogs} 条
          </span>
          <div className="action-row">
            <button
              type="button"
              className="btn btn-sm"
              disabled={offset === 0}
              onClick={() => setOffset((v) => Math.max(0, v - 100))}
            >
              上一页
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={offset + 100 >= totalLogs}
              onClick={() => setOffset((v) => v + 100)}
            >
              下一页
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
