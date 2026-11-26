import { useMemo, useState } from 'react';
import type { UsageSeriesBucket, UsageTimeRange } from '@shared/types';

export type UsageMetric = 'requests' | 'successRate' | 'avgLatencyMs' | 'quotaConsumed';

export interface UsageChartProps {
  buckets: UsageSeriesBucket[];
  metric: UsageMetric;
  range: UsageTimeRange;
  loading?: boolean;
}

const CHART_WIDTH = 760;
const CHART_HEIGHT = 240;
const PAD = { top: 20, right: 20, bottom: 32, left: 56 };

function getMetricValue(bucket: UsageSeriesBucket, metric: UsageMetric): number {
  switch (metric) {
    case 'requests':
      return bucket.requests;
    case 'successRate':
      return bucket.requests > 0 ? bucket.successRate : 0;
    case 'avgLatencyMs':
      return bucket.avgLatencyMs;
    case 'quotaConsumed':
      return bucket.quotaConsumed;
  }
}

function formatAxisTick(value: number, metric: UsageMetric): string {
  if (metric === 'successRate') return `${Math.round(value)}%`;
  if (metric === 'avgLatencyMs') return `${Math.round(value)}ms`;
  if (metric === 'quotaConsumed') return value >= 10 ? value.toFixed(1) : value.toFixed(2);
  return String(Math.round(value));
}

export function UsageChart({ buckets, metric, range, loading }: UsageChartProps) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  const hasData = useMemo(
    () => buckets.length > 0 && buckets.some((b) => b.requests > 0 || b.quotaConsumed > 0),
    [buckets],
  );

  const plotW = CHART_WIDTH - PAD.left - PAD.right;
  const plotH = CHART_HEIGHT - PAD.top - PAD.bottom;

  const { maxY, points, pathD, areaD } = useMemo(() => {
    if (buckets.length === 0) {
      return { maxY: 1, points: [], pathD: '', areaD: '' };
    }
    const rawValues = buckets.map((b) => getMetricValue(b, metric));
    const computedMax =
      metric === 'successRate'
        ? 100
        : Math.max(1, ...rawValues.map((v) => (Number.isFinite(v) ? v : 0)));
    const niceMax =
      metric === 'successRate'
        ? 100
        : metric === 'requests'
          ? Math.max(4, Math.ceil((computedMax * 1.15) / 4) * 4)
          : computedMax * 1.15;

    const coords = buckets.map((b, idx) => {
      const ratioX = buckets.length === 1 ? 0.5 : idx / (buckets.length - 1);
      const val = getMetricValue(b, metric);
      const ratioY = Math.min(1, Math.max(0, val / niceMax));
      return {
        x: PAD.left + ratioX * plotW,
        y: PAD.top + (1 - ratioY) * plotH,
        bucket: b,
        value: val,
      };
    });

    const line = coords
      .map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
      .join(' ');

    const baseY = PAD.top + plotH;
    const area =
      coords.length > 0
        ? `${line} L ${coords[coords.length - 1].x.toFixed(1)} ${baseY} L ${coords[0].x.toFixed(1)} ${baseY} Z`
        : '';

    return { maxY: niceMax, points: coords, pathD: line, areaD: area };
  }, [buckets, metric, plotH, plotW]);

  if (loading) {
    return <div className="empty-state">正在加载趋势数据...</div>;
  }

  if (!hasData) {
    return <div className="empty-state">当前筛选条件下暂无请求趋势数据（范围：{range}）</div>;
  }

  const yTicks = [0, 0.25, 0.5, 0.75, 1];
  const labelStep = Math.max(1, Math.floor(buckets.length / 7));
  const activePoint = hoverIndex !== null ? points[hoverIndex] ?? null : null;

  return (
    <div style={{ position: 'relative', width: '100%' }}>
      <svg
        viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
        style={{ width: '100%', height: '240px', display: 'block' }}
        onMouseMove={(e) => {
          if (points.length === 0) return;
          const rect = e.currentTarget.getBoundingClientRect();
          const relX = ((e.clientX - rect.left) / rect.width) * CHART_WIDTH;
          let bestIdx = 0;
          let bestDist = Infinity;
          for (let i = 0; i < points.length; i += 1) {
            const d = Math.abs(points[i].x - relX);
            if (d < bestDist) {
              bestDist = d;
              bestIdx = i;
            }
          }
          setHoverIndex(bestIdx);
        }}
        onMouseLeave={() => setHoverIndex(null)}
      >
        {yTicks.map((ratio) => {
          const y = PAD.top + (1 - ratio) * plotH;
          const tickVal = maxY * ratio;
          return (
            <g key={ratio}>
              <line
                x1={PAD.left}
                y1={y}
                x2={CHART_WIDTH - PAD.right}
                y2={y}
                stroke="var(--border-subtle)"
                strokeDasharray="3 3"
              />
              <text
                x={PAD.left - 8}
                y={y + 4}
                textAnchor="end"
                fontSize="11"
                fill="var(--text-muted)"
                className="mono-num"
              >
                {formatAxisTick(tickVal, metric)}
              </text>
            </g>
          );
        })}

        {points.map((pt, idx) => {
          if (idx % labelStep !== 0 && idx !== points.length - 1) return null;
          return (
            <text
              key={pt.bucket.bucketStart}
              x={pt.x}
              y={CHART_HEIGHT - 10}
              textAnchor="middle"
              fontSize="10.5"
              fill="var(--text-muted)"
              className="mono-num"
            >
              {pt.bucket.label}
            </text>
          );
        })}

        {(metric === 'requests' || metric === 'quotaConsumed') && areaD && (
          <path d={areaD} fill="var(--accent-primary)" fillOpacity={0.13} />
        )}

        {pathD && (
          <path
            d={pathD}
            fill="none"
            stroke="var(--accent-primary)"
            strokeWidth={2}
            strokeLinejoin="round"
          />
        )}

        {points.map((pt) => {
          const emptyBucket = pt.bucket.requests === 0;
          return (
            <circle
              key={pt.bucket.bucketStart}
              cx={pt.x}
              cy={pt.y}
              r={emptyBucket ? 1.8 : 2.8}
              fill={emptyBucket ? 'var(--border-strong)' : 'var(--accent-primary)'}
            />
          );
        })}

        {activePoint && (
          <g>
            <line
              x1={activePoint.x}
              y1={PAD.top}
              x2={activePoint.x}
              y2={PAD.top + plotH}
              stroke="var(--text-secondary)"
              strokeDasharray="2 2"
            />
            <circle
              cx={activePoint.x}
              cy={activePoint.y}
              r={4.5}
              fill="var(--bg-surface)"
              stroke="var(--accent-primary)"
              strokeWidth={2}
            />
          </g>
        )}
      </svg>

      {activePoint && (
        <div
          className="mono-num"
          style={{
            position: 'absolute',
            top: 8,
            right: 12,
            padding: '6px 10px',
            borderRadius: 4,
            border: '1px solid var(--border-strong)',
            backgroundColor: 'var(--bg-elevated)',
            fontSize: 11.5,
            pointerEvents: 'none',
          }}
        >
          <div>时段：{activePoint.bucket.label}</div>
          <div>
            请求：{activePoint.bucket.requests}（成功 {activePoint.bucket.successes} / 失败{' '}
            {activePoint.bucket.failures}）
          </div>
          <div>
            成功率：{activePoint.bucket.successRate.toFixed(1)}% · 平均耗时：
            {Math.round(activePoint.bucket.avgLatencyMs)} ms · 配额：
            {activePoint.bucket.quotaConsumed.toFixed(2)}
          </div>
        </div>
      )}
    </div>
  );
}
