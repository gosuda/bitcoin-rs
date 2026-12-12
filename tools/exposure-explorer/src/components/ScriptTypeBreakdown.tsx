import { useEffect, useMemo, useRef, useState } from 'react';
import * as echarts from 'echarts';
import { aggregateByScriptType } from '../lib/aggregate';
import {
  CHART_FONT_FAMILY,
  LEVEL_COLORS,
  LEVEL_LABELS,
  LEVEL_SHORT_CODES,
  LEVEL_TEXT_COLORS,
  SOURCE_LABELS,
  formatBtcExact,
  formatInteger,
  formatRatioPercent,
  formatScriptType,
} from '../lib/format';
import type { CensusRow, MetricMode, ScriptType, Totals } from '../types/census';

interface ScriptTypeBreakdownProps {
  rows: readonly CensusRow[];
  total: Totals;
  metric: MetricMode;
  activeScriptType: ScriptType | 'ALL';
  onSelectScriptType: (st: ScriptType) => void;
}

type SortKey = 'script' | 'outputs' | 'sats' | 'direct' | 'historical';

const COMPACT_LEGEND_LABELS: Record<string, string> = {
  'Exposed at Rest (Direct)': 'Direct (Rest)',
  'Exposed at Rest (Historical)': 'Historical (Rest)',
};

function LevelAmount({ totals, metric }: { totals: Totals; metric: MetricMode }) {
  const amount = metric === 'sats' ? totals.sats : totals.outputs;
  if (amount === 0n) {
    return <td className="num mono muted-inline">0</td>;
  }
  return (
    <td className="num mono">
      {metric === 'sats' ? formatBtcExact(totals.sats) : formatInteger(totals.outputs)}
    </td>
  );
}

export function ScriptTypeBreakdown({
  rows,
  total,
  metric,
  activeScriptType,
  onSelectScriptType,
}: ScriptTypeBreakdownProps) {
  const barRef = useRef<HTMLDivElement | null>(null);
  const [showBarChart, setShowBarChart] = useState(false);
  const [showZeroCategories, setShowZeroCategories] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>('sats');
  const [sortAsc, setSortAsc] = useState(false);

  const aggregates = useMemo(
    () => aggregateByScriptType(rows, showZeroCategories),
    [rows, showZeroCategories],
  );

  const sortedAggregates = useMemo(() => {
    const copy = [...aggregates];
    copy.sort((a, b) => {
      let cmp = 0;
      switch (sortKey) {
        case 'script':
          cmp = a.label.localeCompare(b.label);
          break;
        case 'outputs':
          cmp =
            a.total.outputs === b.total.outputs ? 0 : a.total.outputs > b.total.outputs ? 1 : -1;
          break;
        case 'sats':
          cmp = a.total.sats === b.total.sats ? 0 : a.total.sats > b.total.sats ? 1 : -1;
          break;
        case 'direct': {
          const av = metric === 'sats' ? a.directExposedAtRest.sats : a.directExposedAtRest.outputs;
          const bv = metric === 'sats' ? b.directExposedAtRest.sats : b.directExposedAtRest.outputs;
          cmp = av === bv ? 0 : av > bv ? 1 : -1;
          break;
        }
        case 'historical': {
          const av =
            metric === 'sats' ? a.historicalExposedAtRest.sats : a.historicalExposedAtRest.outputs;
          const bv =
            metric === 'sats' ? b.historicalExposedAtRest.sats : b.historicalExposedAtRest.outputs;
          cmp = av === bv ? 0 : av > bv ? 1 : -1;
          break;
        }
      }
      return sortAsc ? cmp : -cmp;
    });
    return copy;
  }, [aggregates, metric, sortAsc, sortKey]);

  useEffect(() => {
    if (!showBarChart || !barRef.current || aggregates.length === 0) {
      return;
    }
    const chart = echarts.init(barRef.current);
    const val = (t: Totals) => (metric === 'sats' ? Number(t.sats) / 1e8 : Number(t.outputs));
    const HIDDEN_UNTIL_SPENT = 'Hidden until spent';
    chart.setOption({
      backgroundColor: 'transparent',
      textStyle: { fontFamily: CHART_FONT_FAMILY },
      aria: { enabled: true, label: { enabled: false }, decal: { show: true } },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: '#ffffff',
        borderColor: 'rgba(14, 15, 18, 0.12)',
        textStyle: { color: '#0e0f12', fontSize: 12 },
      },
      legend: {
        top: 0,
        left: 0,
        right: 0,
        width: '100%',
        data: [
          { name: 'Exposed at Rest (Direct)', icon: 'triangle' },
          { name: 'Exposed at Rest (Historical)', icon: 'rect' },
          { name: HIDDEN_UNTIL_SPENT, icon: 'circle' },
          { name: 'Not Exposed', icon: 'diamond' },
          { name: 'Undetermined', icon: 'arrow' },
        ],
        textStyle: { color: '#3b3e46', fontSize: 11 },
        formatter: (name: string) => name,
      },
      grid: {
        left: 8,
        right: 48,
        top: 40,
        bottom: 8,
        containLabel: true,
      },
      xAxis: {
        type: 'value',
        name: metric === 'sats' ? 'BTC' : 'UTXOs',
        nameTextStyle: { color: '#3b3e46' },
        axisLabel: { color: '#3b3e46', hideOverlap: true },
        splitLine: { lineStyle: { color: '#ececee' } },
        splitNumber: 5,
      },
      yAxis: {
        type: 'category',
        inverse: true,
        data: aggregates.map((a) => a.label),
        axisLabel: { color: '#3b3e46' },
      },
      series: [
        {
          name: 'Exposed at Rest (Direct)',
          type: 'bar',
          stack: 'exposure',
          itemStyle: { color: '#c20f2c', decal: { color: LEVEL_TEXT_COLORS.EXPOSED_AT_REST } },
          data: aggregates.map((a) => val(a.directExposedAtRest)),
        },
        {
          name: 'Exposed at Rest (Historical)',
          type: 'bar',
          stack: 'exposure',
          itemStyle: { color: '#ec3d54', decal: { color: LEVEL_TEXT_COLORS.EXPOSED_AT_REST } },
          data: aggregates.map((a) => val(a.historicalExposedAtRest)),
        },
        {
          name: HIDDEN_UNTIL_SPENT,
          type: 'bar',
          stack: 'exposure',
          itemStyle: {
            color: LEVEL_COLORS.EXPOSED_ON_SPEND,
            decal: { color: LEVEL_TEXT_COLORS.EXPOSED_ON_SPEND },
          },
          data: aggregates.map((a) => val(a.byLevel.EXPOSED_ON_SPEND)),
        },
        {
          name: 'Not Exposed',
          type: 'bar',
          stack: 'exposure',
          itemStyle: {
            color: LEVEL_COLORS.NOT_EXPOSED,
            decal: { color: LEVEL_TEXT_COLORS.NOT_EXPOSED },
          },
          data: aggregates.map((a) => val(a.byLevel.NOT_EXPOSED)),
        },
        {
          name: 'Undetermined',
          type: 'bar',
          stack: 'exposure',
          itemStyle: {
            color: LEVEL_COLORS.UNDETERMINED,
            decal: { color: LEVEL_TEXT_COLORS.UNDETERMINED },
          },
          data: aggregates.map((a) => val(a.byLevel.UNDETERMINED)),
        },
      ],
    });

    const updateLayout = () => {
      const width = chart.getWidth();
      const compact = width < 520;
      chart.setOption({
        legend: {
          formatter: (name: string) =>
            compact ? (COMPACT_LEGEND_LABELS[name] ?? name) : name,
        },
        grid: {
          top: compact ? 88 : width < 860 ? 64 : 40,
        },
        xAxis: {
          splitNumber: compact ? 3 : 5,
        },
      });
    };

    updateLayout();

    const onResize = () => {
      chart.resize();
      updateLayout();
    };
    window.addEventListener('resize', onResize);
    return () => {
      window.removeEventListener('resize', onResize);
      chart.dispose();
    };
  }, [aggregates, metric, showBarChart]);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortAsc((v) => !v);
    } else {
      setSortKey(key);
      setSortAsc(false);
    }
  };

  return (
    <section aria-labelledby="breakdown-heading" className="panel">
      <div className="panel-header">
        <div>
          <h2 id="breakdown-heading">Script Type Breakdown</h2>
        </div>

        <div className="controls-row">
          <button
            className="btn-secondary"
            type="button"
            aria-pressed={showBarChart}
            onClick={() => setShowBarChart((value) => !value)}
          >
            Bar chart
          </button>
          <label className="checkbox-inline">
            <input
              type="checkbox"
              checked={showZeroCategories}
              onChange={(e) => setShowZeroCategories(e.target.checked)}
            />
            <span>Show zero-valued canonical script types</span>
          </label>
        </div>
      </div>

      {showBarChart && aggregates.length > 0 && (
        <div
          ref={barRef}
          className="chart-box-compact"
          role="img"
          aria-label="Stacked bar chart of exposure by script type and disclosure source"
          aria-description="Legend markers use triangle, rectangle, circle, diamond, and arrow forms for Exposed at Rest (Direct), Exposed at Rest (Historical), Hidden until spent, Not Exposed, and Undetermined respectively, and the stacked bars themselves use distinct built-in texture patterns with light marks on the dark fills for each category. Marker form and bar texture distinguish categories without relying on color alone."
        />
      )}

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>
                <button type="button" className="th-sort" onClick={() => toggleSort('script')}>
                  Script Type
                </button>
              </th>
              <th className="num">
                <button type="button" className="th-sort" onClick={() => toggleSort('outputs')}>
                  UTXOs
                </button>
              </th>
              <th className="num">
                <button type="button" className="th-sort" onClick={() => toggleSort('sats')}>
                  BTC Value
                </button>
              </th>
              <th className="num">
                <button type="button" className="th-sort" onClick={() => toggleSort('direct')}>
                  At Rest (Direct)
                </button>
              </th>
              <th className="num">
                <button type="button" className="th-sort" onClick={() => toggleSort('historical')}>
                  At Rest (Historical)
                </button>
              </th>
              <th className="num">On Spend</th>
              <th className="num">Undetermined</th>
            </tr>
          </thead>
          <tbody>
            {sortedAggregates.map((agg) => {
              const isSelected = activeScriptType === agg.scriptType;
              return (
                <tr key={agg.scriptType} className={isSelected ? 'row-selected' : ''}>
                  <td>
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => onSelectScriptType(agg.scriptType)}
                    >
                      {agg.label}
                    </button>
                  </td>
                  <td className="num mono">
                    {formatInteger(agg.total.outputs)}{' '}
                    <span className="muted-inline">
                      ({formatRatioPercent(agg.total.outputs, total.outputs)})
                    </span>
                  </td>
                  <td className="num mono">
                    {formatBtcExact(agg.total.sats)}{' '}
                    <span className="muted-inline">
                      ({formatRatioPercent(agg.total.sats, total.sats)})
                    </span>
                  </td>
                  <LevelAmount totals={agg.directExposedAtRest} metric={metric} />
                  <LevelAmount totals={agg.historicalExposedAtRest} metric={metric} />
                  <LevelAmount totals={agg.byLevel.EXPOSED_ON_SPEND} metric={metric} />
                  <LevelAmount totals={agg.byLevel.UNDETERMINED} metric={metric} />
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <details className="details-box">
        <summary>Raw Census Classification Rows ({rows.length})</summary>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Script Type</th>
                <th>Level</th>
                <th>Source</th>
                <th>P2MR Pre-Activation</th>
                <th className="num">UTXOs</th>
                <th className="num">Satoshis</th>
                <th className="num">BTC</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row, idx) => (
                <tr key={`${row.output_type}-${row.level}-${row.source}-${idx}`}>
                  <td>{formatScriptType(row.output_type)}</td>
                  <td>
                    {LEVEL_SHORT_CODES[row.level]} · {LEVEL_LABELS[row.level]}
                  </td>
                  <td>{SOURCE_LABELS[row.source]}</td>
                  <td>{row.p2mr_pre_activation ? 'Yes' : 'No'}</td>
                  <td className="num mono">{formatInteger(row.outputs)}</td>
                  <td className="num mono">{formatInteger(row.sats)}</td>
                  <td className="num mono">{formatBtcExact(row.sats)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  );
}
