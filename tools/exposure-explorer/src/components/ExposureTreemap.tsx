import { useEffect, useRef, useState } from 'react';
import * as echarts from 'echarts';
import {
  DISCLOSURE_SOURCES,
  EXPOSURE_LEVELS,
  type CensusRow,
  type DisclosureSource,
  type ExposureLevel,
  type MetricMode,
  type ScriptType,
} from '../types/census';
import { buildTreemapData, type FilterState } from '../lib/aggregate';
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
import type { Totals } from '../types/census';
import type { SegmentId } from '../lib/story';

const MIN_HEADED_BRANCH_SHARE = 0.04;

interface ExposureTreemapProps {
  rows: readonly CensusRow[];
  allRows: readonly CensusRow[];
  total: Totals;
  metric: MetricMode;
  filter: FilterState;
  activeSegmentId?: SegmentId | null;
  onMetricChange: (metric: MetricMode) => void;
  onFilterChange: (next: FilterState) => void;
  onChartReady?: (chart: echarts.ECharts | null) => void;
}

export function ExposureTreemap({
  rows,
  allRows,
  total,
  metric,
  filter,
  activeSegmentId,
  onMetricChange,
  onFilterChange,
  onChartReady,
}: ExposureTreemapProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const [tableView, setTableView] = useState(false);

  const branches = buildTreemapData(rows, metric);
  const showChart = !tableView && rows.length > 0 && branches.length > 0;
  const availableTypes = Array.from(new Set(allRows.map((r) => r.output_type))).sort();

  useEffect(() => {
    if (!showChart || !containerRef.current) {
      onChartReady?.(null);
      return;
    }

    const chart = echarts.init(containerRef.current);
    chartRef.current = chart;
    onChartReady?.(chart);

    const resize = () => chart.resize();
    window.addEventListener('resize', resize);

    return () => {
      window.removeEventListener('resize', resize);
      onChartReady?.(null);
      chart.dispose();
      chartRef.current = null;
    };
  }, [showChart, onChartReady]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || tableView) {
      return;
    }

    const mapValue = branches.reduce((acc, branch) => acc + branch.value, 0);
    const seriesData = branches.map((branch) => ({
      name: branch.name,
      value: branch.value,
      scriptType: branch.scriptType,
      outputs: branch.outputs.toString(),
      sats: branch.sats.toString(),
      upperLabel: { show: branch.value >= mapValue * MIN_HEADED_BRANCH_SHARE },
      children: branch.children.map((leaf) => ({
        name: leaf.name,
        value: leaf.value,
        scriptType: leaf.scriptType,
        headed: branch.value >= mapValue * MIN_HEADED_BRANCH_SHARE,
        level: leaf.level,
        source: leaf.source,
        p2mrPreActivation: leaf.p2mrPreActivation,
        outputs: leaf.outputs.toString(),
        sats: leaf.sats.toString(),
        itemStyle: {
          color: LEVEL_COLORS[leaf.level],
          borderColor: '#ffffff',
          borderWidth: 0,
          gapWidth: 2,
        },
        label: { color: LEVEL_TEXT_COLORS[leaf.level] },
      })),
      itemStyle: {
        color: '#f4f4f5',
        borderColor: '#f4f4f5',
        borderWidth: 3,
        gapWidth: 3,
      },
    }));

    chart.setOption({
      backgroundColor: 'transparent',
      textStyle: { fontFamily: CHART_FONT_FAMILY },
      tooltip: {
        trigger: 'item',
        backgroundColor: '#ffffff',
        borderColor: 'rgba(14, 15, 18, 0.12)',
        textStyle: { color: '#0e0f12', fontSize: 12 },
        formatter: (params: unknown) => {
          const p = params as {
            data?: {
              name?: string;
              outputs?: string;
              sats?: string;
              level?: ExposureLevel;
              source?: DisclosureSource;
              p2mrPreActivation?: boolean;
            };
          };
          if (!p.data?.outputs || !p.data?.sats) {
            return echarts.format.encodeHTML(p.data?.name ?? '');
          }
          const outputs = BigInt(p.data.outputs);
          const sats = BigInt(p.data.sats);
          const lines = [
            `<strong>${echarts.format.encodeHTML(p.data.name ?? '')}</strong>`,
            `BTC: <span style="font-family:monospace">${formatBtcExact(sats)}</span> (${formatRatioPercent(sats, total.sats)})`,
            `UTXOs: <span style="font-family:monospace">${formatInteger(outputs)}</span> (${formatRatioPercent(outputs, total.outputs)})`,
          ];
          if (p.data.level) {
            lines.push(`Level: ${LEVEL_LABELS[p.data.level]}`);
          }
          if (p.data.source) {
            lines.push(`Source: ${SOURCE_LABELS[p.data.source]}`);
          }
          if (p.data.p2mrPreActivation) {
            lines.push('Pre-activation P2MR (BIP 360 inactive)');
          }
          return lines.join('<br/>');
        },
      },
      series: [
        {
          name: 'UTXO Exposure Map',
          type: 'treemap',
          left: 0,
          right: 0,
          top: 0,
          bottom: 0,
          roam: false,
          nodeClick: false,
          breadcrumb: { show: false },
          label: {
            show: true,
            formatter: (params: unknown) => {
              const data = (
                params as {
                  data?: { level?: ExposureLevel; scriptType?: ScriptType; headed?: boolean };
                }
              ).data;
              if (!data?.level) {
                return '';
              }
              return data.headed || !data.scriptType
                ? LEVEL_LABELS[data.level]
                : formatScriptType(data.scriptType);
            },
            fontSize: 12,
            fontWeight: 500,
          },
          upperLabel: {
            show: true,
            height: 26,
            formatter: (params: unknown) => {
              const node = params as { name?: string; data?: { scriptType?: ScriptType } };
              return node.data?.scriptType ? (node.name ?? '') : '';
            },
            color: '#0e0f12',
            fontSize: 12,
            fontWeight: 600,
          },
          levels: [
            {
              itemStyle: {
                borderColor: '#ffffff',
                borderWidth: 0,
                gapWidth: 6,
              },
            },
            {
              itemStyle: {
                borderColor: '#ffffff',
                borderWidth: 0,
                gapWidth: 2,
              },
            },
          ],
          data: seriesData,
        },
      ],
    });

    const handleClick = (params: unknown) => {
      const p = params as {
        data?: { scriptType?: ScriptType; level?: ExposureLevel; source?: DisclosureSource };
      };
      const clickedType = p.data?.scriptType;
      if (!clickedType) {
        return;
      }
      const clickedLevel = p.data?.level;
      const clickedSource = p.data?.source;
      onFilterChange({
        scriptType: filter.scriptType === clickedType ? 'ALL' : clickedType,
        level: clickedLevel
          ? filter.level === clickedLevel
            ? 'ALL'
            : clickedLevel
          : filter.level,
        source: clickedSource
          ? filter.source === clickedSource
            ? 'ALL'
            : clickedSource
          : filter.source,
      });
    };

    chart.off('click');
    chart.on('click', handleClick);
  }, [branches, filter, onFilterChange, tableView, total.outputs, total.sats]);

  const hasFilters =
    activeSegmentId != null ||
    filter.level !== 'ALL' ||
    filter.scriptType !== 'ALL' ||
    filter.source !== 'ALL';

  return (
    <section aria-labelledby="treemap-heading" className="panel">
      <div className="panel-header">
        <div>
          <h2 id="treemap-heading">Exposure Map</h2>
        </div>

        <div className="controls-row">
          <div className="segmented" role="group" aria-label="Area metric">
            <button
              type="button"
              className={metric === 'sats' ? 'active' : ''}
              onClick={() => onMetricChange('sats')}
            >
              By BTC Value
            </button>
            <button
              type="button"
              className={metric === 'outputs' ? 'active' : ''}
              onClick={() => onMetricChange('outputs')}
            >
              By UTXO Count
            </button>
          </div>

          <button
            type="button"
            className="btn-secondary"
            aria-pressed={tableView}
            onClick={() => setTableView((v) => !v)}
          >
            {tableView ? 'Show Treemap' : 'Tabular View'}
          </button>
        </div>
      </div>

      <div className="filter-bar">
        <label>
          <span>Level</span>
          <select
            aria-label="Filter by exposure level"
            value={filter.level}
            onChange={(e) =>
              onFilterChange({
                ...filter,
                level: e.target.value as ExposureLevel | 'ALL',
              })
            }
          >
            <option value="ALL">All levels</option>
            {EXPOSURE_LEVELS.map((lvl) => (
              <option key={lvl} value={lvl}>
                {LEVEL_LABELS[lvl]} ({LEVEL_SHORT_CODES[lvl]})
              </option>
            ))}
          </select>
        </label>

        <label>
          <span>Script Type</span>
          <select
            aria-label="Filter by script type"
            value={filter.scriptType}
            onChange={(e) =>
              onFilterChange({
                ...filter,
                scriptType: e.target.value as ScriptType | 'ALL',
              })
            }
          >
            <option value="ALL">All script types</option>
            {availableTypes.map((st) => (
              <option key={st} value={st}>
                {formatScriptType(st)}
              </option>
            ))}
          </select>
        </label>

        <label>
          <span>Source</span>
          <select
            aria-label="Filter by disclosure source"
            value={filter.source}
            onChange={(e) =>
              onFilterChange({
                ...filter,
                source: e.target.value as DisclosureSource | 'ALL',
              })
            }
          >
            <option value="ALL">All sources</option>
            {DISCLOSURE_SOURCES.map((src) => (
              <option key={src} value={src}>
                {SOURCE_LABELS[src]}
              </option>
            ))}
          </select>
        </label>

        {hasFilters && (
          <button
            type="button"
            className="btn-ghost"
            onClick={() => onFilterChange({ level: 'ALL', scriptType: 'ALL', source: 'ALL' })}
          >
            Reset Filters
          </button>
        )}
      </div>

      {rows.length === 0 || (!tableView && branches.length === 0) ? (
        <div key="empty" className="empty-state">
          {rows.length === 0
            ? 'No UTXO rows match the active filters. Reset filters to view all classifications.'
            : metric === 'sats'
              ? 'Matching rows have zero positive BTC value. Switch to Tabular View to view the matching rows.'
              : 'Matching rows have zero positive UTXO count. Switch to Tabular View to view the matching rows.'}
        </div>
      ) : tableView ? (
        <div key="table" className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Script Type</th>
                <th>Exposure Level</th>
                <th>Disclosure Source</th>
                <th className="num">UTXOs</th>
                <th className="num">UTXO Share</th>
                <th className="num">BTC Value</th>
                <th className="num">BTC Share</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row, idx) => (
                <tr key={`${row.output_type}-${row.level}-${row.source}-${idx}`}>
                  <td>{formatScriptType(row.output_type)}</td>
                  <td>
                    <span
                      className="level-tag"
                      style={{
                        backgroundColor: LEVEL_COLORS[row.level],
                        color: LEVEL_TEXT_COLORS[row.level],
                      }}
                    >
                      {LEVEL_SHORT_CODES[row.level]}
                    </span>{' '}
                    {LEVEL_LABELS[row.level]}
                  </td>
                  <td>{SOURCE_LABELS[row.source]}</td>
                  <td className="num mono">{formatInteger(row.outputs)}</td>
                  <td className="num mono">{formatRatioPercent(row.outputs, total.outputs)}</td>
                  <td className="num mono">{formatBtcExact(row.sats)}</td>
                  <td className="num mono">{formatRatioPercent(row.sats, total.sats)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div
          key="chart"
          ref={containerRef}
          className="chart-box"
          role="img"
          aria-label="Interactive BIP 362 UTXO exposure treemap"
        />
      )}
    </section>
  );
}
