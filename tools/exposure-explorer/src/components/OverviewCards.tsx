import { EXPOSURE_LEVELS, type CensusReport, type ExposureLevel, type MetricMode } from '../types/census';
import {
  LEVEL_COLORS,
  LEVEL_LABELS,
  LEVEL_SHORT_CODES,
  formatBtcExact,
  formatInteger,
  formatRatioPercent,
} from '../lib/format';

interface OverviewCardsProps {
  report: CensusReport;
  metric: MetricMode;
  activeLevel: ExposureLevel | 'ALL';
  onToggleLevel: (level: ExposureLevel) => void;
}

export function OverviewCards({
  report,
  metric,
  activeLevel,
  onToggleLevel,
}: OverviewCardsProps) {
  return (
    <section aria-labelledby="overview-heading" className="panel">
      <div className="panel-header">
        <div>
          <h2 id="overview-heading">Exposure Overview</h2>
          <p className="muted">
            Denominator: {formatInteger(report.total.outputs)} UTXOs ·{' '}
            {formatBtcExact(report.total.sats)}
          </p>
        </div>
        <div className="pill-row">
          <span className="pill">
            Total UTXOs: <strong>{formatInteger(report.total.outputs)}</strong>
          </span>
          <span className="pill">
            Total Supply: <strong>{formatBtcExact(report.total.sats)}</strong>
          </span>
        </div>
      </div>

      <div className="kpi-grid">
        {EXPOSURE_LEVELS.map((level) => {
          const entry = report.by_level[level];
          const outputPct = formatRatioPercent(entry.outputs, report.total.outputs);
          const satsPct = formatRatioPercent(entry.sats, report.total.sats);
          const isSelected = activeLevel === level;

          return (
            <button
              key={level}
              type="button"
              onClick={() => onToggleLevel(level)}
              aria-pressed={isSelected}
              className={`kpi-card ${isSelected ? 'kpi-card-selected' : ''}`}
              style={{ borderTopColor: LEVEL_COLORS[level] }}
            >
              <div className="kpi-title-row">
                <span className="kpi-label">{LEVEL_LABELS[level]}</span>
                <span
                  className="level-tag"
                  style={{
                    backgroundColor: `${LEVEL_COLORS[level]}22`,
                    color: LEVEL_COLORS[level],
                    borderColor: `${LEVEL_COLORS[level]}66`,
                  }}
                >
                  {LEVEL_SHORT_CODES[level]}
                </span>
              </div>

              <div className="kpi-primary">
                {metric === 'sats' ? satsPct : outputPct}
              </div>

              <dl className="kpi-metrics">
                <div>
                  <dt>BTC Value ({satsPct})</dt>
                  <dd className="mono">{formatBtcExact(entry.sats)}</dd>
                </div>
                <div>
                  <dt>UTXO Count ({outputPct})</dt>
                  <dd className="mono">
                    {formatInteger(entry.outputs)} / {formatInteger(report.total.outputs)}
                  </dd>
                </div>
              </dl>
            </button>
          );
        })}
      </div>
    </section>
  );
}
