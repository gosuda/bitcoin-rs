import {
  EXPOSURE_LEVELS,
  type CensusReport,
  type ExposureLevel,
  type MetricMode,
} from '../types/census';
import {
  LEVEL_COLORS,
  LEVEL_LABELS,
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

export function OverviewCards({ report, metric, activeLevel, onToggleLevel }: OverviewCardsProps) {
  return (
    <section aria-label="Exposure overview" className="kpi-grid">
      {EXPOSURE_LEVELS.map((level) => {
        const entry = report.by_level[level];
        const percent =
          metric === 'sats'
            ? formatRatioPercent(entry.sats, report.total.sats)
            : formatRatioPercent(entry.outputs, report.total.outputs);
        return (
          <button
            key={level}
            type="button"
            onClick={() => onToggleLevel(level)}
            aria-pressed={activeLevel === level}
            className={`kpi-card ${activeLevel === level ? 'kpi-card-selected' : ''}`}
          >
            <span className="kpi-label">
              <span className="kpi-dot" style={{ background: LEVEL_COLORS[level] }} />
              {LEVEL_LABELS[level]}
            </span>
            <span className="kpi-primary">{percent}</span>
            <span className="kpi-value mono">
              {metric === 'sats'
                ? formatBtcExact(entry.sats)
                : `${formatInteger(entry.outputs)} UTXOs`}
            </span>
          </button>
        );
      })}
    </section>
  );
}
