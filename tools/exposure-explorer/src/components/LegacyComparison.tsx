import type { CensusReport } from '../types/census';
import {
  formatBtcExact,
  formatInteger,
  formatRatioPercent,
  formatScriptType,
} from '../lib/format';

interface LegacyComparisonProps {
  report: CensusReport;
}

export function LegacyComparison({ report }: LegacyComparisonProps) {
  const legacy = report.legacy;

  if (!legacy) {
    return (
      <section aria-labelledby="legacy-heading" className="panel">
        <div className="panel-header">
          <div>
            <h2 id="legacy-heading">Legacy Census Comparison</h2>
            <p className="muted">
              Optional <code>legacy</code> section is not present in this report.
            </p>
          </div>
          <span className="pill">No legacy comparison attached</span>
        </div>
        <p className="muted">
          To compare the four-level BIP 362 census against the pinned earlier binary census (available for anchored mainnet height 975,019), supply <code>--legacy-tables</code> when running <code>exposure-census</code>.
        </p>
      </section>
    );
  }

  const bip362ExposedAtRest = report.by_level.EXPOSED_AT_REST;
  const bip362ExposedOnSpend = report.by_level.EXPOSED_ON_SPEND;

  return (
    <section aria-labelledby="legacy-heading" className="panel">
      <div className="panel-header">
        <div>
          <h2 id="legacy-heading">Legacy Census Comparison</h2>
          <p className="muted">
            Side-by-side comparison against the pinned earlier-rule binary census (never conflated with BIP 362 four-level totals).
          </p>
        </div>
        <span className="pill">
          Legacy rules rev: <code className="mono">{legacy.rules_revision.slice(0, 10)}</code>
        </span>
      </div>

      <p className="callout callout-warn">
        <strong>Methodological boundary:</strong> Earlier binary rules combine structural shape exposure (restricted bare multisig and P2SH/P2WSH table unions) into a single binary exposed count. Do not equate that legacy binary count with BIP 362 <code>EXPOSED_AT_REST</code> or <code>EXPOSED_ON_SPEND</code>.
      </p>

      <div className="three-col-grid">
        <div className="info-card">
          <h3>Earlier Binary Census Exposed</h3>
          <p className="mono big-num">{formatInteger(legacy.exposed.outputs)} UTXOs</p>
          <p className="mono">{formatBtcExact(legacy.exposed.sats)}</p>
          <p className="muted">Upstream evidence: {legacy.evidence}</p>
        </div>

        <div className="info-card">
          <h3>Delta vs Published Baseline (975,019)</h3>
          <p className="mono big-num">
            {legacy.exposed_output_delta_from_published >= 0n ? '+' : ''}
            {formatInteger(legacy.exposed_output_delta_from_published)} UTXOs
          </p>
          <p className="mono">
            {legacy.exposed_sat_delta_from_published >= 0n ? '+' : ''}
            {formatBtcExact(legacy.exposed_sat_delta_from_published)}
          </p>
          <p className="muted">
            Reproduced delta from the pinned upstream 975,019 summary table.
          </p>
        </div>

        <div className="info-card">
          <h3>Independent BIP 362 Draft</h3>
          <p className="mono">
            At rest: {formatInteger(bip362ExposedAtRest.outputs)} UTXOs (
            {formatBtcExact(bip362ExposedAtRest.sats)})
          </p>
          <p className="mono">
            On spend: {formatInteger(bip362ExposedOnSpend.outputs)} UTXOs (
            {formatBtcExact(bip362ExposedOnSpend.sats)})
          </p>
          <p className="muted">
            Uses independently replayed active-chain disclosures rather than upstream tables.
          </p>
        </div>
      </div>

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>Script Type</th>
              <th className="num">Legacy Category UTXOs</th>
              <th className="num">Legacy Exposed UTXOs</th>
              <th className="num">Legacy Exposed Share</th>
              <th className="num">Legacy Category BTC</th>
              <th className="num">Legacy Exposed BTC</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(legacy.by_output_type).map(([scriptType, counts]) => (
              <tr key={scriptType}>
                <td>{formatScriptType(scriptType)}</td>
                <td className="num mono">{formatInteger(counts.total.outputs)}</td>
                <td className="num mono">{formatInteger(counts.exposed.outputs)}</td>
                <td className="num mono">
                  {formatRatioPercent(counts.exposed.outputs, counts.total.outputs)}
                </td>
                <td className="num mono">{formatBtcExact(counts.total.sats)}</td>
                <td className="num mono">{formatBtcExact(counts.exposed.sats)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
