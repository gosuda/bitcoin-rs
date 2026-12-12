import { EXPOSURE_LEVELS, type CensusReport } from '../types/census';
import { sumRows } from '../lib/aggregate';
import {
  LEVEL_COLORS,
  LEVEL_DESCRIPTIONS,
  LEVEL_LABELS,
  LEVEL_SHORT_CODES,
  LEVEL_TEXT_COLORS,
  formatBtcExact,
  formatInteger,
} from '../lib/format';

interface EvidenceAndCoverageProps {
  report: CensusReport;
}

export function EvidenceAndCoverage({ report }: EvidenceAndCoverageProps) {
  const preActivationP2mrRows = report.rows.filter(
    (r) => r.p2mr_pre_activation,
  );
  const preActivationP2mr = sumRows(preActivationP2mrRows);
  const undetermined = report.by_level.UNDETERMINED;

  return (
    <section aria-labelledby="evidence-heading" className="panel">
      <div className="panel-header">
        <div>
          <h2 id="evidence-heading">Evidence &amp; Coverage</h2>
          <p className="muted">
            BIP 362 classification depends directly on whether complete active-chain disclosure history is available.
          </p>
        </div>

        <span
          className={`status-badge ${
            report.history_complete ? 'status-complete' : 'status-partial'
          }`}
        >
          {report.history_complete
            ? 'Complete Active-Chain History'
            : 'Snapshot-Only Evidence (Partial)'}
        </span>
      </div>

      <div className="two-col-grid">
        <div className="info-card">
          <h3>History Scope &amp; Undetermined Outputs</h3>
          <p>
            <strong>History source:</strong> {report.history}
          </p>
          <p>
            <strong>UTXO basis:</strong> {report.utxo_basis}
          </p>
          <p>
            <strong>Undetermined total:</strong>{' '}
            <span className="mono">
              {formatInteger(undetermined.outputs)} UTXOs (
              {formatBtcExact(undetermined.sats)})
            </span>
          </p>
          {!report.history_complete ? (
            <p className="callout callout-warn">
              Because full block spend/disclosure history from genesis was not replayed, hash-committed outputs (P2PKH, P2WPKH, P2SH, P2WSH) without visible inline public keys remain{' '}
              <code>UNDETERMINED</code> rather than being misclassified as unexposed.
            </p>
          ) : (
            <p className="callout callout-ok">
              Complete active-chain history from genesis was checked. Hash-committed outputs without prior spend or disclosure evidence are classified as{' '}
              <code>EXPOSED_ON_SPEND</code>; invalid scripts/keys or unrecognized witness programs remain{' '}
              <code>UNDETERMINED</code>.
            </p>
          )}
        </div>

        <div className="info-card">
          <h3>Draft Semantics, P2MR &amp; Exclusions</h3>
          <ul className="plain-list">
            <li>
              <strong>Pinned BIP 362 draft revision:</strong>{' '}
              <code className="mono">{report.draft_revision}</code>
            </li>
            <li>
              <strong>Reference vectors revision:</strong>{' '}
              <code className="mono">{report.reference_vectors_revision}</code>
            </li>
            <li>
              <strong>Pre-activation P2MR:</strong>{' '}
              {preActivationP2mrRows.length > 0
                ? `${formatInteger(preActivationP2mr.outputs)} UTXOs (${formatBtcExact(preActivationP2mr.sats)}) flagged with pre-BIP-360 activation rules (witness v2 remains nonstandard/pre-activation unless revealed on-chain).`
                : 'Pre-BIP-360 activation rules apply on mainnet/testnets; no deployed output type qualifies for NOT_EXPOSED under BIP 362 v0.8.0.'}
            </li>
            <li>
              <strong>Explicit exclusions:</strong> Mempool transactions, stale/orphaned blocks, and off-chain public-key disclosures are excluded from the census.
            </li>
          </ul>
          <p className="callout callout-neutral" role="note">
            <strong>Research disclaimer:</strong> Classification reflects on-chain public-key exposure at the anchored block height. It does{' '}
            <em>not</em> label any output as quantum-safe or imply that an attacker can recover private keys today.
          </p>
        </div>
      </div>

      <div className="definition-grid">
        {EXPOSURE_LEVELS.map((level) => (
          <div key={level} className="definition-item">
            <div className="kpi-title-row">
              <strong>{LEVEL_LABELS[level]}</strong>
              <span
                className="level-tag"
                style={{ backgroundColor: LEVEL_COLORS[level], color: LEVEL_TEXT_COLORS[level] }}
              >
                {LEVEL_SHORT_CODES[level]}
              </span>
            </div>
            <p className="muted">{LEVEL_DESCRIPTIONS[level]}</p>
          </div>
        ))}
      </div>
    </section>
  );
}
