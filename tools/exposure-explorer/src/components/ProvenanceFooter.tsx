import type { DatasetDescriptor } from '../types/census';
import {
  buildBreakdownCsv,
  triggerDataUrlDownload,
  triggerDownload,
} from '../lib/export';
import { formatBtcExact, formatInteger, shortHash } from '../lib/format';
import type * as echarts from 'echarts';

interface ProvenanceFooterProps {
  dataset: DatasetDescriptor;
  treemapChart: Pick<echarts.ECharts, 'getDataURL'> | null;
}

export function ProvenanceFooter({ dataset, treemapChart }: ProvenanceFooterProps) {
  const { report, rawJson, reproduceCommand } = dataset;
  const sampleSuffix = dataset.provenanceKind === 'sample' ? '-sample' : '';

  const handleDownloadJson = () => {
    triggerDownload(
      `exposure-census-${report.network}-${report.height}${sampleSuffix}.json`,
      JSON.stringify(rawJson, null, 2) + '\n',
      'application/json',
    );
  };

  const handleDownloadCsv = () => {
    triggerDownload(
      `exposure-breakdown-${report.network}-${report.height}${sampleSuffix}.csv`,
      buildBreakdownCsv(report),
      'text/csv;charset=utf-8',
    );
  };

  const handleDownloadChartPng = () => {
    if (!treemapChart) {
      return;
    }
    const url = treemapChart.getDataURL({
      type: 'png',
      pixelRatio: 2,
      backgroundColor: '#ffffff',
    });
    triggerDataUrlDownload(
      `exposure-map-${report.network}-${report.height}${sampleSuffix}.png`,
      url,
    );
  };

  return (
    <section aria-labelledby="provenance-heading" className="panel">
      <div className="panel-header">
        <div>
          <h2 id="provenance-heading">Research Provenance &amp; Exports</h2>
          <p className="muted">
            Every visualization figure reconciles directly against the anchored Rust census JSON.
          </p>
        </div>

        <div className="controls-row">
          <button type="button" className="btn-secondary" onClick={handleDownloadJson}>
            Download Report JSON
          </button>
          <button type="button" className="btn-secondary" onClick={handleDownloadCsv}>
            Download Breakdown CSV
          </button>
          <button
            type="button"
            className="btn-secondary"
            disabled={!treemapChart}
            onClick={handleDownloadChartPng}
            title={
              treemapChart
                ? 'Export treemap as high-DPI PNG'
                : 'Switch from Tabular View to Treemap to export PNG'
            }
          >
            Export Treemap PNG
          </button>
        </div>
      </div>

      <dl className="provenance-grid">
        <div>
          <dt>Dataset Status</dt>
          <dd>
            <strong>{dataset.provenanceBadge}</strong> ({dataset.label})
          </dd>
        </div>
        <div>
          <dt>Schema Contract</dt>
          <dd className="mono">
            {report.schema_version} ({report.compatibility_mode})
          </dd>
        </div>
        <div>
          <dt>Network &amp; Anchor Height</dt>
          <dd className="mono">
            {report.network} · height {report.height.toLocaleString('en-US')}
          </dd>
        </div>
        <div>
          <dt>Block Hash</dt>
          <dd className="mono" title={report.block_hash}>
            {shortHash(report.block_hash, 14, 12)}
          </dd>
        </div>
        <div>
          <dt>UTXO Commitment (hash_serialized_3)</dt>
          <dd className="mono" title={report.hash_serialized_3}>
            {shortHash(report.hash_serialized_3, 14, 12)}
          </dd>
        </div>
        <div>
          <dt>Snapshot Info</dt>
          <dd className="mono">
            {report.snapshot
              ? `${report.snapshot.format} (${formatInteger(report.snapshot.total.outputs)} UTXOs, ${formatBtcExact(report.snapshot.total.sats)})`
              : report.utxo_basis}
          </dd>
        </div>
        <div>
          <dt>BIP 362 Draft / Reference Vectors</dt>
          <dd className="mono">
            draft {report.draft_revision.slice(0, 12)} · vectors{' '}
            {report.reference_vectors_revision.slice(0, 12)}
          </dd>
        </div>
        <div>
          <dt>Published Reference Anchor Check</dt>
          <dd className="mono">
            {report.published_utxo_total
              ? `${formatInteger(report.published_utxo_total.outputs)} UTXOs / ${formatBtcExact(report.published_utxo_total.sats)}`
              : 'Not a mainnet 975,019 anchor'}
          </dd>
        </div>
      </dl>

      <div className="reproduce-box">
        <h3>Reproduce With Rust CLI</h3>
        <pre className="mono">
          <code>{reproduceCommand}</code>
        </pre>
      </div>

      <div className="links-row">
        <a
          href="https://github.com/gosuda/bitcoin-rs/blob/dev/tools/exposure-census/README.md"
          target="_blank"
          rel="noreferrer"
        >
          exposure-census Documentation
        </a>
        <a
          href="https://github.com/duncan0k/bips/blob/e6550b9fc0383959ad75ec54017d8ceda4a41b08/bip-0362.md"
          target="_blank"
          rel="noreferrer"
        >
          Pinned BIP 362 Draft
        </a>
        <a
          href="https://delvingbitcoin.org/t/standardizing-an-exposure-classification-for-existing-outputs-pre-bip/2866"
          target="_blank"
          rel="noreferrer"
        >
          Delving Bitcoin Discussion
        </a>
        <a
          href="https://github.com/gosuda/bitcoin-rs/issues/1894"
          target="_blank"
          rel="noreferrer"
        >
          Research Issue #1894
        </a>
      </div>
    </section>
  );
}
