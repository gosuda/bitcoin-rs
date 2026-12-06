import { useCallback, useEffect, useMemo, useState } from 'react';
import type * as echarts from 'echarts';
import { EvidenceAndCoverage } from './components/EvidenceAndCoverage';
import { ExposureTreemap } from './components/ExposureTreemap';
import { LegacyComparison } from './components/LegacyComparison';
import { OverviewCards } from './components/OverviewCards';
import { ProvenanceFooter } from './components/ProvenanceFooter';
import { ScriptTypeBreakdown } from './components/ScriptTypeBreakdown';
import { parseOptionalLiveMainnet } from './data/datasets';
import {
  extractShareableSearchParams,
  filterRows,
  parseInitialViewState,
  type FilterState,
} from './lib/aggregate';
import { CensusContractError, parseCensusJsonText } from './lib/contract';
import { formatBtcCompact, formatInteger } from './lib/format';
import type {
  DatasetDescriptor,
  ExposureLevel,
  MetricMode,
  NodeLiveStatus,
  ScriptType,
} from './types/census';

export default function App() {
  const initialView = useMemo(
    () => parseInitialViewState(typeof window !== 'undefined' ? window.location.search : ''),
    [],
  );

  const [datasets, setDatasets] = useState<DatasetDescriptor[]>([]);
  const [selectedId, setSelectedId] = useState<string>(() => {
    return initialView.datasetId ?? '';
  });
  const [loading, setLoading] = useState(true);
  const [metric, setMetric] = useState<MetricMode>(initialView.metric);
  const [filter, setFilter] = useState<FilterState>(initialView.filter);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadIssues, setLoadIssues] = useState<string[]>([]);
  const [liveStatus, setLiveStatus] = useState<NodeLiveStatus | null>(null);
  const [treemapChart, setTreemapChart] = useState<echarts.ECharts | null>(null);

  const activeDataset = useMemo(
    () => datasets.find((d) => d.id === selectedId) ?? datasets[0],
    [datasets, selectedId],
  );

  const filteredRows = useMemo(
    () => filterRows(activeDataset?.report.rows ?? [], filter),
    [activeDataset?.report.rows, filter],
  );

  useEffect(() => {
    const query = extractShareableSearchParams(selectedId, metric, filter);
    const nextUrl = `${window.location.pathname}?${query}`;
    window.history.replaceState(null, '', nextUrl);
  }, [filter, metric, selectedId]);

  useEffect(() => {
    let cancelled = false;

    async function probeLiveDeploymentAssets() {
      try {
        const res = await fetch('/api/node-status.json', { cache: 'no-store' });
        if (res.ok) {
          const payload = (await res.json()) as NodeLiveStatus;
          if (!cancelled && payload?.network === 'mainnet' && typeof payload.blocks === 'number') {
            setLiveStatus(payload);
          }
        }
      } catch {
        // Static builds without a companion node status endpoint ignore this silently.
      }

      try {
        const res = await fetch('/mainnet/census.json', { cache: 'no-store' });
        if (res.ok) {
          const text = await res.text();
          if (text.trim().length > 0) {
            const { report } = parseCensusJsonText(text);
            if (report.network !== 'mainnet') {
              throw new CensusContractError('Only mainnet reports are supported.');
            }
            const mainnetDataset = parseOptionalLiveMainnet(text);
            if (!cancelled && mainnetDataset) {
              setDatasets((prev) => {
                const withoutOld = prev.filter((d) => d.id !== mainnetDataset.id);
                return [mainnetDataset, ...withoutOld];
              });
              if (!initialView.datasetId) {
                setSelectedId(mainnetDataset.id);
              }
              setLoadError(null);
              setLoadIssues([]);
            }
          }
        }
      } catch (err) {
        if (!cancelled) {
          if (err instanceof CensusContractError) {
            setLoadError(err.message);
            setLoadIssues(err.issues);
          } else if (err instanceof SyntaxError) {
            setLoadError('Malformed census JSON.');
            setLoadIssues([]);
          }
        }
      }
    }

    void probeLiveDeploymentAssets().finally(() => {
      if (!cancelled) setLoading(false);
    });
    const timer = window.setInterval(() => {
      void fetch('/api/node-status.json', { cache: 'no-store' })
        .then((r) => (r.ok ? (r.json() as Promise<NodeLiveStatus>) : null))
        .then((payload) => {
          if (!cancelled && payload?.network === 'mainnet' && typeof payload.blocks === 'number') {
            setLiveStatus(payload);
          }
        })
        .catch(() => undefined);
    }, 30_000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [initialView.datasetId]);

  const handleToggleLevel = useCallback((level: ExposureLevel) => {
    setFilter((prev) => ({
      ...prev,
      level: prev.level === level ? 'ALL' : level,
    }));
  }, []);

  const handleSelectScriptType = useCallback((scriptType: ScriptType) => {
    setFilter((prev) => ({
      ...prev,
      scriptType: prev.scriptType === scriptType ? 'ALL' : scriptType,
    }));
  }, []);

  const handleSelectDataset = (datasetId: string) => {
    setSelectedId(datasetId);
    setFilter({ level: 'ALL', scriptType: 'ALL', source: 'ALL' });
    setLoadError(null);
    setLoadIssues([]);
  };

  const report = activeDataset?.report;

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="./">
          <span className="brand-mark" aria-hidden="true">
            ₿
          </span>{' '}
          Exposure<span className="brand-caption">bitcoin-rs</span>
        </a>
        <div className="report-controls">
          <select
            aria-label="Census dataset"
            value={activeDataset?.id ?? ''}
            disabled={datasets.length === 0}
            onChange={(event) => handleSelectDataset(event.target.value)}
          >
            {datasets.length === 0 && <option value="">Mainnet</option>}
            {datasets.map((dataset) => (
              <option key={dataset.id} value={dataset.id}>
                {dataset.shortLabel}
              </option>
            ))}
          </select>
        </div>
      </header>

      <main>
        {loadError && (
          <div className="callout callout-error" role="alert">
            <strong>Rejected Census Report:</strong> {loadError}
            {loadIssues.length > 0 && (
              <ul>
                {loadIssues.slice(0, 6).map((issue, index) => (
                  <li key={index}>{issue}</li>
                ))}
              </ul>
            )}
          </div>
        )}
        {activeDataset && report ? (
          <>
            <div className="page-heading">
              <div>
                <h1>Bitcoin Exposure Map</h1>
                <p className="muted">Public-key exposure · BIP 362</p>
              </div>
              <div className="anchor-summary">
                <span className="network-label">{report.network}</span>
                <span className="mono">Block {formatInteger(BigInt(report.height))}</span>
              </div>
            </div>
            <div className="dataset-summary">
              <span>{formatInteger(report.total.outputs)} UTXOs</span>
              <span>{formatBtcCompact(report.total.sats)}</span>
              <span>{report.history_complete ? 'Full history' : 'Partial history'}</span>
            </div>
            {liveStatus && (
              <div className="node-status" role="status">
                <span className="status-dot" />
                {liveStatus.network} node{' '}
                <span className="mono">
                  {liveStatus.blocks.toLocaleString('en-US')} /{' '}
                  {liveStatus.headers.toLocaleString('en-US')}
                </span>
                <span>
                  {liveStatus.initialblockdownload ? 'Syncing' : 'Synced'} ·{' '}
                  {(liveStatus.verificationprogress * 100).toFixed(2)}%
                </span>
              </div>
            )}

            <OverviewCards
              report={report}
              metric={metric}
              activeLevel={filter.level}
              onToggleLevel={handleToggleLevel}
            />

            <ExposureTreemap
              rows={filteredRows}
              allRows={report.rows}
              total={report.total}
              metric={metric}
              filter={filter}
              onMetricChange={setMetric}
              onFilterChange={setFilter}
              onChartReady={setTreemapChart}
            />

            <ScriptTypeBreakdown
              rows={filteredRows}
              total={report.total}
              metric={metric}
              activeScriptType={filter.scriptType}
              onSelectScriptType={handleSelectScriptType}
            />

            <details className="research-details">
              <summary>
                About this data <span>Coverage, methodology &amp; source</span>
              </summary>
              <EvidenceAndCoverage report={report} />
              {report.legacy && <LegacyComparison report={report} />}
              <ProvenanceFooter dataset={activeDataset} treemapChart={treemapChart} />
            </details>
          </>
        ) : (
          <section className="empty-state empty-report">
            <span className="network-label">Mainnet</span>
            <h1>{loading ? 'Loading report…' : 'No mainnet report available'}</h1>
            <p>
              Waiting for the anchored mainnet census report at <code>/mainnet/census.json</code>.
            </p>
          </section>
        )}
      </main>
      <footer className="site-footer">
        <span>bitcoin-rs</span>
        <span>On-chain exposure at the selected block</span>
        <a href="https://github.com/gosuda/bitcoin-rs/tree/dev/tools/exposure-census">Source</a>
      </footer>
    </div>
  );
}
