import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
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
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadIssues, setUploadIssues] = useState<string[]>([]);
  const [liveStatus, setLiveStatus] = useState<NodeLiveStatus | null>(null);
  const [treemapChart, setTreemapChart] = useState<echarts.ECharts | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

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
          const mainnetDataset = parseOptionalLiveMainnet(text);
          if (!cancelled && mainnetDataset) {
            setDatasets((prev) => {
              const withoutOld = prev.filter((d) => d.id !== mainnetDataset.id);
              return [mainnetDataset, ...withoutOld];
            });
            if (!initialView.datasetId) {
              setSelectedId(mainnetDataset.id);
            }
          }
        }
      } catch {
        // Optional local mainnet dataset not mounted in pure static mode.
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
    setUploadError(null);
    setUploadIssues([]);
  };

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    try {
      const text = await file.text();
      const { report, rawJson } = parseCensusJsonText(text);
      if (report.network !== 'mainnet') {
        throw new CensusContractError('Only mainnet reports are supported.');
      }
      const id = `upload-${file.name.replace(/[^a-zA-Z0-9_-]+/g, '-')}`;
      const descriptor: DatasetDescriptor = {
        id,
        label: `Uploaded: ${file.name}`,
        shortLabel: file.name,
        provenanceKind: 'user_upload',
        provenanceBadge: 'USER UPLOAD',
        description: `User-selected report (${report.network} height ${report.height}) validated at the boundary.`,
        reproduceCommand: `exposure-census --network ${report.network} --height ${report.height} --block-hash ${report.block_hash}`,
        report,
        rawJson,
      };
      setDatasets((prev) => [descriptor, ...prev.filter((d) => d.id !== id)]);
      setSelectedId(id);
      setFilter({ level: 'ALL', scriptType: 'ALL', source: 'ALL' });
      setUploadError(null);
      setUploadIssues([]);
    } catch (err) {
      if (err instanceof CensusContractError) {
        setUploadError(err.message);
        setUploadIssues(err.issues);
      } else {
        setUploadError(err instanceof Error ? err.message : String(err));
        setUploadIssues([]);
      }
    } finally {
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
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
          <label className="btn-secondary upload-button">
            Load JSON
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              aria-label="Load exposure-census JSON file"
              onChange={(event) => {
                void handleFileChange(event);
              }}
            />
          </label>
        </div>
      </header>

      <main>
        {uploadError && (
          <div className="callout callout-error" role="alert">
            <strong>Rejected Census Report:</strong> {uploadError}
            {uploadIssues.length > 0 && (
              <ul>
                {uploadIssues.slice(0, 6).map((issue, index) => (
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
              {activeDataset.provenanceKind === 'user_upload' && (
                <span className="data-origin">User upload</span>
              )}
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
            <h1>{loading ? 'Loading report…' : 'No mainnet report loaded'}</h1>
            <p>Load a mainnet census JSON to explore public-key exposure.</p>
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
